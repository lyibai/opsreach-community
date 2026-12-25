"""端到端测试环境：控制台 + 两个中继 + 虚拟桌面受控端 + 假大模型。全部只在本机 127.0.0.1。"""
import base64, hashlib, hmac, http.server, json, os, shutil, signal, struct, subprocess, sys, tempfile, threading, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_O = int(os.environ.get("OR_TEST_SLOT", "0")) * 1000  # 不同槽位可以同时跑几组测试
PORT, R1, R2, LLM, CLOUD, DISP = 18000 + _O, 18471 + _O, 18472 + _O, 18090 + _O, 18095 + _O, f":{77 + _O // 1000}"
URL = f"http://127.0.0.1:{PORT}"
SECRET = "t" * 40


_used: dict = {}


def totp(secret: str, at=None) -> str:
    """每个验证码只能用一次：依次取前后各一步内还没用过的，用完就等下一个 30 秒"""
    n = int((at or time.time()) // 30)
    if at is None:
        n = max(n - 1, _used.get(secret, 0) + 1)
        while n > time.time() // 30 + 1:
            time.sleep(.2)
        _used[secret] = n
    k = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(k, struct.pack(">Q", n), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


class Client:
    """带 Cookie 的极简客户端"""
    def __init__(self):
        self.cookie = ""

    def req(self, method, path, body=None, headers=None, raw=False):
        r = urllib.request.Request(URL + path, method=method, data=None if body is None else body if isinstance(body, bytes) else json.dumps(body).encode(),
                                   headers={"Content-Type": "application/json", **({"Cookie": self.cookie} if self.cookie else {}), **(headers or {})})
        try:
            x = urllib.request.urlopen(r, timeout=60)
        except urllib.error.HTTPError as e:
            x = e
        for c in x.headers.get_all("Set-Cookie") or []:
            self.cookie = c.split(";")[0]
        b = x.read()
        if raw:
            return x.status, b
        try:
            return x.status, json.loads(b)
        except ValueError:
            return x.status, b.decode("utf-8", "replace")

    def op(self, n, a=None):
        return self.req("POST", "/api/op/" + n, a or {})


class FakeLLM:
    """按脚本回复；记录收到的请求，便于断言模型实际看到了什么"""
    def __init__(self):
        self.script, self.seen, self.delay = [], [], 0
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def _send(self, d):
                b = json.dumps(d).encode()
                try:
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                except OSError:
                    me.aborted = True

            def do_GET(self): self._send({"data": [{"id": "fake-1"}, {"id": "fake-2"}]})

            def do_POST(self):
                q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                me.seen.append({"path": self.path, "auth": self.headers.get("Authorization") or self.headers.get("x-api-key"), "body": q})
                time.sleep(me.delay)
                s = me.script.pop(0) if me.script else {"text": "好的"}
                if self.path.endswith("/messages"):
                    c = ([{"type": "text", "text": s["text"]}] if s.get("text") else []) + [{"type": "tool_use", "id": f"tu{i}", "name": n, "input": a} for i, (n, a) in enumerate(s.get("calls", []))]
                    return self._send({"content": c, "stop_reason": "tool_use" if s.get("calls") else "end_turn", "usage": {"input_tokens": 5, "output_tokens": 3}})
                m = {"role": "assistant", "content": s.get("text", "")}
                if s.get("calls"):
                    m["tool_calls"] = [{"id": f"c{i}_{time.time_ns()}", "type": "function", "function": {"name": n, "arguments": json.dumps(a)}} for i, (n, a) in enumerate(s["calls"])]
                self._send({"choices": [{"message": m}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", LLM), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()


class SlowProxy:
    """TCP 代理：每个方向加单程延迟并限速，模拟跨境弱网"""
    def __init__(self, listen, target, delay, kbps):
        import asyncio
        self.d, self.r = delay / 1000, kbps * 125
        threading.Thread(target=lambda: asyncio.run(self.main(listen, target)), daemon=True).start()

    async def main(self, listen, target):
        import asyncio

        async def pipe(r, w):
            q, free = asyncio.Queue(maxsize=16), 0.0

            async def out():
                while True:
                    t, b = await q.get()
                    await asyncio.sleep(max(0, t - time.monotonic()))
                    if not b:
                        w.close(); return
                    try:
                        w.write(b); await w.drain()
                    except OSError:
                        return
            task = asyncio.create_task(out())
            try:
                while True:
                    b = await r.read(4096)
                    free = max(free, time.monotonic()) + len(b) / self.r
                    await q.put((free + self.d, b))
                    if not b:
                        break
                    await asyncio.sleep(max(0, free - time.monotonic() - .05))
            except OSError:
                await q.put((0, b""))
            await task

        async def conn(r, w):
            r2, w2 = await asyncio.open_connection("127.0.0.1", target)
            for x in (w, w2):
                x.get_extra_info("socket").setsockopt(6, 1, 1)
            await asyncio.gather(pipe(r, w2), pipe(r2, w), return_exceptions=True)
        await (await asyncio.start_server(conn, "127.0.0.1", listen)).serve_forever()


class Env:
    def __init__(self, desktop=True, slow=None, version=""):
        self.slow = slow
        self.tmp = Path(tempfile.gettempdir()) / f"orx{time.time_ns()}"  # 只含小写和数字：测试会用键盘逐键敲这个路径
        self.tmp.mkdir(mode=0o700)
        self.p = []
        self.llm = FakeLLM()
        os.makedirs(self.tmp / "agents", exist_ok=True)
        for f in ("opsreach-agent-linux", "opsreach-agent.exe", "opsreach-agent-linux-lite", "opsreach-agent-linux-arm64"):
            if (ROOT / "dist" / f).exists():
                shutil.copy(ROOT / "dist" / f, self.tmp / "agents" / f)
        self.env = {**os.environ, "OR_DATA_DIR": str(self.tmp / "data"), "OR_AGENT_DIR": str(self.tmp / "agents"), "OR_ADMIN_USER": "sam", "OR_ADMIN_PASSWORD": "Init-pass-1", "OR_RELAY_SECRET": SECRET, "OR_PBKDF2_ROUNDS": "2000", "OR_TICK": "2", "OR_CLOUD_TICK": ".3",
                    "OR_CLOUD_URLS": json.dumps({"https://" + h: f"http://127.0.0.1:{CLOUD}/" + h for h in ("login.microsoftonline.com", "graph.microsoft.com", "www.googleapis.com", "oauth2.googleapis.com", "accounts.google.com", "openapi.baidu.com", "pan.baidu.com", "d.pcs.baidu.com")}),
                    "OR_RELAYS": json.dumps([{"id": "seoul", "url": f"http://127.0.0.1:{R1}", "label": "首尔"}, {"id": "guangzhou", "url": f"http://127.0.0.1:{R2}", "label": "广州"}]), "NO_PROXY": "*", "no_proxy": "*"}
        home = ROOT
        if version:  # 假装控制台是另一个版本，用来测受控端更新
            home = self.tmp / "ctl"
            shutil.copytree(ROOT / "server/app", home / "server/app")
            (home / "VERSION").write_text(version)
        self.start("server", [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(PORT), "--log-level", "warning"], cwd=home / "server")
        for _ in range(100):
            try:
                urllib.request.urlopen(URL + "/healthz", timeout=1); break
            except OSError:
                time.sleep(.1)
        self.relays()
        if desktop:
            self.start("xvfb", ["Xvfb", DISP, "-screen", "0", "1920x1080x24", "-nolisten", "tcp"])
            time.sleep(.7)
            self.start("wm", ["openbox"], DISPLAY=DISP)
            for _ in range(300):  # 等窗口管理器就绪再开窗口，否则窗口拿不到焦点；首次启动建字体缓存可能很慢
                if "window id" in subprocess.run(["xprop", "-root", "_NET_SUPPORTING_WM_CHECK"], env={**os.environ, "DISPLAY": DISP}, capture_output=True, text=True).stdout: break
                time.sleep(.2)
            if shutil.which("pulseaudio"):  # 虚拟声卡：播到 vs 的声音就是“远程电脑的声音”
                sock = self.tmp / "pa.sock"
                self.start("pulse", ["pulseaudio", "-n", "--daemonize=no", "--exit-idle-time=-1", "--use-pid-file=no", "--load=module-null-sink sink_name=vs", f"--load=module-native-protocol-unix auth-anonymous=1 socket={sock}"], HOME=str(self.tmp), XDG_RUNTIME_DIR=str(self.tmp))
                self.env["PULSE_SERVER"] = f"unix:{sock}"
            time.sleep(.5)

    def relays(self):
        for i, p in (("seoul", R1), ("guangzhou", R2)):
            if self.slow:
                SlowProxy(p, p + 100, *self.slow)
                p += 100
            self.start("relay-" + i, [str(ROOT / "dist/relay-linux")], OR_RELAY_ID=i, OR_LISTEN=f"127.0.0.1:{p}", OR_CONTROL_URL=URL, OR_SPOOL_DIR=str(self.tmp / ("spool-" + i)))

    def start(self, name, cmd, cwd=None, **env):
        log = open(self.tmp / (name + ".log"), "ab")
        p = subprocess.Popen(cmd, cwd=cwd, env={**self.env, **env}, stdout=log, stderr=log, start_new_session=True)
        self.p.append((name, p))
        return p

    def stop(self, name):
        for n, p in list(self.p):
            if n == name:
                os.killpg(p.pid, signal.SIGTERM); p.wait(10); self.p.remove((n, p))

    def log(self, name): return (self.tmp / (name + ".log")).read_text("utf-8", "replace")

    def admin(self):
        """完成首登改密并开启 TOTP，返回 (client, secret)"""
        c = Client()
        c.req("POST", "/api/auth/login", {"username": "sam", "password": "Init-pass-1"})
        c.req("POST", "/api/auth/password", {"current": "Init-pass-1", "new": "Good-pass-22"})
        s = c.req("POST", "/api/auth/mfa/setup")[1]["secret"]
        self.codes = c.req("POST", "/api/auth/mfa/enable", {"secret": s, "code": totp(s)})[1]["recovery_codes"]  # 开启时刚验证过，等同一次身份验证
        return c, s

    def agent(self, c, name="测试机", auto=True):
        code = c.op("enroll_code", {"label": name, "auto": auto, "minutes": 60})[1]["code"]
        cfg = self.tmp / (hashlib.md5(name.encode()).hexdigest() + ".json")
        b = str(ROOT / "dist/opsreach-agent-linux")
        r = subprocess.run([b, "enroll", "--server", URL, "--code", code, "--config", str(cfg)], env=self.env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        self.start("agent", [b, "run", "--config", str(cfg)], DISPLAY=DISP, OR_KEEP_DISPLAY="1", HOME=str(self.tmp), SHELL="/bin/bash")
        for _ in range(60):
            d = [x for x in c.op("device_list")[1]["devices"] if x["name"] == name]
            if d and d[0]["online"] and len(d[0]["metrics"].get("rtt", {})) == 2:
                return d[0]
            time.sleep(.25)
        raise AssertionError("受控端没有上线\n" + self.log("agent"))

    def close(self):
        for n, p in reversed(self.p):
            try:
                os.killpg(p.pid, signal.SIGTERM)
            except OSError:
                pass
        self.llm.srv.shutdown()
        shutil.rmtree(self.tmp, ignore_errors=True)
