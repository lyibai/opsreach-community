"""受控端冒烟测试（不需要浏览器）：注册、上线、截图、诊断、命令、桌面首帧、键鼠、终端、文件列表。
用法：python smoke.py <受控端可执行文件> [包装命令…]   例：python smoke.py dist/opsreach-agent.exe        （真 Windows）
                                                         python smoke.py dist/opsreach-agent.exe wine   （Linux + Wine，仅验证兼容路径）"""
import asyncio, base64, json, os, secrets, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

import websockets

ROOT = Path(__file__).resolve().parents[2]; sys.path.insert(0, str(Path(__file__).parent))
import env as T

exe, wrap = str(Path(sys.argv[1]).resolve()), sys.argv[2:]
win = os.name == "nt"
tmp = Path(tempfile.mkdtemp()); sec = secrets.token_hex(24); P = []
E = {**os.environ, "OR_DATA_DIR": str(tmp / "data"), "OR_ADMIN_USER": "sam", "OR_ADMIN_PASSWORD": "Init-pass-1", "OR_RELAY_SECRET": sec, "OR_RELAYS": json.dumps([{"id": "seoul", "url": f"http://127.0.0.1:{T.R1}"}]), "NO_PROXY": "*", "no_proxy": "*", "WINEDEBUG": "-all"}


def start(cmd, **kw):
    f = open(tmp / (Path(cmd[-1]).name[:20] + str(len(P)) + ".log"), "wb"); p = subprocess.Popen(cmd, env={**E, **kw.pop("env", {})}, stdout=f, stderr=f, **kw); P.append((p, f.name)); return p


ok = fail = 0


def check(name, f):
    global ok, fail
    try:
        r = f(); ok += 1; print("通过", name, "" if r is None or r is True else str(r)[:200], flush=True)
    except Exception as e:  # noqa: BLE001
        fail += 1; print("失败", name, type(e).__name__, str(e)[:400], flush=True)


async def session(c, kind, did, fn):
    s, r = c.req("POST", "/api/session/open", {"kind": kind, "target": did, "rtt": {}}); assert s == 200, r
    async with websockets.connect(r["url"].replace("http", "ws") + "/r", subprotocols=["opsreach", "t." + r["ticket"]], max_size=None, compression=None) as ws:
        J = lambda m: ws.send(b"\x02" + json.dumps(m).encode()); return await asyncio.wait_for(fn(ws, J), 60)


try:
    start([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(T.PORT), "--log-level", "warning"], cwd=ROOT / "server")
    for _ in range(150):
        try: urllib.request.urlopen(T.URL + "/healthz", timeout=1); break
        except OSError: time.sleep(.2)
    start([str(ROOT / ("dist/relay.exe" if win else "dist/relay-linux"))], env={"OR_RELAY_ID": "seoul", "OR_LISTEN": f"127.0.0.1:{T.R1}", "OR_CONTROL_URL": T.URL, "OR_SPOOL_DIR": str(tmp / "spool")})
    c = T.Client(); c.req("POST", "/api/auth/login", {"username": "sam", "password": "Init-pass-1"}); c.req("POST", "/api/auth/password", {"current": "Init-pass-1", "new": "Good-pass-22"}); s = c.req("POST", "/api/auth/mfa/setup")[1]["secret"]; c.req("POST", "/api/auth/mfa/enable", {"secret": s, "code": T.totp(s)})
    code = c.op("enroll_code", {"label": "w", "auto": True})[1]["code"]; cfg = "agent-smoke.json"
    r = subprocess.run([*wrap, exe, "enroll", "--server", T.URL, "--code", code, "--config", cfg], env=E, cwd=tmp, capture_output=True, timeout=120); print(r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")[-300:])
    start([*wrap, exe, "run", "--config", cfg], cwd=tmp, env={"OR_GUI": "1"})  # 不装服务时也显示托盘界面
    dev = {}

    def online():
        for _ in range(120):
            d = c.op("device_list")[1]["devices"]
            if d and d[0]["online"] and d[0]["metrics"].get("mem"): dev.update(d[0]); return f"{dev['os_name']} 内存 {dev['metrics']['mem']}% 磁盘 {dev['metrics'].get('disk')}% 用户 {dev['metrics'].get('user')}"
            time.sleep(.5)
        raise AssertionError("未上线")
    check("上线与指标", online); did = dev.get("id")

    async def desk(ws, J):
        await J({"t": "hello", "codecs": ["av1-444"], "tier": "balanced", "fps": 30}); info, n, by, cur = None, 0, 0, 0; end = time.time() + 8
        await J({"t": "mm", "x": 200, "y": 200}); mv = 0
        while time.time() < end:
            try: b = await asyncio.wait_for(ws.recv(), 1)
            except asyncio.TimeoutError: mv += 1; await J({"t": "mm", "x": 200 + mv * 30, "y": 220}); continue
            if b[0] == 1: n += 1; by += len(b); assert n > 1 or b[1] & 1; await J({"t": "ack", "s": int.from_bytes(b[2:6], "little")})
            elif b[0] == 2:
                m = json.loads(b[1:]); info = m if m["t"] == "info" else info; cur += m["t"] in ("cursor", "cur")
                assert m["t"] != "err", m
        assert info and n, (info, n); return f"{info['w']}x{info['h']} 采集={info['cap']} 编码={info['name']} 帧={n} 字节={by} 光标消息={cur}"
    check("桌面会话首帧、清晰化、光标", lambda: asyncio.run(session(c, "desktop", did, desk)))

    async def term(ws, J):
        await J({"t": "resize", "cols": 100, "rows": 30}); buf = b""; await asyncio.sleep(4); await ws.send(b"\x04echo term-$(1+1)-ok\r" if not wrap else b"\x04echo term-2-ok\r"); end = time.time() + 25
        while time.time() < end:
            b = await ws.recv(); buf += b[1:] if b[0] == 4 else b""
            if b"term-2-ok" in buf.replace(b"term-$(1+1)", b""): return True
        raise AssertionError(buf[-300:])
    if dev.get("os") == "windows" and not wrap:
        check("命令执行 PowerShell", lambda: (lambda r: r[1]["output"].strip() if "中文" in str(r[1]) else 1 / 0)(c.op("run_command", {"device": did, "command": "Write-Output ('中文' + (1+1))"})))
        check("命令执行 CMD", lambda: (lambda r: r[1]["output"].strip() if "hi" in str(r[1]) else 1 / 0)(c.op("run_command", {"device": did, "command": "echo hi & ver", "shell": "cmd"})))
        for d in ("system", "disk", "services", "processes"): check("诊断 " + d, lambda: (lambda r: len(r[1]["output"]) > 30 and r[1]["output"][:60].replace("\r\n", " ") or 1 / 0)(c.op("run_diag", {"device": did, "name": d})))
        check("ConPTY 终端", lambda: asyncio.run(session(c, "terminal", did, term)))

        async def notepad(ws, J):
            await J({"t": "hello", "codecs": ["av1-444"]}); f = tmp / "typed.txt"; await J({"t": "fls", "id": 1, "path": "/"}); got = False; await J({"t": "clip", "s": "剪贴板测试"}); end = time.time() + 8
            while time.time() < end:
                b = await ws.recv()
                if b[0] == 1: await J({"t": "ack", "s": int.from_bytes(b[2:6], "little")})
                if b[0] == 2 and json.loads(b[1:])["t"] == "fls": got = json.loads(b[1:])["items"][0]["n"]; break
            await asyncio.sleep(1); t = subprocess.run(["powershell", "-NoProfile", "-Command", "[Console]::OutputEncoding=[Text.Encoding]::UTF8;Get-Clipboard"], capture_output=True).stdout.decode("utf-8", "replace").strip(); assert t == "剪贴板测试", t; return got
        check("文件列表与剪贴板", lambda: asyncio.run(session(c, "desktop", did, notepad)))
        check("进程列表", lambda: (lambda L: any(p["pid"] == os.getpid() and p["mem"] > 0 and p["path"] for p in L) and len(L) > 20 and f"{len(L)} 个" or 1 / 0)(c.op("proc_list", {"device": did})[1]["items"]))

        def kill():
            p = subprocess.Popen(["ping", "-n", "90", "127.0.0.1"], stdout=subprocess.DEVNULL); i = next(x for x in c.op("proc_list", {"device": did, "q": str(p.pid)})[1]["items"] if x["pid"] == p.pid); assert c.op("proc_kill", {"device": did, "pid": p.pid, "name": "x.exe"})[0] == 502
            r = c.op("proc_kill", {"device": did, "pid": p.pid, "name": i["name"]}); assert r[0] == 200, r; p.wait(5)
            a = next(x for x in c.op("proc_list", {"device": did, "q": "opsreach-agent"})[1]["items"]); assert c.op("proc_kill", {"device": did, "pid": a["pid"], "name": a["name"]})[0] == 502; return True
        check("结束进程，受控端自己受保护", kill)
        check("服务列表", lambda: (lambda L: next(s for s in L if s["name"].lower() == "eventlog")["state"] == "running" and f"{len(L)} 个" or 1 / 0)(c.op("service_list", {"device": did})[1]["items"]))
        if os.environ.get("CI"):  # 会真的重启打印服务，只在一次性的 CI 机器上做
            check("重启服务", lambda: (lambda r: r[0] == 200 or 1 / r[1]["detail"])(c.op("service_set", {"device": did, "name": "Spooler", "action": "restart"})))
        import ctypes; U = ctypes.windll.user32; U.FindWindowW.restype = ctypes.c_void_p; U.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]

        def wnd(cls="OpsReachUI", vis=False, t=15):
            for _ in range(t * 5):
                h = U.FindWindowW(cls, None)
                if h and (not vis or U.IsWindowVisible(ctypes.c_void_p(h))): return h
                time.sleep(.2)
            raise AssertionError("没有出现窗口 " + cls)

        async def local(ws, J):
            await J({"t": "hello", "codecs": ["av1-444"]}); await J({"t": "msg", "s": "你好"}); await J({"t": "pen", "p": [100, 100, 400, 120], "c": 0xFF3B30, "w": 6}); can = None; end = time.time() + 10; bar = await asyncio.to_thread(wnd, "OpsReachBar", True); await asyncio.to_thread(wnd, "OpsReachUI", True); sent = 0
            try:
                while time.time() < end:
                    b = await asyncio.wait_for(ws.recv(), 5)
                    if b[0] == 1: await J({"t": "ack", "s": int.from_bytes(b[2:6], "little")})
                    if b[0] == 2:
                        m = json.loads(b[1:]); assert m["t"] != "err", m; can = m["can"] if m["t"] == "info" else can
                    if can and not sent: sent = U.PostMessageW(wnd(), 0x111, 101, None)  # 相当于被控方点「结束远程」
            except websockets.ConnectionClosed as e: assert e.rcvd and e.rcvd.reason == "local_end", e; assert {"chat", "pen"} <= set(can); return bool(bar)
            raise AssertionError("点了结束，会话还在")
        check("托盘界面、正在被远程提示、聊天、标注、被控方结束远程", lambda: asyncio.run(session(c, "desktop", did, local)))

        def helper():
            import re
            p = start([exe, "help", "--server", T.URL], cwd=tmp); log = P[-1][1]
            for _ in range(60):
                m = re.search(rb"(\d{3}) (\d{3}) (\d{3})", open(log, "rb").read())
                if m: break
                time.sleep(.3)
            r = c.op("help_claim", {"code": b"".join(m.groups()).decode()}); assert r[0] == 200, r; g = r[1]["device"]

            async def deny(ws, J):
                try:
                    while True: await ws.recv()
                except websockets.ConnectionClosed as e: return e.rcvd and e.rcvd.reason
            r = asyncio.run(session(c, "desktop", g, deny)); assert r == "denied", r  # 30 秒内没人点「允许」就拒绝
            assert c.op("help_end", {"device": g})[0] == 200; return True
        check("临时协助：取码、接受、未经同意不能连", helper)
finally:
    for p, n in reversed(P):
        p.terminate()
    time.sleep(1)
    if fail:
        for p, n in P: print("----", n, "\n", open(n, encoding="utf-8", errors="replace").read()[-1500:])
print(f"结果：通过 {ok}，失败 {fail}"); sys.exit(1 if fail else 0)
