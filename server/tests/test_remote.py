"""远程体验：声音、喊话、画面复用、文件管理与续传、旁观与协助、命令审计、数据库 / Telnet / RDP / VNC 资产"""
import asyncio, base64, getpass, io, math, os, shutil, socketserver, struct, subprocess, threading, time
import pytest
from playwright.sync_api import sync_playwright
from env import *
from test_api import mkuser
from test_browser import X, page, sess, until, whole, view


@pytest.fixture(scope="module")
def B(E):
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", args=["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream"]); yield b; b.close()


def ok(r): assert r[0] == 200, r; return r[1]


def level(E, sec=1.0):
    """虚拟声卡输出的音量"""
    b = subprocess.run(f"timeout {sec} parec --device=vs.monitor --raw --format=s16le --rate=8000 --channels=1", shell=True, env=E.env, capture_output=True).stdout; v = struct.unpack(f"<{len(b) // 2}h", b[:len(b) // 2 * 2]); return max(map(abs, v), default=0)


def test_sound(E, B):
    w = struct.pack("<96000h", *(int(12000 * math.sin(i * 2 * math.pi * 440 / 48000)) for i in range(48000) for _ in (0, 1))); f = E.tmp / "a.raw"; f.write_bytes(w * 8)
    pg = view(E, B); pg.mouse.click(300, 700); p = E.start("play", ["pacat", "--device=vs", "--format=s16le", "--rate=48000", "--channels=2", str(f)])
    until(lambda: pg.evaluate("__or.snd.got") > 60); assert until(lambda: pg.evaluate("__or.snd.peak||0") > .05) and pg.evaluate("!!__or.snd.d")  # 走的是 Opus
    n = pg.evaluate("__or.snd.got"); time.sleep(2); r = (pg.evaluate("__or.snd.got") - n) / 2; assert 40 < r < 60, r
    E.stop("play"); until(lambda: level(E, .4) == 0); time.sleep(1); n = pg.evaluate("__or.snd.got"); time.sleep(1.5); assert pg.evaluate("__or.snd.got") - n < 10  # 安静时不占流量
    pg.mouse.move(960, 2); pg.click("#bar [aria-label='声音']"); pg.click("text=用我的麦克风对远程电脑说话"); assert until(lambda: level(E) > 300, 20)
    sid = pg.evaluate("__or.S.sid"); assert not pg.errs; pg.close(); until(lambda: whole(E, sid))


def test_no_sound_when_disabled(E, B):
    ok(E.c.op("device_update", {"device": E.dev["id"], "cfg": {"audio": False, "watermark": True}})); pg = view(E, B); assert pg.evaluate("__or.S.noaudio") and pg.query_selector("#bar [aria-label='声音']") is None and pg.is_visible("#wm")
    pg.evaluate("__or.send({t:'audio',on:true,c:'pcm'})"); p = E.start("play", ["pacat", "--device=vs", "--raw", "/dev/zero"]); time.sleep(1.5); assert pg.evaluate("__or.snd.got") == 0; E.stop("play"); pg.close(); ok(E.c.op("device_update", {"device": E.dev["id"], "cfg": {"audio": True, "watermark": False}}))


def test_scene_reuse(E, B):
    """来回切换两个画面：回到看过的画面时直接用本机缓存，内容要对"""
    a, b = E.tmp / "a.png", E.tmp / "b.png"; subprocess.run(["convert", "-size", "1500x950", "plasma:red-blue", str(a)], check=True); subprocess.run(["convert", "-size", "1500x950", "plasma:green-yellow", str(b)], check=True)
    pg = view(E, B)
    pg.evaluate("__or.send({t:'stat',on:true})")
    for f in (a, b, a, b, a): E.start("img", ["display", "-geometry", "1500x950+300+60", "-immutable", str(f)], DISPLAY=DISP); time.sleep(2.2); (E.stop("img"), time.sleep(.8)) if f != a else E.stop("img")
    until(lambda: pg.evaluate("__or.stat&&__or.stat.reuse||0") > 1, 10); time.sleep(1.5)
    got = E.tmp / "got.png"; got.write_bytes(base64.b64decode(pg.evaluate("document.querySelector('#cv').toDataURL('image/png').split(',')[1]"))); ref = E.tmp / "ref.png"; subprocess.run(["import", "-window", "root", str(ref)], env=X, check=True)
    r = subprocess.run(["compare", "-metric", "PSNR", str(ref), str(got), "null:"], capture_output=True, text=True).stderr.split()[0]; assert r == "inf" or float(r) > 30, r; assert not pg.errs; pg.close()


def test_files(E, B):
    d = E.tmp / "fs"; d.mkdir(); (d / "sub").mkdir(); (d / "sub/x.txt").write_text("in-zip"); (d / "old.txt").write_text("1"); pg = view(E, B, "terminal"); s = lambda m: pg.evaluate("m=>__or.send(m)", m)
    s({"t": "fren", "id": 9001, "path": str(d / "old.txt"), "name": "new 名.txt"}); assert until(lambda: (d / "new 名.txt").exists()); s({"t": "fren", "id": 9002, "path": str(d / "new 名.txt"), "name": "../evil"}); time.sleep(.5); assert not (E.tmp / "evil").exists()
    s({"t": "fdel", "id": 9003, "path": str(d / "new 名.txt")}); assert until(lambda: not (d / "new 名.txt").exists())
    big = os.urandom(30 << 20); src = E.tmp / "big.bin"; src.write_bytes(big); pg.evaluate("()=>{const i=document.createElement('input');i.type='file';i.id='zz';document.body.append(i)}"); pg.set_input_files("#zz", str(src))
    pg.evaluate("d=>__or.put(document.getElementById('zz').files[0],{dir:d,rel:'deep/big.bin'})", str(d)); until(lambda: any(p.stat().st_size > 1 << 20 for p in d.rglob("*") if p.is_file())); E.stop("relay-seoul"); E.stop("relay-guangzhou"); time.sleep(.5); E.relays()  # 传到一半断线，重连后接着传
    f = d / "deep/big.bin"; assert until(lambda: f.exists() and f.stat().st_size == len(big), 45) and f.read_bytes() == big
    with pg.expect_download(timeout=20000) as dl: pg.evaluate("d=>__get(d+'/sub','sub',0)", str(d))
    import zipfile; z = zipfile.ZipFile(dl.value.path()); assert any(n.endswith("x.txt") and z.read(n) == b"in-zip" for n in z.namelist()); acts = [x["action"] for x in ok(E.c.op("audit_list", {"category": "session", "limit": 40}))["items"]]; assert {"file_rename", "file_delete", "file_upload"} <= set(acts); pg.close()


def test_watch_and_assist(E, B):
    u, _, uid = mkuser(E, "wat1"); ok(E.c.op("grant_create", {"user_id": uid, "ttype": "device", "tid": E.dev["id"], "perms": ["view", "control", "terminal", "file"], "minutes": 60})); pg = view(E, B, "terminal", c=u); sid = pg.evaluate("__or.S.sid"); pg.keyboard.type("echo mark-$((40+2))\n"); f = E.tmp / "w.txt"; live = lambda i: until(lambda: sess(E, i)["status"] == "live"); live(sid)
    assert u.req("POST", "/api/session/watch", {"sid": sid})[0] == 403
    w = page(E, B); w.goto(f"{URL}/view#w={sid}"); w.wait_for_function("document.querySelector('.xterm-rows')?.innerText.includes('mark-42')", timeout=20000); pg.wait_for_selector("text=正在旁观")  # 操作者看得到有人旁观
    w.evaluate("p=>__or.send({t:'in',d:`touch ${p}\\n`})", str(f)); w.keyboard.type(f"touch {f}\n"); time.sleep(1); assert not f.exists(); w.close()
    w = page(E, B); w.goto(f"{URL}/view#w={sid}&help=1"); w.wait_for_function("document.querySelector('.xterm-rows')?.innerText.includes('mark-42')", timeout=20000); w.click(".xterm"); w.keyboard.type(f"touch {f}\n"); assert until(f.exists)
    w.evaluate("d=>__or.send({t:'fput',id:5,path:d,name:'nope',size:0})", str(E.tmp)); time.sleep(.6); assert not (E.tmp / "nope").exists() and pg.evaluate("__or.S.sid") == sid
    assert [x for x in ok(E.c.op("audit_list", {"category": "session", "limit": 20}))["items"] if x["action"] == "session_watch"]; pg.close(); w.wait_for_selector("text=/已结束|已断开/", timeout=15000); w.close()
    pg = view(E, B, c=u); sid = pg.evaluate("__or.S.sid"); live(sid); w = page(E, B); w.goto(f"{URL}/view#w={sid}"); w.wait_for_function("__or.info.w&&__or.scr.frames!==0", timeout=20000); time.sleep(1.5); assert w.evaluate("(()=>{const c=document.querySelector('#cv'),d=c.getContext('2d')?.getImageData(0,0,c.width,c.height).data;if(!d)return true;let n=new Set();for(let i=0;i<d.length;i+=4004)n.add(d[i]);return n.size>1})()"); w.close(); pg.close()


def test_command_audit(E, B):
    pg = view(E, B, "terminal"); sid = pg.evaluate("__or.S.sid"); time.sleep(.6)
    for k in ("echo first cmd", "echo chmod 777 y"): pg.keyboard.type(k); pg.keyboard.press("Enter"); time.sleep(.5)
    pg.keyboard.type("echo typo"); [pg.keyboard.press("Backspace") for _ in range(4)]; pg.keyboard.type("fixed"); pg.keyboard.press("Enter"); time.sleep(.4); pg.keyboard.press("ArrowUp"); pg.keyboard.press("Enter")
    pg.keyboard.type("read -s P"); pg.keyboard.press("Enter"); time.sleep(.3); pg.keyboard.type("Hidden-Pw-77"); pg.keyboard.press("Enter"); time.sleep(.3); pg.keyboard.type("echo last"); pg.keyboard.press("Enter")
    L = until(lambda: (lambda r: r if any(x["cmd"] == "echo last" for x in r) else None)(ok(E.c.op("command_list", {"sid": sid}))["items"])); C = [x["cmd"] for x in L][::-1]; assert C == ["echo first cmd", "echo chmod 777 y", "echo fixed", "echo fixed", "read -s P", "echo last"], C; assert [x["level"] for x in L][::-1][1] == 1; pg.close()


def term_asset(E, B, i, cmds, expect):
    pg = view(E, B, "asset", i); time.sleep(1)
    for c in cmds: pg.keyboard.type(c); pg.keyboard.press("Enter"); time.sleep(.35)
    pg.wait_for_function("t=>document.querySelector('.xterm-rows').innerText.replace(/\\u00a0/g,' ').includes(t)", arg=expect, timeout=12000); return pg


def test_redis_and_telnet(E, B):
    E.start("redis", ["redis-server", "--port", "16379", "--requirepass", "Rds-Pw-1", "--save", "", "--bind", "127.0.0.1"]); time.sleep(.6); A = lambda **k: ok(E.c.op("asset_save", {"device_id": E.dev["id"], "host": "127.0.0.1", **k}))["id"]
    i = A(name="缓存", type="redis", port=16379, secret="Rds-Pw-1"); pg = term_asset(E, B, i, ["set k v-77", "get k"], "v-77"); sid = pg.evaluate("__or.S.sid"); pg.keyboard.type("flushall"); pg.keyboard.press("Enter"); assert until(lambda: {"set k v-77", "get k", "flushall"} <= {x["cmd"] for x in ok(E.c.op("command_list", {"sid": sid}))["items"]})
    pg.evaluate("__or.send({t:'fls',id:8,path:'/'})"); time.sleep(.5); assert pg.evaluate("__or.S.nofiles"); pg.close(); assert ok(E.c.op("asset_test", {"id": i}))["ok"]

    class T(socketserver.BaseRequestHandler):
        def ln(self):
            b = b""
            while not b.endswith((b"\r", b"\n", b"\0")): b += self.request.recv(1)
            return b.strip(b"\r\n\0").replace(b"\xff", b"")[-20:]

        def handle(self):
            s = self.request; s.sendall(b"\xff\xfb\x01login: "); u = self.ln(); s.sendall(b"\r\nPassword: ")
            while not (p := self.ln()): pass
            s.sendall(b"\r\nwelcome " + u + b"/" + (b"good" if p.endswith(b"Tel-Pw-1") else b"bad") + b"\r\nsw1> "); time.sleep(5)
    socketserver.ThreadingTCPServer.allow_reuse_address = True; srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), T); srv.daemon_threads = True; threading.Thread(target=srv.serve_forever, daemon=True).start()
    i = A(name="交换机", type="telnet", port=srv.server_address[1], username="netadm", secret="Tel-Pw-1"); pg = term_asset(E, B, i, [], "netadm/good"); pg.close(); srv.shutdown()


@pytest.mark.parametrize("kind", ["postgres", "mysql"])
def test_sql(E, B, kind):
    d = E.tmp / kind; d.mkdir(); os.chmod(E.tmp, 0o711); u = "postgres" if kind == "postgres" else "mysql"; pre = ["runuser", "-u", u, "--"] if os.geteuid() == 0 else ["sudo", "-n", "-u", u]; subprocess.run([*([] if os.geteuid() == 0 else ["sudo", "-n"]), "chown", u, str(d)], check=True); run = lambda *c, **k: subprocess.run([*pre, *c], check=True, capture_output=True, cwd="/", **k)
    if kind == "postgres":
        b = sorted(Path("/usr/lib/postgresql").glob("*/bin"))[-1]; pw = E.tmp / "pgpw"; pw.write_text("Sql-Pw-1"); os.chmod(pw, 0o644); run(str(b / "initdb"), "-D", str(d / "data"), "-U", "ops", "--pwfile", str(pw), "-A", "scram-sha-256", "--no-sync"); E.start("sql", [*pre, str(b / "postgres"), "-D", str(d / "data"), "-p", "15432", "-k", str(d), "-F"], cwd="/"); port = 15432
    else:
        run("mariadb-install-db", f"--datadir={d}/data", "--auth-root-authentication-method=normal", "--skip-test-db"); ini = E.tmp / "i.sql"; ini.write_text("CREATE USER ops@'127.0.0.1' IDENTIFIED BY 'Sql-Pw-1';\nGRANT ALL ON *.* TO ops@'127.0.0.1';\nCREATE DATABASE app;\n"); os.chmod(ini, 0o644); E.start("sql", [*pre, shutil.which("mariadbd") or "/usr/sbin/mariadbd", "--no-defaults", f"--datadir={d}/data", "--port=13306", f"--socket={d}/s", "--bind-address=127.0.0.1", "--skip-name-resolve=1", f"--init-file={ini}"], cwd="/"); port = 13306
    i = ok(E.c.op("asset_save", {"name": kind, "type": kind, "device_id": E.dev["id"], "host": "127.0.0.1", "port": port, "username": "ops", "secret": "Sql-Pw-1", "db": "postgres" if kind == "postgres" else "app"}))["id"]; until(lambda: ok(E.c.op("asset_test", {"id": i}))["ok"], 20); time.sleep(1)
    pg = term_asset(E, B, i, ["create table t1 (id int, name varchar(20));", "insert into t1 values (1,'张三'),(2,null);", "select id, name", "from t1 order by id;", "\\dt"], "张三"); sid = pg.evaluate("__or.S.sid"); pg.keyboard.type("select * from nope;"); pg.keyboard.press("Enter"); pg.wait_for_function("/nope/.test(document.querySelector('.xterm-rows').innerText)")
    pg.keyboard.type("drop table t1;"); pg.keyboard.press("Enter"); L = until(lambda: (lambda r: r if any("drop table" in x["cmd"] for x in r) else None)(ok(E.c.op("command_list", {"sid": sid}))["items"])); assert L[0]["level"] == 1 and any("from t1 order by id" in x["cmd"] and x["cmd"].startswith("select id") for x in L); pg.close()


@pytest.mark.parametrize("kind", ["vnc", "rdp"])
def test_graphic_assets(E, B, kind):
    n = 300 + int(DISP[1:]); pw = E.tmp / "vncpw"; pw.write_bytes(subprocess.run(["vncpasswd", "-f"], input=b"Vnc-Pw-1\n", capture_output=True).stdout); os.chmod(pw, 0o600); port = 5900 + n
    E.start("xvnc", ["Xtigervnc", f":{n}", "-geometry", "1024x768", "-depth", "24", "-rfbport", str(port), "-PasswordFile", str(pw), "-localhost"]); time.sleep(1.2); E.start("vwm", ["openbox"], DISPLAY=f":{n}"); time.sleep(.5); E.start("vterm", ["xterm", "-geometry", "80x24+50+50", "-e", "bash --norc"], DISPLAY=f":{n}"); f = E.tmp / f"{kind}.txt"; user = ""
    if kind == "rdp":
        c = E.tmp / "xrdp.ini"; crt, key = E.tmp / "c.pem", E.tmp / "k.pem"; subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "9", "-subj", "/CN=t"], check=True, capture_output=True); user = "ops"
        c.write_text(f"[Globals]\nini_version=1\nfork=true\nport=tcp://127.0.0.1:{port + 1000}\nsecurity_layer=tls\ncrypt_level=high\ncertificate={crt}\nkey_file={key}\nautorun=V\nmax_bpp=24\nallow_channels=true\n[Logging]\nLogFile={E.tmp}/xrdp.log\nLogLevel=INFO\nEnableConsole=true\n[Channels]\ncliprdr=false\n[V]\nname=V\nlib=libvnc.so\nip=127.0.0.1\nport={port}\nusername=na\npassword=Vnc-Pw-1\n"); E.start("xrdp", ["xrdp", "-n", "-c", str(c)]); time.sleep(1)
    i = ok(E.c.op("asset_save", {"name": "图形" + kind, "type": kind, "device_id": E.dev["id"], "host": "127.0.0.1", "port": port + (1000 if kind == "rdp" else 0), "username": user, "secret": "Vnc-Pw-1"}))["id"]; again = lambda: ok(E.c.op("asset_save", {"id": i, "name": "图形" + kind, "type": kind, "device_id": E.dev["id"], "host": "127.0.0.1", "port": port + (1000 if kind == "rdp" else 0), "username": user, "reset_hostkey": True})); again()
    pg = page(E, B); pg.goto(f"{URL}/view#k=asset&t={i}"); pg.wait_for_function("window.__or&&__or.info.w", timeout=40000); time.sleep(4); sid = pg.evaluate("__or.S.sid"); b = pg.locator("#cv").bounding_box(); w = pg.evaluate("__or.info.w"); pg.mouse.click(b["x"] + 200 * b["width"] / w, b["y"] + 200 * b["height"] / pg.evaluate("__or.info.h")); time.sleep(.5); pg.keyboard.type(f"touch {f}"); pg.keyboard.press("Enter")
    try: until(f.exists)
    except AssertionError: pg.screenshot(path=f"/tmp/shots/{kind}.png"); print(sess(E, sid), E.log("agent")[-4000:], E.log(kind if kind == "vnc" else "xrdp")[-3000:], E.log("xvnc")[-1500:]); raise
    assert pg.evaluate("__or.S.nofiles"); pg.close(); until(lambda: sess(E, sid)["status"] == "ended", 40); assert "Vnc-Pw-1" not in E.log("agent") and "Vnc-Pw-1" not in subprocess.run(["ps", "axww"], capture_output=True, text=True).stdout
    if kind == "rdp":  # 证书变了要拒绝并说明原因，重新信任后恢复
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(crt), "-days", "9", "-subj", "/CN=t"], check=True, capture_output=True); pg = page(E, B); pg.goto(f"{URL}/view#k=asset&t={i}"); 
        try: pg.get_by_text("目标证书与上次不同").last.wait_for(timeout=15000)
        except Exception: pg.screenshot(path="/tmp/shots/rdpcert.png"); print(E.log("agent")[-3000:]); raise
        pg.get_by_text("会话已结束").wait_for(timeout=15000); assert pg.get_by_text("目标证书与上次不同").count(); pg.close()
        again(); pg = page(E, B); pg.goto(f"{URL}/view#k=asset&t={i}"); pg.wait_for_function("window.__or&&__or.info.w", timeout=40000); time.sleep(3); sid = pg.evaluate("__or.S.sid"); until(lambda: sess(E, sid)["status"] == "live", 20); pg.close(); until(lambda: sess(E, sid)["status"] == "ended", 40)
    for n in ("vterm", "vwm", "xvnc") + (("xrdp",) if kind == "rdp" else ()): E.stop(n)
