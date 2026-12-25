"""真实 Chrome：远程控制、文件、终端、SSH、录像、线路、直连、只读、AI 副驾、通行密钥、手机布局"""
import getpass, json, os, subprocess, time
import pytest
from playwright.sync_api import sync_playwright
from env import *
from test_api import mkuser, setup_ai

X = {**os.environ, "DISPLAY": DISP}


@pytest.fixture(scope="module")
def B(E):
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome"); yield b; b.close()


def page(E, b, c=None, **kw):
    cx = b.new_context(bypass_csp=True, **{"locale": "zh-CN", "viewport": {"width": 1920, "height": 1080}, **kw}); k, v = (c or E.c).cookie.split("=", 1); cx.add_cookies([{"name": k, "value": v, "url": URL}]); pg = cx.new_page(); pg.errs = []; pg.on("pageerror", lambda x: pg.errs.append(str(x))); return pg


def view(E, b, kind="desktop", target=None, c=None, extra="", **kw):
    pg = page(E, b, c, **kw); pg.goto(f"{URL}/view#k={kind}&t={target or E.dev['id']}{extra}"); pg.wait_for_function("window.__or&&__or.info.w" if kind == "desktop" else "window.__or&&__or.info.kind", timeout=30000); time.sleep(.8); return pg


def whole(E, sid): x = sess(E, sid); return x["rec_size"] and not x["partial"]  # 直连时录像分两段，等都到齐
def sess(E, sid): return E.c.req("GET", "/api/session/" + sid)[1]


def until(f, t=15):
    e = time.time() + t
    while time.time() < e:
        r = f()
        if r: return r
        time.sleep(.2)
    os.makedirs('/tmp/shots', exist_ok=True); subprocess.run(['import', '-window', 'root', f'/tmp/shots/fail_{int(time.time())}.png'], env=X)
    raise AssertionError("超时")


def test_desktop_control_and_recording(E, B):
    pg = view(E, B); assert pg.evaluate("__or.info.name") == "av1-444"
    pg.mouse.click(400, 300); f = E.tmp / "typed.txt"; pg.keyboard.type(f"echo ok-{os.getpid()} ", delay=15); pg.keyboard.down("Shift"); pg.keyboard.press("Period"); pg.keyboard.up("Shift"); pg.keyboard.type(f" {f}", delay=15); pg.keyboard.press("Enter")
    assert until(lambda: f.exists() and f.read_text()).strip() == f"ok-{os.getpid()}"
    # 中文与符号直接键入
    g = E.tmp / "uni.txt"; pg.evaluate("p=>__or.send({t:'text',s:`echo '中文Ab_|&' > ${p}\\n`})", str(g)); assert until(lambda: g.exists() and g.read_text()).strip() == "中文Ab_|&"
    # 画面与真实屏幕一致：静止清晰化后逐像素对比
    time.sleep(3); import numpy as np, base64, io; from PIL import Image
    a = np.asarray(Image.open(io.BytesIO(base64.b64decode(pg.evaluate("document.getElementById('cv').toDataURL().split(',')[1]")))).convert("RGB")).astype(float); subprocess.run(["import", "-window", "root", str(E.tmp / "t.png")], env=X, check=True); t = np.asarray(Image.open(E.tmp / "t.png").convert("RGB")).astype(float)
    psnr = 10 * np.log10(255 ** 2 / max(np.mean((a - t) ** 2), 1e-9)); print("PSNR", psnr); assert psnr > 40
    sid = pg.evaluate("__or.S.sid"); assert not pg.errs; pg.close(); d = until(lambda: (x := sess(E, sid))["rec_size"] and not x["partial"] and x); assert d["status"] == "ended" and d["seconds"] >= 1
    raw = (E.tmp / f"data/recordings/{sid}.orx").read_bytes(); assert b"ORR1" not in raw[:64]  # 录像落盘是密文
    pg = page(E, B); pg.goto(f"{URL}/view#rec={sid}"); pg.wait_for_function("window.__rec", timeout=20000); pg.evaluate("__rec.seek(__rec.T)"); time.sleep(.5)
    r = np.asarray(Image.open(io.BytesIO(base64.b64decode(pg.evaluate("document.getElementById('cv').toDataURL().split(',')[1]")))).convert("RGB")).astype(float); assert 10 * np.log10(255 ** 2 / max(np.mean((r - a) ** 2), 1e-9)) > 38
    pg.evaluate("__rec.seek(100)"); pg.evaluate("__rec.seek(__rec.T)"); assert not pg.errs; pg.close()
    # 回放的浏览器解不了录制时的编码（iPad、没装 AV1 扩展的 Edge）或解码中途出错：换软件解码，画面不能是黑的
    for js in ("VideoDecoder.isConfigSupported=async()=>({supported:false})", "delete window.VideoDecoder", "{const D=VideoDecoder;window.VideoDecoder=class extends D{constructor(o){super(o);this.o=o;}configure(){setTimeout(()=>this.o.error(new DOMException('x','EncodingError')),30);}decode(){}}}"):
        pg = page(E, B); pg.add_init_script(js); pg.goto(f"{URL}/view#rec={sid}"); pg.wait_for_function("window.__rec&&__or.scr.soft", timeout=20000); time.sleep(.5); pg.evaluate("__rec.seek(__rec.T)"); time.sleep(.6)
        r = np.asarray(Image.open(io.BytesIO(base64.b64decode(pg.evaluate("document.getElementById('cv').toDataURL().split(',')[1]")))).convert("RGB")).astype(float); v = 10 * np.log10(255 ** 2 / max(np.mean((r - a) ** 2), 1e-9)); print("soft", v); assert v > 38
        pg.evaluate("__rec.seek(100)"); pg.evaluate("__rec.seek(__rec.T)"); assert not pg.errs; pg.close()


def test_clipboard_files(E, B):
    pg = view(E, B, permissions=["clipboard-read", "clipboard-write"]); pg.evaluate("__or.send({t:'clip',s:'来自浏览器'})"); assert until(lambda: subprocess.run(["xclip", "-o", "-selection", "clipboard"], env=X, capture_output=True, text=True).stdout == "来自浏览器")
    subprocess.Popen(["xclip", "-i", "-selection", "clipboard"], env=X, stdin=subprocess.PIPE).communicate("来自远端".encode()); until(lambda: pg.evaluate("navigator.clipboard.readText()") == "来自远端")
    data = os.urandom(3_000_000); src = E.tmp / "up load.bin"; src.write_bytes(data); pg.mouse.move(960, 5); pg.get_by_role("button", name="文件", exact=True).click(); pg.wait_for_selector(".crumb:not(:empty)")
    pg.set_input_files("#side input[type=file]", str(src)); dst = E.tmp / "OpsReach/up load.bin"; until(lambda: dst.exists()); assert dst.read_bytes() == data
    pg.wait_for_selector("#side .fl button:has-text('up load.bin')")
    with pg.expect_download() as dl: pg.click("#side .fl button:has-text('up load.bin')")
    assert open(dl.value.path(), "rb").read() == data; assert not pg.errs; pg.close()
    a = [x["action"] for x in E.c.op("audit_list", {"category": "session"})[1]["items"]]; assert "file_upload" in a and "file_download" in a


def test_readonly_enforced(E, B):
    u, sec, uid = mkuser(E, "viewer1"); E.c.op("grant_create", {"user_id": uid, "ttype": "device", "tid": E.dev["id"], "perms": ["view"], "minutes": 60}); pg = view(E, B, c=u); f = E.tmp / "ro.txt"
    pg.evaluate("p=>{__or.send({t:'text',s:`touch ${p}\\n`});__or.send({t:'fput',id:9,path:'/tmp',name:'x',size:0});__or.send({t:'fls',id:8,path:'/'})}", str(f)); time.sleep(1.5); assert not f.exists() and not os.path.exists("/tmp/x")
    gid = [g for g in E.c.op("grant_list")[1]["grants"] if g["username"] == "viewer1"][0]["id"]; sid = pg.evaluate("__or.S.sid"); E.c.op("grant_revoke", {"id": gid}); assert until(lambda: sess(E, sid)["status"] == "ended")  # 撤权即断
    pg.wait_for_selector("text=会话已被断开"); pg.close()


def test_terminal_and_block(E, B):
    pg = view(E, B, "terminal"); f = E.tmp / "term.txt"; pg.keyboard.type(f"echo t1 > {f}"); pg.keyboard.press("Enter"); assert until(lambda: f.exists() and f.read_text().strip() == "t1")
    pg.keyboard.type("mkfs.ext4 /nonexistent-or"); pg.keyboard.press("Enter"); until(lambda: any(x["action"] == "command_blocked" for x in E.c.op("audit_list", {"category": "session", "limit": 3})[1]["items"])); pg.keyboard.type(f"echo t2 >> {f}"); pg.keyboard.press("Enter"); assert until(lambda: "t2" in f.read_text())
    sid = pg.evaluate("__or.S.sid"); pg.close(); until(lambda: whole(E, sid)); setup_ai(E); E.llm.script[:] = [{"text": "摘要：写了文件"}]; E.llm.seen.clear(); s, r = E.c.req("POST", "/api/ai/recording/" + sid, {}); assert r["summary"] == "摘要：写了文件" and "echo t1" in json.dumps(E.llm.seen[0]["body"])


def test_ssh_gateway(E, B):
    k = E.tmp / "hk"; subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(k)], check=True); u = E.tmp / "uk"; subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(u)], check=True); ak = E.tmp / "ak"; ak.write_text((E.tmp / "uk.pub").read_text()); os.chmod(ak, 0o600); su = [] if os.geteuid() == 0 else ["sudo", "-n"]; subprocess.run([*su, "mkdir", "-p", "/run/sshd"], check=True)  # 非 root 的 sshd 不能分配终端
    E.start("sshd", [*su, "/usr/sbin/sshd", "-D", "-e", "-p", "18022", "-h", str(k), "-o", f"AuthorizedKeysFile={ak}", "-o", "StrictModes=no", "-o", "PidFile=none", "-o", "PermitRootLogin=yes", "-o", "UsePAM=" + ("yes" if su else "no")]); time.sleep(.6)
    i = E.c.op("asset_save", {"name": "内网机", "device_id": E.dev["id"], "host": "127.0.0.1", "port": 18022, "username": getpass.getuser(), "key": u.read_text()})[1]["id"]; f = E.tmp / "ssh.txt"
    pg = view(E, B, "ssh", i); time.sleep(1); pg.keyboard.type(f"echo via-ssh > {f}"); pg.keyboard.press("Enter"); assert until(lambda: f.exists() and f.read_text().strip() == "via-ssh"); pg.close()
    a = until(lambda: [x for x in E.c.op("asset_list")[1]["assets"] if x["hostkey"].startswith("SHA256:")]); assert "PRIVATE" not in json.dumps(a)
    import sqlite3; db = sqlite3.connect(E.tmp / "data/auth.db"); assert db.execute("SELECT key FROM assets").fetchone()[0].startswith("enc1:"); db.execute("UPDATE assets SET hostkey='SHA256:bad'"); db.commit()
    pg = page(E, B); pg.goto(f"{URL}/view#k=ssh&t={i}"); pg.wait_for_function("document.body.innerText.includes('指纹')", timeout=15000); pg.close()


def test_double_hop(E, B):
    """操作者只通广州、受控端只通首尔时，自动走 广州→首尔"""
    s, r = E.c.req("POST", "/api/session/open", {"kind": "desktop", "target": E.dev["id"], "rtt": {"guangzhou": 1, "seoul": 900}}); assert r["path"] in (["guangzhou"], ["guangzhou", "seoul"])
    import importlib, sys; sys.path.insert(0, str(ROOT / "server")); os.environ["OR_DATA_DIR"] = str(E.tmp / "x"); hub = importlib.import_module("app.hub"); now = int(time.time()); R = lambda i, m: {"id": i, "last_seen": now, "rtt": json.dumps(m)}; rs = [R("seoul", {"guangzhou": 40}), R("guangzhou", {"seoul": 40})]
    assert hub.choose({"seoul": 130, "guangzhou": 260}, {"seoul": 120, "guangzhou": 10}, rs)[2] == ["guangzhou", "seoul"]  # 设备与操作者相距很远
    assert hub.choose({"seoul": 90, "guangzhou": 9}, {"seoul": 95, "guangzhou": 12}, rs)[2] == ["guangzhou"]              # 两端都在国内
    assert hub.choose({"seoul": 130, "guangzhou": 260}, {"seoul": 70, "guangzhou": 90}, rs)[2] == ["seoul"]               # 两端都在国外
    # 真实双跳数据通路：浏览器连广州，票据的会合点是首尔
    pg = page(E, B); pg.add_init_script("sessionStorage.setItem('or_rtt',JSON.stringify({t:Date.now(),v:{guangzhou:1,seoul:999}}))")
    pg.route("**/api/session/open", lambda rt: (lambda q, j: rt.fulfill(response=q, json={**j, "url": f"http://127.0.0.1:{R1 if j['url'].endswith(str(R2)) else R2}"}))(q := rt.fetch(), q.json()))
    pg.goto(f"{URL}/view#k=desktop&t={E.dev['id']}"); pg.wait_for_function("window.__stats&&__stats.w&&__stats.ping>0", timeout=30000); assert not pg.errs; pg.close()


def test_p2p(E, B):
    E.c.op("device_update", {"device": E.dev["id"], "cfg": {"record": False, "p2p": True}}); E.c.op("settings_save", {"values": {"rtc.ice": "[]"}}); pg = view(E, B)
    try:
        pg.wait_for_function("window.__stats&&__stats.p2p", timeout=15000); f = E.tmp / "p2p.txt"; pg.evaluate("p=>__or.send({t:'text',s:`echo p2p > ${p}\\n`})", str(f)); assert until(lambda: f.exists() and f.read_text().strip() == "p2p"); time.sleep(1.2); assert pg.evaluate("__or.scr.ready") and not pg.errs
    finally:
        pg.close(); E.c.op("device_update", {"device": E.dev["id"], "cfg": {"record": True, "p2p": False}})


@pytest.mark.parametrize("skip", [["av01"], ["av01", "vp09.01"], ["av01", "vp09"]])
def test_codec_fallback(E, B, skip):
    pg = page(E, B); pg.add_init_script("const S=%s,o=VideoDecoder.isConfigSupported.bind(VideoDecoder);VideoDecoder.isConfigSupported=c=>S.some(x=>c.codec.startsWith(x))?Promise.resolve({supported:false}):o(c)" % json.dumps(skip)); pg.goto(f"{URL}/view#k=desktop&t={E.dev['id']}"); pg.wait_for_function("window.__or&&__or.info.w", timeout=20000); time.sleep(3)
    assert pg.evaluate("__or.info.name") == {1: "vp9-444", 2: "vp9-420"}.get(len(skip) if skip[-1] != "vp09" else 0, "jpeg")
    import numpy as np, base64, io; from PIL import Image
    a = np.asarray(Image.open(io.BytesIO(base64.b64decode(pg.evaluate("document.getElementById('cv').toDataURL().split(',')[1]")))).convert("RGB")).astype(float); subprocess.run(["import", "-window", "root", str(E.tmp / "t.png")], env=X); t = np.asarray(Image.open(E.tmp / "t.png").convert("RGB")).astype(float); q = 10 * np.log10(255 ** 2 / max(np.mean((a - t) ** 2), 1e-9)); print(skip, "PSNR", q); assert q > 30; pg.close()


def test_reconnect(E, B):
    pg = view(E, B); s1 = pg.evaluate("__or.S.sid"); rl = "relay-seoul" if pg.evaluate("__or.S.path[0]") == "seoul" else "relay-guangzhou"; E.stop(rl); pg.wait_for_function("s=>__or.S.sid!==s&&document.getElementById('state').hidden", arg=s1, timeout=40000)
    i, p = ("seoul", R1) if rl.endswith("seoul") else ("guangzhou", R2); E.start(rl, [str(ROOT / "dist/relay-linux")], OR_RELAY_ID=i, OR_LISTEN=f"127.0.0.1:{p}", OR_CONTROL_URL=URL, OR_SPOOL_DIR=str(E.tmp / ("spool-" + i))); pg.close()


def test_copilot(E, B):
    setup_ai(E); pg = view(E, B); pg.mouse.move(960, 5); pg.get_by_role("button", name="AI 副驾").click(); E.llm.seen.clear(); f = E.tmp / "cop.txt"
    E.llm.script[:] = [{"text": '{"say":"点终端","action":"click","x":300,"y":250,"warn":""}'}, {"text": '```json\n{"say":"输入命令","action":"type","text":"touch %s\\n"}\n```' % f}, {"text": '{"say":"完成了","action":"done"}'}]
    pg.fill("#side textarea", "创建文件"); pg.click("text=带我操作"); pg.wait_for_selector(".step"); assert pg.is_visible("#aim"); time.sleep(.5); assert not f.exists(); pg.click(".step >> text=执行"); pg.wait_for_selector(".step code:has-text('touch')"); assert not f.exists(); pg.click(".step >> text=执行"); assert until(lambda: f.exists()); pg.wait_for_selector("text=完成了")
    assert E.llm.seen[0]["body"]["messages"][1]["content"][1]["image_url"]["url"].startswith("data:image/jpeg"); assert not pg.errs; pg.close()


def test_passkey(E, B):
    pg = page(E, B); pg.goto(URL.replace("127.0.0.1", "localhost") + "/"); cx = pg.context; k, v = E.c.cookie.split("=", 1); cx.add_cookies([{"name": k, "value": v, "url": URL.replace("127.0.0.1", "localhost")}]); cdp = cx.new_cdp_session(pg); cdp.send("WebAuthn.enable"); cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {"protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
    E.c.req("POST", "/api/stepup", {"code": totp(E.secret)}); pg.goto(URL.replace("127.0.0.1", "localhost") + "/#account"); pg.reload(); pg.click("text=添加通行密钥"); pg.fill("#f_name", "测试钥匙"); pg.click("text=继续"); pg.wait_for_selector("text=测试钥匙"); assert pg.is_visible("text=Linux · Chrome")
    pg.evaluate("fetch('/api/auth/logout',{method:'POST'})"); time.sleep(.3)
    E.c, _, = (lambda c: (c, c.req("POST", "/api/auth/login", {"username": "sam", "password": "Good-pass-22"})))(Client()); E.c.req("POST", "/api/auth/mfa/verify", {"code": totp(E.secret)})
    pg.goto(URL.replace("127.0.0.1", "localhost") + "/"); pg.fill("#u", "sam"); pg.click("#pk"); pg.wait_for_selector("#nav", state="attached", timeout=10000)
    assert pg.evaluate("(async()=>{const o=await OR.raw('POST','/api/stepup/options',{passkey:true});return (await OR.raw('POST','/api/stepup',{passkey:await OR.pkGet(o.options)})).way})()") == "passkey"; assert not pg.errs; pg.close()


def test_voice_and_confirm_card(E, B):
    setup_ai(E); pg = page(E, B); pg.add_init_script("window.webkitSpeechRecognition=window.SpeechRecognition=class{start(){window.__sr=this}stop(){this.onend()}abort(){this.onerror({error:'aborted'});this.onend()}};window.say=(t,f)=>__sr.onresult({results:[Object.assign([{transcript:t}],{isFinal:f})]})"); pg.goto(URL + "/#ai"); pg.click("[data-mic]")
    pg.evaluate("say('改名',false)"); assert pg.input_value(".cmp textarea") == "改名"; pg.evaluate("say('把测试机备注改成语音',true)"); pg.evaluate("__sr.onend()"); assert pg.input_value(".cmp textarea") == "把测试机备注改成语音" and not pg.query_selector(".mg.u")  # 自动发送默认关
    pg.check("[data-auto]"); pg.fill(".cmp textarea", ""); pg.click("[data-mic]"); E.llm.script[:] = [{"calls": [("device_update", {"device": E.dev["name"], "note": "语音1"}), ("device_update", {"device": E.dev["name"], "grp": ""})]}, {"text": "请确认"}, {"text": "改好了"}]; pg.evaluate("say('改备注',true)"); pg.evaluate("__sr.onend()")
    pg.wait_for_selector(".card"); assert "修改设备 × 2" in pg.inner_text(".card"); pg.click("text=确认执行"); pg.fill(".vf input", "000000"); pg.click(".vf button"); pg.wait_for_selector(".vf .ferr:not([hidden])"); pg.fill(".vf input", totp(E.secret)); pg.click(".vf button"); pg.wait_for_selector("text=改好了"); assert E.c.op("device_list")[1]["devices"][0]["note"] == "语音1"
    pg.click("[data-new]"); pg.click("[data-mic]"); pg.click(".cl>div>button"); assert not pg.query_selector("[data-mic].rec"); assert not pg.errs, pg.errs; pg.close()
    pg = page(E, B); pg.add_init_script("delete window.webkitSpeechRecognition;window.webkitSpeechRecognition=window.SpeechRecognition=undefined"); pg.goto(URL + "/#ai"); pg.wait_for_selector(".cmp"); assert not pg.query_selector("[data-mic]") and not pg.query_selector("[data-auto]") and not pg.errs; pg.close()


@pytest.mark.parametrize("vp", [(1440, 900), (390, 844), (360, 740)])
def test_pages(E, B, vp):
    m = vp[0] < 1000; pg = page(E, B, viewport={"width": vp[0], "height": vp[1]}, **({"has_touch": True, "is_mobile": True} if m else {})); os.makedirs("/tmp/shots", exist_ok=True)
    for k in ("home", "devices", "groups", "assets", "sessions", "recs", "access", "jobs", "reports", "ai", "users", "audit", "settings", "account"):
        pg.goto(f"{URL}/#{k}"); pg.wait_for_function("!document.querySelector('#main').innerText.includes('加载中')"); time.sleep(.35); pg.screenshot(path=f"/tmp/shots/{vp[0]}_{k}.png")
        assert pg.evaluate("document.documentElement.scrollWidth<=innerWidth+1"), f"{k} 横向溢出"
        if m: b = pg.evaluate("(()=>{const r=document.getElementById('tab').getBoundingClientRect();return [r.top,r.bottom,innerHeight,document.querySelectorAll('#tab a').length]})()"); assert abs(b[1] - b[2]) < 1 and b[3] <= 5
        if k == "ai" and m: assert pg.evaluate("document.querySelector('.cmp').getBoundingClientRect().bottom<=document.getElementById('tab').getBoundingClientRect().top+1")
    assert not pg.errs, pg.errs; pg.close()
