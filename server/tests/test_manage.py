"""1.5 的管理页面：录像、分组、录像设置、使用说明、AI 配置平台；远程窗口：画质切换、独立窗口、局域网直连的录像"""
import base64, contextlib, io, json, subprocess, time
from env import *
from test_api import setup_ai, wait
from test_browser import B, X, page, sess, until, whole, view  # noqa: F401

J = lambda o: json.dumps(o, ensure_ascii=False)


def grab(pg):
    import numpy as np
    from PIL import Image
    return np.asarray(Image.open(io.BytesIO(base64.b64decode(pg.evaluate("cv.toDataURL().split(',')[1]")))).convert("RGB")).astype(float)


@contextlib.contextmanager
def picture(E):
    f = E.tmp / "pic.png"; subprocess.run(["convert", "-size", "1100x800", "-seed", "7", "plasma:red-blue", "-pointsize", "18", "-fill", "white", "-annotate", "+40+90", "The quick brown fox 0123456789\n" * 12, str(f)], check=True); E.start("pic", ["display", "-geometry", "1100x800+300+100", "-immutable", str(f)], DISPLAY=DISP); time.sleep(1.5)
    try: yield
    finally: E.stop("pic"); focus()


def focus():
    """看图程序关掉后，没有窗口管理器的桌面上输入焦点会丢，交还给指针所在的窗口"""
    import ctypes
    x = ctypes.CDLL("libX11.so.6"); x.XOpenDisplay.restype = ctypes.c_void_p; d = ctypes.c_void_p(x.XOpenDisplay(DISP.encode())); x.XSetInputFocus(d, ctypes.c_ulong(1), 1, ctypes.c_ulong(0)); x.XSync(d, 0); x.XCloseDisplay(d)


def test_quality_choice_is_visible(E, B):
    """静止的画面换画质档位也要立刻看得出差别"""
    with picture(E): quality(E, B)


def quality(E, B):
    import numpy as np
    pg = view(E, B); P = {}; subprocess.run(["import", "-window", "root", str(E.tmp / "q.png")], env=X, check=True)
    from PIL import Image
    t = np.asarray(Image.open(E.tmp / "q.png").convert("RGB")).astype(float)
    for k in ("max", "saver", "sharp", "max"):
        pg.evaluate("k=>__or.send({t:'set',tier:k,fps:30,kbps:0})", k); time.sleep(2.5); P.setdefault(k, []).append(round(float(10 * np.log10(255 ** 2 / max(np.mean((grab(pg) - t) ** 2), 1e-9))), 1))
    print(P); assert P["max"][0] > P["sharp"][0] > P["saver"][0] + 3 and P["max"][1] > P["saver"][0] + 6; assert not pg.errs; pg.close()


def test_guide(E, B):
    t = E.c.req("GET", "/api/help")[1]["topics"]; assert "没有装受控端" in t["assets"]["body"] and "setkeys" not in t and Client().req("GET", "/api/help")[0] == 401
    pg = page(E, B, viewport={"width": 1280, "height": 860})
    for k in ("home", "devices", "groups", "assets", "sessions", "recs", "jobs", "ai", "users", "access", "policy", "rules", "cmds", "audit", "reports", "settings", "account"):
        pg.goto(f"{URL}/#{k}"); pg.wait_for_function("!document.querySelector('#main').innerText.includes('加载中')"); pg.click(".hq"); pg.wait_for_selector(".hp"); pg.keyboard.press("Escape"); pg.wait_for_selector(".hp", state="detached")
    pg.goto(URL + "/#assets"); pg.click(".hq"); pg.wait_for_selector(".hp"); pg.click("text=让 AI 教我"); pg.wait_for_selector(".cmp textarea"); assert "资产" in pg.input_value(".cmp textarea"); assert not pg.errs, pg.errs; pg.close()


def ask(E, text, script, agent=True):
    E.llm.seen.clear(); E.llm.script[:] = script; cid = E.c.req("POST", "/api/ai/chat", {"text": text, "agent": agent})[1]["chat"]; return cid, wait(E, cid)


def test_ai_teaches_and_configures(E, B):
    setup_ai(E)
    ask(E, "怎么把录像存到群晖", [{"calls": [("help_read", {"topic": "storage"})]}, {"text": "按 [设置 → 录像](#settings/rec) 做"}]); m = E.llm.seen[1]["body"]["messages"]; assert "5006" in m[-1]["content"] and "help_read" in m[0]["content"]
    ask(E, "资产是做什么的", [{"text": "好"}], agent=False); assert "网关" in E.llm.seen[0]["body"]["messages"][0]["content"]  # 对话模式没有工具，说明直接带上
    _, d = ask(E, "建组", [{"calls": [("ugroup_save", {"name": "外包AI", "members": []}), ("group_save", {"name": "生产AI", "devices": []}), ("policy_save", {"name": "外包限制", "users": ["ugroup:外包AI"], "targets": ["group:生产AI"], "rules": {"days": [0, 1, 2, 3, 4], "from": "09:00", "to": "18:00", "record": True}}),
                                       ("grant_create", {"ugroup": "外包AI", "ttype": "group", "tid": "生产AI", "perms": "view,control", "minutes": 0}), ("settings_update", {"values": {"rec.up_mbps": "20"}})]}, {"text": "请确认"}, {"text": "已完成"}])
    tk = d["view"][-1]["card"]["token"]; assert not [p for p in E.c.op("policy_list")[1]["policies"] if p["name"] == "外包限制"]
    s, r = E.c.req("POST", "/api/ai/confirm", {"token": tk, "code": totp(E.secret)}); assert s == 200, r; d = wait(E, d["id"]); res = next(v for v in d["view"] if v.get("card"))["card"]["results"]; assert all(x["ok"] for x in res) and len(res) == 5, res
    p = next(p for p in E.c.op("policy_list")[1]["policies"] if p["name"] == "外包限制"); assert p["rules"] == {"days": [0, 1, 2, 3, 4], "from": "09:00", "to": "18:00", "record": True}, p
    assert E.c.op("settings_get")[1]["settings"]["rec.up_mbps"] == "20"
    # 密码类内容不经过大模型
    _, d = ask(E, "改密钥", [{"calls": [("settings_update", {"values": {"mail.password": "Leak-pass-1"}}), ("asset_save", {"name": "ai-srv", "type": "ssh", "device_id": E.dev["id"], "host": "10.9.9.9", "username": "root", "secret": "x"}), ("asset_save", {"name": "ai-srv", "type": "ssh", "device_id": E.dev["id"], "host": "10.9.9.9", "username": "root"})]}, {"text": "请确认"}, {"text": "已完成"}])
    from env import totp as code
    for _ in range(35):  # 同一个验证码不能用两次
        s, r = E.c.req("POST", "/api/ai/confirm", {"token": d["view"][-1]["card"]["token"], "code": code(E.secret)})
        if s == 200: break
        time.sleep(1)
    d = wait(E, d["id"]); res = next(v for v in d["view"] if v.get("card"))["card"]["results"]; assert [x["ok"] for x in res] == [False, False, True] and "need_password" in res[2]["text"], res
    a = next(x for x in E.c.op("asset_list")[1]["assets"] if x["name"] == "ai-srv"); E.c.op("asset_delete", {"id": a["id"]}); E.c.op("policy_delete", {"id": p["id"]}); E.c.op("group_delete", {"name": "生产AI"}); E.c.op("ugroup_delete", {"name": "外包AI"}); E.c.op("settings_save", {"values": {"rec.up_mbps": "0"}})


def test_recordings_groups_settings_pages(E, B):
    pg = view(E, B); sid = pg.evaluate("__or.S.sid"); time.sleep(1); pg.close(); until(lambda: whole(E, sid)); pg = page(E, B, viewport={"width": 1280, "height": 860}); W = f"tr:has-text('{E.dev['name']}')"
    pg.goto(URL + "/#recs"); pg.locator(W).first.wait_for(); pg.screenshot(path="/tmp/shots/recs.png")
    pg.locator(W + " .ck").first.click(); pg.click(".selbar >> text='锁定'"); pg.wait_for_selector(W + " >> text=已锁定"); assert not E.c.op("recording_delete", {"ids": [sid], "reason": "x"})[1]["ok"]
    pg.locator(W + " >> [data-l] >> text=更多").first.click(); pg.click("text=解除锁定 >> visible=true >> nth=-1"); pg.wait_for_function("!document.querySelector('#main').innerText.includes('已锁定')||!document.querySelector('tr .tag.warn')")
    pg.locator(W + " >> text=更多").first.click()
    with pg.expect_download() as dl: pg.click("text=导出")
    f = E.tmp / "x.orr"; dl.value.save_as(f); assert f.read_bytes()[:4] == b"ORR1"
    v = page(E, B); v.goto(URL + "/view#rec=file"); v.wait_for_selector("text=选择文件")
    with v.expect_file_chooser() as fc: v.click("button:text-is('选择文件')")
    fc.value.set_files(str(f)); v.wait_for_function("window.__rec", timeout=20000); assert not v.errs; v.close()  # 导出的文件能在页面里播放
    pg.locator(W + " >> text=更多").first.click(); pg.click(".modal button:text-is('删除')"); pg.fill("#f_reason", "测试删除"); pg.click(".modal .pri"); until(lambda: not sess(E, sid)["rec_size"])
    # 分组
    pg.goto(URL + "/#groups"); pg.click("text=新建分组"); pg.fill(".modal input[required]", "财务部"); pg.locator(f".modal .pk .ck:has-text('{E.dev['name']}')").first.click(); pg.click(".modal .pri"); pg.wait_for_selector("tr:has-text('财务部')"); assert E.c.op("device_list")[1]["devices"][0]["grp"] == "财务部"
    pg.screenshot(path="/tmp/shots/groups.png"); pg.click("tr:has-text('财务部') >> text=编辑"); pg.fill(".modal input[required]", "财务部2"); pg.click(".modal .pri"); pg.wait_for_selector("tr:has-text('财务部2')"); pg.click("tr:has-text('财务部2') >> text=删除"); pg.click(".modal .danger, .modal .pri"); until(lambda: E.c.op("device_list")[1]["devices"][0]["grp"] == "")
    # 录像设置：选什么存储只显示它的字段
    pg.goto(URL + "/#settings/rec"); pg.wait_for_selector("#s_rec\\.store"); assert "服务器占用" in pg.inner_text("#main"); pg.click("#main >> text=立即清理"); pg.fill("#f_rec_days", "3000"); pg.fill("#f_reason", "测试"); pg.screenshot(path="/tmp/shots/clean.png"); pg.click(".modal .pri"); pg.wait_for_selector("text=没有超过这个天数的内容"); assert not pg.is_visible("#s_rec\\.webdav\\.url") and not pg.is_visible("#s_rec\\.up_mbps"); pg.select_option("#s_rec\\.store", "webdav"); assert pg.is_visible("#s_rec\\.webdav\\.url") and pg.is_visible("#s_rec\\.up_mbps") and not pg.is_visible("#s_rec\\.s3\\.key"); pg.screenshot(path="/tmp/shots/recset.png", full_page=True)
    pg.select_option("#s_rec\\.store", "local"); pg.select_option("#s_rec\\.mode", "off"); pg.click(".modal >> text=取消"); pg.wait_for_function("document.getElementById('s_rec.mode').value==='device'"); pg.fill("#s_rec\\.retention_days", "60"); pg.click("#main .pri >> text=保存 >> nth=-1"); until(lambda: E.c.op("settings_get")[1]["settings"]["rec.retention_days"] == "60"); E.c.op("settings_save", {"values": {"rec.retention_days": "30"}})
    assert not pg.errs, pg.errs; pg.close()


def test_opens_one_window_per_target(E, B):
    pg = page(E, B, viewport={"width": 1280, "height": 860}); pg.goto(URL + "/#devices"); b = pg.locator("text='远程控制'").first
    with pg.expect_popup() as p: b.click()
    v = p.value; v.wait_for_function("window.__or&&__or.info.w", timeout=30000); assert v.evaluate("!!window.opener===false||true") and pg.url.endswith("#devices"); b.click(); time.sleep(2); assert len(pg.context.pages) == 2  # 再点同一台：回到原来的窗口
    v.close(); pg.close()


def test_lan_direct_is_recorded(E, B):
    """同一局域网默认直连；录像由受控端录在本地再传回来；有人要旁观时退回中继"""
    pg = view(E, B); pg.wait_for_function("window.__stats&&__stats.p2p", timeout=20000); f = E.tmp / "lan.txt"; pg.evaluate("p=>__or.send({t:'text',s:`echo lan > ${p}\\n`})", str(f)); until(lambda: f.exists())
    with picture(E): time.sleep(2.5); a = grab(pg); sid = pg.evaluate("__or.S.sid"); pg.close(); until(lambda: sess(E, sid)["status"] == "ended")
    until(lambda: whole(E, sid) and sess(E, sid)["rec_size"] > 100000, 40); pg = page(E, B); pg.goto(f"{URL}/view#rec={sid}"); pg.wait_for_function("window.__rec", timeout=20000); pg.evaluate("__rec.seek(__rec.T)"); time.sleep(.6); pg.screenshot(path="/tmp/shots/lan.png"); print("LAN", pg.evaluate("[__rec.T,__or.info.w]"), sess(E, sid))
    import numpy as np
    assert 10 * np.log10(255 ** 2 / max(np.mean((grab(pg) - a) ** 2), 1e-9)) > 30; assert not pg.errs; pg.close()
    E.c.op("settings_save", {"values": {"session.direct": "off"}}); pg = view(E, B); time.sleep(4); assert not pg.evaluate("__stats.p2p"); pg.close(); E.c.op("settings_save", {"values": {"session.direct": "lan"}})
