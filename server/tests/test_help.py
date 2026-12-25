"""临时协助、聊天、屏幕标注、后台系统管理、公开下载页"""
import hashlib, os, re, subprocess, time
import pytest
from env import *
from test_api import mkuser
from test_browser import B, X, page, until, view  # noqa: F401


def ok(r): assert r[0] == 200, r; return r[1]


@pytest.fixture(scope="module")
def H(E):
    """假的 zenity：--question 按 ans 文件回答，--entry 记下消息并回一句话"""
    d = E.tmp / "bin"; d.mkdir(); z = d / "zenity"; (E.tmp / "ans").write_text("0")
    z.write_text(f'#!/bin/sh\necho "$@" >> {E.tmp}/zen.log\ncase "$1" in --question) exit $(cat {E.tmp}/ans);; --entry) echo "收到 ok";; esac\n'); z.chmod(0o755)
    return {"DISPLAY": DISP, "OR_KEEP_DISPLAY": "1", "HOME": str(E.tmp), "PATH": f"{d}:{os.environ['PATH']}"}


def start(E, H, name="help"):
    p = E.start(name, [str(ROOT / "dist/opsreach-agent-linux"), "help", "--server", URL], **H)
    m = until(lambda: re.findall(r"(\d{3}) (\d{3}) (\d{3})", E.log(name))); time.sleep(.5); return p, "".join(m[-1])


def guests(c): return [d for d in ok(c.op("device_list"))["devices"] if d["guest"]]


def test_help_flow(E, B, H):
    p, code = start(E, H); u, _, uid = mkuser(E, "helper1")
    assert guests(E.c) == [] and ok(E.c.op("overview"))["guests"] == []  # 码被输入之前谁都看不到
    assert u.op("help_claim", {"code": code})[0] == 403 and E.c.op("help_claim", {"code": "111111111"}) == (404, {"detail": "bad_help_code"})
    n = ok(E.c.op("overview"))["devices"]; r = ok(E.c.op("help_claim", {"code": f" {code[:3]} {code[3:6]}-{code[6:]}"})); did = r["device"]; assert E.c.op("help_claim", {"code": code})[0] == 404  # 一次性
    until(lambda: "sam" in E.log("help")); assert [d["id"] for d in guests(E.c)] == [did] and guests(u) == [] and ok(E.c.op("overview"))["devices"] == n  # 不算进设备总数
    # 除远程桌面外一律拒绝；受控端自己也拒绝，不只靠控制台
    for q in (("run_command", {"device": did, "command": "id"}), ("run_diag", {"device": did, "name": "system"}), ("screenshot", {"device": did}), ("device_power", {"device": did, "action": "logoff"})): assert E.c.op(*q)[0] in (404, 502), q
    assert E.c.op("asset_save", {"name": "x", "device_id": did, "host": "127.0.0.1", "username": "a"})[0] == 400 and E.c.req("POST", "/api/session/open", {"kind": "terminal", "target": did})[0] == 409
    ok(E.c.op("device_update", {"device": did, "cfg": {"consent": False}}))
    (E.tmp / "ans").write_text("1"); pg = page(E, B); pg.goto(f"{URL}/view#k=desktop&t={did}"); pg.wait_for_function("document.getElementById('st1').textContent.includes('没有允许')", timeout=8000); pg.close(); assert "--question" in (E.tmp / "zen.log").read_text()  # 控制台关掉征求同意也没用
    assert ok(E.c.op("audit_list", {"q": "consent_denied"}))["total"] >= 1; (E.tmp / "ans").write_text("0")
    pg = view(E, B, target=did); assert "chat" in pg.evaluate("__or.info.can") and not pg.evaluate("__or.S.nofiles"); pg.close(); time.sleep(1)
    p.terminate(); p.wait(10); E.p = [x for x in E.p if x[1] is not p]; until(lambda: not guests(E.c))  # 关掉程序，设备和授权随之消失
    a = {x["action"] for x in ok(E.c.op("audit_list", {"limit": 100}))["items"]}; assert {"help_start", "help_claim"} <= a


def test_help_for_users_and_end(E, H):
    ok(E.c.op("settings_save", {"values": {"help.who": "all"}})); p, code = start(E, H, "help2"); u, _, uid = mkuser(E, "helper2"); v, _, _ = mkuser(E, "helper3")
    did = ok(u.op("help_claim", {"code": code}))["device"]; assert guests(v) == [] and guests(u)[0]["perms"] == ["control", "file", "view"]; assert v.op("help_end", {"device": did})[0] == 404
    ok(u.op("help_end", {"device": did})); assert p.wait(15) != 0 and guests(E.c) == []; E.p = [x for x in E.p if x[1] is not p]
    ok(E.c.op("settings_save", {"values": {"help.who": "off"}})); r = subprocess.run([str(ROOT / "dist/opsreach-agent-linux"), "help", "--server", URL], env={**E.env, **H}, capture_output=True, text=True, timeout=30); assert r.returncode == 1 and not re.search(r"\d{3} \d{3} \d{3}", r.stdout)
    assert u.op("help_claim", {"code": "123456789"}) == (403, {"detail": "help_off"}); ok(E.c.op("settings_save", {"values": {"help.who": "admin"}}))


def restart(E, **env):
    cfg = E.tmp / (hashlib.md5("测试机".encode()).hexdigest() + ".json"); E.stop("agent"); time.sleep(1); E.start("agent", [str(ROOT / "dist/opsreach-agent-linux"), "run", "--config", str(cfg)], **{"DISPLAY": DISP, "OR_KEEP_DISPLAY": "1", "HOME": str(E.tmp), "SHELL": "/bin/bash", **env})
    until(lambda: next(d for d in ok(E.c.op("device_list"))["devices"] if d["id"] == E.dev["id"])["online"]); time.sleep(3)


@pytest.fixture
def zen(E, H):
    """受控端改用假的 zenity，用完换回原样，不影响后面的用例"""
    restart(E, **H); yield; restart(E)


def test_chat_and_pen(E, B, zen):
    pg = view(E, B); pg.mouse.move(960, 2); pg.click("#bar [aria-label='聊天']"); pg.fill("#side textarea", "你好 <b>&"); pg.keyboard.press("Enter")
    until(lambda: pg.locator("#side .say").count() == 2); assert pg.locator("#side .say").all_text_contents() == ["你好 <b>&", "收到 ok"] and "你好 &lt;b&gt;&amp;" in (E.tmp / "zen.log").read_text()
    pg.click("#side [aria-label='关闭']"); assert {"message", "message_in"} <= {x["action"] for x in ok(E.c.op("audit_list", {"limit": 20}))["items"]}
    from PIL import Image; shot = lambda: (subprocess.run(["import", "-window", "root", str(E.tmp / "pen.png")], env=X, check=True), Image.open(E.tmp / "pen.png").convert("RGB"))[1]
    red = lambda: sum(1 for q in shot().crop((1200, 380, 1500, 420)).getdata() if q == (255, 59, 48)); assert red() == 0
    pg.mouse.move(960, 2); pg.click("#bar [aria-label='标注']"); pg.mouse.move(1200, 400); pg.mouse.down(); pg.mouse.move(1350, 402, steps=8); pg.mouse.move(1490, 400, steps=8); pg.mouse.up(); assert until(lambda: red() > 800)
    pg.screenshot(path="/tmp/shots/ui.png"); pg.click("[data-x]"); until(lambda: red() == 0); pg.mouse.move(1200, 400); pg.mouse.down(); pg.mouse.move(1400, 400, steps=5); pg.mouse.up(); until(red); pg.close(); until(lambda: red() == 0)  # 断开后自动清掉
    ro = view(E, B, extra="&ro=1"); ro.evaluate("__or.send({t:'pen',p:[1250,400,1400,400],c:16726832,w:6})"); time.sleep(1); assert red() == 0 and ro.locator("#bar [aria-label='标注']").count() == 0; ro.close()


def test_manage(E, B):
    s = subprocess.Popen(["sleep", "987"]); L = ok(E.c.op("proc_list", {"device": E.dev["id"], "q": str(s.pid)}))["items"]; x = next(i for i in L if i["pid"] == s.pid); assert x["name"] == "sleep" and x["mem"] > 0 and x["user"]
    assert E.c.op("proc_kill", {"device": E.dev["id"], "pid": s.pid, "name": "bash"})[0] == 502 and s.poll() is None  # 名称对不上不动手
    a = next(i for i in ok(E.c.op("proc_list", {"device": E.dev["id"], "q": "opsreach-agent"}))["items"] if "linux" in i["path"]); assert E.c.op("proc_kill", {"device": E.dev["id"], "pid": a["pid"], "name": a["name"]})[0] == 502  # 不能结束受控端自己
    u, _, uid = mkuser(E, "mng1"); ok(E.c.op("grant_create", {"user": "mng1", "ttype": "device", "tid": E.dev["id"], "perms": ["view", "control"], "minutes": 0})); assert u.op("proc_list", {"device": E.dev["id"]})[0] == 403 and u.op("service_set", {"device": E.dev["id"], "name": "x.service", "action": "stop"})[0] == 403
    for n in ("../x.service", "-H.service", "opsreach-agent.service", "a b.service"): assert E.c.op("service_set", {"device": E.dev["id"], "name": n, "action": "stop"})[0] == 502
    r = E.c.op("service_list", {"device": E.dev["id"]}); assert r[0] == 200 and isinstance(r[1]["items"], list) or r[0] == 502  # 容器里可能没有 systemd
    pg = page(E, B); pg.goto(URL + "/#devices"); pg.click("text=系统管理"); pg.wait_for_selector(".mgl tr td"); pg.fill(".mg input", str(s.pid)); pg.click(".mgl button:has-text('结束')"); pg.click(".modal [data-y]"); until(lambda: s.poll() is not None); pg.fill(".mg input", ""); pg.wait_for_timeout(1500); pg.screenshot(path="/tmp/shots/mg.png"); assert not pg.errs; pg.close()
    assert ok(E.c.op("audit_list", {"q": "proc_kill"}))["items"][0]["detail"].startswith("sleep (")


@pytest.mark.parametrize("lang", ("zh-CN", "en-AU"))
def test_public_page(E, B, lang):
    cx = B.new_context(locale=lang, bypass_csp=False, user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140"); pg = cx.new_page(); er = []; pg.on("pageerror", lambda e: er.append(str(e))); pg.on("console", lambda m: m.type == "error" and er.append(m.text)); pg.goto(URL + "/get"); pg.wait_for_selector(".pri")
    with pg.expect_download(timeout=20000) as d: pg.click(".pri")
    assert d.value.suggested_filename == f"OpsReach-Help-127.0.0.1_{PORT}.exe"; pg.goto(URL + "/get#ABCDE-FGHJK-MNPQR-STUVW"); pg.reload(); pg.wait_for_selector(".pri")
    with pg.expect_download(timeout=20000) as d: pg.click(".pri")
    assert d.value.suggested_filename == f"OpsReach-Setup-127.0.0.1_{PORT}-ABCDE-FGHJK-MNPQR-STUVW.exe"; assert ("Install" in pg.inner_text("h1")) == (lang != "zh-CN") and not er; cx.close()


def test_home_card(E, B):
    pg = page(E, B); pg.goto(URL + "/#home"); pg.wait_for_selector("#hc"); pg.type("#hc", "12345678901"); assert pg.input_value("#hc") == "123 456 789"; pg.screenshot(path="/tmp/shots/home.png"); pg.click("text=安装受控端"); pg.click("text=下一步"); pg.wait_for_selector("text=/get#"); assert not pg.errs; pg.close()
