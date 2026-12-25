"""权限与审计：开通账号、邀请、有效期、用户组、权限总览、命令规则与审批、受限终端、审计员、审计防篡改、时区"""
import json, os, time
import pytest
from playwright.sync_api import sync_playwright
from env import *
from test_api import login, mkuser
from test_browser import page, view
from test_features import ok, opened, sql, until

NEW = "Fresh-pass-77"


@pytest.fixture(scope="module")
def B(E):
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome"); yield b; b.close()


def term(pg): return pg.evaluate("[...document.querySelectorAll('.xterm-rows>div')].map(x=>x.textContent).join('\\n')")


def typed(pg, s): pg.click(".xterm"); pg.keyboard.type(s, delay=12); pg.keyboard.press("Enter")


def uid(E, n): return sql(E, "SELECT id FROM users WHERE username=?", n)[0][0]


def test_onboard_invite_and_groups(E):
    dev, D = E.dev["id"], "device:" + E.dev["id"]
    r = ok(E.c.op("user_create", {"username": "inv1", "name": "新同事", "note": "外包", "email": "a@example.com", "grps": ["组甲"], "until": "2099-01-31", "targets": [D], "perms": ["terminal"], "minutes": 60, "invite": True, "mail": True}))
    assert "temp_password" not in r and r["mailed"] == "no"; tk = r["invite_link"].split("=")[1]; c = Client()
    assert ok(c.req("POST", "/api/auth/invite", {"token": tk}))["username"] == "inv1" and c.req("POST", "/api/auth/invite", {"token": "x" * 43})[0] == 400
    assert c.req("POST", "/api/auth/invite/accept", {"token": tk, "password": "short"})[0] == 400  # 密码不合格时链接还能用
    ok(c.req("POST", "/api/auth/invite/accept", {"token": tk, "password": NEW})); assert c.req("POST", "/api/auth/invite/accept", {"token": tk, "password": NEW})[0] == 400
    c, s, _ = login("inv1", NEW); assert s == 200 and tk not in json.dumps(sql(E, "SELECT * FROM invites")) and ok(c.op("overview"))
    i = uid(E, "inv1"); a = ok(E.c.op("access_view", {"user_id": i})); assert a["total"] == 1 and a["items"][0]["perms"] == ["terminal"] and a["items"][0]["via"][0]["expires_at"]
    # 用户组：授权跟着组走，改名后策略也跟着
    ok(E.c.op("grant_create", {"ugroup": "组甲", "ttype": "device", "tid": dev, "perms": ["view", "file"], "minutes": 0})); p = ok(E.c.op("policy_save", {"name": "甲策略", "users": ["ugroup:组甲"], "rules": {"nodown": True}}))["id"]
    ok(E.c.op("ugroup_save", {"old": "组甲", "name": "组乙", "note": "n", "members": [i]})); a = ok(E.c.op("access_view", {"user_id": i}))["items"][0]
    assert {v["ugroup"] for v in a["via"]} == {"", "组乙"} and set(a["perms"]) == {"view", "file", "terminal"} and a["limits"] == ["甲策略"]
    w = ok(E.c.op("access_view", {"ttype": "device", "tid": dev}))["items"]; assert {"inv1", "sam"} <= {x["username"] for x in w} and next(x for x in w if x["username"] == "sam")["admin"]
    assert "inv1" in ok(E.c.op("access_csv"))["csv"] and E.c.op("ugroup_delete", {"name": "组乙"})[1]["detail"] == "group_in_use"; ok(E.c.op("policy_delete", {"id": p})); ok(E.c.op("ugroup_delete", {"name": "组乙"}))
    assert ok(c.op("access_view"))["total"] == 1 and c.op("access_view", {"user": "sam"})[0] == 403 and c.op("access_view", {"ttype": "device", "tid": dev})[0] == 403
    # 到期：立即登出、不能再登录，会话断开
    k = ok(c.req("POST", "/api/auth/mfa/setup"))["secret"]; ok(c.req("POST", "/api/auth/mfa/enable", {"secret": k, "code": totp(k)})); sid = ok(opened(c, E))["sid"]; assert E.c.op("user_update", {"user_id": i, "until": "2020-01-01"})[1]["detail"] == "date_passed"
    sql(E, "UPDATE users SET expires_at=? WHERE id=?", int(time.time()) - 5, i); sql(E, "UPDATE users SET totp_enabled=0 WHERE id=?", i); assert c.op("overview")[0] == 401 and login("inv1", NEW)[1] != 200
    ok(E.c.op("user_update", {"user_id": i, "until": ""})); c, s, _ = login("inv1", NEW); assert s == 200
    # 离职：收回全部，列出看过密码的资产
    x = sql(E, "SELECT id,actor,action,target FROM audit WHERE actor='inv1' LIMIT 1")[0]; sql(E, "UPDATE audit SET action='asset_reveal', target='核心交换机' WHERE id=?", x[0]); r = ok(E.c.op("user_offboard", {"user_id": i})); assert r["revealed"] == ["核心交换机"] and r["grants"] == 1, r
    assert c.op("overview")[0] == 401 and login("inv1", NEW)[1] != 200 and sql(E, "SELECT COUNT(*) FROM grants WHERE user_id=?", i)[0][0] == 0; assert until(lambda: E.c.req("GET", "/api/session/" + sid)[1]["status"] == "ended")
    sql(E, "UPDATE audit SET actor=?, action=?, target=? WHERE id=?", *x[1:], x[0]); ok(E.c.op("user_delete", {"user_id": i}))


def test_auditor(E):
    a, _, i = mkuser(E, "aud1", mfa=True, role="auditor")
    for o in ("session_list", "command_list", "audit_list", "report", "user_list", "policy_list", "cmd_rule_list", "cmd_review_list", "ugroup_list", "audit_verify", "access_csv"): ok(a.op(o))
    ok(a.op("user_activity", {"user": "sam"})); ok(a.op("user_get", {"user": "sam"})); assert opened(a, E)[0] == 403 and ok(a.op("device_list"))["devices"] == []
    sid = ok(opened(E.c, E))["sid"]; assert a.req("GET", "/api/session/" + sid)[0] == 200 and a.op("session_end", {"id": sid})[0] == 403; ok(E.c.op("session_end", {"id": sid}))
    for o, v in (("user_create", {"username": "zz1"}), ("user_update", {"user": "sam", "name": "x"}), ("policy_save", {"name": "x"}), ("cmd_rule_save", {"name": "x", "act": "deny", "lines": "ls"}), ("grant_create", {}), ("settings_get", {}), ("audit_clear", {}), ("report_send", {}), ("ugroup_save", {"name": "x"}), ("run_command", {"device": E.dev["id"], "command": "id"}), ("cmd_review_decide", {"id": 1})): assert a.op(o, v)[0] in (403, 404), o
    ok(E.c.op("user_delete", {"user_id": i}))


def test_command_rules(E, B):
    D = E.dev["id"]; u, _, i = mkuser(E, "cmd1"); ok(E.c.op("grant_create", {"user_id": i, "ttype": "device", "tid": D, "perms": ["terminal", "file", "control"], "minutes": 0})); f = E.tmp / "cr"; f.mkdir(); w = {"users": [f"user:{i}"], "targets": ["device:" + D]}
    def rule(act, lines, **k): return ok(E.c.op("cmd_rule_save", {"name": act, "act": act, "lines": lines, **w, **k}))["id"]
    for bad in ({"act": "allow", "lines": "ls"}, {"act": "deny", "lines": "re:("}, {"act": "deny", "lines": "re:(?!x)"}, {"act": "zz", "lines": "x"}): assert E.c.op("cmd_rule_save", {"name": "b", **bad})[0] == 400
    a, b = rule("deny", "ssh\nre:/dev/(tcp|udp)/"), rule("review", "touch")
    run = lambda c, who=u: who.op("run_command", {"device": D, "command": c}); assert run("ssh 10.0.0.9")[1]["detail"].startswith("command_blocked") and run(f"touch {f}/a")[1]["detail"].startswith("command_review") and ok(run("echo hi"))["output"].strip() == "hi"
    pg = view(E, B, "terminal", c=u); typed(pg, f"echo; ssh 10.0.0.9; echo z > {f}/no"); until(lambda: "已拦截" in term(pg)); assert not (f / "no").exists()
    typed(pg, f"touch {f}/ok"); q = until(lambda: ok(E.c.op("cmd_review_list"))["pending"]); assert q[0]["cmd"] == f"touch {f}/ok" and not (f / "ok").exists() and ok(E.c.op("overview"))["reviews"] == 1 and u.op("cmd_review_decide", {"id": q[0]["id"], "approve": True})[0] == 403
    ok(E.c.op("cmd_review_decide", {"id": q[0]["id"], "approve": True})); until(lambda: (f / "ok").exists()); assert E.c.op("cmd_review_decide", {"id": q[0]["id"], "approve": True})[0] == 409
    typed(pg, f"touch {f}/rej"); q = until(lambda: ok(E.c.op("cmd_review_list"))["pending"]); ok(E.c.op("cmd_review_decide", {"id": q[0]["id"], "approve": False})); until(lambda: "已驳回" in term(pg)); typed(pg, f"echo done > {f}/after"); until(lambda: (f / "after").exists()); assert not (f / "rej").exists() and not pg.errs; pg.close()
    act = ok(E.c.op("user_activity", {"user_id": i, "kind": "command"}))["items"]; assert {"command_blocked", "command_run"} <= {x["action"] for x in act}
    # 白名单：没列出的、绕行写法都不执行；超级管理员不受限
    ok(E.c.op("cmd_rule_delete", {"id": a})); ok(E.c.op("cmd_rule_delete", {"id": b})); a = rule("allow", "ls\necho\ncat")
    for c in ("id", f"echo $(touch {f}/x)", f"echo a > {f}/x", f"ls; touch {f}/x", f"ls | sh", f"cat /etc/hostname && touch {f}/x"): assert run(c)[1]["detail"].startswith("command_not_allowed"), c
    assert not (f / "x").exists(); ok(run("ls / | cat")); ok(run("id", E.c)); ok(E.c.op("cmd_rule_delete", {"id": a})); ok(E.c.op("user_delete", {"user_id": i}))


@pytest.mark.skipif(os.geteuid() != 0, reason="受限终端账号需要受控端以 root 运行")
def test_sandbox(E, B):
    D = E.dev["id"]; u, _, i = mkuser(E, "box1"); ok(E.c.op("grant_create", {"user_id": i, "ttype": "device", "tid": D, "perms": ["terminal", "file"], "minutes": 0}))
    for bad in ("root", "a b", "-x"): assert E.c.op("policy_save", {"name": "b", "rules": {"shell_user": bad}})[0] == 400
    p = ok(E.c.op("policy_save", {"name": "box", "users": [f"user:{i}"], "rules": {"shell_user": "nobody", "nonet": True}}))["id"]; assert ok(opened(u, E))["nofiles"]
    r = ok(u.op("run_command", {"device": D, "command": "id -un; cat /etc/shadow; cat /proc/net/dev; su -c id root"}))["output"]; assert "nobody" in r and "root:" not in r and "uid=0(" not in r and "eth0" not in r, r
    assert u.op("proc_list", {"device": D})[0] in (400, 403); pg = view(E, B, "terminal", c=u); typed(pg, "id -un; curl -sm2 http://127.0.0.1:%d/healthz || echo nonet" % PORT); until(lambda: "nonet" in term(pg).replace("echo nonet", "") and "nobody" in term(pg)); pg.close()
    ok(E.c.op("policy_delete", {"id": p})); ok(E.c.op("user_delete", {"user_id": i}))


def test_audit_chain(E):
    r = ok(E.c.op("audit_verify")); assert r["ok"] and r["checked"] > 5, r
    n, d = sql(E, "SELECT id,detail FROM audit WHERE h<>'' ORDER BY id DESC LIMIT 1 OFFSET 3")[0]; sql(E, "UPDATE audit SET detail='x' WHERE id=?", n); r = ok(E.c.op("audit_verify")); assert not r["ok"] and n in r["bad"]
    sql(E, "UPDATE audit SET detail=? WHERE id=?", d, n); assert ok(E.c.op("audit_verify"))["ok"]
    k = sql(E, "SELECT * FROM audit WHERE id=?", n)[0]; sql(E, "DELETE FROM audit WHERE id=?", n); assert not ok(E.c.op("audit_verify"))["ok"]; sql(E, f"INSERT INTO audit VALUES ({','.join('?' * len(k))})", *k); assert ok(E.c.op("audit_verify"))["ok"]
    k = sql(E, "SELECT * FROM audit ORDER BY id LIMIT 1")[0]; sql(E, "DELETE FROM audit WHERE id=?", k[0]); assert ok(E.c.op("audit_verify"))["head"]; sql(E, f"INSERT INTO audit VALUES ({','.join('?' * len(k))})", *k)
    h = sql(E, "SELECT h FROM audit WHERE id=?", k[0])[0][0]; sql(E, "UPDATE audit SET h='' WHERE id=?", k[0]); assert not ok(E.c.op("audit_verify"))["ok"]; sql(E, "UPDATE audit SET h=? WHERE id=?", h, k[0]); assert ok(E.c.op("audit_verify"))["ok"]
    assert E.c.op("audit_clear", {"days": 1})[0] == 400; n = ok(E.c.op("audit_list"))["total"]; assert ok(E.c.op("audit_clear", {"days": 30}))["removed"] == 0 and ok(E.c.op("audit_list"))["total"] >= n
    t = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 8 * 3600)); assert ok(E.c.op("audit_list", {"from": t, "to": t}))["total"] and not ok(E.c.op("audit_list", {"to": "2020-01-01"}))["total"]


def test_global_switches(E):
    try:
        ok(E.c.op("settings_save", {"values": {"session.nodown": "1", "rec.mode": "all", "security.pw_min": "12"}})); r = ok(opened(E.c, E)); assert r["rec"]; ok(E.c.op("session_end", {"id": r["sid"]}))
        r = E.c.req("POST", "/api/auth/password", {"current": "Good-pass-22", "new": "Short-1a"}); assert r[0] == 400 and "too_short" in r[1]["detail"], r
    finally: ok(E.c.op("settings_save", {"values": {"session.nodown": "0", "rec.mode": "device", "security.pw_min": "8"}}))


def test_ui(E, B):
    pg = page(E, B); pg.goto(URL + "/#home"); pg.wait_for_selector("#nav h6"); assert pg.eval_on_selector_all("#nav h6", "x=>x.map(y=>y.textContent)") == ["权限", "审计", "系统"]
    for k in pg.eval_on_selector_all("#nav a[data-k]", "x=>x.map(y=>y.dataset.k)"):
        pg.goto(f"{URL}/#{k}"); pg.wait_for_function("k=>document.querySelector('#nav [aria-current]')?.dataset.k===k&&document.querySelector('#main').children.length", arg=k); pg.wait_for_timeout(350); assert not pg.errs, (k, pg.errs)
    # 时区：平台时区可选，个人显示时区立即生效
    pg.goto(URL + "/#settings"); pg.wait_for_selector(".tz select"); assert pg.eval_on_selector(".tz select", "x=>x.value") == "Asia/Shanghai" and pg.eval_on_selector_all(".tz select option", "x=>x.length") > 300
    pg.fill(".tz input", "brisbane"); assert pg.eval_on_selector_all(".tz select option", "x=>x.map(y=>y.value)") == ["Australia/Brisbane"]
    for t in ("账号安全", "远程与操作", "录像", "告警与通知", "线路与直连"): pg.click(f".seg button:text-is('{t}')"); pg.wait_for_timeout(200); assert not pg.errs, t
    pg.goto(URL + "/#account"); pg.select_option("[aria-label='时间显示方式']", "*"); pg.fill(".tz input", "UTC+10"); pg.select_option(".tz select", "Australia/Brisbane"); pg.click(".panel:has-text('时间显示') button:text-is('保存')"); until(lambda: ok(E.c.req("GET", "/api/auth/me"))["user"]["tz"] == "Australia/Brisbane")
    until(lambda: pg.evaluate("OR.dt(1735689600)") == "01/01/2025 10:00"); assert E.c.req("POST", "/api/auth/prefs", {"tz": "No/Where"})[0] == 400; ok(E.c.req("POST", "/api/auth/prefs", {"tz": ""}))
    # 添加人员 → 邀请 → 本人设置密码直接登录
    pg.goto(URL + "/#users"); pg.click("text=添加人员"); m = pg.locator(".modal,dialog").last; m.locator("input").first.fill("ui-new"); m.locator("text=创建账号").last.click(); pg.wait_for_selector("text=本人打开后自己设置密码"); link = pg.locator(".cmd").last.text_content().strip(); assert "#invite=" in link
    cx = B.new_context(locale="zh-CN"); p2 = cx.new_page(); p2.goto(link); p2.wait_for_selector("#i1"); assert "invite" not in p2.url; p2.fill("#i1", NEW); p2.fill("#i2", NEW); p2.click("#f5 button"); p2.wait_for_selector("#nav h6"); assert p2.query_selector("[data-k=users]") is None and p2.query_selector("[data-k=access]"); cx.close()
    i = uid(E, "ui-new"); pg.keyboard.press("Escape"); pg.goto(f"{URL}/#users/{i}"); pg.wait_for_selector("text=能访问什么"); pg.click("text=操作记录"); pg.wait_for_selector("text=接受邀请并设置密码"); ok(E.c.op("user_delete", {"user_id": i})); assert not pg.errs; pg.close()
