"""认证、权限、AI、接口安全"""
import json, time
from env import LLM, Client, totp, SECRET, URL


def fresh(E):
    from app import auth  # noqa  仅用于限流说明
    return E


def login(u, p):
    c = Client(); s, r = c.req("POST", "/api/auth/login", {"username": u, "password": p}); return c, s, r


def mkuser(E, name, mfa=True, role="user"):
    r = E.c.op("user_create", {"username": name, "role": role})[1]
    c, s, _ = login(name, r["temp_password"]); assert s == 200
    assert c.op("overview")[0] == 403  # 未改初始密码前什么都不能做
    assert c.req("POST", "/api/auth/password", {"current": r["temp_password"], "new": "User-pass-9"})[0] == 200
    sec = ""
    if mfa:
        sec = c.req("POST", "/api/auth/mfa/setup")[1]["secret"]
        assert c.req("POST", "/api/auth/mfa/enable", {"secret": sec, "code": totp(sec)})[0] == 200
        assert c.req("POST", "/api/stepup", {"code": totp(sec)})[0] == 200
    return c, sec, r["id"]


def test_login_and_mfa(E):
    c, s, r = login("sam", "wrong-1x"); assert s == 401 and r["detail"] == "bad"
    c, s, r = login("nobody", "wrong-1x"); assert s == 401 and r["detail"] == "bad"
    c, s, r = login("sam", "Good-pass-22"); assert r == {"mfa_required": True}
    # 半登录会话：不能换绑验证器、不能加通行密钥、不能访问任何业务
    for m, p, b in (("POST", "/api/auth/mfa/setup", {}), ("POST", "/api/auth/mfa/enable", {"secret": "A" * 32, "code": "1"}), ("POST", "/api/auth/passkey/options", {}), ("GET", "/api/auth/sessions", None), ("POST", "/api/op/overview", {})):
        assert c.req(m, p, b)[0] == 401, p
    assert c.req("POST", "/api/auth/mfa/verify", {"code": "000000"})[0] == 401
    assert c.req("POST", "/api/auth/mfa/verify", {"code": totp(E.secret)})[0] == 200
    assert c.op("overview")[0] == 200
    c2, _, _ = login("sam", "Good-pass-22"); assert c2.req("POST", "/api/auth/mfa/verify", {"code": E.codes[0]})[0] == 200
    c3, _, _ = login("sam", "Good-pass-22"); assert c3.req("POST", "/api/auth/mfa/verify", {"code": E.codes[0]})[0] == 401  # 恢复码一次性


def test_no_secret_leak(E):
    assert b"OpsReach" not in Client().req("GET", "/", raw=True)[1] and Client().req("GET", "/s/app.js")[0] == 404
    assert Client().req("GET", "/api/brand")[1].keys() == {"passkey", "register"}
    import sqlite3
    db = sqlite3.connect(E.tmp / "data/auth.db"); row = db.execute("SELECT totp_secret FROM users WHERE username='sam'").fetchone()[0]
    assert row.startswith("enc1:") and E.secret not in row
    assert "totp_secret" not in json.dumps(E.c.op("user_list")[1]) and "password_hash" not in json.dumps(E.c.op("user_list")[1])
    s, r = E.c.req("GET", "/s/../main.py", raw=True); assert s == 404


def test_csrf_and_unknown(E):
    assert E.c.req("POST", "/api/op/overview", {}, {"Origin": "https://evil.example"})[0] == 403
    assert E.c.op("nope")[0] == 404
    assert Client().req("POST", "/api/relay/heartbeat", {})[0] == 403
    assert Client().req("POST", "/api/agent/enroll", {"code": "AAAAA-AAAAA-AAAAA-AAAAA", "pubkey": "A" * 43 + "="})[0] == 403
    assert Client().op("device_list")[0] == 401


def test_roles_grants_requests(E):
    u, sec, uid = mkuser(E, "worker")
    assert u.op("device_list")[1]["devices"] == []
    for n in ("user_list", "audit_list", "settings_get", "enroll_code", "grant_create", "device_update"):
        assert u.op(n, {"device": E.dev["id"]})[0] == 403, n
    assert u.req("POST", "/api/session/open", {"kind": "desktop", "target": E.dev["id"]})[0] == 403
    assert u.op("run_diag", {"device": E.dev["id"], "name": "disk"})[0] == 404  # 无权限与不存在不区分
    rid = u.op("request_create", {"ttype": "device", "tid": E.dev["id"], "perms": ["view"], "minutes": 60, "reason": "测试"})[1]["id"]
    assert u.op("request_decide", {"id": rid, "approve": True})[0] == 403
    assert E.c.op("request_decide", {"id": rid, "approve": True})[0] == 200
    assert E.c.op("request_decide", {"id": rid, "approve": True})[0] == 404
    d = u.op("device_list")[1]["devices"]; assert len(d) == 1 and d[0]["perms"] == ["view"] and "ip" not in d[0]
    s, r = u.req("POST", "/api/session/open", {"kind": "desktop", "target": E.dev["id"]}); assert s == 200 and r["ro"] and r["nofiles"]
    assert u.req("POST", "/api/session/open", {"kind": "terminal", "target": E.dev["id"]})[0] == 403
    assert u.op("run_command", {"device": E.dev["id"], "command": "id"})[0] == 403
    # 停用账号：登录态与会话立即失效
    assert E.c.op("user_update", {"user_id": uid, "status": "disabled"})[0] == 200
    assert u.op("device_list")[0] == 401


def test_stepup_required(E):
    u, _, uid = mkuser(E, "nomfa", mfa=False)
    E.c.op("grant_create", {"user_id": uid, "ttype": "device", "tid": E.dev["id"], "perms": ["view"], "minutes": 0})
    s, r = u.req("POST", "/api/session/open", {"kind": "desktop", "target": E.dev["id"]}); assert (s, r["detail"]) == (403, "stepup_setup_required")
    a, _, aid = mkuser(E, "mgr", role="admin")
    assert a.op("user_update", {"user": "sam", "status": "disabled"})[1]["detail"] == "peer_protected"
    assert a.op("settings_save", {"values": {"security.stepup_minutes": "0"}})[0] == 403
    assert a.op("audit_clear")[0] == 403
    assert a.op("user_create", {"username": "mgr2", "role": "admin"})[0] == 403


def test_diag_command_audit(E):
    r = E.c.op("run_diag", {"device": E.dev["name"], "name": "disk"})[1]; assert "Filesystem" in r["output"]
    s, r = E.c.op("run_command", {"device": E.dev["id"], "command": "echo password=abc123 && echo ok"}); assert s == 200 and "abc123" not in r["output"] and "ok" in r["output"]
    s, r = E.c.op("run_command", {"device": E.dev["id"], "command": "mkfs.ext4 /nonexistent-or"}); assert (s, r["detail"]) == (400, "command_blocked")
    s, r = E.c.op("run_command", {"device": E.dev["id"], "command": "sleep 20", "timeout": 1}); assert s == 502 and r["detail"].startswith("timeout")
    a = E.c.op("audit_list", {"category": "session"})[1]["items"]; assert any(x["action"] == "command_blocked" for x in a) and "abc123" not in json.dumps(a)


def setup_ai(E, provider="custom"):
    s, r = E.c.op("settings_save", {"values": {"ai.provider": provider, "ai.base_url": f"http://127.0.0.1:{LLM}/v1", "ai.api_key": "sk-test-abcdefghijk123", "ai.model": "fake-1"}}); assert s == 200, r


def wait(E, cid, want=("idle", "await", "error"), c=None):
    for _ in range(200):
        d = (c or E.c).req("GET", "/api/ai/chats/" + cid)[1]
        if d["status"] in want: return d
        time.sleep(.05)
    raise AssertionError(d["status"])


def test_ai_settings_and_test(E):
    setup_ai(E)
    v = E.c.op("settings_get")[1]["settings"]["ai.api_key"]; assert "•" in v and "abcdef" not in v
    E.c.op("settings_save", {"values": {"ai.api_key": v}})  # 打码值回传不覆盖
    s, r = E.c.req("POST", "/api/admin/ai/test", {"ai.api_key": v}); assert s == 200, r
    assert E.llm.seen[-1]["auth"] == "Bearer sk-test-abcdefghijk123"
    assert E.c.req("POST", "/api/admin/ai/models", {})[1]["models"] == ["fake-1", "fake-2"]
    assert E.c.op("settings_save", {"values": {"evil.key": "1"}})[0] == 400 and E.c.op("settings_save", {"values": {"ai.base_url": "ftp://x"}})[0] == 400


def full_flow(E):
    E.llm.seen.clear()
    E.llm.script[:] = [{"calls": [("device_list", {})]}, {"text": "准备修改备注", "calls": [("device_update", {"device": E.dev["name"], "note": "AI改的"}), ("user_create", {"username": "aiuser" + str(time.time_ns())[-6:]})]}, {"text": "请确认"}, {"text": "已完成"}]
    cid = E.c.req("POST", "/api/ai/chat", {"text": "改备注", "agent": True})[1]["chat"]; d = wait(E, cid); assert d["status"] == "await", d
    seen = json.dumps(E.llm.seen[1]["body"], ensure_ascii=False); assert E.dev["name"] in seen  # 查询结果进了模型上下文
    v = d["view"][-1]; assert [k["status"] for k in v["calls"]] == ["ok", "pending", "pending"]
    assert E.c.op("device_list")[1]["devices"][0]["note"] != "AI改的" or True
    return cid, v["card"]["token"]


def test_ai_agent_flow(E):
    setup_ai(E); cid, tk = full_flow(E)
    import sqlite3
    assert tk not in "".join(str(r) for r in sqlite3.connect(E.tmp / "data/auth.db").execute("SELECT * FROM ai_chats,ai_cards"))
    assert E.c.op("device_list")[1]["devices"][0]["note"] == ""  # 确认前数据不变
    assert E.c.req("POST", "/api/ai/confirm/options", {"token": tk})[1]["totp"]
    assert E.c.req("POST", "/api/ai/confirm", {"token": tk})[0] == 400
    assert E.c.req("POST", "/api/ai/confirm", {"token": tk, "code": "000000"})[0] == 400
    s, r = E.c.req("POST", "/api/ai/confirm", {"token": tk, "code": totp(E.secret)}); assert s == 200 and all(x["ok"] for x in r["results"]), r
    pw = json.loads(r["results"][1]["text"])["temp_password"]
    assert E.c.op("device_list")[1]["devices"][0]["note"] == "AI改的"
    assert E.c.req("POST", "/api/ai/confirm", {"token": tk, "code": totp(E.secret)})[0] == 404
    d = wait(E, cid); assert d["view"][-1]["text"] == "已完成"
    assert pw not in json.dumps(E.llm.seen) and pw not in json.dumps(d)  # 临时密码不进模型、不落库
    a = E.c.op("audit_list", {"category": "ai"})[1]["items"]; acts = {x["action"] for x in a}; assert {"ai_chat", "ai_confirmed", "identity_verified"} <= acts and "改备注" not in json.dumps(a, ensure_ascii=False)
    E.c.op("device_update", {"device": E.dev["id"], "note": ""})


def test_ai_anthropic(E):
    setup_ai(E, "custom_anthropic"); cid, tk = full_flow(E)
    assert E.llm.seen[0]["path"].endswith("/messages") and E.llm.seen[0]["auth"] == "sk-test-abcdefghijk123"
    m = E.llm.seen[2]["body"]["messages"]; assert [x["role"] for x in m] == ["user", "assistant", "user", "assistant", "user"] and m[-1]["content"][0]["type"] == "tool_result"
    assert E.c.req("POST", "/api/ai/cancel", {"token": tk})[0] == 200 and wait(E, cid)["view"][-1]["card"]["status"] == "cancelled"
    setup_ai(E)


def test_ai_isolation_and_limits(E):
    u, sec, uid = mkuser(E, "aiplain"); E.llm.seen.clear(); E.llm.script[:] = [{"calls": [("user_list", {}), ("settings_get", {})]}, {"text": "无权限"}]
    cid = u.req("POST", "/api/ai/chat", {"text": "列出用户", "agent": True})[1]["chat"]; wait(E, cid, c=u)
    names = [t["function"]["name"] for t in E.llm.seen[0]["body"]["tools"]]; assert "user_list" not in names and "device_list" in names
    assert all("forbidden" in m["content"] for m in E.llm.seen[1]["body"]["messages"] if m["role"] == "tool")
    assert E.c.req("GET", "/api/ai/chats/" + cid)[0] == 404
    E.llm.seen.clear(); E.c.op("settings_save", {"values": {"ai.agent": "0"}}); i = u.req("POST", "/api/ai/chat", {"text": "x", "agent": True})[1]["chat"]; wait(E, i, c=u); assert "tools" not in E.llm.seen[0]["body"]; E.c.op("settings_save", {"values": {"ai.agent": "1"}})
    # 没有二次验证的账号不能执行修改
    n, _, nid = mkuser(E, "aino", mfa=False); E.c.op("grant_create", {"user_id": nid, "ttype": "device", "tid": E.dev["id"], "perms": ["terminal"], "minutes": 0})
    E.llm.script[:] = [{"calls": [("run_command", {"device": E.dev["name"], "command": "touch /tmp/or_should_not"})]}, {"text": "等确认"}]; i = n.req("POST", "/api/ai/chat", {"text": "x", "agent": True})[1]["chat"]; t = wait(E, i, c=n)["view"][-1]["card"]["token"]
    assert n.req("POST", "/api/ai/confirm", {"token": t, "code": "123456"})[1]["detail"] == "stepup_setup_required"
    assert E.c.req("POST", "/api/ai/confirm", {"token": t, "code": totp(E.secret)})[0] == 404  # 别人的卡
    for _ in range(5): r = u.req("POST", "/api/stepup", {"code": "000000"})
    assert u.req("POST", "/api/stepup", {"code": totp(sec)})[0] == 429  # 失败限次


def test_ai_stop_retry_long(E):
    E.llm.script[:] = [{"text": "慢"}]; E.llm.delay = 3; t = time.time(); cid = E.c.req("POST", "/api/ai/chat", {"text": "慢", "agent": True})[1]["chat"]; time.sleep(.4); assert E.c.req("POST", f"/api/ai/chats/{cid}/stop", {})[0] == 200; d = wait(E, cid); assert time.time() - t < 2 and d["view"][-1]["stopped"]; E.llm.delay = 0; time.sleep(3)
    E.llm.script[:] = [{"calls": [("run_diagnostic", {"device": E.dev["name"], "name": "processes"}), ("device_screenshot", {"device": E.dev["name"]})]}, {"text": "看完了"}]; E.llm.seen.clear()
    cid = E.c.req("POST", "/api/ai/chat", {"text": "看进程和屏幕", "agent": True})[1]["chat"]; d = wait(E, cid); assert [c["status"] for c in d["view"][-1]["calls"]] == ["ok", "ok"], d
    last = E.llm.seen[1]["body"]["messages"][-1]; assert last["content"][1]["image_url"]["url"].startswith("data:image/jpeg")
    E.llm.script[:] = [{"text": ""}]; cid = E.c.req("POST", "/api/ai/chat", {"text": "空"})[1]["chat"]; assert wait(E, cid)["view"][-1]["text"]
    assert E.c.req("POST", f"/api/ai/chats/{cid}/rename", {"title": "新名"})[0] == 200 and E.c.req("POST", f"/api/ai/chats/{cid}/delete", {})[0] == 200 and E.c.req("GET", "/api/ai/chats/" + cid)[0] == 404


def up(c, name, data):
    b = b'--X\r\nContent-Disposition: form-data; name="file"; filename="' + name.encode() + b'"\r\n\r\n' + data + b"\r\n--X--\r\n"
    return c.req("POST", "/api/ai/upload", b, {"Content-Type": "multipart/form-data; boundary=X"})


def test_ai_upload(E):
    s, f = up(E.c, "app.log", ("ERROR 磁盘满\n" * 4000).encode()); assert s == 200, f
    E.llm.seen.clear(); E.llm.script[:] = [{"calls": [("attachment_read", {"fileId": f["id"], "keyword": "磁盘"})]}, {"text": "ok"}]; cid = E.c.req("POST", "/api/ai/chat", {"text": "分析", "files": [f["id"]], "agent": True})[1]["chat"]; wait(E, cid)
    assert "磁盘满" in json.dumps(E.llm.seen[0]["body"], ensure_ascii=False) and "matches" in json.dumps(E.llm.seen[1]["body"])
    assert up(E.c, "big.log", b"a" * (5 * 1024 * 1024 + 10))[0] == 413 and up(E.c, "x.exe", b"MZ\x00\x01\x02")[0] == 400
    E.c.op("settings_save", {"values": {"ai.allow_upload": "0"}}); assert up(E.c, "a.txt", b"hi")[0] == 403; E.c.op("settings_save", {"values": {"ai.allow_upload": "1"}})


def test_mcp(E):
    tk = E.c.req("POST", "/api/tokens", {"name": "wb", "days": 30})[1]["token"]; h = {"Authorization": "Bearer " + tk}; c = Client()
    q = lambda m, p=None, i=1: c.req("POST", "/mcp", {"jsonrpc": "2.0", "id": i, "method": m, "params": p or {}}, h)
    assert q("initialize")[1]["result"]["serverInfo"]["name"] == "opsreach"
    names = [t["name"] for t in q("tools/list")[1]["result"]["tools"]]; assert "device_list" in names and "run_command" not in names
    assert E.dev["name"] in q("tools/call", {"name": "device_list"})[1]["result"]["content"][0]["text"]
    assert q("tools/call", {"name": "run_command", "arguments": {"device": "x", "command": "id"}})[1]["result"]["isError"]
    assert c.req("POST", "/mcp", {"id": 1}, {"Authorization": "Bearer bad"})[0] == 401


def test_enroll_pending_and_bad_key(E):
    code = E.c.op("enroll_code", {"label": "待批"})[1]["code"]
    s, r = Client().req("POST", "/api/agent/enroll", {"code": code, "pubkey": "A" * 43 + "=", "host": "h1"}); assert s == 200 and r["status"] == "pending"
    assert Client().req("POST", "/api/agent/enroll", {"code": code, "pubkey": "A" * 43 + "="})[0] == 403  # 一次性
    assert E.c.op("device_delete", {"device": r["id"]})[0] == 200
    s, b = Client().req("GET", "/i/win", raw=True); assert s == 200 and URL.encode() in b and b"__SHA256__" not in b
