"""账号登录加固：每条对应一个已修复的漏洞或缺口"""
import json, os, socket, sqlite3, subprocess, sys, time
from pathlib import Path

from env import LLM, PORT, Client, totp
from test_api import login, mkuser


def until(f, s):
    end = time.time() + s
    while not f():
        assert time.time() < end, "超时"
        time.sleep(.3)


def db(E):
    d = sqlite3.connect(E.tmp / "data/auth.db", timeout=10); d.isolation_level = None; return d


def test_totp_single_use_and_rotation(E):
    u, sec, _ = mkuser(E, "sec_a"); code = totp(sec)
    c, _, _ = login("sec_a", "User-pass-9"); half = c.cookie
    assert c.req("POST", "/api/auth/mfa/verify", {"code": code})[0] == 200 and c.cookie != half  # 验证后换新会话
    old = Client(); old.cookie = half; assert old.op("overview")[0] == 401
    c2, _, _ = login("sec_a", "User-pass-9"); assert c2.req("POST", "/api/auth/mfa/verify", {"code": code})[0] == 401  # 同一验证码不能用第二次


def test_lock_expiry_restarts_count(E):
    mkuser(E, "sec_b", mfa=False); d = db(E)
    d.execute("UPDATE users SET failed_logins=5, locked_until=? WHERE username='sec_b'", (time.time() - 5,))
    assert login("sec_b", "nope-1xx")[1] == 401
    assert login("sec_b", "User-pass-9")[1] == 200  # 锁定到期后再错一次，不会马上又锁


def ip_login(name, pw, xff):
    c = Client(); return c.req("POST", "/api/auth/login", {"username": name, "password": pw}, {"X-Forwarded-For": xff})[0]


def test_parallel_guess_cannot_pass_lock(E):
    """换着来源同时猜 60 次：真正得到校验的不超过上限，锁定后密码对也不行"""
    from concurrent.futures import ThreadPoolExecutor
    mkuser(E, "sec_race", mfa=False); d = db(E)
    with ThreadPoolExecutor(30) as p: r = list(p.map(lambda i: ip_login("sec_race", "wrong-1xx", f"10.9.{i}.1"), range(60)))
    n = dict(d.execute("SELECT detail,COUNT(*) FROM audit WHERE action='login_failed' AND actor='sec_race' GROUP BY 1").fetchall()); assert set(r) == {401} and n["bad"] == 10 and n["locked"] == 50, n
    assert ip_login("sec_race", "User-pass-9", "10.9.200.1") == 401; d.execute("UPDATE users SET locked_until=? WHERE username='sec_race'", (time.time() - 5,)); assert ip_login("sec_race", "User-pass-9", "10.9.200.1") == 200
    assert d.execute("SELECT failed_logins,locked_until FROM users WHERE username='sec_race'").fetchone() == (0, 0)


def test_last_attempt_can_still_pass(E):
    mkuser(E, "sec_last", mfa=False); d = db(E); d.execute("UPDATE users SET failed_logins=9 WHERE username='sec_last'")
    assert ip_login("sec_last", "User-pass-9", "10.9.201.1") == 200 and d.execute("SELECT failed_logins,locked_until FROM users WHERE username='sec_last'").fetchone() == (0, 0)


def test_code_guessing_counts_to_lock(E):
    """验证码猜错计入账号锁定，重输密码不清零；一次密码登录最多试 5 次"""
    mkuser(E, "sec_code"); d = db(E); n = lambda: d.execute("SELECT failed_logins,locked_until FROM users WHERE username='sec_code'").fetchone(); c = login("sec_code", "User-pass-9")[0]
    assert [c.req("POST", "/api/auth/mfa/verify", {"code": "000000"})[0] for _ in range(5)] == [401] * 5 and n()[0] == 5
    assert c.req("POST", "/api/auth/mfa/verify", {"code": "000000"}) == (401, {"detail": "auth_required"}); assert c.req("GET", "/api/auth/me")[1] == {"authenticated": False}
    c = login("sec_code", "User-pass-9")[0]; assert n()[0] == 5; d.execute("UPDATE users SET failed_logins=9 WHERE username='sec_code'"); c.req("POST", "/api/auth/mfa/verify", {"code": "000000"}); assert n()[1] > time.time()
    assert login("sec_code", "User-pass-9")[1] == 401  # 已锁定


def test_forged_source_ip(E):
    """自己填的 X-Forwarded-For 首段不算数，只认反代写在最后的那一项：换首段躲不开限流"""
    mkuser(E, "sec_xff", mfa=False); r = [ip_login("nobody-x", "wrong-1xx", f"1.2.3.{i}, 10.8.8.8") for i in range(22)]; assert r[:20] == [401] * 20 and r[20:] == [429] * 2
    assert {x[0] for x in db(E).execute("SELECT ip FROM audit WHERE action='login_failed' AND actor='nobody-x'")} == {"10.8.8.8"}


def test_body_limit_and_bad_json(E):
    c = Client(); k = socket.create_connection(("127.0.0.1", PORT), 5)  # 只发请求头：声明过大就直接拒绝，不等正文
    k.sendall(b"POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2097152\r\n\r\n"); assert b" 413 " in k.recv(200); k.close()
    for b in (b"[]", b"{", b"\xff", b"1"): assert c.req("POST", "/api/auth/login", b)[0] in (400, 422), b
    assert E.c.req("POST", "/api/op/overview", b"[1]")[0] == 400


def test_passkey_options_leak_nothing(E):
    r = [Client().req("POST", "/api/auth/passkey/login/options", {"username": n})[1] for n in ("sam", "nobody")]
    for x in r: assert not (x.get("publicKey") or x).get("allowCredentials"), x


def test_idle_and_password_stepup(E):
    c, _, _ = mkuser(E, "sec_c", mfa=False); d = db(E)
    d.execute("UPDATE sessions SET created_at=? WHERE user_id=(SELECT id FROM users WHERE username='sec_c')", (time.time() - 1200,))
    
    s, r = c.req("POST", "/api/tokens", {"name": "t", "days": 1}); assert s == 403, r
    assert c.req("POST", "/api/auth/passkey/options", {})[0] == 403  # 会话被盗时不能直接挂上攻击者的通行密钥
    assert c.req("POST", "/api/stepup", {"password": "nope-1xx"})[0] == 400 and c.req("POST", "/api/stepup", {"password": "User-pass-9"})[0] == 200
    assert c.req("POST", "/api/auth/passkey/options", {})[0] == 200
    d.execute("UPDATE sessions SET last_seen=? WHERE user_id=(SELECT id FROM users WHERE username='sec_c')", (time.time() - 90000,))
    assert c.op("overview")[0] == 401


def test_register_names(E):
    E.c.op("settings_save", {"values": {"security.allow_register": "1"}})
    for n in ("SAM", "123", "管理员", "a b"): assert Client().req("POST", "/api/auth/register", {"username": n, "password": "Some-pass-77"})[0] in (400, 409), n
    assert Client().req("POST", "/api/auth/register", {"username": "weakling", "password": "password1"})[0] == 400
    E.c.op("settings_save", {"values": {"security.allow_register": "0"}})


def test_ai_key_dropped_when_address_changes(E):
    v = lambda **k: E.c.op("settings_save", {"values": {"ai." + a: b for a, b in k.items()}})
    assert v(provider="custom_openai", base_url=f"http://127.0.0.1:{LLM}/v1", api_key="sk-secret-abcdefgh1", model="m")[0] == 200
    assert v(base_url="https://attacker.example/v1")[0] == 200
    s, r = E.c.op("settings_get"); assert "abcdefgh1" not in json.dumps(r)
    from_db = db(E).execute("SELECT 1").fetchone(); assert from_db
    E.llm.seen.clear(); assert v(base_url=f"http://127.0.0.1:{LLM}/v1")[0] == 200
    E.c.req("POST", "/api/ai/test", {}); assert all("sk-secret" not in str(x["auth"]) for x in E.llm.seen)


def test_grant_expiry_ends_session(E):
    u, _, uid = mkuser(E, "sec_d")
    s, r = E.c.op("grant_create", {"user": "sec_d", "ttype": "device", "tid": E.dev["id"], "perms": ["view", "terminal"], "minutes": 60}); assert s == 200, r
    s, r = u.req("POST", "/api/session/open", {"kind": "terminal", "target": E.dev["id"]}); assert s == 200, r
    sid = r.get("sid") or r["id"]; db(E).execute("UPDATE grants SET expires_at=? WHERE user_id=?", (int(time.time()) - 1, uid))
    assert u.req("POST", "/api/session/open", {"kind": "terminal", "target": E.dev["id"]})[0] == 403
    until(lambda: db(E).execute("SELECT status FROM rsessions WHERE id=?", (sid,)).fetchone()[0] == "ended", 70)  # 每分钟复核一次


def test_english_ui(E):
    h = {"Accept-Language": "en-AU,en;q=0.9"}
    zh, en = (Client().req("GET", "/", headers=x, raw=True)[1].decode() for x in ({"Accept-Language": "zh-CN"}, h))
    assert "登录" in zh and "Sign in" in en and "登录" not in en
    c = Client(); c.cookie = E.c.cookie + "; or_lang=en"; r = json.dumps([c.op("overview")[1], c.op("audit_list")[1], c.req("GET", "/api/ai/info")[1]["tools"]], ensure_ascii=False)
    assert "分钟" not in r and "设备列表" not in r
    s, r = c.op("run_diag", {"device": E.dev["id"], "name": "system"}); assert s == 200, r; assert not any("\u4e00" <= x <= "\u9fff" for x in r["name"])


def test_agent_update():
    r = subprocess.run([sys.executable, str(Path(__file__).with_name("update_e2e.py"))], env={**os.environ, "OR_TEST_SLOT": str(int(os.environ.get("OR_TEST_SLOT", "0")) + 5), "PYTHONPATH": str(Path(__file__).parent)}, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr[-3000:]


def test_end_before_viewer_connects(E):
    s, r = E.c.req("POST", "/api/session/open", {"kind": "terminal", "target": E.dev["id"]}); assert s == 200, r
    sid = r.get("sid") or r["id"]; assert E.c.op("session_end", {"id": sid})[0] == 200
    x = E.c.req("GET", "/api/session/" + sid)[1]; assert (x["status"], x["reason"]) == ("ended", "terminated"), x
