"""堡垒机与报表：策略、用户组、凭据、导入、批量与定时、告警通知、报表、安装与自检、轻量版"""
import http.server, json, os, shutil, sqlite3, subprocess, threading, time
import pytest
from env import *
from test_api import mkuser


def until(f, t=15):
    e = time.time() + t
    while time.time() < e:
        r = f()
        if r: return r
        time.sleep(.2)
    raise AssertionError("超时")


def ok(r): assert r[0] == 200, r; return r[1]


def sql(E, q, *a):
    db = sqlite3.connect(E.tmp / "data/auth.db", timeout=10); r = db.execute(q, a).fetchall(); db.commit(); db.close(); return r


def opened(c, E, **k): return c.req("POST", "/api/session/open", {"kind": "terminal", "target": E.dev["id"], **k})


@pytest.fixture(scope="module")
def hook(E):
    """收通知的假机器人"""
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def do_POST(self):
            got.append((self.path, dict(self.headers), self.rfile.read(int(self.headers["Content-Length"])))); self.send_response(200); self.send_header("Content-Length", "13"); self.end_headers(); self.wfile.write(b'{"errcode":0}')
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start()
    ok(E.c.op("settings_save", {"values": {"notify.kind": "webhook", "notify.url": "https://example.com/x?key=SECRETKEY", "notify.sign": "sgn"}})); assert E.c.op("settings_save", {"values": {"notify.url": "http://example.com/"}})[0] == 400
    assert sql(E, "SELECT value FROM settings WHERE key='notify.url'")[0][0].startswith("enc1:"); sql(E, "UPDATE settings SET value=? WHERE key='notify.url'", f"http://127.0.0.1:{s.server_port}/x?key=SECRETKEY")  # 只收 https，测试直接改库
    yield got
    ok(E.c.op("settings_save", {"values": {"notify.kind": "off"}})); s.shutdown()


def test_policy(E):
    u, sec, uid = mkuser(E, "pol1"); D = "device:" + E.dev["id"]
    ok(E.c.op("user_update", {"user": "pol1", "grps": "外包, 二线"})); ok(E.c.op("grant_create", {"ugroup": "外包", "ttype": "device", "tid": E.dev["id"], "perms": ["view", "control", "terminal", "file"], "minutes": 0}))
    r = ok(opened(u, E)); assert not r["nofiles"]; sid = r["sid"]
    def pol(i=0, **r): return ok(E.c.op("policy_save", {"id": i, "name": "p", "users": ["ugroup:外包"], "targets": [D], "rules": r}))["id"]
    i = pol(cidrs="203.0.113.0/24"); assert opened(u, E)[1]["detail"] == "source_not_allowed"
    assert until(lambda: E.c.req("GET", "/api/session/" + sid)[1]["status"] == "ended")  # 已打开的会话立即按新策略复核
    assert u.op("run_command", {"device": E.dev["id"], "command": "id"})[1]["detail"] == "source_not_allowed" and opened(E.c, E)[0] == 200
    pol(i, cidrs="127.0.0.0/8"); assert opened(u, E)[0] == 200
    t = time.gmtime(time.time() + 8 * 3600); a, b = f"{(t.tm_hour + 2) % 24:02d}:00", f"{(t.tm_hour + 3) % 24:02d}:00"; pol(i, **{"from": a, "to": b}); assert opened(u, E)[1]["detail"] == "outside_hours"
    pol(i, reason=True, nofiles=True, noclip=True, record=True, watermark=True, max_minutes=5); assert opened(u, E)[1]["detail"] == "reason_required"
    r = ok(opened(u, E, reason="巡检")); assert r["nofiles"] and r["noclip"] and r["rec"] and "pol1" in r["watermark"]
    assert [x for x in ok(E.c.op("session_list", {"q": r["sid"]}))["sessions"] if x["note"] == "巡检"]
    pol(i, approval=True); assert opened(u, E)[1]["detail"] == "approval_required" and u.op("run_command", {"device": E.dev["id"], "command": "id"})[1]["detail"] == "approval_required"
    q = ok(u.op("request_create", {"ttype": "device", "tid": E.dev["id"], "perms": ["terminal"], "minutes": 30, "reason": "x"}))["id"]; assert u.op("request_decide", {"id": q, "approve": True})[0] == 403
    ok(E.c.op("request_decide", {"id": q, "approve": True})); assert opened(u, E)[0] == 200
    for bad in ({"cidrs": "x/99"}, {"from": "25:00"}): assert E.c.op("policy_save", {"name": "b", "rules": bad})[0] == 400
    assert u.op("policy_list")[0] == 403 and u.op("policy_save", {"name": "z"})[0] == 403
    ok(E.c.op("policy_delete", {"id": i})); assert ok(E.c.op("policy_list"))["policies"] == []


def test_creds_and_import(E):
    i = ok(E.c.op("cred_save", {"name": "共用", "username": "svc", "secret": "Cred-Secret-1"}))["id"]; g = E.dev["name"]
    r = ok(E.c.op("asset_import", {"csv": f"name,type,host,port,username,password,gateway,group\nm1,mysql,10.9.9.1,,root,Pw-Import-1,{g},库\nbad,ftp,10.9.9.2,,x,,{g},\nm3,ssh,10.9.9.3,99999,x,,{g},"})); assert not r["ok"] and [e["line"] for e in r["errors"]] == [3, 4] and not [a for a in ok(E.c.op("asset_list"))["assets"] if a["name"] == "m1"]
    r = ok(E.c.op("asset_import", {"csv": f"\ufeffName,Type,Host,Username,Password,Gateway\nm1,mysql,10.9.9.1,root,Pw-Import-1,{g}\nm2,redis,10.9.9.2,,,{g}"})); assert r["count"] == 2
    L = {a["name"]: a for a in ok(E.c.op("asset_list"))["assets"]}; assert L["m1"]["port"] == 3306 and L["m2"]["port"] == 6379 and "Pw-Import" not in json.dumps(L)
    a = ok(E.c.op("asset_save", {"name": "m9", "type": "postgres", "device_id": E.dev["id"], "host": "127.0.0.1", "cred_id": i}))["id"]; assert E.c.op("cred_delete", {"id": i})[1]["detail"] == "cred_in_use"
    assert ok(E.c.op("asset_reveal", {"id": a}))["password"] == "Cred-Secret-1" and "Cred-Secret-1" not in json.dumps([ok(E.c.op("cred_list")), ok(E.c.op("audit_list", {"limit": 50}))])
    u, _, _ = mkuser(E, "adm2", role="admin"); assert u.op("asset_reveal", {"id": a})[0] == 403
    for x in ("m1", "m2", "m9"): L = {a["name"]: a for a in ok(E.c.op("asset_list"))["assets"]}; ok(E.c.op("asset_delete", {"id": L[x]["id"]}))
    ok(E.c.op("cred_delete", {"id": i})); assert E.c.op("asset_import", {"csv": "a,b\n1,2"})[1]["detail"] == "bad_csv"


def test_batch_and_jobs(E, hook):
    D = "device:" + E.dev["id"]; r = ok(E.c.op("batch_run", {"targets": [D, "os:linux"], "command": "echo hi; echo password=Abc12345; exit 3"})); assert r["total"] == 1
    x = until(lambda: (lambda v: v if v["ended_at"] else None)(ok(E.c.op("run_get", {"id": r["run"]})))); assert x["fail"] == 1 and x["items"][0]["code"] == 3 and "hi" in x["items"][0]["output"] and "Abc12345" not in x["body"]
    assert E.c.op("batch_run", {"targets": [D], "command": "mkfs.ext4 /nonexistent-or"})[1]["detail"] == "command_blocked" and E.c.op("script_save", {"name": "x", "body": "mkfs.ext4 /nonexistent-or"})[0] == 400 and E.c.op("batch_run", {"targets": [], "command": "id"})[0] == 400
    s = ok(E.c.op("script_save", {"name": "看主机", "body": "echo job-ok; exit 1"}))["id"]; j = ok(E.c.op("job_save", {"name": "夜检", "script_id": s, "every": "weekly:2", "at": "03:30", "targets": ["os:linux"]}))["id"]
    n = ok(E.c.op("job_list"))["jobs"][0]; assert n["next_at"] > time.time() and time.strftime("%w %H:%M", time.gmtime(n["next_at"] + 8 * 3600)) == "3 03:30"
    hook.clear(); sql(E, "UPDATE jobs SET next_at=?", int(time.time()) - 5)
    r = until(lambda: [x for x in ok(E.c.op("run_list"))["runs"] if x["job_id"] == j and x["ended_at"]], 75)[0]; assert r["fail"] == 1 and r["name"] == "夜检"
    assert until(lambda: [h for h in hook if "夜检" in h[2].decode()]) and ok(E.c.op("job_list"))["jobs"][0]["next_at"] > time.time()
    sql(E, "UPDATE jobs SET next_at=?, user_id=99999", int(time.time()) - 5); assert until(lambda: ok(E.c.op("job_list"))["jobs"][0]["enabled"] == 0, 75)
    ok(E.c.op("script_delete", {"id": s})); assert ok(E.c.op("job_list"))["jobs"] == []
    u, _, uid = mkuser(E, "bat1"); assert u.op("batch_run", {"targets": [D], "command": "id"})[0] in (403, 404) and u.op("job_list")[0] == 403 and u.op("run_get", {"id": r["id"]})[0] == 404


def test_alerts_and_notify(E, hook):
    import hashlib, hmac
    hook.clear(); ok(E.c.op("notify_test")); p, h, b = hook[0]; assert h["X-Opsreach-Signature" if "X-Opsreach-Signature" in h else "X-OpsReach-Signature"] == hmac.new(b"sgn", b, hashlib.sha256).hexdigest()
    s = json.dumps([ok(E.c.op("settings_get")), ok(E.c.op("audit_list", {"limit": 100}))]); assert "SECRETKEY" not in s and '"sgn"' not in s
    ok(E.c.op("run_command", {"device": E.dev["id"], "command": "echo chmod 777 x"})); r = ok(E.c.op("command_list", {"level": 1, "limit": 5}))["items"]; assert r and r[0]["level"] == 1 and until(lambda: len(hook) > 1)
    hook.clear(); ok(E.c.op("settings_save", {"values": {"alert.disk": "1"}})); a = until(lambda: ok(E.c.op("alert_list", {"open": True}))["alerts"], 75); assert a[0]["kind"] == "disk" and until(lambda: [x for x in hook if "磁盘" in x[2].decode()])
    ok(E.c.op("settings_save", {"values": {"alert.disk": "0"}})); assert until(lambda: not ok(E.c.op("alert_list", {"open": True}))["alerts"], 75)
    import importlib, sys; sys.path.insert(0, str(ROOT / "server")); os.environ["OR_DATA_DIR"] = str(E.tmp / "x"); N = importlib.import_module("app.notify")
    for k, f in {"wecom": lambda b: b["markdown"]["content"], "dingtalk": lambda b: b["markdown"]["text"], "feishu": lambda b: b["content"]["text"], "teams": lambda b: b["attachments"][0]["content"]["body"][0]["text"], "slack": lambda b: b["text"]}.items():
        u, b = N.payload(k, "标题", "内容", "s", "https://h/x?t=1"); assert "标题" in f(b) and (("&sign=" in u) == (k == "dingtalk")) and ("sign" in b) == (k == "feishu")


def test_report(E, hook):
    ok(E.c.op("run_command", {"device": E.dev["id"], "command": "=cmd|' /C calc'!A0"})); r = ok(E.c.op("report", {"days": 7})); assert len(r["days"]) == 7 and r["total"]["commands"] >= 1 and len(r["heat"]) == 7 and len(r["heat"][0]) == 24 and {c["key"] for c in r["checks"]} >= {"mfa", "policy"} and r["devices"]
    assert sum(d["sessions"] for d in r["days"]) == r["total"]["sessions"] == sum(map(sum, r["heat"]))
    for k in ("sessions", "commands", "audit", "devices", "access"): x = ok(E.c.op("report_csv", {"kind": k, "days": 7})); assert x["csv"].startswith("\ufeff") and x["csv"].count("\n") >= 1; assert k != "commands" or ("'=cmd" in x["csv"] and "\n=" not in x["csv"])  # 防表格公式注入
    hook.clear(); ok(E.c.op("report_send", {"days": 7})); assert until(lambda: hook); u, _, _ = mkuser(E, "rep1"); assert u.op("report")[0] == 403 and E.c.op("report", {"from": "2026-13-01"})[0] == 400


def test_probe_does_not_replace(E):
    """自检和安装程序用同一身份连一次，不能把正在运行的服务顶下线"""
    import hashlib; cfg = E.tmp / (hashlib.md5("测试机".encode()).hexdigest() + ".json"); n = E.log("agent").count("已连接控制台") + E.log("agent").count("Connected to the console")
    r = subprocess.run([ROOT / "dist/opsreach-agent-linux", "doctor", "--config", cfg], env={**E.env, "OR_LANG": "en"}, capture_output=True, text=True, timeout=40); assert "Console connection" in r.stdout and "Relay" in r.stdout and not any("\u4e00" <= c <= "\u9fff" for c in r.stdout), r.stdout
    time.sleep(1.5); assert E.log("agent").count("已连接控制台") + E.log("agent").count("Connected to the console") == n and ok(E.c.op("run_command", {"device": E.dev["id"], "command": "echo 1"}))["output"].strip() == "1"


def test_lite_agent(E):
    """轻量版：没有桌面能力，终端和命令可用；下载与更新按构建类型取包"""
    code = ok(E.c.op("enroll_code", {"label": "轻量", "auto": True, "minutes": 60}))["code"]; cfg = E.tmp / "lite.json"; b = ROOT / "dist/opsreach-agent-linux-lite"; assert "libX11" not in subprocess.run(["ldd", b], capture_output=True, text=True).stdout
    assert ok(E.c.op("enroll_status", {"code": code}))["devices"] == []; r = subprocess.run([b, "enroll", "--server", URL, "--code", code, "--config", cfg], env=E.env, capture_output=True, text=True); assert r.returncode == 0, r.stderr
    p = E.start("lite", [b, "run", "--config", cfg]); d = until(lambda: [x for x in ok(E.c.op("enroll_status", {"code": code}))["devices"] if x["online"]])[0]; x = until(lambda: [y for y in ok(E.c.op("device_list"))["devices"] if y["id"] == d["id"] and y["metrics"].get("build")])[0]
    assert x["metrics"]["build"] == "linux-lite" and "desk" not in x["metrics"]["caps"] and "db" in x["metrics"]["caps"] and not x["outdated"]; assert "42" in ok(E.c.op("run_command", {"device": d["id"], "command": "echo $((6*7))"}))["output"]
    f = Client().req("GET", "/i/linux", raw=True)[1].decode(); assert "__SHA" not in f and "__SERVER__" not in f and hashlib.sha256(b.read_bytes()).hexdigest() in f; assert subprocess.run(["sh", "-n"], input=f, text=True).returncode == 0
    E.stop("lite"); ok(E.c.op("device_delete", {"device": d["id"]}))
