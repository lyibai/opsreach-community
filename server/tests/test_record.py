"""录像管理与存储：权限、删除、锁定、录像模式、各家网盘和 NAS 的上传取回、断点续传、限速与时段；设备分组；面容指纹解锁"""
import base64, hashlib, http.server, json, os, secrets, sqlite3, sys, threading, time, urllib.parse
from datetime import datetime, timezone
import pytest
from env import *
from test_api import login, mkuser
from test_features import ok, opened, sql, until

MS, GG, BD = "/graph.microsoft.com/v1.0", "/www.googleapis.com", "/pan.baidu.com/rest/2.0/xpan"


class Cloud:
    """假网盘：按各家公开文档的上传流程应答，不合要求就报错"""
    def __init__(self):
        self.files, self.up, self.dirs, self.bad, self.fail, self.refresh, self.log = {}, {}, set(), [], 0, {}, []
        me = self

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *a): pass

            def out(self, code, d=b"", **h):
                b = d if isinstance(d, bytes) else json.dumps(d).encode()
                self.send_response(code); self.send_header("Content-Length", h.pop("size", len(b)))
                for k, v in h.items(): self.send_header(k.replace("_", "-"), v)
                self.end_headers()
                if self.command != "HEAD": self.wfile.write(b)

            def go(self):
                n = int(self.headers.get("Content-Length") or 0); b = self.rfile.read(n); u = urllib.parse.urlsplit(self.path); p = urllib.parse.unquote(u.path); q = dict(urllib.parse.parse_qsl(u.query, keep_blank_values=True)); m = self.command
                me.log.append((m, p, n))
                if me.fail and m == "PUT" and n > 1000: me.fail -= 1; return self.out(503)
                try: me.handle(self, m, p, q, b)
                except Exception as e: me.bad.append(f"{m} {p} {e!r}"); self.out(500)
            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = do_MKCOL = go
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", CLOUD), H); threading.Thread(target=self.srv.serve_forever, daemon=True).start(); self.url = f"http://127.0.0.1:{CLOUD}"

    def tok(self, h, f, k):
        assert f["client_id"] == "cid" and f["client_secret"] == "s3cret"
        if f["grant_type"] == "authorization_code": assert f["code"] == "good" and f["redirect_uri"].endswith("/api/storage/callback")
        else: assert self.refresh.pop(f["refresh_token"], None) == k
        r = "r" + secrets.token_hex(4); self.refresh[r] = k; self.access = "a" + secrets.token_hex(4); h.out(200, {"access_token": self.access, "refresh_token": r, "expires_in": 3600})

    def part(self, h, x, b, multi):
        r, size = h.headers["Content-Range"].split(" ")[1].split("/"); u = self.up[x]
        if r == "*": return u if len(u["b"]) < u["size"] else None
        a, z = map(int, r.split("-")); assert a == len(u["b"]) and z - a + 1 == len(b) and int(size) == u["size"], "range"
        assert z + 1 == u["size"] or len(b) % multi == 0, "multiple"; assert "Authorization" not in h.headers; u["b"] += b
        if len(u["b"]) < u["size"]: return u
        self.files[x] = bytes(u["b"])

    def handle(self, h, m, p, q, b):
        J = lambda: json.loads(b); F = lambda: dict(urllib.parse.parse_qsl(b.decode())); auth = lambda: h.headers.get("Authorization") == "Bearer " + self.access
        if p.endswith("/token"):
            if "baidu" in p: assert m == "GET" and h.headers["User-Agent"] == "pan.baidu.com"; return self.tok(h, q, "b")
            f = F(); assert f["grant_type"] != "authorization_code" or len(f["code_verifier"]) > 42; return self.tok(h, f, "m" if "microsoft" in p else "g")
        # OneDrive
        if p.startswith("/msup/"):
            x = p[6:]
            if m == "GET": return h.out(200, {"nextExpectedRanges": [f"{len(self.up[x]['b'])}-"]})
            r = self.part(h, x, b, 327680); return h.out(202, {}) if r else h.out(201, {"id": x, "size": len(self.files[x])})
        if p.startswith("/raw/"): assert "Authorization" not in h.headers; return h.out(200, self.files[p[5:]])
        if p.startswith(MS):
            if not auth(): return h.out(401, {"error": {"code": "InvalidAuthenticationToken"}})
            p = p[len(MS):]
            if p == "/me/drive": return h.out(200, {"owner": {"user": {"email": "ops@example.com"}}, "quota": {"total": 5 << 30, "remaining": 4 << 30}})
            if p.endswith("createUploadSession"): assert p.startswith("/me/drive/root:/OpsReach/"); x = secrets.token_hex(6); self.up[x] = {"b": bytearray(), "size": self.want(p)}; return h.out(200, {"uploadUrl": f"{self.url}/msup/{x}"})
            x = p.split("/")[4]
            if x not in self.files: return h.out(404, {"error": {"code": "itemNotFound"}})
            if m == "DELETE": del self.files[x]; return h.out(204)
            return h.out(302, Location=f"http://localhost:{CLOUD}/raw/{x}")
        # Google
        if p.startswith("/gup/"):
            r = self.part(h, p[5:], b, 262144)
            if r: return h.out(308, **({"Range": f"bytes=0-{len(r['b']) - 1}"} if r["b"] else {}))
            return h.out(200, {"id": p[5:], "size": str(len(self.files[p[5:]]))})
        if p.startswith(GG):
            assert auth(); p = p[len(GG):]
            if p == "/drive/v3/about": return h.out(200, {"user": {"emailAddress": "g@example.com"}, "storageQuota": {"limit": "100", "usage": "40"}})
            if p.startswith("/upload/"): assert J()["parents"] == ["F1"]; x = secrets.token_hex(6); self.up[x] = {"b": bytearray(), "size": int(h.headers["X-Upload-Content-Length"])}; return h.out(200, {}, Location=f"{self.url}/gup/{x}")
            if p == "/drive/v3/files": 
                if m == "POST": self.dirs.add("F1"); return h.out(200, {"id": "F1"})
                return h.out(200, {"files": [{"id": "F1"}] if "F1" in self.dirs else []})
            x = p.split("/")[-1]
            if m == "DELETE": return h.out(204 if self.files.pop(x, None) is not None else 404)
            return h.out(200, self.files[x])
        # 百度
        if "baidu" in p:
            assert h.headers["User-Agent"] == "pan.baidu.com"
            if q.get("access_token") != self.access: return h.out(200, {"errno": -6})
            k = q.get("method")
            if k == "uinfo": return h.out(200, {"errno": 0, "netdisk_name": "网盘用户"})
            if p.endswith("/api/quota"): return h.out(200, {"errno": 0, "total": 9, "used": 4})
            if k == "locateupload": return h.out(200, {"error_code": 0, "servers": [{"server": "https://d.pcs.baidu.com"}]})
            if k == "precreate": f = F(); assert f["path"].startswith("/apps/OpsReach/OpsReach/") and f["autoinit"] == "1"; x = secrets.token_hex(6); self.up[x] = {"p": {}, "l": json.loads(f["block_list"])}; return h.out(200, {"errno": 0, "return_type": 1, "uploadid": x, "block_list": [0]})
            if p.endswith("/superfile2"):
                d = b.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]; assert len(d) <= 4 << 20; self.up[q["uploadid"]]["p"][int(q["partseq"])] = d; return h.out(200, {"md5": hashlib.md5(d).hexdigest()})
            if k == "create":
                f = F(); w = self.up[f["uploadid"]]; assert [hashlib.md5(w["p"][i]).hexdigest() for i in range(len(w["p"]))] == json.loads(f["block_list"]); d = b"".join(w["p"][i] for i in range(len(w["p"]))); assert len(d) == int(f["size"])
                x = str(int(secrets.token_hex(5), 16)); self.files[x] = d; self.up[f["path"]] = x; return h.out(200, {"errno": 0, "fs_id": int(x), "size": len(d), "path": f["path"]})
            if k == "filemetas": return h.out(200, {"errno": 0, "list": [{"dlink": f"https://d.pcs.baidu.com/file/{json.loads(q['fsids'])[0]}?s=1"}]})
            if k == "filemanager": self.files.pop(self.up[json.loads(F()["filelist"])[0]]); return h.out(200, {"errno": 0, "info": [{"errno": 0}]})
            return h.out(200, self.files[p.split("/")[-1]])
        # S3
        if p.startswith("/s3/"):
            assert "Credential=AK/" in h.headers["Authorization"] and h.headers["x-amz-content-sha256"] == hashlib.sha256(b).hexdigest(), "sign"
            if "uploads" in q: self.up["s"] = {}; return h.out(200, b"<R><UploadId>s</UploadId></R>")
            if "partNumber" in q: self.up["s"][int(q["partNumber"])] = b; return h.out(200, ETag=f'"{hashlib.md5(b).hexdigest()}"')
            if m == "POST": assert b.count(b"<PartNumber>") == len(self.up["s"]); self.files[p] = b"".join(self.up["s"][i] for i in sorted(self.up["s"])); return h.out(200, b"<ok/>")
        # WebDAV、S3 共用
        if p.startswith("/dav/"):
            if h.headers.get("Authorization") != "Basic " + base64.b64encode(b"nas:pw:1").decode(): return h.out(401)
            if m == "MKCOL": self.dirs.add(p.strip("/")); return h.out(201)
            if m == "PUT" and p.rsplit("/", 1)[0].strip("/") not in self.dirs: return h.out(409)
        if m == "PUT": self.files[p] = b; return h.out(201 if p.startswith("/dav") else 200)
        if p not in self.files: return h.out(404)
        if m == "DELETE": del self.files[p]; return h.out(204)
        h.out(200, self.files[p] if m == "GET" else b"", size=len(self.files[p]))

    def want(self, p): return max((os.path.getsize(f) for d in self.roots for f in d.glob("*") if f.is_file() and (p.split("/")[-2].split("-")[-1].rstrip(":") == f.name or f.name.startswith("probe-") and "test-" in p)), default=0)


@pytest.fixture(scope="module")
def C(E):
    c = Cloud(); c.roots = [E.tmp / "data", E.tmp / "data/recordings"]
    sql(E, "UPDATE rsessions SET rec=0")  # 前面几组测试刚结束的会话，录像可能晚几秒才到，不再收
    old = [r[0] for r in sql(E, "SELECT id FROM rsessions WHERE rec_size>0")]  # 已经到的也会被上传，先清掉
    for i in range(0, len(old), 50): ok(E.c.op("recording_delete", {"ids": old[i:i + 50], "reason": "清理"}))
    yield c
    c.srv.shutdown(); conf(E, **{"rec.store": "local"})


def conf(E, **v): return ok(E.c.op("settings_save", {"values": v}))


def rec(E, size=300_000, user=None, at=0, kind="terminal"):
    """放一条已结束并录好像的会话"""
    sid, u = secrets.token_hex(12), user or "sam"; now = int(time.time()) - at; d = b"ORR1\x02\0\0\0{}" + os.urandom(size)
    sql(E, "INSERT INTO rsessions (id,user_id,username,kind,device_id,target,relay,path,rec,status,created_at,ended_at,beat) SELECT ?,id,username,?,?,'录像机','seoul','seoul',1,'ended',?,?,? FROM users WHERE username=?", sid, kind, E.dev["id"], now, now, now, u)
    ok(E.c.req("PUT", "/api/relay/recording/" + sid, d, {"X-Relay-Token": SECRET, "X-Relay-Id": "seoul"})); return sid, d


def row(E, sid, k): return sql(E, f"SELECT {k} FROM rsessions WHERE id=?", sid)[0][0]


def look(c, sid):
    for _ in range(80):
        s, b = c.req("GET", "/api/recording/" + sid, raw=True)
        if s != 202: return s, b
        assert json.loads(b)["size"]; time.sleep(.1)


def cycle(E, C, k, size=11 << 20):
    """上传 → 本机清掉 → 看的时候取回 → 删除时网盘上也删"""
    n = len(C.files); r = ok(E.c.op("rec_store_test", {"store": k})); assert r["ok"], (r, C.bad)
    assert r["up"] and len(C.files) == n; conf(E, **{"rec.store": k, "rec.local_days": "0"}); sid, d = rec(E, size); assert until(lambda: row(E, sid, "rec_store") == k, 40), (row(E, sid, "rec_err"), C.bad, C.log[-5:])
    p = E.tmp / "data/recordings" / (sid + ".orx"); assert until(lambda: not p.exists()) and len(C.files) == n + 1; blob = list(C.files.values())[-1]; assert d[-60:] not in blob and len(blob) > size  # 传出去的是密文
    assert look(E.c, sid) == (200, d) and not C.bad, C.bad
    ok(E.c.op("recording_delete", {"ids": [sid], "reason": "测试"})); assert len(C.files) == n and not p.exists() and row(E, sid, "rec_size") == 0; return r


def join(E, k, **v):
    conf(E, **v); u = ok(E.c.op("rec_store_connect", {"store": k}))["url"]; q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query)); assert q["state"] and q["client_id"] == "cid" and "s3cret" not in u
    assert Client().req("GET", "/api/storage/callback?code=good&state=x", raw=True)[0] == 400; cb = "/api/storage/callback?code=good&state=" + q["state"]
    s, b = Client().req("GET", cb, raw=True); assert s == 200 and "已连接" in b.decode(), b.decode(); assert Client().req("GET", cb, raw=True)[0] == 400  # 一次性
    return ok(E.c.op("rec_store_status"))["auth"][k]


def test_onedrive(E, C):
    a = join(E, "onedrive", **{"rec.onedrive.id": "cid", "rec.onedrive.secret": "s3cret"}); assert a["account"] == "ops@example.com" and "access" not in a and "refresh" not in a
    assert cycle(E, C, "onedrive", 23 << 20)["free"] == 4 << 30; assert C.access.encode() not in (E.tmp / "data").glob("*.db").__next__().read_bytes()
    # 令牌过期自动续；对方临时出错会重试并从断点接着传
    sql(E, "UPDATE cloud_auth SET expires=0"); C.fail = 2; sid, d = rec(E, 23 << 20); assert until(lambda: row(E, sid, "rec_store") == "onedrive", 40), (row(E, sid, "rec_err"), C.bad); assert look(E.c, sid)[1] == d
    # 授权被撤销：说清楚原因，录像留在本机
    sql(E, "UPDATE cloud_auth SET expires=0"); C.refresh.clear(); s2, d2 = rec(E); assert until(lambda: "reauth" in row(E, s2, "rec_err") or "net" in row(E, s2, "rec_err"), 20) and look(E.c, s2)[1] == d2
    ok(E.c.op("rec_store_disconnect", {"store": "onedrive"})); C.bad.clear(); ok(E.c.op("recording_delete", {"ids": [s2], "reason": "测试"})); conf(E, **{"rec.store": "local"})


def test_gdrive_and_baidu(E, C):
    assert join(E, "gdrive", **{"rec.gdrive.id": "cid", "rec.gdrive.secret": "s3cret"})["account"] == "g@example.com"; cycle(E, C, "gdrive", 19 << 20)
    assert join(E, "baidu", **{"rec.baidu.id": "cid", "rec.baidu.secret": "s3cret"})["account"] == "网盘用户"; cycle(E, C, "baidu", 9 << 20); sql(E, "UPDATE cloud_auth SET expires=0 WHERE store='baidu'"); cycle(E, C, "baidu", 5000)


def test_s3_and_nas_through_device(E, C):
    sys.path.insert(0, str(ROOT / "server")); os.environ.setdefault("OR_DATA_DIR", str(E.tmp / "x")); from app import cloud
    h = cloud.sign("GET", "examplebucket.s3.amazonaws.com", "/", "lifecycle=", hashlib.sha256(b"").hexdigest(), "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", datetime(2013, 5, 24, tzinfo=timezone.utc))
    assert h["Authorization"].endswith("fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")  # AWS 文档给的例子
    conf(E, **{"rec.s3.endpoint": C.url + "/s3", "rec.s3.bucket": "bk", "rec.s3.key": "AK", "rec.s3.secret": "SK"}); cycle(E, C, "s3", 25 << 20); cycle(E, C, "s3", 1000)
    nas = {"rec.webdav.url": C.url + "/dav", "rec.webdav.user": "nas", "rec.webdav.password": "pw:1"}; conf(E, **nas); cycle(E, C, "webdav")
    conf(E, **{"rec.webdav.via": E.dev["id"]}); C.dirs.clear(); cycle(E, C, "webdav", 13 << 20)  # 经由内网设备收发
    conf(E, **{"rec.webdav.url": C.url + "/dav2"}); assert ok(E.c.op("settings_get"))["settings"]["rec.webdav.password"] == ""  # 换地址作废旧密码
    conf(E, **{**nas, "rec.webdav.via": "nosuchdev"}); assert ok(E.c.op("rec_store_test", {"store": "webdav"}))["error"] == "via_offline"; conf(E, **{"rec.webdav.via": ""})


def test_bandwidth(E, C):
    st = lambda: ok(E.c.op("rec_store_status")); h = datetime.now(timezone.utc).hour; tz = sql(E, "SELECT value FROM settings WHERE key='system.tz'"); assert not tz or tz[0][0] == "UTC"
    conf(E, **{"rec.store": "webdav", "rec.local_days": "3", "rec.up_hours": f"{(h + 2) % 24}-{(h + 3) % 24}"}); sid, d = rec(E, 1 << 20); time.sleep(1.2); assert row(E, sid, "rec_store") == "" and st()["hold"] == "hours" and st()["wait"] >= 1
    conf(E, **{"rec.up_hours": "", "rec.up_mbps": "4"}); t = time.time(); assert until(lambda: row(E, sid, "rec_store") == "webdav", 20) and time.time() - t > 1.5  # 1 MB 限 4 Mbps 约 2 秒
    assert row(E, sid, "rec_local") == 1 and st()["month_used"] > 1 << 20; conf(E, **{"rec.up_mbps": "0"})
    live, _ = rec(E); sql(E, "UPDATE rsessions SET status='live', beat=? WHERE id=?", int(time.time()) + 600, live); s2, _ = rec(E, 1 << 20); time.sleep(1); assert row(E, s2, "rec_store") == "" and st()["hold"] == "busy"  # 有人在远程
    conf(E, **{"rec.up_idle": "0"}); assert until(lambda: row(E, s2, "rec_store") == "webdav"); sql(E, "UPDATE rsessions SET status='ended' WHERE id=?", live)
    sql(E, "UPDATE cloud_usage SET bytes=? ", 2 << 30); conf(E, **{"rec.month_gb": "1"}); s3, _ = rec(E); time.sleep(1); assert row(E, s3, "rec_store") == "" and st()["hold"] == "month"; conf(E, **{"rec.month_gb": "0"}); sql(E, "DELETE FROM cloud_usage")
    # 中继回传限速下发
    conf(E, **{"rec.in_mbps": "3", "rec.in_hours": f"{(h + 2) % 24}-{(h + 3) % 24}"}); r = ok(E.c.req("POST", "/api/relay/heartbeat", {"sessions": [], "rtt": {}}, {"X-Relay-Token": SECRET, "X-Relay-Id": "seoul", "X-Forwarded-For": "203.0.113.9"}))["rec"]; assert r == {"bps": 375000, "hold": True}
    conf(E, **{"rec.in_mbps": "0", "rec.in_hours": ""}); assert E.c.op("settings_save", {"values": {"rec.up_hours": "25-3"}})[0] == 400


def test_manage_and_permissions(E, C):
    conf(E, **{"rec.store": "local", "rec.user_perm": "own", "rec.admin_perm": "all"}); u, s1, _ = mkuser(E, "recu"); a, s2, _ = mkuser(E, "reca", role="admin"); mine, d = rec(E, user="recu"); his, _ = rec(E, user="reca"); boss, _ = rec(E)
    L = lambda c, **k: ok(c.op("recording_list", k)); ids = lambda r: {x["id"] for x in r["items"]}
    assert ids(L(u)) == {mine} and L(u)["level"] == 1 and look(u, mine) == (200, d) and look(u, his)[0] == 404 and u.req("GET", f"/api/recording/{mine}?dl=1")[0] == 403 and u.op("recording_delete", {"ids": [mine], "reason": "x"})[0] == 403
    assert {mine, his, boss} <= ids(L(a)) and not any(x["can_delete"] for x in L(a)["items"]) and a.op("recording_delete", {"ids": [mine], "reason": "x"})[0] == 403 and L(a, q="recu")["total"] == 1
    conf(E, **{"rec.admin_perm": "manage"}); r = {x["id"]: x["can_delete"] for x in L(a)["items"]}; assert r[mine] and not r[his]; assert a.op("recording_delete", {"ids": [his], "reason": "x"})[1]["detail"] == "own_recording"  # 不能删自己的操作录像
    assert a.op("recording_delete", {"ids": [mine]})[0] == 400; ok(a.op("recording_keep", {"ids": [mine], "on": True})); r = ok(a.op("recording_delete", {"ids": [mine], "reason": "清理"})) if False else a.op("recording_delete", {"ids": [mine], "reason": "清理"})[1]; assert r["failed"][0]["error"] == "locked"
    # 到期清理跳过锁定的
    old, _ = rec(E, at=40 * 86400); sql(E, "UPDATE rsessions SET created_at=? WHERE id=?", int(time.time()) - 40 * 86400, mine); assert until(lambda: row(E, old, "rec_size") == 0, 15) and row(E, mine, "rec_size")
    ok(a.op("recording_keep", {"ids": [mine], "on": False})); sql(E, "UPDATE rsessions SET created_at=? WHERE id=?", int(time.time()), mine); assert ok(a.op("recording_delete", {"ids": [mine], "reason": "清理"}))["deleted"] == 1 and look(E.c, mine)[0] == 404
    assert any("清理" in x[0] for x in sql(E, "SELECT detail FROM audit WHERE action='recording_delete'"))
    i = lambda n: sql(E, "SELECT id FROM users WHERE username=?", n)[0][0]; ok(E.c.op("user_update", {"user_id": i("reca"), "rec_perm": "none"})); assert a.op("recording_list")[0] == 403 and look(a, his)[0] == 404 and a.op("user_update", {"user_id": i("recu"), "rec_perm": "all"})[0] == 403
    ok(E.c.op("user_update", {"user_id": i("recu"), "rec_perm": "none"})); assert u.op("recording_list")[0] == 403; assert a.op("settings_save", {"values": {"rec.mode": "off"}})[1]["detail"] == "superadmin_only"
    # 导出留痕
    assert E.c.req("GET", f"/api/recording/{boss}?dl=1", raw=True)[0] == 200 and sql(E, "SELECT COUNT(*) FROM audit WHERE action='recording_export' AND detail=?", boss)[0][0] == 1


def test_modes(E):
    f = lambda k: ok(opened(E.c, E, kind=k))["rec"]; conf(E, **{"rec.mode": "off"}); assert not f("terminal") and not f("desktop")
    p = ok(E.c.op("policy_save", {"name": "必录", "targets": ["device:" + E.dev["id"]], "rules": {"record": True}}))["id"]; assert f("desktop"); ok(E.c.op("policy_delete", {"id": p}))  # 策略要求录的，关了也录
    conf(E, **{"rec.mode": "term"}); assert f("terminal") and not f("desktop"); conf(E, **{"rec.mode": "all"}); ok(E.c.op("device_update", {"device": E.dev["id"], "cfg": {"record": False}})); assert f("desktop"); conf(E, **{"rec.mode": "device"}); assert not f("desktop")
    ok(E.c.op("device_update", {"device": E.dev["id"], "cfg": {"record": True}})); assert f("desktop")


def test_groups(E):
    d, D = E.dev["id"], lambda: ok(E.c.op("group_list"))["groups"]; ok(E.c.op("group_save", {"name": "产线", "note": "一期", "devices": [d], "assets": []})); assert [x["name"] for x in next(g for g in D() if g["name"] == "产线")["devices"]] == [E.dev["name"]]
    u, _, _ = mkuser(E, "grpu"); ok(E.c.op("grant_create", {"user": "grpu", "ttype": "group", "tid": "产线", "perms": ["view", "control"], "minutes": 0})); p = ok(E.c.op("policy_save", {"name": "产线策略", "targets": ["group:产线"], "rules": {"nodown": True}}))["id"]
    ok(E.c.op("group_save", {"old": "产线", "name": "二厂", "note": ""})); g = {x["name"]: x for x in D()}; assert "产线" not in g and g["二厂"]["grants"] == 1 and g["二厂"]["policies"] == 1 and len(ok(u.op("device_list"))["devices"]) == 1  # 改名后授权照旧
    assert E.c.op("group_delete", {"name": "二厂"})[1]["detail"] == "group_in_use" and u.op("group_list")[0] == 403; ok(E.c.op("policy_delete", {"id": p})); ok(E.c.op("group_delete", {"name": "二厂"}))
    assert ok(u.op("device_list"))["devices"] == [] and sql(E, "SELECT grp FROM devices WHERE id=?", d)[0][0] == ""


def test_unlock_needs_support_and_identity(E):
    assert E.c.op("unlock_save", {"device": E.dev["id"], "secret": "Win-pass-9"})[1]["detail"] == "unlock_unsupported"  # Linux 没有这个功能
    m = json.loads(sql(E, "SELECT metrics FROM devices WHERE id=?", E.dev["id"])[0][0]); x = json.dumps({**m, "caps": m["caps"] + ["unlock"]})
    def put(): sql(E, "UPDATE devices SET metrics=? WHERE id=?", x, E.dev["id"]); return E.c.op("unlock_save", {"device": E.dev["id"], "secret": "Win-pass-9"})[0] == 200
    assert until(put); r = sql(E, "SELECT secret FROM unlocks")[0][0]; assert "Win-pass-9" not in r; sql(E, "UPDATE devices SET metrics=? WHERE id=?", x, E.dev["id"]); assert ok(opened(E.c, E, kind="desktop"))["unlock"] is True
    sql(E, "UPDATE sessions SET stepup_at=stepup_at-90"); assert E.c.op("unlock_run", {"sid": "x"})[1]["detail"] == "stepup_required"; ok(E.c.req("POST", "/api/stepup", {"code": totp(E.secret)})); assert E.c.op("unlock_run", {"sid": "x"})[0] == 404
    ok(E.c.op("unlock_forget", {"device": E.dev["id"]})); assert not sql(E, "SELECT 1 FROM unlocks")


def test_upgrade_from_14(tmp_path):
    """1.4 的强制录像和写在设备上的分组，升级后不能丢；反复启动也不变"""
    import subprocess
    py = "import sys; sys.path.insert(0,sys.argv[1]); import app.main; from app import store; store.init(); store.init(); print(store.setting('rec.mode'), [r['name'] for r in store.rows('SELECT name FROM groups')])"
    go = lambda: subprocess.run([sys.executable, "-c", py, str(ROOT / "server")], env={**os.environ, "OR_DATA_DIR": str(tmp_path)}, capture_output=True, text=True)
    r = go(); assert r.stdout.strip() == "device []", r.stderr
    db = next(p for p in tmp_path.glob("*.db") if "rsessions" in {x[0] for x in sqlite3.connect(p).execute("SELECT name FROM sqlite_master")}); c = sqlite3.connect(db)
    c.execute("INSERT INTO settings (key,value,updated_at) VALUES ('session.record','1',1)"); v = {x[1]: 0 if x[2] == "INTEGER" else "x" for x in c.execute("PRAGMA table_info(devices)") if x[5] or (x[3] and x[4] is None)} | {"grp": "机房"}
    c.execute(f"INSERT INTO devices ({','.join(v)}) VALUES ({','.join('?' * len(v))})", list(v.values())); c.commit(); c.close(); r = go(); assert r.stdout.strip() == "all ['机房']", (r.stdout, r.stderr)


def test_space_and_clean(E):
    """占用一眼看清；立即清理按天数删，锁定的录像和最近 30 天的日志不删"""
    c = E.c; q = lambda s, *a: sql(E, s, *a); old = int(time.time()) - 50 * 86400; conf(E, **{"rec.store": "local", "rec.retention_days": "0"}); a, b, k = (rec(E, 300_000)[0] for _ in range(3))
    q("UPDATE rsessions SET created_at=? WHERE id IN (?,?)", old, a, k); q("UPDATE rsessions SET rec_keep=1 WHERE id=?", k); q("INSERT INTO commands (ts,user_id,username,target,kind,cmd) VALUES (?,1,'sam','t','terminal','ls')", old)
    s = ok(c.op("space_status")); assert s["recs"]["n"] >= 3 and s["recs"]["loc"] >= 900_000 and 0 < s["recs"]["old"] <= old and s["logs"]["old"] <= old and s["db"] > 0 and s["disk"]["total"] > s["disk"]["free"] > 0, s
    assert c.op("space_clean", {"rec_days": 0, "log_days": 0})[0] == 400 and c.op("space_clean", {"log_days": 7, "reason": "x"})[1]["detail"] == "logs_30_days" and c.op("space_clean", {"rec_days": 40})[0] == 400  # 必须写原因
    assert c.op("settings_save", {"values": {"audit.retention_days": "1"}})[0] == 400  # 改设置也不能绕过 30 天
    d = ok(c.op("space_clean", {"rec_days": 40, "log_days": 40, "dry": True})); assert d["recs"] == 1 and d["logs"] >= 1 and row(E, a, "rec_size") > 0, d
    ok(c.op("space_clean", {"rec_days": 40, "log_days": 40, "reason": "空间不足"})); assert until(lambda: row(E, a, "rec_size") == 0); assert row(E, b, "rec_size") > 0 and row(E, k, "rec_size") > 0 and not q("SELECT 1 FROM commands WHERE ts=?", old)
    x = q("SELECT detail FROM audit WHERE action='space_clean' ORDER BY id DESC LIMIT 1")[0][0]; assert "录像 1 个" in x and "空间不足" in x; assert ok(c.op("audit_verify"))["ok"]; q("UPDATE rsessions SET rec_keep=0 WHERE id=?", k)
    w = mkuser(E, "spc1")[0]; assert w.op("space_status")[0] == 403 and w.op("space_clean", {"rec_days": 1, "reason": "x"})[0] == 403; conf(E, **{"rec.retention_days": "30"})


def test_partial_recording(E):
    """直连录像分两段：后一段没到时标明不完整；此时删除，后一段再传也不会让录像复活"""
    sid, _ = rec(E, 50_000); sql(E, "UPDATE rsessions SET rec_parts=1 WHERE id=?", sid); item = lambda: next(x for x in E.c.op("recording_list", {"limit": 100})[1]["items"] if x["id"] == sid)
    assert item()["partial"] and E.c.req("GET", "/api/session/" + sid)[1]["partial"]
    py = "import sys; sys.path.insert(0,sys.argv[1]); from app import crypt; print(crypt.derive('prec-token|'+sys.argv[2]).hex())"
    import subprocess; t = subprocess.run([sys.executable, "-c", py, str(ROOT / "server"), sid], env={**os.environ, "OR_DATA_DIR": str(E.tmp / "data")}, capture_output=True, text=True).stdout.strip()
    put = lambda d: E.c.req("PUT", f"/api/agent/recording/{sid}?off=0&size={len(d)}", d, {"X-Rec-Token": t}); d = os.urandom(2000)
    assert E.c.req("PUT", f"/api/agent/recording/{sid}?off=0&size=4000", d, {"X-Rec-Token": t})[1]["next"] == 2000; R = E.tmp / "data/recordings"; assert (R / f"{sid}.up").exists()
    ok(E.c.op("recording_delete", {"ids": [sid], "reason": "测试"})); assert not list(R.glob(sid + "*")) and put(d)[0] == 404 and not list(R.glob(sid + "*")) and row(E, sid, "rec_size") == 0
