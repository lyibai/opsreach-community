"""OpsReach 控制台入口：页面、接口、受控端长连接。"""
from __future__ import annotations

import asyncio
import os
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse

from . import ai, auth, auth_routes, cloud, guard, hub, i18n, manual, ops, pkg, reports, store

BASE = Path(__file__).resolve().parent
VERSION = pkg.VERSION
ai.VERSION = VERSION
STATIC = BASE / "static"


@asynccontextmanager
async def life(_app: FastAPI):
    store.init()

    async def loop():
        while True:
            try:
                await asyncio.to_thread(hub.housekeeping)
                await cloud.prune()
                await asyncio.to_thread(cloud.pack)
                await hub.recheck_live()
                await ops.auto_upgrade()
                await ops.run_due_jobs()
                await asyncio.to_thread(ops.check_alerts)
                await reports.scheduled()
                await asyncio.to_thread(ai.ai_files.cleanup)
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(float(os.environ.get("OR_TICK", "60")))
    ts = [asyncio.create_task(loop()), asyncio.create_task(cloud.loop())]
    yield
    for t in ts:
        t.cancel()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=life)
app.include_router(auth_routes.router)
app.include_router(hub.router)
app.include_router(ai.router)
app.include_router(cloud.router)


class Limit:
    """请求体上限。放在最外层：未登录的人也不能用超大请求占满内存。"""
    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["path"].startswith(("/api/relay/", "/api/agent/blob/", "/api/agent/recording/")):  # 中继接口先验密钥再收数据，自带 1 GB 上限
            return await self.inner(scope, receive, send)
        cap, n, started = 24 << 20 if scope["path"].startswith("/api/ai/") else 1 << 20, 0, False

        async def reject():
            await JSONResponse({"detail": "too_large"}, 413, {"Connection": "close"})(scope, receive, send)
        ln = dict(scope["headers"]).get(b"content-length", b"0")
        if not ln.isdigit() or int(ln) > cap:
            return await reject()

        async def rx():
            nonlocal n
            m = await receive()
            n += len(m.get("body") or b"")
            if n > cap:
                raise HTTPException(413, "too_large")
            return m

        async def tx(m):
            nonlocal started
            started = True
            await send(m)
        try:
            await self.inner(scope, rx, tx)
        except HTTPException:
            if not started:
                await reject()


@app.middleware("http")
async def secure(request: Request, call_next):
    p = request.url.path
    i18n.LANG.set(i18n.pick(request))
    # 跨站写请求一律拒绝（SameSite=Lax 之外再加一层）
    if request.method not in ("GET", "HEAD", "OPTIONS") and p.startswith("/api/") and not p.startswith(("/api/relay/", "/api/agent/")):
        o = request.headers.get("origin")
        if o and o.split("://")[-1].lower() != (request.headers.get("host") or "").lower():
            return JSONResponse({"detail": "bad_origin"}, 403)
    try:
        if not p.startswith("/api/relay/") and p != "/healthz":
            guard.host(request)
        r = await call_next(request)
    except HTTPException as e:
        r = JSONResponse({"detail": e.detail}, e.status_code)
    h = r.headers
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "no-referrer"
    h["Permissions-Policy"] = "camera=(), geolocation=(), microphone=(self), clipboard-read=(self), clipboard-write=(self), fullscreen=(self), keyboard-map=(self)"
    if (request.headers.get("x-forwarded-proto") or "") == "https":
        h["Strict-Transport-Security"] = "max-age=31536000"
    if "text/html" in h.get("content-type", ""):
        h["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; connect-src 'self' https: wss: http://127.0.0.1:* ws://127.0.0.1:*; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        h["Cache-Control"] = "no-store"
    elif p.startswith("/api/"):
        h.setdefault("Cache-Control", "no-store")
    return r


app.add_middleware(Limit)


# ---------------------------------------------------------------- 通用操作接口：/api/op/<名称>，与 AI 工具共用实现
OPS = {n: getattr(ops, n) for n in (
    "overview", "device_list", "device_metrics", "device_update", "device_upgrade", "device_delete", "enroll_code", "asset_list", "asset_save", "asset_delete", "grant_list", "grant_create", "grant_revoke",
    "request_list", "request_targets", "request_create", "request_decide", "session_list", "session_end", "recording_list", "recording_delete", "recording_keep", "recording_upload", "rec_store_status", "rec_store_connect", "rec_store_test", "rec_store_disconnect", "unlock_save", "unlock_forget", "unlock_run", "group_list", "group_save", "group_delete", "run_diag", "run_command", "user_list", "user_create",
    "user_update", "user_reset", "user_delete", "user_get", "user_activity", "user_invite", "user_signout", "user_offboard", "ugroup_list", "ugroup_save", "ugroup_delete", "access_view", "access_csv",
    "cmd_rule_list", "cmd_rule_save", "cmd_rule_delete", "cmd_review_list", "cmd_review_decide", "audit_verify", "audit_list", "audit_clear", "space_status", "space_clean", "settings_get", "settings_save", "relay_status",
    "device_power", "enroll_status", "asset_test", "asset_rotate", "asset_reveal", "asset_import", "cred_list", "cred_save", "cred_delete", "policy_list", "policy_save", "policy_delete", "command_list",
    "script_list", "script_save", "script_delete", "batch_run", "run_list", "run_get", "job_list", "job_save", "job_delete", "job_run", "help_claim", "help_end", "proc_list", "proc_kill", "service_list", "service_set", "alert_list", "notify_test", "report", "report_csv", "report_send")}
# 页面上人工执行这些操作也要近期验证过身份：操作 → 多少分钟内。改权限、改安全设置、关录像和本机提示同样能造成越权，所以也在内
FRESH = {"unlock_run": 1, **dict.fromkeys(("unlock_save", "recording_keep", "rec_store_connect", "rec_store_disconnect", "run_command", "user_reset", "user_offboard", "user_invite", "user_delete", "audit_clear", "space_clean", "recording_delete", "device_delete", "asset_reveal", "batch_run", "script_save", "job_save", "job_run", "proc_kill", "service_set"), 10),
         **dict.fromkeys(("rec_store_test", "group_save", "group_delete", "help_claim", "user_signout", "ugroup_save", "ugroup_delete", "cmd_rule_save", "cmd_rule_delete", "cmd_review_decide", "user_create", "user_update", "grant_create", "request_decide", "settings_save", "enroll_code", "device_update", "device_upgrade", "asset_save", "asset_delete", "device_power", "asset_rotate", "asset_import", "cred_save", "cred_delete", "policy_save", "policy_delete"), 30)}


def user(request: Request) -> dict:
    u = auth.require_user(request)
    if u.get("must_change_pw"):
        raise HTTPException(403, "must_change_password")
    return u


@app.post("/api/op/{name}")
async def op(name: str, request: Request):
    u = user(request)
    f = OPS.get(name)
    if not f:
        raise HTTPException(404, "not_found")
    if name in FRESH:
        need_stepup(request, u, FRESH[name])
    guard.ORIGIN.set(guard.origin(request))
    return await f(u, await guard.body(request), guard.client_ip(request))


def need_stepup(request: Request, u: dict, minutes: int) -> None:
    m = guard.methods(u)
    if not m["totp"] and not m["passkey"]:
        raise HTTPException(403, "stepup_setup_required")
    if not guard.is_fresh(request, minutes):
        raise HTTPException(403, "stepup_required")


@app.get("/api/help")
async def help_book(request: Request):
    user(request)
    return {"topics": {k: v for k, v in manual.book().items() if k != "setkeys"}}


@app.post("/api/stepup/options")
async def stepup_options(request: Request):
    return guard.stepup_options(request, user(request), bool((await guard.body(request)).get("passkey")))


@app.post("/api/stepup")
async def stepup(request: Request):
    u = user(request)
    return {"ok": True, "way": guard.stepup(request, u, await guard.body(request), guard.PAGE)}


@app.post("/api/session/open")
async def session_open(request: Request):
    u = user(request)
    mins = store.setting_int("security.stepup_minutes")
    if mins:
        need_stepup(request, u, mins)
    return await hub.open_session(u, await guard.body(request), guard.client_ip(request))


@app.post("/api/session/watch")
async def session_watch(request: Request):
    u = user(request)
    mins = store.setting_int("security.stepup_minutes")
    if mins:
        need_stepup(request, u, mins)
    return await hub.watch_session(u, await guard.body(request), guard.client_ip(request))


@app.get("/api/recording/{sid}")
async def recording(sid: str, request: Request):
    u = user(request)
    s, dl = ops.rec_session(u, sid), request.query_params.get("dl") == "1"
    if dl and ops.rec_level(u) < 2:
        raise HTTPException(403, "forbidden")
    if not s["rec_size"]:
        raise HTTPException(404, "not_found")
    n = cloud.fetching(s)
    if n is not None:  # 在网盘上：先取回本机，页面拿着进度等
        return JSONResponse({"got": n["got"], "size": n["size"]}, 202)
    if request.query_params.get("ready") == "1":
        return {"ready": True}
    auth.audit(u["username"], "recording_export" if dl else "recording_view", target=s["target"], detail=sid, ip=guard.client_ip(request))
    return StreamingResponse(hub.rec_stream(sid), media_type="application/octet-stream", headers={"X-Size": str(s["rec_size"]), "X-Accel-Buffering": "no", **({"Content-Disposition": f'attachment; filename="{sid}.orr"'} if dl else {})})


@app.get("/api/session/{sid}")
async def session_info(sid: str, request: Request):
    s = ops.own_session(user(request), sid)
    return {**{k: s[k] for k in ("id", "username", "kind", "target", "status", "reason", "created_at", "seconds", "rec_size", "summary", "path", "ro", "ip", "up", "down")}, "partial": s["rec_parts"] == 1}


# ---------------------------------------------------------------- 接入令牌（MCP）
@app.get("/api/zones")
async def zones(request: Request):
    user(request)
    return {"zones": store.zones()}


@app.get("/api/tokens")
async def tokens(request: Request):
    return {"tokens": store.rows("SELECT id,name,created_at,expires_at,last_used FROM api_tokens WHERE user_id=? ORDER BY id DESC", user(request)["id"])}


@app.post("/api/tokens")
async def token_new(request: Request):
    u = user(request)
    need_stepup(request, u, 10)
    b = await guard.body(request)
    n, d = ops.text(b, "name", 40, True), ops.integer(b, "days", 0, 3650, 90)
    import secrets as sec
    tk = "orr_" + sec.token_urlsafe(32)
    store.run("INSERT INTO api_tokens (user_id,name,token_hash,created_at,expires_at) VALUES (?,?,?,?,?)", u["id"], n, auth._hash_code(tk), int(time.time()), int(time.time()) + d * 86400 if d else 0)
    auth.audit(u["username"], "token_create", target=n, detail=f"{d} 天" if d else "长期", ip=guard.client_ip(request))
    return {"token": tk}


@app.delete("/api/tokens/{tid}")
async def token_del(tid: int, request: Request):
    u = user(request)
    if not store.run("DELETE FROM api_tokens WHERE id=? AND user_id=?", tid, u["id"]):
        raise HTTPException(404, "not_found")
    auth.audit(u["username"], "token_delete", target=str(tid), ip=guard.client_ip(request))
    return {"ok": True}


# ---------------------------------------------------------------- 受控端注册与下载
@app.post("/api/agent/enroll")
async def enroll(request: Request):
    import base64
    ip = guard.client_ip(request)
    guard.throttle("enroll:" + guard.ip_key(request), 10, 600)
    b = await guard.body(request)
    h = auth._hash_code(str(b.get("code", "")).strip().upper())
    try:
        pk = str(b.get("pubkey", ""))
        if len(base64.b64decode(pk, validate=True)) != 32:
            raise ValueError
    except ValueError:
        raise HTTPException(400, "bad_pubkey")
    c = store.one("SELECT * FROM enroll_codes WHERE code_hash=? AND expires_at>? AND uses>0", h, int(time.time()))
    if not c or not store.run("UPDATE enroll_codes SET uses=uses-1 WHERE code_hash=? AND uses>0", h):
        guard.hit("enroll:" + guard.ip_key(request), 600)
        raise HTTPException(403, "bad_code")
    did, host = store.new_id(12), str(b.get("host", ""))[:128]
    st = "active" if c["auto"] else "pending"
    store.run("INSERT INTO devices (id,name,host,os,os_name,pubkey,status,grp,version,ip,created_at,created_by,code_hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", did, (c["label"] if c["label"] and c["uses"] == 1 else host or did)[:64], host,
              str(b.get("os", ""))[:16], str(b.get("os_name", ""))[:128], pk, st, c["grp"], str(b.get("version", ""))[:32], ip, int(time.time()), c["created_by"], h)
    auth.audit("device:" + (host or did), "device_enroll", target=host, detail=f"{b.get('os_name', '')} {'自动批准' if c['auto'] else '等待批准'} 注册码创建人 {c['created_by']}", ip=ip)
    return {"id": did, "status": st}


@app.post("/api/agent/help")
async def agent_help(request: Request):
    """临时协助：受控端不安装、不审批，领一个一次性协助码。码被输入之前，这台设备对任何人都不可见。"""
    if store.setting("help.who") == "off":
        raise HTTPException(403, "help_off")
    guard.throttle("help:" + guard.ip_key(request), 10, 600)
    guard.hit("help:" + guard.ip_key(request), 600)
    return ops.help_register(await guard.body(request), guard.client_ip(request))


@app.get("/api/agent/get")
async def agent_get():
    """公开的下载页要用的信息：安装包大小、校验值，是否开着临时协助。"""
    return {"help": store.setting("help.who") != "off", "files": {k: {"sha256": pkg.sha(p), "size": p.stat().st_size} for k in pkg.FILES if (p := pkg.path(k))}}


@app.get("/api/agent/download/{osn}")
async def agent_download(osn: str):
    p = pkg.path(osn)
    if not p:
        raise HTTPException(404, "agent_not_uploaded")
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


@app.get("/api/agent/files")
async def agent_files(request: Request):
    user(request)
    return {"files": {k: {"sha256": pkg.sha(p), "size": p.stat().st_size} for k in pkg.FILES if (p := pkg.path(k))}}


@app.get("/i/{osn}")
async def installer(osn: str, request: Request):
    """安装脚本。注册码由使用者在命令里传入，不出现在 URL 中，因此不会进访问日志。"""
    f = {"win": "install.ps1", "linux": "install.sh"}.get(osn)
    if not f:
        raise HTTPException(404, "not_found")
    if not pkg.path("windows" if osn == "win" else "linux"):
        raise HTTPException(404, "agent_not_uploaded")
    s = (BASE / "installers" / f).read_text("utf-8").replace("__SERVER__", guard.origin(request))
    for k in pkg.FILES:
        s = s.replace(f"__SHA_{k}__", pkg.sha(p) if (p := pkg.path(k)) else "")
    return PlainTextResponse(s)


# ---------------------------------------------------------------- 页面
@app.get("/api/brand")
async def brand(request: Request):
    u = auth.current_user(request)
    out = {"passkey": auth.webauthn_available(), "register": store.setting("security.allow_register") == "1"}
    if u:  # 未登录时不透露这是什么系统
        out.update(name=store.setting("brand.name"), sub=i18n.tr(store.setting("brand.sub")), version=VERSION, tz=store.setting("system.tz"), pw_min=auth.pw_min())
    return out


@app.get("/healthz")
async def healthz():
    store.one("SELECT 1 x")
    return {"ok": True}


_VER = re.compile(r"__V__")


def page(name: str) -> HTMLResponse:
    ln = i18n.LANG.get()  # 语言写进脚本地址，切换后不会命中另一种语言的缓存
    return HTMLResponse(_VER.sub((VERSION if VERSION != "dev" else str(int(time.time()))) + "&l=" + ln, i18n.served(STATIC / name, ln)), headers={"Vary": "Cookie, Accept-Language"})


@app.get("/")
async def index(request: Request):
    u = auth.current_user(request)
    return page("app.html") if u and not u.get("must_change_pw") else page("login.html")


@app.get("/get")
async def get_page():
    """发给对方的网址：临时协助，或（带注册码时）安装受控端。注册码在 # 后面，不会发到服务器。"""
    return page("login-get.html")


@app.get("/view")
async def viewer(request: Request):
    return page("view.html") if auth.current_user(request) else page("login.html")


@app.get("/manifest.webmanifest")
async def manifest(request: Request):
    """添加到主屏幕用。未登录时名称是中性的，不透露这是什么系统"""
    n = store.setting("brand.name") if auth.current_user(request) else i18n.tr("控制台")
    return JSONResponse({"name": n, "short_name": n[:12], "id": "/", "start_url": "/", "scope": "/", "display": "standalone", "background_color": "#f3f8ff", "theme_color": "#eef4fc",
                         "icons": [{"src": f"/s/icon-{x}.png", "sizes": f"{x}x{x}", "type": "image/png", "purpose": "any"} for x in (192, 512)]}, media_type="application/manifest+json")


@app.get("/s/{path:path}")
async def static(path: str, request: Request):
    p = (STATIC / path).resolve()
    if not p.is_relative_to(STATIC) or not p.is_file() or p.suffix == ".html":
        raise HTTPException(404, "not_found")
    # 业务脚本只给已登录的人，未登录看不出系统用途
    if p.suffix in (".js", ".css") and not p.name.startswith("login") and not auth.current_user(request):
        raise HTTPException(404, "not_found")
    if p.suffix == ".js" and p.parent == STATIC:
        ln = request.query_params.get("l") or i18n.LANG.get()
        return Response(i18n.served(p, ln if ln == "en" else "zh"), media_type="text/javascript", headers={"Cache-Control": "private, max-age=31536000" if request.url.query else "no-cache"})
    return FileResponse(p, headers={"Cache-Control": "private, max-age=31536000" if request.url.query else "no-cache"})


@app.exception_handler(HTTPException)
async def http_err(_r: Request, e: HTTPException):
    return JSONResponse({"detail": e.detail}, e.status_code)
