"""录像存储：本机、OneDrive、Google 云端硬盘、百度网盘、S3 兼容存储、WebDAV（群晖等 NAS）。
传出去的是本机已加密的文件，对方看不到内容；密钥只在控制台。上传限速、时段、并发、月流量都在设置里。
NAS 在内网时，由内网里一台装了受控端的设备代为收发（设置「经由设备」）。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import shutil
import sqlite3
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

import httpx
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse

from . import auth, crypt, hub, i18n, notify, store

log = logging.getLogger("opsreach.cloud")

router = APIRouter(include_in_schema=False)
NAMES = {"local": "本机", "onedrive": "OneDrive", "gdrive": "Google 云端硬盘", "baidu": "百度网盘", "s3": "S3 兼容存储", "webdav": "群晖 / NAS（WebDAV）"}
OAUTH = ("onedrive", "gdrive", "baidu")
UA = "pan.baidu.com"  # 百度要求固定的 User-Agent
MAP: dict[str, str] = json.loads(os.environ.get("OR_CLOUD_URLS") or "{}")  # 网盘地址替换（内网反代或测试用）
BUSY: dict[str, asyncio.Task] = {}
RESUME: dict[str, dict] = {}   # 断点：会话 → 上传到哪了。重启后从头传
STATES: dict[str, dict] = {}   # OAuth 授权中
FETCH: dict[str, dict] = {}    # 正在取回的录像
BLOBS: dict[str, dict] = {}    # 交给网关设备收发的数据
SPEED: dict[str, int] = {}     # 最近一次实测速度（字节/秒）
_locks: dict[str, asyncio.Lock] = {}
_next = 0.0


class Err(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


class Hold(Exception):
    """不在上传时段或有人在远程：先停下，下次接着传"""


def cfg(k: str) -> dict:
    p = f"rec.{k}."
    c = {x[len(p):]: store.setting(x) for x in store.SETTINGS if x.startswith(p)}
    c["folder"] = store.setting("rec.folder").strip("/")
    return c


def lock(k: str) -> asyncio.Lock:
    return _locks.setdefault(k, asyncio.Lock())


def url(u: str) -> str:
    for a, b in MAP.items():
        if u.startswith(a):
            return b + u[len(a):]
    return u


# ---------------------------------------------------------------- 带宽
def _f(k: str) -> float:
    try:
        return float(store.setting(k) or 0)
    except ValueError:
        return 0.0


def in_hours(h: str, now: datetime | None = None) -> bool:
    if not h:
        return True
    a, b = (int(x) for x in h.split("-"))
    x = (now or datetime.now(store.tz())).hour
    return a <= x < b if a < b else x >= a or x < b


def month() -> str:
    return f"{datetime.now(store.tz()):%Y-%m}"


def used() -> int:
    r = store.one("SELECT bytes FROM cloud_usage WHERE month=?", month())
    return r["bytes"] if r else 0


def local_bytes() -> int:
    return store.one("SELECT COALESCE(SUM(rec_size),0) n FROM rsessions WHERE rec_local=1")["n"]


def tight() -> bool:
    """本机空间快满时，「有人远程就暂停」不再生效，先把空间腾出来"""
    cap = store.setting_int("rec.max_gb") << 30
    return bool(cap and local_bytes() > cap * .8)


def why_hold(busy: bool = True) -> str:
    if not in_hours(store.setting("rec.up_hours")):
        return "hours"
    g = store.setting_int("rec.month_gb") << 30
    if g and used() >= g:
        return "month"
    if busy and store.setting("rec.up_idle") == "1" and store.one("SELECT 1 x FROM rsessions WHERE status='live' LIMIT 1") and not tight():
        return "busy"
    return ""


def inbound() -> dict:
    """中继和受控端把录像传回控制台时的限速与时段"""
    return {"bps": int(_f("rec.in_mbps") * 125_000), "hold": not in_hours(store.setting("rec.in_hours"))}


async def pace(n: int) -> None:
    """全部上传共用一个限速"""
    global _next
    bps = _f("rec.up_mbps") * 125_000
    if bps:
        now = time.monotonic()
        _next = max(_next, now - .25)
        _next += n / bps
        if _next > now:
            await asyncio.sleep(_next - now)


def count(n: int) -> None:
    store.run("INSERT INTO cloud_usage (month,bytes) VALUES (?,?) ON CONFLICT(month) DO UPDATE SET bytes=bytes+excluded.bytes", month(), n)


async def chunks(src, off: int, n: int):
    """src: 文件路径或字节"""
    f = None if isinstance(src, bytes) else open(src, "rb")
    try:
        f and f.seek(off)
        done = 0
        while done < n:
            k = min(32768, n - done)
            b = src[off + done:off + done + k] if f is None else f.read(k)
            if not b:
                raise Err("changed")
            await pace(len(b))
            done += len(b)
            yield b
    finally:
        f and f.close()


# ---------------------------------------------------------------- 发请求：直连，或交给网关设备
class Res:
    def __init__(self, status: int, head: dict, body: bytes):
        self.status, self.head, self.body = status, {k.lower(): v for k, v in head.items()}, body

    def json(self) -> dict:
        try:
            j = json.loads(self.body)
            return j if isinstance(j, dict) else {}
        except ValueError:
            return {}


async def req(c: dict, method: str, u: str, head: dict | None = None, data: bytes | None = None, src=None, off: int = 0, size: int = 0, sink: Path | None = None, follow: bool = False, note: dict | None = None) -> Res:
    head = dict(head or {})
    if c.get("via"):
        return await relay_req(c, method, u, head, data, src, off, size, sink, note)
    body = data
    if src is not None:
        body = chunks(src, off, size)
        head["Content-Length"] = str(size)
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(90, connect=20), follow_redirects=follow, verify=c.get("insecure") != "1") as h:
            async with h.stream(method, url(u), headers=head, content=body) as r:
                if sink and r.status_code in (200, 206):
                    with open(sink, "ab") as f:
                        async for b in r.aiter_bytes(65536):
                            f.write(b)
                            if note is not None:
                                note["got"] = note.get("got", 0) + len(b)
                    return Res(r.status_code, r.headers, b"")
                out = b""
                async for b in r.aiter_bytes():
                    out += b
                    if len(out) > 1 << 20:
                        break
                return Res(r.status_code, r.headers, out)
    except httpx.TimeoutException:
        raise Err("timeout")
    except (httpx.HTTPError, httpx.InvalidURL) as e:
        raise Err("net", type(e).__name__)
    finally:
        if src is not None:
            count(size)


async def relay_req(c, method, u, head, data, src, off, size, sink, note) -> Res:
    ag = hub.AGENTS.get(c["via"])
    if ag is None:
        raise Err("via_offline")
    d = store.one("SELECT metrics FROM devices WHERE id=? AND status='active' AND guest=0", c["via"])
    if not d or "store" not in (json.loads(d["metrics"] or "{}").get("caps") or []):
        raise Err("via_old")
    tok = secrets.token_urlsafe(32)
    BLOBS[tok] = {"src": src, "off": off, "size": size, "sink": sink, "note": note}
    m = {"type": "store", "method": method, "url": u, "head": head, "size": size, "insecure": c.get("insecure") == "1", "data": base64.b64encode(data or b"").decode(), "blob": f"/api/agent/blob/{tok}" if src is not None or sink else "", "sink": bool(sink)}
    try:
        async with lock("via"):  # 网关设备一次只收发一个文件
            r = await ag.call(m, 6 * 3600 if src is not None or sink else 90)
    except HTTPException as e:
        raise Err("via_offline" if e.detail == "device_offline" else "timeout")
    finally:
        BLOBS.pop(tok, None)
        if src is not None:
            count(size)
    if not r.get("ok"):
        raise Err("via_failed", str(r.get("error") or "")[:200])
    try:
        body = base64.b64decode(str(r.get("data") or ""))
    except ValueError:
        body = b""
    return Res(int(r.get("status") or 0), {str(k): str(v) for k, v in (r.get("head") or {}).items()}, body)


@router.get("/api/agent/blob/{tok}")
async def blob_get(tok: str):
    b = BLOBS.get(tok)
    if not b or b["src"] is None:
        raise HTTPException(404, "not_found")
    src, b["src"] = b["src"], None  # 只能取一次
    return StreamingResponse(chunks(src, b["off"], b["size"]), media_type="application/octet-stream", headers={"Content-Length": str(b["size"]), "X-Accel-Buffering": "no"})


@router.post("/api/agent/blob/{tok}")
async def blob_put(tok: str, request: Request):
    b = BLOBS.get(tok)
    if not b or not b["sink"]:
        raise HTTPException(404, "not_found")
    n = 0
    with open(b["sink"], "ab") as f:
        async for ch in request.stream():
            n += len(ch)
            if n > 9 << 20 or f.tell() + len(ch) > 1100 << 20:
                raise HTTPException(413, "too_large")
            f.write(ch)
            if b["note"] is not None:
                b["note"]["got"] = b["note"].get("got", 0) + len(ch)
    return {"ok": True}


def check(r: Res, *ok: int, what: str = "") -> Res:
    if r.status in ok:
        return r
    j = r.json()
    e = j.get("error") if isinstance(j.get("error"), dict) else {}
    det = str(e.get("message") or j.get("error_description") or j.get("errmsg") or j.get("error_msg") or r.body[:160].decode("utf-8", "replace"))[:200]
    low = det.lower() + str(e.get("code") or "").lower() + str(j.get("error") or "").lower()
    code = "auth" if r.status == 401 else "quota" if r.status == 507 or "quota" in low and "rate" not in low else "forbidden" if r.status == 403 else "missing" if r.status == 404 else f"http_{r.status}"
    raise Err(code, crypt.redact(f"{what} {det}".strip()))


# ---------------------------------------------------------------- OAuth
def ms(c: dict) -> tuple[str, str]:
    return ("https://login.partner.microsoftonline.cn", "https://microsoftgraph.chinacloudapi.cn") if c["cloud"] == "cn" else ("https://login.microsoftonline.com", "https://graph.microsoft.com")


def oauth_urls(k: str, c: dict) -> tuple[str, str]:
    if k == "onedrive":
        b = f"{ms(c)[0]}/{c['tenant'] or 'common'}/oauth2/v2.0"
        return b + "/authorize", b + "/token"
    if k == "gdrive":
        return "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token"
    return "https://openapi.baidu.com/oauth/2.0/authorize", "https://openapi.baidu.com/oauth/2.0/token"


def connect(k: str, origin: str, by: str) -> str:
    c = cfg(k)
    if k not in OAUTH:
        raise HTTPException(400, "bad_value:store")
    if not c["id"] or not c["secret"]:
        raise HTTPException(409, "store_not_ready")
    now = time.time()
    for x in [x for x, v in STATES.items() if v["exp"] < now]:
        del STATES[x]
    st, ver = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
    STATES[st] = {"store": k, "exp": now + 600, "redirect": origin + "/api/storage/callback", "by": by, "ver": ver, "id": c["id"]}
    q = {"response_type": "code", "client_id": c["id"], "redirect_uri": STATES[st]["redirect"], "state": st}
    if k == "baidu":
        q["scope"] = "basic,netdisk"
    else:
        q |= {"code_challenge": base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).decode().rstrip("="), "code_challenge_method": "S256"}
        q |= {"scope": "offline_access Files.ReadWrite", "prompt": "select_account"} if k == "onedrive" else {"scope": "https://www.googleapis.com/auth/drive.file", "access_type": "offline", "prompt": "consent"}
    return url(oauth_urls(k, c)[0]) + "?" + urllib.parse.urlencode(q)


async def token_req(k: str, c: dict, form: dict) -> dict:
    form = {**form, "client_id": c["id"], "client_secret": c["secret"]}
    u, h = oauth_urls(k, c)[1], {"User-Agent": UA if k == "baidu" else "opsreach"}
    if k == "baidu":
        r = await req({}, "GET", u + "?" + urllib.parse.urlencode(form), h)
    else:
        r = await req({}, "POST", u, {**h, "Content-Type": "application/x-www-form-urlencoded"}, urllib.parse.urlencode(form).encode())
    j = r.json()
    if r.status != 200 or not j.get("access_token"):
        raise Err("reauth" if 400 <= r.status < 500 and r.status != 429 else "net", crypt.redact(str(j.get("error_description") or j.get("error") or r.status))[:200])
    return j


def keep_token(k: str, j: dict, account: str | None = None) -> None:
    store.run("INSERT INTO cloud_auth (store,refresh,access,expires,account,err,at) VALUES (?,?,?,?,?,'',?) ON CONFLICT(store) DO UPDATE SET refresh=CASE WHEN ? THEN excluded.refresh ELSE refresh END, access=excluded.access, expires=excluded.expires, err='', account=CASE WHEN ? THEN excluded.account ELSE account END",
              k, crypt.seal(j.get("refresh_token") or ""), crypt.seal(j["access_token"]), int(time.time()) + int(j.get("expires_in") or 3600), account or "", int(time.time()), int(bool(j.get("refresh_token"))), int(account is not None))


async def token(k: str, force: bool = False) -> str:
    async with lock("tok:" + k):  # 百度的 refresh_token 只能用一次，并发刷新会作废授权
        r = store.one("SELECT * FROM cloud_auth WHERE store=?", k)
        if not r or not r["access"]:
            raise Err("reauth")
        if r["expires"] > time.time() + 300 and not force:
            return crypt.unseal(r["access"])
        if r["err"] == "reauth" or not crypt.unseal(r["refresh"]):
            raise Err("reauth")
        try:
            j = await token_req(k, cfg(k), {"grant_type": "refresh_token", "refresh_token": crypt.unseal(r["refresh"])})
        except Err as e:
            if e.code == "reauth":
                store.run("UPDATE cloud_auth SET err='reauth' WHERE store=?", k)
                notify.fire("device", "录像存储需要重新授权", NAMES[k])
            raise
        keep_token(k, j)
        return j["access_token"]


@router.get("/api/storage/callback")
async def callback(request: Request):
    """授权回来的地址。跨站跳转不一定带登录状态，凭一次性 state 认人：它只发给了发起授权的超级管理员。"""
    s = STATES.pop(request.query_params.get("state", ""), None)

    def page(t: str, x: str) -> HTMLResponse:
        return HTMLResponse(f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width'><title>{escape(t)}</title><body style='font:16px/1.7 system-ui;max-width:32em;margin:18vh auto;padding:0 20px;text-align:center'><h2>{escape(t)}</h2><p>{escape(x)}</p>", 200 if s else 400)
    if not s or s["exp"] < time.time():
        return page(i18n.tr("授权已过期"), i18n.tr("请回到控制台重新点「连接账号」。"))
    k, code, c = s["store"], request.query_params.get("code", ""), cfg(s["store"])
    try:
        if not code or c["id"] != s["id"]:
            raise Err("reauth", str(request.query_params.get("error_description") or request.query_params.get("error") or "")[:200])
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": s["redirect"]}
        keep_token(k, await token_req(k, c, form if k == "baidu" else {**form, "code_verifier": s["ver"]}), "")
        try:
            i = await DRV[k](c).info()
            store.run("UPDATE cloud_auth SET account=? WHERE store=?", str(i.get("account") or "")[:120], k)
        except Err:
            pass  # 账号名只用来显示
    except Err as e:
        return page(i18n.tr("连接失败"), e.detail or e.code)
    store.run("UPDATE rsessions SET rec_next=0, rec_err='' WHERE rec_err<>''")
    auth.audit(s["by"], "rec_store_connect", target=NAMES[k], ip="")
    return page(i18n.tr("已连接"), i18n.tr("可以关闭这个页面，回到控制台继续。"))


# ---------------------------------------------------------------- 各家存储
class Drv:
    def __init__(self, c: dict):
        self.c = c

    async def step(self, st: dict) -> None:
        """每传完一段检查一次能不能继续"""
        if st.get("live") and why_hold():
            raise Hold()

    async def info(self) -> dict:
        return {}


async def tries(f, n: int = 4):
    for i in range(n):
        try:
            return await f()
        except Err as e:
            if i == n - 1 or not (e.code in ("net", "timeout", "http_429", "http_408") or e.code.startswith("http_5")):
                raise
            await asyncio.sleep(2 ** i)


class OneDrive(Drv):
    PART = 32 * 327_680  # 必须是 320 KiB 的倍数

    async def api(self, method: str, p: str, body: dict | None = None, ok=(200, 201, 202, 204), **kw) -> Res:
        for i in range(2):
            h = {"Authorization": "Bearer " + await token("onedrive", i > 0)}
            if body is not None:
                h["Content-Type"] = "application/json"
            r = await req({}, method, ms(self.c)[1] + "/v1.0" + p, h, json.dumps(body).encode() if body is not None else None, **kw)
            if r.status != 401:
                break
        return check(r, *ok)

    def at(self, name: str) -> str:
        return "/me/drive/root:/" + urllib.parse.quote(f"{self.c['folder']}/{name}") + ":"

    async def put(self, p: Path, name: str, st: dict) -> str:
        size = p.stat().st_size
        off = 0
        if st.get("url"):
            r = await req({}, "GET", st["url"])
            x = (r.json().get("nextExpectedRanges") or [""])[0].split("-")[0] if r.status == 200 else ""
            if x.isdigit():
                off = int(x)
            else:
                st.pop("url")
        if not st.get("url"):
            st["url"] = (await self.api("POST", self.at(name) + "/createUploadSession", {"item": {"@microsoft.graph.conflictBehavior": "replace"}})).json().get("uploadUrl") or ""
            if not st["url"]:
                raise Err("net", "no uploadUrl")
        while off < size:
            n = min(self.PART, size - off)

            async def one(off=off, n=n):  # 上传地址自带授权，不能再带 Authorization
                return check(await req({}, "PUT", st["url"], {"Content-Range": f"bytes {off}-{off + n - 1}/{size}"}, src=p, off=off, size=n), 200, 201, 202, 416)
            r = await tries(one)
            if r.status == 416:  # 这一段对方其实已经收到
                r2 = (await req({}, "GET", st["url"])).json().get("nextExpectedRanges")
                if not r2:
                    raise Err("http_416")
                off = int(r2[0].split("-")[0])
                continue
            off += n
            st["done"] = off
            if r.status in (200, 201):
                j = r.json()
                if int(j.get("size") or 0) != size:
                    raise Err("size")
                return j["id"]
            await self.step(st)
        raise Err("size")

    async def get(self, ref: str, sink: Path, note: dict) -> None:
        await self.api("GET", f"/me/drive/items/{urllib.parse.quote(ref)}/content", ok=(200,), sink=sink, follow=True, note=note)

    async def rm(self, ref: str) -> None:
        await self.api("DELETE", f"/me/drive/items/{urllib.parse.quote(ref)}", ok=(200, 204, 404))

    async def info(self) -> dict:
        j = (await self.api("GET", "/me/drive", ok=(200,))).json()
        o, q = (j.get("owner") or {}).get("user") or {}, j.get("quota") or {}
        return {"account": o.get("email") or o.get("displayName") or "", "total": q.get("total") or 0, "free": q.get("remaining") or 0}


class GDrive(Drv):
    PART = 32 * 262_144  # 必须是 256 KiB 的倍数
    API, UP = "https://www.googleapis.com/drive/v3", "https://www.googleapis.com/upload/drive/v3"

    async def api(self, method: str, u: str, body: dict | None = None, ok=(200,), head: dict | None = None, **kw) -> Res:
        for i in range(2):
            h = {"Authorization": "Bearer " + await token("gdrive", i > 0), **(head or {})}
            if body is not None:
                h["Content-Type"] = "application/json; charset=UTF-8"
            r = await req({}, method, u, h, json.dumps(body).encode() if body is not None else None, **kw)
            if r.status != 401:
                break
        return check(r, *ok)

    async def folder(self) -> str:
        async with lock("gfolder"):
            n = self.c["folder"].replace("\\", "").replace("'", "")
            q = urllib.parse.urlencode({"q": f"name='{n}' and mimeType='application/vnd.google-apps.folder' and trashed=false and 'root' in parents", "fields": "files(id)"})
            fs = (await self.api("GET", f"{self.API}/files?{q}")).json().get("files") or []
            return fs[0]["id"] if fs else (await self.api("POST", self.API + "/files?fields=id", {"name": n, "mimeType": "application/vnd.google-apps.folder", "parents": ["root"]})).json()["id"]

    async def put(self, p: Path, name: str, st: dict) -> str:
        size, off = p.stat().st_size, 0

        def done(r: Res) -> str:
            j = r.json()
            if int(j.get("size") or 0) != size:
                raise Err("size")
            return j["id"]

        async def where() -> Res:
            return await req({}, "PUT", st["url"], {"Content-Range": f"bytes */{size}", "Content-Length": "0"})
        if st.get("url"):
            r = await where()
            if r.status in (200, 201):
                return done(r)
            if r.status == 308:
                off = int(r.head.get("range", "bytes=0--1").rsplit("-", 1)[1] or -1) + 1 if "range" in r.head else 0
            else:
                st.pop("url")
        if not st.get("url"):
            r = await self.api("POST", self.UP + "/files?uploadType=resumable&fields=id,size", {"name": name, "parents": [await self.folder()]}, head={"X-Upload-Content-Type": "application/octet-stream", "X-Upload-Content-Length": str(size)})
            st["url"] = r.head.get("location") or ""
            if not st["url"]:
                raise Err("net", "no location")
        while True:
            n = min(self.PART, size - off)

            async def one(off=off, n=n):
                return check(await req({}, "PUT", st["url"], {"Content-Range": f"bytes {off}-{off + n - 1}/{size}"}, src=p, off=off, size=n), 200, 201, 308)
            r = await tries(one)
            if r.status in (200, 201):
                return done(r)
            off = int(r.head["range"].rsplit("-", 1)[1]) + 1 if "range" in r.head else 0
            st["done"] = off
            await self.step(st)

    async def get(self, ref: str, sink: Path, note: dict) -> None:
        await self.api("GET", f"{self.API}/files/{urllib.parse.quote(ref)}?alt=media", sink=sink, follow=True, note=note)

    async def rm(self, ref: str) -> None:
        await self.api("DELETE", f"{self.API}/files/{urllib.parse.quote(ref)}", ok=(200, 204, 404))

    async def info(self) -> dict:
        j = (await self.api("GET", self.API + "/about?fields=user(emailAddress,displayName),storageQuota(limit,usage)")).json()
        q = j.get("storageQuota") or {}
        t = int(q.get("limit") or 0)
        return {"account": (j.get("user") or {}).get("emailAddress") or "", "total": t, "free": max(0, t - int(q.get("usage") or 0)) if t else 0}


class Baidu(Drv):
    PART = 4 << 20  # 普通用户的分片大小；录像不超过 1 GB，分片数在 1024 以内
    API = "https://pan.baidu.com/rest/2.0/xpan"

    async def api(self, method: str, u: str, q: dict, form: dict | None = None, **kw) -> dict:
        for i in range(2):
            x = u + "?" + urllib.parse.urlencode({**q, "access_token": await token("baidu", i > 0)})
            h = {"User-Agent": UA}
            if form is not None:
                h["Content-Type"] = "application/x-www-form-urlencoded"
            r = await req({}, method, x, h, urllib.parse.urlencode(form).encode() if form is not None else None, **kw)
            j = r.json()
            e = j.get("errno") or j.get("error_code") or 0
            if e not in (-6, 110, 111) or r.status == 200 and e == 111 and q.get("method") == "filemanager":  # -6、110、111：令牌失效或过期
                break
        if r.status != 200 or e:
            raise Err({-6: "auth", 110: "auth", -10: "quota", -7: "forbidden", -9: "missing", 31024: "forbidden", 31034: "http_429"}.get(e, f"errno_{e}" if e else f"http_{r.status}"), crypt.redact(str(j.get("errmsg") or j.get("error_msg") or j.get("show_msg") or ""))[:200])
        return j

    async def put(self, p: Path, name: str, st: dict) -> str:
        size, to = p.stat().st_size, f"/apps/{self.c['app'] or 'OpsReach'}/{self.c['folder']}/{name}"
        parts = max(1, -(-size // self.PART))

        def md5s() -> list[str]:
            with open(p, "rb") as f:
                return [hashlib.md5(f.read(self.PART), usedforsecurity=False).hexdigest() for _ in range(parts)]
        sums = await asyncio.to_thread(md5s)
        base = {"path": to, "size": size, "isdir": 0, "rtype": 3, "block_list": json.dumps(sums)}
        if not st.get("id") or st.get("at", 0) < time.time() - 86400:
            st.clear()
            j = await self.api("POST", self.API + "/file", {"method": "precreate"}, {**base, "autoinit": 1})
            if j.get("return_type") == 2 and j.get("info"):  # 网盘里已有相同内容
                return json.dumps({"path": to, "fs": j["info"]["fs_id"]})
            st |= {"id": j["uploadid"], "at": time.time(), "ok": [], "live": True}
            s = await self.api("GET", "https://d.pcs.baidu.com/rest/2.0/pcs/file", {"method": "locateupload", "appid": 250528, "path": to, "uploadid": st["id"], "upload_version": "2.0"})
            st["host"] = next((x["server"] for x in s.get("servers") or [] if str(x.get("server", "")).startswith("https://")), "https://" + str(s.get("host") or "d.pcs.baidu.com"))
        for i in range(parts):
            if i in st["ok"]:
                continue
            n = min(self.PART, size - i * self.PART)

            async def one(i=i, n=n):
                b = "----" + secrets.token_hex(16)
                a, z = f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="part"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode(), f"\r\n--{b}--\r\n".encode()
                q = urllib.parse.urlencode({"method": "upload", "access_token": await token("baidu"), "type": "tmpfile", "path": to, "uploadid": st["id"], "partseq": i})
                with open(p, "rb") as f:
                    f.seek(i * self.PART)
                    body = a + f.read(n) + z
                r = await req({}, "POST", f"{st['host']}/rest/2.0/pcs/superfile2?{q}", {"User-Agent": UA, "Content-Type": "multipart/form-data; boundary=" + b}, src=body, size=len(body))
                j = r.json()
                if r.status != 200 or j.get("md5") != sums[i]:
                    raise Err(f"http_{r.status}" if r.status >= 500 else f"errno_{j.get('errno') or j.get('error_code') or r.status}", str(j.get("error_msg") or "")[:200])
            await tries(one)
            st["ok"].append(i)
            st["done"] = len(st["ok"]) * self.PART
            if i < parts - 1:
                await self.step(st)
        try:
            j = await self.api("POST", self.API + "/file", {"method": "create"}, {**base, "uploadid": st["id"]})
        except Err:
            st.clear()  # 合并失败多半是上传任务过期，下次从头来
            raise
        if int(j.get("size") or 0) != size:
            raise Err("size")
        return json.dumps({"path": j.get("path") or to, "fs": j["fs_id"]})

    async def get(self, ref: str, sink: Path, note: dict) -> None:
        j = await self.api("GET", self.API + "/multimedia", {"method": "filemetas", "fsids": json.dumps([json.loads(ref)["fs"]]), "dlink": 1})
        d = (j.get("list") or [{}])[0].get("dlink")
        if not d:
            raise Err("missing")
        check(await req({}, "GET", d + "&access_token=" + urllib.parse.quote(await token("baidu")), {"User-Agent": UA}, sink=sink, follow=True, note=note), 200)

    async def rm(self, ref: str) -> None:
        try:
            j = await self.api("POST", self.API + "/file", {"method": "filemanager", "opera": "delete"}, {"async": 0, "filelist": json.dumps([json.loads(ref)["path"]])})
            e = (j.get("info") or [{}])[0].get("errno") or 0
            if e not in (0, -9):
                raise Err(f"errno_{e}")
        except Err as e:
            if e.code != "missing":
                raise

    async def info(self) -> dict:
        n = await self.api("GET", self.API + "/nas", {"method": "uinfo"})
        q = await self.api("GET", "https://pan.baidu.com/api/quota", {"checkfree": 1})
        return {"account": n.get("netdisk_name") or n.get("baidu_name") or "", "total": q.get("total") or 0, "free": max(0, (q.get("total") or 0) - (q.get("used") or 0))}


class S3(Drv):
    PART = 8 << 20

    async def api(self, method: str, key: str, q: dict | None = None, data: bytes = b"", src=None, off: int = 0, size: int = 0, ok=(200,), **kw) -> Res:
        c = self.c
        if not (c["endpoint"] and c["bucket"] and c["key"] and c["secret"]):
            raise Err("config")
        e = urllib.parse.urlsplit(c["endpoint"])
        host, path = (f"{c['bucket']}.{e.netloc}", "/" + key) if c["style"] == "host" else (e.netloc, f"/{c['bucket']}/{key}")
        path = urllib.parse.quote(e.path.rstrip("/") + path, safe="/-_.~")

        def digest() -> str:
            if src is None:
                return hashlib.sha256(data).hexdigest()
            h = hashlib.sha256()
            with open(src, "rb") as f:
                f.seek(off)
                left = size
                while left:
                    b = f.read(min(left, 1 << 20))
                    h.update(b)
                    left -= len(b)
            return h.hexdigest()
        sha, now = await asyncio.to_thread(digest), datetime.now(timezone.utc)
        qs = "&".join(f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(str(v), safe='-_.~')}" for k, v in sorted((q or {}).items()))
        h = sign(method, host, path, qs, sha, c["region"] or "us-east-1", c["key"], c["secret"], now)
        return check(await req(c, method, f"{e.scheme}://{host}{path}" + ("?" + qs if qs else ""), h, None if src is not None else data or None, src, off, size, **kw), *ok)

    async def put(self, p: Path, name: str, st: dict) -> str:
        size, key = p.stat().st_size, f"{self.c['folder']}/{name}".lstrip("/")
        if size <= self.PART * 2:
            await tries(lambda: self.api("PUT", key, src=p, size=size))
        else:
            if not st.get("id"):
                b = (await self.api("POST", key, {"uploads": ""})).body.decode("utf-8", "replace")
                if "<UploadId>" not in b:
                    raise Err("net", "no UploadId")
                st |= {"id": b.split("<UploadId>")[1].split("</UploadId>")[0], "tags": {}}
            n = -(-size // self.PART)
            for i in range(1, n + 1):
                if i in st["tags"]:
                    continue
                o = (i - 1) * self.PART
                try:
                    r = await tries(lambda o=o, i=i: self.api("PUT", key, {"partNumber": i, "uploadId": st["id"]}, src=p, off=o, size=min(self.PART, size - o)))
                except Err as e:
                    if e.code == "missing":
                        st.pop("id")
                    raise
                st["tags"][i] = r.head.get("etag") or ""
                st["done"] = len(st["tags"]) * self.PART
                if i < n:
                    await self.step(st)
            x = "<CompleteMultipartUpload>" + "".join(f"<Part><PartNumber>{i}</PartNumber><ETag>{escape(t)}</ETag></Part>" for i, t in sorted(st["tags"].items())) + "</CompleteMultipartUpload>"
            r = await self.api("POST", key, {"uploadId": st["id"]}, x.encode())
            if b"<Error>" in r.body:
                raise Err("net", r.body[:160].decode("utf-8", "replace"))
        r = await self.api("HEAD", key)
        if int(r.head.get("content-length") or -1) != size:
            raise Err("size")
        return key

    async def get(self, ref: str, sink: Path, note: dict) -> None:
        await self.api("GET", ref, sink=sink, note=note)

    async def rm(self, ref: str) -> None:
        await self.api("DELETE", ref, ok=(200, 204, 404))


def sign(method: str, host: str, path: str, qs: str, sha: str, region: str, key: str, secret: str, now: datetime) -> dict:
    """AWS Signature V4"""
    d, t = now.strftime("%Y%m%d"), now.strftime("%Y%m%dT%H%M%SZ")
    names = "host;x-amz-content-sha256;x-amz-date"
    canon = f"{method}\n{path}\n{qs}\nhost:{host}\nx-amz-content-sha256:{sha}\nx-amz-date:{t}\n\n{names}\n{sha}"
    scope = f"{d}/{region}/s3/aws4_request"
    k = ("AWS4" + secret).encode()
    for x in (d, region, "s3", "aws4_request", f"AWS4-HMAC-SHA256\n{t}\n{scope}\n{hashlib.sha256(canon.encode()).hexdigest()}"):
        k = hmac.new(k, x.encode(), hashlib.sha256).digest()
    return {"Authorization": f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={names}, Signature={k.hex()}", "x-amz-content-sha256": sha, "x-amz-date": t}


class WebDAV(Drv):
    def u(self, p: str) -> str:
        if not self.c["url"]:
            raise Err("config")
        return self.c["url"].rstrip("/") + "/" + urllib.parse.quote(p)

    def h(self) -> dict:
        return {"Authorization": "Basic " + base64.b64encode(f"{self.c['user']}:{self.c['password']}".encode()).decode()} if self.c["user"] else {}

    async def put(self, p: Path, name: str, st: dict) -> str:
        ref, size = f"{self.c['folder']}/{name}".lstrip("/"), p.stat().st_size

        async def one():
            r = await req(self.c, "PUT", self.u(ref), self.h(), src=p, size=size)
            if r.status in (403, 404, 409):  # 文件夹还没建
                q = ""
                for s in [x for x in self.c["folder"].split("/") if x]:
                    q = f"{q}/{s}".lstrip("/")
                    await req(self.c, "MKCOL", self.u(q) + "/", self.h())
                r = await req(self.c, "PUT", self.u(ref), self.h(), src=p, size=size)
            return check(r, 200, 201, 204)
        await tries(one, 2)
        r = check(await req(self.c, "HEAD", self.u(ref), self.h()), 200, 204)
        if int(r.head.get("content-length") or -1) != size:
            raise Err("size")
        return ref

    async def get(self, ref: str, sink: Path, note: dict) -> None:
        check(await req(self.c, "GET", self.u(ref), self.h(), sink=sink, note=note), 200)

    async def rm(self, ref: str) -> None:
        check(await req(self.c, "DELETE", self.u(ref), self.h()), 200, 202, 204, 404)


DRV = {"onedrive": OneDrive, "gdrive": GDrive, "baidu": Baidu, "s3": S3, "webdav": WebDAV}


def drv(k: str) -> Drv:
    if k not in DRV:
        raise Err("config")
    return DRV[k](cfg(k))


# ---------------------------------------------------------------- 上传
async def upload(s: dict, k: str) -> None:
    p, t0 = hub.rec_path(s["id"]), time.monotonic()
    st = RESUME.setdefault(f"{k}:{s['id']}", {})
    was = st.get("done", 0)
    st["live"] = True
    try:
        if not p.exists():
            raise Err("lost")
        d = datetime.fromtimestamp(s["created_at"], store.tz())
        ref = await drv(k).put(p, f"{d:%Y%m%d}-{s['id']}.orx", st)
        SPEED[k] = int(max(1, p.stat().st_size - was) / max(.01, time.monotonic() - t0))
        RESUME.pop(f"{k}:{s['id']}", None)
        if not store.run("UPDATE rsessions SET rec_store=?, rec_ref=?, rec_err='', rec_tries=0, rec_next=0 WHERE id=? AND rec_size>0", k, ref, s["id"]):
            await drv(k).rm(ref)  # 上传期间被删了
        elif not store.setting_int("rec.local_days"):
            drop_local(s["id"])
    except Hold:
        pass
    except asyncio.CancelledError:
        raise
    except Exception as e:  # noqa: BLE001
        code, det = (e.code, e.detail) if isinstance(e, Err) else ("net", type(e).__name__)
        n = s["rec_tries"] + (code not in ("via_offline",))
        store.run("UPDATE rsessions SET rec_err=?, rec_tries=?, rec_next=? WHERE id=?", f"{code} {det}".strip()[:240], n, int(time.time()) + (120 if code == "via_offline" else min(6 * 3600, 60 << min(n, 9))), s["id"])
        if n in (3, 8):
            notify.fire("device", "录像上传失败", f"{NAMES[k]} · {s['target']} · {code} {det}")
    finally:
        st.pop("live", None)
        BUSY.pop(s["id"], None)


def drop_local(sid: str) -> None:
    hub.rec_path(sid).unlink(missing_ok=True)
    store.run("UPDATE rsessions SET rec_local=0 WHERE id=? AND rec_store<>''", sid)


async def loop() -> None:
    while True:
        try:
            k = store.setting("rec.store")
            if k != "local" and not why_hold():
                free = max(1, store.setting_int("rec.up_jobs")) - len(BUSY)
                if free > 0:
                    for s in store.rows("SELECT * FROM rsessions WHERE rec_size>0 AND rec_store='' AND rec_parts<>1 AND rec_next<=? ORDER BY created_at LIMIT 20", int(time.time())):
                        if s["id"] not in BUSY and free > 0:
                            BUSY[s["id"]] = asyncio.create_task(upload(s, k))
                            free -= 1
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(float(os.environ.get("OR_CLOUD_TICK", "5")))


# ---------------------------------------------------------------- 取回、删除、清理
async def _fetch(s: dict, note: dict) -> None:
    p = hub.rec_path(s["id"])
    tmp = p.with_suffix(".get")
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp.unlink(missing_ok=True)
        tmp.touch(0o600)
        await drv(s["rec_store"]).get(s["rec_ref"], tmp, note)
        os.replace(tmp, p)
        store.run("UPDATE rsessions SET rec_local=1 WHERE id=?", s["id"])
        note["ok"] = True
    except Exception as e:  # noqa: BLE001
        note["err"] = e.code if isinstance(e, Err) else "net"
    finally:
        tmp.unlink(missing_ok=True)


def fetching(s: dict) -> dict | None:
    """录像在本机时返回 None；不在就开始取回，返回进度"""
    if hub.rec_path(s["id"]).exists():
        FETCH.pop(s["id"], None)
        return None
    if not s["rec_store"]:
        raise HTTPException(404, "not_found")
    n = FETCH.get(s["id"])
    if n and n.get("err"):
        FETCH.pop(s["id"])
        raise HTTPException(502, "store_" + ("missing" if n["err"] == "missing" else "failed"))
    if not n:
        n = FETCH[s["id"]] = {"size": s["rec_size"], "got": 0}
        n["task"] = asyncio.create_task(_fetch(s, n))
    return n


async def ensure(s: dict) -> None:
    while True:
        n = fetching(s)
        if n is None:
            return
        await n["task"]


async def remove(s: dict, force: bool = False) -> str:
    """删掉本机和网盘上的录像。返回错误代码，空为成功"""
    t = BUSY.get(s["id"])
    if t:
        t.cancel()
        BUSY.pop(s["id"], None)
    for k in [k for k in RESUME if k.endswith(":" + s["id"])]:
        RESUME.pop(k)
    if s["rec_store"]:
        try:
            await drv(s["rec_store"]).rm(s["rec_ref"])
        except Err as e:
            if not force and e.code != "missing":
                return e.code
    for p in (hub.rec_path(s["id"]), hub.part_path(s["id"]), hub.part_path(s["id"]).with_suffix(".up")):
        p.unlink(missing_ok=True)
    # rec_parts=0：受控端那一段还没传回的，之后也不再收，免得删掉的录像又出现
    store.run("UPDATE rsessions SET rec_parts=0, rec_size=0, rec_store='', rec_ref='', rec_err='', summary='' WHERE id=?", s["id"])
    return ""


async def prune() -> None:
    now, days, cap = int(time.time()), store.setting_int("rec.retention_days"), store.setting_int("rec.max_gb") << 30
    if days:
        for s in store.rows("SELECT * FROM rsessions WHERE rec_size>0 AND rec_keep=0 AND created_at<? AND (rec_store='' OR rec_next<=?) ORDER BY created_at LIMIT 100", now - days * 86400, now):
            if await remove(s):
                store.run("UPDATE rsessions SET rec_next=? WHERE id=?", now + 6 * 3600, s["id"])  # 网盘暂时删不掉，过一阵再试
    keep = max(1, store.setting_int("rec.local_days")) * 86400  # 从网盘取回来看的，至少留一天
    tot = local_bytes()
    try:
        low = shutil.disk_usage(hub.REC_DIR if hub.REC_DIR.exists() else crypt.DATA_DIR).free < 2 << 30
    except OSError:
        low = False
    for s in store.rows("SELECT id,rec_size FROM rsessions WHERE rec_size>0 AND rec_local=1 AND rec_store<>'' ORDER BY created_at"):
        p = hub.rec_path(s["id"])
        if not p.exists() or p.stat().st_mtime < now - keep or (cap and tot > cap) or low:
            drop_local(s["id"])
            tot -= s["rec_size"]
    if cap and tot > cap:
        n = 0
        for s in store.rows("SELECT * FROM rsessions WHERE rec_size>0 AND rec_local=1 AND rec_store='' AND rec_keep=0 ORDER BY created_at LIMIT 500"):
            if tot <= cap:
                break
            await remove(s)
            tot -= s["rec_size"]
            n += 1
        if n and store.setting("rec.store") != "local":
            notify.fire("device", "录像空间已满", i18n.tr("有录像还没上传就因空间不足被清理，请检查上传限速、时段和空间上限"))


# ---------------------------------------------------------------- 占用与清理
CLEAN = {"left": 0, "total": 0}
_PACKED = [0.0]


def _du(p) -> int:
    n = 0
    for f in p.rglob("*") if p.is_dir() else ():
        try:
            n += f.stat().st_size if f.is_file() and not f.is_symlink() else 0
        except OSError:
            pass
    return n


def space() -> dict:
    """服务器上录像、日志、备份各占多少。日志和其他数据在同一个数据库文件里，只能给出文件大小和条数"""
    db = sum(p.stat().st_size for p in auth.AUTH_DB.parent.glob(auth.AUTH_DB.name + "*") if p.is_file())
    q = lambda s: dict(store.one(s))  # noqa: E731
    try:
        d = shutil.disk_usage(crypt.DATA_DIR)
        disk = {"free": d.free, "total": d.total}
    except OSError:
        disk = {"free": 0, "total": 0}
    return {"recs": q("SELECT COUNT(*) n, COALESCE(SUM(rec_size),0) b, COALESCE(SUM(CASE WHEN rec_local=1 THEN rec_size ELSE 0 END),0) loc, COALESCE(MIN(created_at),0) old FROM rsessions WHERE rec_size>0"),
            "logs": q("SELECT (SELECT COUNT(*) FROM audit)+(SELECT COUNT(*) FROM commands) n, MIN(COALESCE((SELECT MIN(ts) FROM audit),(SELECT MIN(ts) FROM commands),0),COALESCE((SELECT MIN(ts) FROM commands),(SELECT MIN(ts) FROM audit),0)) old"),
            "db": db, "backups": _du(crypt.DATA_DIR.parent / "backups"), "disk": disk, "cleaning": CLEAN["left"]}


def old_recs(days: int) -> list[dict]:
    return store.rows("SELECT * FROM rsessions WHERE rec_size>0 AND rec_keep=0 AND created_at<? ORDER BY created_at", int(time.time()) - days * 86400)


def pack(force: bool = False) -> None:
    """删掉记录后数据库文件不会自己变小，空出来的部分够多时整理一次"""
    if not force and time.monotonic() - _PACKED[0] < 86400:
        return
    with auth.db() as c:
        size, free, page = (c.execute("PRAGMA " + x).fetchone()[0] for x in ("page_count", "freelist_count", "page_size"))
        if free * page < (1 << 20 if force else 32 << 20) or (not force and free * 4 < size) or shutil.disk_usage(crypt.DATA_DIR).free < size * page * 2 + (256 << 20):
            return
        _PACKED[0] = time.monotonic()
        try:
            c.execute("VACUUM")
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError as e:  # 正忙，下次再说
            log.info("数据库整理推迟: %s", e)


async def clean(items: list[dict], logs: bool) -> None:
    """后台逐个删除，网盘上的一起删；删不掉的留着，到期清理会再试"""
    CLEAN.update(left=len(items), total=len(items))
    try:
        for s in items:
            try:
                x = store.one("SELECT * FROM rsessions WHERE id=? AND rec_size>0 AND rec_keep=0", s["id"])  # 排队期间可能刚被锁定
                if x:
                    await remove(x)
            except Exception:  # noqa: BLE001 — 一个删不掉不影响后面的
                log.exception("清理录像失败")
            CLEAN["left"] -= 1
        if logs:
            await asyncio.to_thread(pack, True)
    finally:
        CLEAN["left"] = 0


# ---------------------------------------------------------------- 状态与测试
async def status(origin: str) -> dict:
    k = store.setting("rec.store")
    a = {r["store"]: r for r in store.rows("SELECT store,account,err,at FROM cloud_auth")}
    w = store.one("SELECT COUNT(*) n, COALESCE(SUM(rec_size),0) b, COALESCE(SUM(rec_err<>''),0) e FROM rsessions WHERE rec_size>0 AND rec_store=''")
    bps = _f("rec.up_mbps") * 125_000 or SPEED.get(k, 0)
    try:
        free = shutil.disk_usage(crypt.DATA_DIR).free
    except OSError:
        free = 0
    last = store.one("SELECT rec_err FROM rsessions WHERE rec_size>0 AND rec_store='' AND rec_err<>'' ORDER BY rec_next DESC LIMIT 1")
    return {"store": k, "redirect": origin + "/api/storage/callback", "auth": a, "wait": w["n"], "wait_bytes": w["b"], "fail": w["e"], "last_err": last["rec_err"] if last else "", "local_bytes": local_bytes(), "disk_free": free,
            "cloud": {r["rec_store"]: {"n": r["n"], "b": r["b"]} for r in store.rows("SELECT rec_store, COUNT(*) n, SUM(rec_size) b FROM rsessions WHERE rec_size>0 AND rec_store<>'' GROUP BY rec_store")},
            "hold": why_hold() if k != "local" and w["n"] else "", "busy": len(BUSY), "speed": SPEED.get(k, 0), "eta": int(w["b"] / bps) if bps else 0, "month_used": used()}


async def test(k: str) -> dict:
    """传一个 1 MB 的临时文件、取回来比对、再删掉"""
    d, data = drv(k), os.urandom(1 << 20)
    a, b = crypt.DATA_DIR / f"probe-{secrets.token_hex(6)}", crypt.DATA_DIR / f"probe-{secrets.token_hex(6)}"
    try:
        a.write_bytes(data)
        b.touch(0o600)
        t0 = time.monotonic()
        ref = await d.put(a, "test-" + secrets.token_hex(4) + ".tmp", {})
        up = time.monotonic() - t0
        t0 = time.monotonic()
        await d.get(ref, b, {})
        down = time.monotonic() - t0
        same = b.read_bytes() == data
        await d.rm(ref)
        if not same:
            raise Err("size")
        try:
            i = await d.info()
        except Err:
            i = {}
        SPEED[k] = int(len(data) / max(.01, up))
        return {"ok": True, "up": SPEED[k], "down": int(len(data) / max(.01, down)), "total": i.get("total") or 0, "free": i.get("free") or 0}
    except Err as e:
        return {"ok": False, "error": e.code, "detail": e.detail}
    finally:
        a.unlink(missing_ok=True)
        b.unlink(missing_ok=True)
