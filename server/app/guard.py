"""请求级安全：域名白名单、限流、二次身份验证（step-up）。"""
from __future__ import annotations

import contextvars
import ipaddress
import json
import os
import threading
import time

from fastapi import HTTPException, Request

from . import auth

PAGE = "页面操作"
ORIGIN: contextvars.ContextVar[str] = contextvars.ContextVar("origin", default="")  # 当前请求的网址，授权回调地址要用
_lock = threading.Lock()
_hits: dict[str, list[float]] = {}


def client_ip(request: Request) -> str:
    return auth._client_ip(request)


def ip_key(request: Request) -> str:
    """限流按来源计；IPv6 一个用户就有整段 /64，按段合并。"""
    ip = client_ip(request)
    try:
        a = ipaddress.ip_address(ip)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False)) if a.version == 6 and not a.ipv4_mapped else ip
    except ValueError:
        return ip


async def body(request: Request) -> dict:
    try:
        b = json.loads(await request.body() or b"{}")
    except (ValueError, RecursionError):
        raise HTTPException(400, "bad_json")
    if not isinstance(b, dict):
        raise HTTPException(400, "bad_json")
    return b


def throttle(key: str, limit: int, window: int) -> None:
    now = time.time()
    with _lock:
        v = [t for t in _hits.get(key, []) if t > now - window]
        if v:
            _hits[key] = v
        else:
            _hits.pop(key, None)
        if len(v) >= limit:
            raise HTTPException(429, "too_many_attempts")


def hit(key: str, window: int) -> None:
    with _lock:
        if len(_hits) > 20000:  # 先清过期的，再丢最久没动静的；不能整体清空，否则刷大量来源就能解除限流
            old = time.time() - 3600
            for k in [k for k, v in _hits.items() if v[-1] < old]:
                del _hits[k]
            for k in sorted(_hits, key=lambda k: _hits[k][-1])[:max(0, len(_hits) - 15000)]:
                del _hits[k]
        _hits.setdefault(key, []).append(time.time())


def attempt(key: str, limit: int, window: int) -> None:
    """先记一次再放行，成功后由调用方 undo/clear：并发请求不能绕过次数上限。"""
    throttle(key, limit, window)
    hit(key, window)


def undo(key: str) -> None:
    with _lock:
        v = _hits.get(key)
        if v:
            v.pop()
            if not v:
                del _hits[key]


def clear(key: str) -> None:
    with _lock:
        _hits.pop(key, None)


def hosts() -> list[str]:
    return [h.strip().lower() for h in os.environ.get("OR_PUBLIC_HOSTS", "").split(",") if h.strip()]


def host(request: Request) -> str:
    h = (request.headers.get("host") or request.url.netloc or "").lower()
    allow = hosts()
    if allow and h not in allow and h.split(":")[0] not in allow:
        raise HTTPException(421, "unknown_host")
    return h


def origin(request: Request) -> str:
    scheme = (request.headers.get("x-forwarded-proto") or request.url.scheme or "https").split(",")[0].strip()
    return f"{'http' if scheme.lower() == 'http' else 'https'}://{host(request)}"


def rp_id(request: Request) -> str:
    """默认取当前域名；主服务器、边缘服务器两个域名要共用通行密钥时，把 OR_RP_ID 设为它们的共同上级域名。"""
    h = host(request).split(":")[0]
    rp = os.environ.get("OR_RP_ID", "").strip().lower()
    return rp if rp and (h == rp or h.endswith("." + rp)) else h


def methods(user: dict) -> dict:
    return {"totp": auth.totp_enabled(user["id"]), "passkey": auth.passkey_count(user["id"]) > 0}


def need_fresh(request: Request, user: dict) -> None:
    """改动登录凭据前，10 分钟内必须验证过身份，防止会话被借用后偷偷加钥匙。还没有第二因素的账号，刚登录或重输密码也算。"""
    m = methods(user)
    row = auth.get_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    if not is_fresh(request, 10) and (m["totp"] or m["passkey"] or not row or row["s_created"] < time.time() - 600):
        raise HTTPException(403, "stepup_required")


def is_fresh(request: Request, minutes: int) -> bool:
    row = auth.get_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    return bool(row and row["stepup_at"] and row["stepup_at"] > time.time() - minutes * 60)


def stepup_options(request: Request, user: dict, passkey: bool = False) -> dict:
    out = dict(methods(user))
    if passkey and out["passkey"]:
        out["options"] = auth.passkey_auth_options(user["id"], rp_id(request))
    return out


def stepup(request: Request, user: dict, body: dict, purpose: str) -> str:
    """验证码 / 恢复码 / 通行密钥三选一；返回方式。失败限次，成功写审计。
    没有第二因素的账号可以重输密码，但只够用来开启两步验证或添加通行密钥，不能用于高危操作。"""
    m = methods(user)
    pw = str(body.get("password") or "")
    if not m["totp"] and not m["passkey"] and not (pw and purpose == PAGE):
        raise HTTPException(403, "stepup_setup_required")
    key = "stepup:%d" % user["id"]
    attempt(key, 5, 600)
    way = ""
    if not m["totp"] and not m["passkey"]:
        if not auth.verify_password(pw[:auth.PW_MAX], auth._raw_user(user["id"])["password_hash"]):
            raise HTTPException(400, "bad_current")
        way = "password"
    elif isinstance(body.get("passkey"), dict):
        cred = dict(body["passkey"])
        try:
            uid = auth.passkey_auth_verify(user["id"], str(cred.pop("challenge_id", "")), cred, origin(request), rp_id(request))
        except Exception:  # noqa: BLE001
            uid = -1
        if uid != user["id"]:
            raise HTTPException(400, "passkey_failed")
        way = "passkey"
    else:
        code = str(body.get("code") or "").strip()
        if not code:
            undo(key)
            raise HTTPException(400, "code_required")
        if m["totp"] and auth.use_totp(user["id"], code):
            way = "totp"
        elif m["totp"] and auth.use_recovery_code(user["id"], code):
            way = "recovery_code"
        else:
            auth.audit(user["username"], "mfa_failed", target=purpose, ip=client_ip(request))
            raise HTTPException(400, "bad_code")
    clear(key)
    auth.touch_stepup(request.cookies.get(auth.SESSION_COOKIE, ""))
    auth.audit(user["username"], "identity_verified", target=purpose, detail=way, ip=client_ip(request))
    return way
