"""Authentication, account self-service and passkey API routes."""
from __future__ import annotations

import asyncio
import re
import sqlite3
import time

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from . import auth, guard, store

router = APIRouter(prefix="/api/auth", tags=["auth"], include_in_schema=False)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
class Creds(BaseModel):
    username: str
    password: str


class RegisterBody(BaseModel):
    username: str
    password: str
    email: str = ""


class PasswordBody(BaseModel):
    current: str = ""
    new: str


class CodeBody(BaseModel):
    code: str


class SecretBody(BaseModel):
    secret: str = ""
    code: str = ""


def _is_https(request: Request) -> bool:
    return (request.headers.get("x-forwarded-proto", request.url.scheme) or "").lower() == "https"


_client_ip = guard.client_ip


def _set_session_cookie(response: Response, request: Request, token: str, max_age: int) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE, token,
        max_age=max_age, httponly=True, samesite="lax", secure=_is_https(request), path="/",
    )


_origin = guard.origin
_rp_id = guard.rp_id


def _public_user(user: dict) -> dict:
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user.get("email", ""),
        "name": user.get("name", ""),
        "tz": user.get("tz", ""),
        "role": user["role"],
        "status": user["status"],
        "must_change_pw": bool(user.get("must_change_pw")),
        "has_totp": auth.totp_enabled(user["id"]),
        "passkeys": auth.passkey_count(user["id"]),
    }


# 账户自助接口必须是完整登录态：只过了密码、没过两步验证的会话不能改密、换绑验证器或添加通行密钥
_any_session = auth.require_user


# --------------------------------------------------------------------------- #
# registration / login
# --------------------------------------------------------------------------- #
@router.post("/register")
async def register(body: RegisterBody, request: Request):
    if auth.get_setting("security.allow_register", "0") != "1":
        raise HTTPException(403, "register_closed")
    guard.attempt("reg:" + guard.ip_key(request), 5, 3600)
    username, email = body.username.strip(), body.email.strip()
    if not auth.name_ok(username):
        raise HTTPException(400, "bad_username")
    if email and not re.fullmatch(r"[^@\s<>\"']{1,64}@[^@\s<>\"']{1,63}", email):
        raise HTTPException(400, "bad_value:email")
    ok, why = auth.password_ok(body.password, username)
    if not ok:
        raise HTTPException(400, why)
    if auth.name_taken(username):
        raise HTTPException(409, "username_taken")
    try:
        await _hashing(auth.create_user, username, body.password, auth.ROLE_USER, email, auth.ST_PENDING)
    except sqlite3.IntegrityError:
        raise HTTPException(409, "username_taken")
    auth.audit(username, "register", target=username, ip=_client_ip(request))
    return {"ok": True, "status": auth.ST_PENDING}


# 密码哈希放到线程里算并限制并发，否则刷登录就能卡住整个控制台（含全部受控端长连接）
_slots = asyncio.Semaphore(4)


async def _hashing(f, *a):
    async with _slots:
        return await asyncio.to_thread(f, *a)


@router.post("/login")
async def login(body: Creds, request: Request, response: Response):
    key, name = "login:" + guard.ip_key(request), body.username.strip()[:64]
    guard.attempt(key, 20, 600)
    if len(body.password) > auth.PW_MAX:
        raise HTTPException(401, "bad")
    user, err = await _hashing(auth.verify_credentials, name, body.password)
    if user is None:
        auth.audit(name, "login_failed", target=name, detail=err, ip=_client_ip(request))
        raise HTTPException(401, "bad")  # 细分原因只进审计，对外不区分，避免枚举账号
    guard.undo(key)
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    mfa = auth.totp_enabled(user["id"])
    token = auth.create_session(user["id"], request, mfa_ok=not mfa, ttl=auth.PDM_TTL if mfa else None)
    _set_session_cookie(response, request, token, auth.PDM_TTL if mfa else auth.SESSION_TTL)
    auth.audit(user["username"], "login_password" if mfa else "login", target=user["username"], ip=_client_ip(request))
    if mfa:
        return {"mfa_required": True}
    return {"ok": True, "user": _public_user(user)}


@router.post("/mfa/verify")
async def mfa_verify(body: CodeBody, request: Request, response: Response):
    old = request.cookies.get(auth.SESSION_COOKIE, "")
    row = auth.get_session(old)
    if row is None or row["status"] != auth.ST_ACTIVE:
        raise HTTPException(401, "auth_required")
    uid, key = row["user_id"], "mfa:%d" % row["user_id"]
    guard.attempt(key, 8, 600)
    try:  # 一次密码登录最多试 5 次验证码，用完要重新输密码
        guard.attempt("half:" + row["sid"], 5, auth.PDM_TTL)
    except HTTPException:
        auth.delete_session(old)
        raise HTTPException(401, "auth_required")
    n = auth._reserve(uid)  # 和密码共用同一个锁定计数
    if not n:
        auth.delete_session(old)
        raise HTTPException(429, "too_many_attempts")
    way = "totp" if auth.use_totp(uid, body.code) else "recovery_code" if row["totp_enabled"] and auth.use_recovery_code(uid, body.code) else ""
    if not way:
        auth.audit(row["username"], "mfa_failed", target=row["username"], ip=_client_ip(request))
        raise HTTPException(401, "bad_code")
    if not auth._settle(uid, n):
        auth.delete_session(old)
        raise HTTPException(429, "too_many_attempts")
    guard.clear(key)
    if way == "recovery_code":
        auth.audit(row["username"], "mfa_recovery_used", target=row["username"], ip=_client_ip(request))
    # 权限提升后换新令牌，半登录阶段的令牌作废
    auth.delete_session(old)
    _set_session_cookie(response, request, auth.create_session(uid, request, mfa_ok=True, strong=True), auth.SESSION_TTL)
    auth.audit(row["username"], "login", target=row["username"], detail=way, ip=_client_ip(request))
    return {"ok": True, "user": _public_user(auth._row_user(row))}


@router.post("/logout")
async def logout(request: Request, response: Response):
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    response.delete_cookie(auth.SESSION_COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
async def me(request: Request):
    row = auth.get_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    if row is None:
        return {"authenticated": False}
    if not row["mfa_ok"]:
        return {"authenticated": False, "mfa_required": True}
    return {"authenticated": True, "user": _public_user(auth._row_user(row))}  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- #
# password / account
# --------------------------------------------------------------------------- #
@router.post("/password")
async def change_password(body: PasswordBody, request: Request, response: Response):
    user = auth.require_user(request)  # password + MFA steps both done
    row = auth._raw_user(user["id"])  # type: ignore[attr-defined]
    key = "pw:%d" % user["id"]
    guard.attempt(key, 8, 600)  # 否则拿到会话的人可以在这里无限猜当前密码
    # The current password is always required — including the forced change on
    # first sign-in (the client re-sends the initial password it just used).
    if not body.current or not await _hashing(auth.verify_password, body.current[:auth.PW_MAX], row["password_hash"]):
        raise HTTPException(400, "bad_current")
    if body.new == body.current:
        raise HTTPException(400, "same_password")
    ok, why = auth.password_ok(body.new, user["username"])
    if not ok:
        raise HTTPException(400, why)
    await _hashing(auth.set_password, user["id"], body.new)
    guard.clear(key)
    auth.delete_user_sessions(user["id"], keep=request.cookies.get(auth.SESSION_COOKIE, ""))
    auth.audit(user["username"], "password_changed", target=user["username"], ip=_client_ip(request))
    return {"ok": True}


@router.post("/prefs")
async def prefs(request: Request):
    """个人显示时区：空为跟随设备，platform 为跟随平台"""
    user = auth.require_user(request)
    tz = str((await guard.body(request)).get("tz") or "")
    if tz not in ("", "platform") and not any(tz == z for z, _ in store.zones()):
        raise HTTPException(400, "bad_value:tz")
    store.run("UPDATE users SET tz=? WHERE id=?", tz, user["id"])
    return {"ok": True}


# --------------------------------------------------------------------------- #
# 邀请：管理员开通账号后，由本人打开链接设置密码
# --------------------------------------------------------------------------- #
def _invited(b: dict, request: Request) -> dict:
    guard.attempt("invite:" + guard.ip_key(request), 20, 600)
    r = store.one("SELECT u.id,u.username,u.name FROM invites i JOIN users u ON u.id=i.user_id WHERE i.token_hash=? AND i.expires_at>? AND u.status='active'", auth._hash_code(str(b.get("token") or "")[:100]), int(time.time()))
    if not r:
        raise HTTPException(400, "bad_invite")
    return r


@router.post("/invite")
async def invite_info(request: Request):
    r = _invited(await guard.body(request), request)
    return {"username": r["username"], "name": r["name"], "pw_min": auth.pw_min()}


@router.post("/invite/accept")
async def invite_accept(request: Request):
    b = await guard.body(request)
    r = _invited(b, request)
    pw = str(b.get("password") or "")
    ok, why = auth.password_ok(pw, r["username"])
    if not ok:
        raise HTTPException(400, why)
    if not store.run("DELETE FROM invites WHERE token_hash=?", auth._hash_code(str(b["token"])[:100])):  # 只能用一次，同时提交也只有一个成功
        raise HTTPException(400, "bad_invite")
    await _hashing(auth.set_password, r["id"], pw)
    auth.delete_user_sessions(r["id"])
    auth.audit(r["username"], "invite_used", target=r["username"], ip=_client_ip(request))
    return {"ok": True}


# --------------------------------------------------------------------------- #
# TOTP MFA
# --------------------------------------------------------------------------- #
@router.post("/mfa/setup")
async def mfa_setup(request: Request):
    user = _any_session(request)
    guard.need_fresh(request, user)
    secret = auth.gen_totp_secret()
    uri = auth.totp_uri(secret, user["username"])
    return {"secret": secret, "uri": uri, "qr_svg": auth.qr_svg(uri)}


@router.post("/mfa/enable")
async def mfa_enable(body: SecretBody, request: Request):
    user = _any_session(request)
    guard.need_fresh(request, user)
    n = auth.match_totp(body.secret, body.code) if len(body.secret) == 32 else 0
    if not n:
        raise HTTPException(400, "bad_code")
    auth.enable_totp(user["id"], body.secret, n)
    auth.touch_stepup(request.cookies.get(auth.SESSION_COOKIE, ""))
    codes = auth.gen_recovery_codes(user["id"])
    auth.audit(user["username"], "mfa_enabled", target=user["username"], ip=_client_ip(request))
    return {"ok": True, "recovery_codes": codes}


def _check_code(user: dict, code: str, request: Request) -> None:
    if not auth.totp_enabled(user["id"]):
        raise HTTPException(400, "mfa_not_enabled")
    key = "mfa:%d" % user["id"]
    guard.attempt(key, 8, 600)
    if not (auth.use_totp(user["id"], code) or auth.use_recovery_code(user["id"], code)):
        auth.audit(user["username"], "mfa_failed", target=user["username"], ip=_client_ip(request))
        raise HTTPException(400, "bad_code")
    guard.clear(key)


@router.post("/mfa/disable")
async def mfa_disable(body: CodeBody, request: Request):
    user = _any_session(request)
    _check_code(user, body.code, request)
    auth.disable_totp(user["id"])
    auth.audit(user["username"], "mfa_disabled", target=user["username"], ip=_client_ip(request))
    return {"ok": True}


@router.post("/mfa/recovery/regenerate")
async def mfa_recovery(body: CodeBody, request: Request):
    user = _any_session(request)
    _check_code(user, body.code, request)
    codes = auth.gen_recovery_codes(user["id"])
    auth.audit(user["username"], "mfa_recovery_regenerated", target=user["username"], ip=_client_ip(request))
    return {"ok": True, "recovery_codes": codes}


# --------------------------------------------------------------------------- #
# passkeys
# --------------------------------------------------------------------------- #
@router.post("/passkey/options")
async def passkey_options(request: Request):
    if not auth.webauthn_available():
        raise HTTPException(503, "passkey_unavailable")
    user = _any_session(request)
    guard.need_fresh(request, user)
    return auth.passkey_register_options(user["id"], user["username"], _rp_id(request), auth.get_setting("brand.name", "OpsReach"))


@router.post("/passkey/verify")
async def passkey_verify(request: Request):
    if not auth.webauthn_available():
        raise HTTPException(503, "passkey_unavailable")
    user = _any_session(request)
    guard.need_fresh(request, user)
    body = await guard.body(request)
    cid = str(body.pop("challenge_id", ""))
    name = str(body.pop("name", "") or "")[:64]
    ua = (request.headers.get("user-agent") or "")[:300]
    try:
        auth.passkey_register_verify(user["id"], cid, body, _origin(request), _rp_id(request), name=name, ua=ua)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"passkey_failed:{type(e).__name__}")
    auth.touch_stepup(request.cookies.get(auth.SESSION_COOKIE, ""))
    auth.audit(user["username"], "passkey_added", target=user["username"], detail=name, ip=_client_ip(request))
    return {"ok": True}


@router.post("/passkey/login/options")
async def passkey_login_options(request: Request):
    if not auth.webauthn_available():
        raise HTTPException(503, "passkey_unavailable")
    guard.attempt("pkopt:" + guard.ip_key(request), 60, 600)
    return auth.passkey_auth_options(None, _rp_id(request))


@router.post("/passkey/login/verify")
async def passkey_login_verify(request: Request, response: Response):
    if not auth.webauthn_available():
        raise HTTPException(503, "passkey_unavailable")
    key = "login:" + guard.ip_key(request)
    guard.attempt(key, 20, 600)
    body = await guard.body(request)
    body.pop("username", None)
    cid = str(body.pop("challenge_id", ""))
    try:
        uid = auth.passkey_auth_verify(None, cid, body, _origin(request), _rp_id(request))
    except Exception as e:  # noqa: BLE001
        auth.audit("", "login_failed", target="passkey", detail=type(e).__name__, ip=_client_ip(request))
        raise HTTPException(401, f"passkey_failed:{type(e).__name__}")
    user = auth.get_user_by_id(uid)
    if not user or user["status"] != auth.ST_ACTIVE or auth.expired(user):
        raise HTTPException(403, "not_active")
    guard.undo(key)
    auth.delete_session(request.cookies.get(auth.SESSION_COOKIE, ""))
    token = auth.create_session(uid, request, mfa_ok=True, strong=True)
    _set_session_cookie(response, request, token, auth.SESSION_TTL)
    auth.audit(user["username"], "login_passkey", target=user["username"], ip=_client_ip(request))
    return {"ok": True, "user": _public_user(user)}


@router.get("/passkeys")
async def passkeys(request: Request):
    user = _any_session(request)
    return {"passkeys": auth.list_passkeys(user["id"])}


@router.post("/passkeys/{cred_id}/rename")
async def rename_passkey(cred_id: str, request: Request):
    user = _any_session(request)
    body = await guard.body(request)
    name = str(body.get("name", "") or "")[:64]
    if not auth.rename_passkey(user["id"], cred_id, name):
        raise HTTPException(404, "not_found")
    auth.audit(user["username"], "passkey_renamed", target=user["username"], detail=name, ip=_client_ip(request))
    return {"ok": True}


@router.delete("/passkeys/{cred_id}")
async def delete_passkey(cred_id: str, request: Request):
    user = _any_session(request)
    guard.need_fresh(request, user)  # 否则借用会话的人可以先删掉钥匙，再换成自己的
    if not auth.delete_passkey(user["id"], cred_id):
        raise HTTPException(404, "not_found")
    auth.audit(user["username"], "passkey_removed", target=user["username"], ip=_client_ip(request))
    return {"ok": True}


# --------------------------------------------------------------------------- #
# sessions
# --------------------------------------------------------------------------- #
@router.get("/sessions")
async def sessions(request: Request):
    user = _any_session(request)
    cur = auth._hash_code(request.cookies.get(auth.SESSION_COOKIE, ""))
    rows = auth.list_sessions(user["id"])
    for r in rows:
        r["current"] = r["id"] == cur
    return {"sessions": rows}


@router.delete("/sessions/{sid}")
async def kill_session(sid: str, request: Request):
    user = _any_session(request)
    # list_sessions returns the stored id (hash of the token); accept it directly, scoped to the caller
    with auth.db() as c:
        n = c.execute("DELETE FROM sessions WHERE id=? AND user_id=?", (sid, user["id"])).rowcount
    if not n:
        raise HTTPException(404, "not_found")
    auth.audit(user["username"], "session_revoked", target=user["username"], ip=_client_ip(request))
    return {"ok": True}


@router.get("/capabilities")
async def capabilities():
    return {"passkey": auth.webauthn_available(), "qr": True, "totp": True}
