"""Authentication, authorization and admin data layer.

Self-contained: SQLite store, PBKDF2 password hashing, TOTP MFA (RFC 6238),
WebAuthn/passkey helpers, sessions and audit logging. No mandatory third-party
auth dependency — optional packages improve features (QR codes via ``qrcode``,
passkeys via ``webauthn``) and degrade gracefully when absent.

The database lives OUTSIDE ``app/`` (``data/auth.db`` by default) because the
deploy flow replaces the whole ``app`` directory on every push.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException, Request

from . import crypt, i18n, sqlite_conn

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("OR_DATA_DIR", str(BASE_DIR.parent / "data")))
AUTH_DB = Path(os.environ.get("OR_AUTH_DB", str(DATA_DIR / "auth.db")))

SESSION_COOKIE = "orsess"
SESSION_TTL = int(os.environ.get("OR_SESSION_TTL", 7 * 24 * 3600))
IDLE_HOURS = 24  # 默认：这么久没有任何请求的登录自动失效
PDM_TTL = 300  # pending-MFA session lifetime (seconds)
PBKDF2_ROUNDS = int(os.environ.get("OR_PBKDF2_ROUNDS", 200_000))
TOTP_ISSUER = os.environ.get("OR_TOTP_ISSUER", "OpsReach")
MAX_FAILED = 10
LOCK_SECONDS = 900

ROLE_SUPER = "superadmin"
ROLE_ADMIN = "admin"
ROLE_AUDIT = "auditor"  # 只看不动：能查全部会话、命令、审计和报表，不能改任何东西，也没有默认的远程权限
ROLE_USER = "user"
ROLES = (ROLE_SUPER, ROLE_ADMIN, ROLE_AUDIT, ROLE_USER)

ST_PENDING = "pending"
ST_ACTIVE = "active"
ST_DISABLED = "disabled"

_init_lock = threading.Lock()
_initialised = False


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
def _connect() -> sqlite3.Connection:
    AUTH_DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite_conn.connect(AUTH_DB, timeout=10, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=10000")
    return c


@contextmanager
def db():
    c = _connect()
    try:
        yield c
    finally:
        c.close()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  status TEXT NOT NULL DEFAULT 'pending',
  totp_secret TEXT NOT NULL DEFAULT '',
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  must_change_pw INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  approved_at INTEGER,
  approved_by TEXT NOT NULL DEFAULT '',
  last_login INTEGER,
  totp_last INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  mfa_ok INTEGER NOT NULL DEFAULT 0,
  ua TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  stepup_at INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  code_hash TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  cred_id TEXT UNIQUE NOT NULL,
  public_key BLOB NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL DEFAULT '',
  ua TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_used INTEGER,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id TEXT PRIMARY KEY,
  user_id INTEGER,
  challenge BLOB NOT NULL,
  kind TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_base (id INTEGER PRIMARY KEY CHECK(id=1), first INTEGER NOT NULL, chain INTEGER NOT NULL, h TEXT NOT NULL);
"""


def add_column(c: sqlite3.Connection, table: str, col: str, ddl: str) -> None:
    """旧库升级：缺列就补（只加不改，回滚到旧版仍可用）。"""
    if col not in {r[1] for r in c.execute(f"PRAGMA table_info({table})")}:
        c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def init_db() -> None:
    """Create tables and seed the default super-admin (idempotent)."""
    global _initialised
    with _init_lock:
        if _initialised:
            return
        with db() as c:
            c.executescript(_SCHEMA)
            add_column(c, "webauthn_credentials", "ua", "TEXT NOT NULL DEFAULT ''")
            add_column(c, "users", "totp_last", "INTEGER NOT NULL DEFAULT 0")
            add_column(c, "sessions", "last_seen", "INTEGER NOT NULL DEFAULT 0")
            for k, d in (("name", "TEXT NOT NULL DEFAULT ''"), ("note", "TEXT NOT NULL DEFAULT ''"), ("tz", "TEXT NOT NULL DEFAULT ''"), ("expires_at", "INTEGER NOT NULL DEFAULT 0"), ("pw_at", "INTEGER NOT NULL DEFAULT 0")):
                add_column(c, "users", k, d)
            for k in ("p", "h"):
                add_column(c, "audit", k, "TEXT NOT NULL DEFAULT ''")
            if not c.execute("SELECT 1 FROM audit_base").fetchone():
                q = c.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()
                _audit_base(c, (q[0] if q else 0) + 1)
            c.execute("UPDATE users SET pw_at=? WHERE pw_at=0", (int(time.time()),))
        _seed_admin()
        _initialised = True


def _seed_admin() -> None:
    user = os.environ.get("OR_ADMIN_USER", "admin")
    password = os.environ.get("OR_ADMIN_PASSWORD", "")
    with db() as c:
        row = c.execute("SELECT id FROM users WHERE username=?", (user,)).fetchone()
        if row or c.execute("SELECT 1 FROM users WHERE role=?", (ROLE_SUPER,)).fetchone():
            return
        if not password:  # 不设默认口令：没给就随机生成，写到只有部署者能读的文件
            password = secrets.token_urlsafe(12) + "7a"
            f = DATA_DIR / "initial-password.txt"
            fd = os.open(f, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            os.write(fd, (user + "\n" + password + "\n").encode())
            os.close(fd)
        c.execute(
            "INSERT INTO users (username, password_hash, role, status, must_change_pw, created_at, approved_at, approved_by)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (user, hash_password(password), ROLE_SUPER, ST_ACTIVE, 1, int(time.time()), int(time.time()), "system"),
        )


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS)
    return "pbkdf2_sha256${}${}${}".format(
        PBKDF2_ROUNDS,
        base64.b64encode(salt).decode(),
        base64.b64encode(dk).decode(),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(iters))
        return hmac.compare_digest(dk, base64.b64decode(hash_b64))
    except Exception:
        return False


PW_MAX = 256
_COMMON = {"password1", "passw0rd", "admin123", "abc12345", "abcd1234", "qwer1234", "1qaz2wsx", "a1234567", "a12345678", "welcome1", "admin888", "aa123456", "qwerty123", "iloveyou1", "password123", "admin1234", "test1234"}


def pw_min() -> int:
    v = get_setting("security.pw_min", "8")
    return max(8, int(v)) if v.isdecimal() else 8


def password_ok(password: str, username: str = "") -> tuple[bool, str]:
    if not password or len(password) < pw_min():
        return False, "too_short"
    if len(password) > PW_MAX:
        return False, "too_long_pw"
    if password.lower() in _COMMON or (username and username.lower() in password.lower() and len(password) < len(username) + 6):
        return False, "too_weak"
    if password.isdigit() or password.isalpha():
        return False, "too_weak"
    return True, ""


# --------------------------------------------------------------------------- #
# TOTP (RFC 6238, SHA-1, 6 digits, 30s)
# --------------------------------------------------------------------------- #
def gen_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp_at(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def totp_now(secret: str, at: float | None = None) -> str:
    return _totp_at(secret, int((at or time.time()) // 30))


def match_totp(secret: str, code: str, window: int = 1, at: float | None = None, after: int = 0) -> int:
    """返回匹配到的时间步，没匹配返回 0；只接受比 after 更新的时间步。"""
    code = str(code or "").strip().replace(" ", "")
    if not secret or not re.fullmatch(r"[0-9]{6}", code) or not re.fullmatch(r"[A-Z2-7]{16,64}", secret):
        return 0
    base = int((at or time.time()) // 30)
    for w in range(-window, window + 1):
        if base + w > after and hmac.compare_digest(_totp_at(secret, base + w), code):
            return base + w
    return 0


def verify_totp(secret: str, code: str, window: int = 1, at: float | None = None) -> bool:
    return match_totp(secret, code, window, at) > 0


def use_totp(uid: int, code: str) -> bool:
    """验证并作废验证码：同一个码只能用一次，偷看或截获后不能重放（RFC 6238 5.2）。"""
    row = _raw_user(uid)
    if not row or not row["totp_enabled"]:
        return False
    n = match_totp(crypt.unseal(row["totp_secret"]), code, after=row["totp_last"])
    if not n:
        return False
    with db() as c:
        return c.execute("UPDATE users SET totp_last=? WHERE id=? AND totp_last<?", (n, uid, n)).rowcount == 1


def totp_uri(secret: str, account: str) -> str:
    from urllib.parse import quote

    label = quote(f"{TOTP_ISSUER}:{account}")
    return (
        f"otpauth://totp/{label}?secret={secret}"
        f"&issuer={quote(TOTP_ISSUER)}&algorithm=SHA1&digits=6&period=30"
    )


def qr_svg(data: str) -> str | None:
    """SVG QR code if the optional ``qrcode`` package is installed."""
    try:
        import io

        import qrcode
        import qrcode.image.svg

        img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage)
        buf = io.BytesIO()
        img.save(buf)
        return buf.getvalue().decode()
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Users
# --------------------------------------------------------------------------- #
def _row_user(row: sqlite3.Row | None) -> dict | None:
    if row is None:
        return None
    d = dict(row)
    d.pop("password_hash", None)
    d.pop("totp_secret", None)
    return d


def get_user_by_name(username: str) -> dict | None:
    with db() as c:
        return _row_user(c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())


def name_ok(username: str) -> bool:
    """新账号名只收 ASCII，避免形近字冒充；至少一个字母，避免与账号编号混淆。"""
    return bool(re.fullmatch(r"(?=.*[A-Za-z])[A-Za-z0-9._-]{3,32}", username))


def name_taken(username: str) -> bool:
    with db() as c:
        return c.execute("SELECT 1 FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone() is not None


def get_user_by_id(uid: int) -> dict | None:
    with db() as c:
        return _row_user(c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())


def _raw_user(uid: int) -> sqlite3.Row | None:
    with db() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()


def create_user(username: str, password: str, role: str = ROLE_USER, email: str = "",
                status: str = ST_PENDING, approved_by: str = "") -> int:
    now = int(time.time())
    with db() as c:
        cur = c.execute(
            "INSERT INTO users (username, email, password_hash, role, status, created_at, pw_at, approved_at, approved_by)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (username, email, hash_password(password), role, status, now, now,
             now if status == ST_ACTIVE else None, approved_by),
        )
        return int(cur.lastrowid)


def set_password(uid: int, password: str, must_change: bool = False) -> None:
    with db() as c:
        c.execute("UPDATE users SET password_hash=?, must_change_pw=?, pw_at=? WHERE id=?",
                  (hash_password(password), 1 if must_change else 0, int(time.time()), uid))


def set_role(uid: int, role: str) -> None:
    if role not in ROLES:
        raise ValueError("bad role")
    with db() as c:
        c.execute("UPDATE users SET role=? WHERE id=?", (role, uid))


def set_status(uid: int, status: str, approved_by: str = "") -> None:
    now = int(time.time())
    with db() as c:
        if status == ST_ACTIVE:
            c.execute("UPDATE users SET status=?, approved_at=?, approved_by=? WHERE id=?",
                      (status, now, approved_by, uid))
        else:
            c.execute("UPDATE users SET status=? WHERE id=?", (status, uid))
        if status != ST_ACTIVE:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))


def delete_user(uid: int) -> None:
    with db() as c:
        c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        c.execute("DELETE FROM users WHERE id=?", (uid,))


_DUMMY = "pbkdf2_sha256$%d$%s$%s" % (PBKDF2_ROUNDS, base64.b64encode(b"0" * 16).decode(), base64.b64encode(b"0" * 32).decode())


def verify_credentials(username: str, password: str) -> tuple[dict | None, str]:
    """Return (user, error). error ∈ {'', 'bad', 'pending', 'disabled', 'locked'}."""
    row = None
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if row is None:
        verify_password(password, _DUMMY)
        return None, "bad"
    n = _reserve(row["id"])
    if not n:
        verify_password(password, _DUMMY)  # 耗时与正常校验一致，响应快慢看不出账号是否存在
        return None, "locked"
    if not verify_password(password, row["password_hash"]):
        return None, "bad"
    # 密码对了才退回预记的一次。还要过两步验证的，之前的失败次数保留，否则重输密码就能一直猜验证码
    if not _settle(row["id"], n, keep=bool(row["totp_enabled"]) or row["status"] != ST_ACTIVE):
        return None, "locked"
    if row["status"] == ST_PENDING:
        return None, "pending"
    if row["status"] != ST_ACTIVE:
        return None, "disabled"
    if expired(row):
        return None, "expired"
    days = get_setting("security.pw_days", "0")
    old = days.isdecimal() and int(days) and row["pw_at"] < time.time() - int(days) * 86400  # 密码用太久：登录后先改密码
    with db() as c:
        c.execute("UPDATE users SET last_login=?, must_change_pw=CASE WHEN ? THEN 1 ELSE must_change_pw END WHERE id=?", (int(time.time()), int(bool(old)), row["id"]))
    return get_user_by_id(row["id"]), ""


def expired(u) -> bool:
    """账号到期（外包、临时人员）。到期后不能登录，进行中的会话由定时复核断开。"""
    return bool(u["expires_at"]) and u["expires_at"] <= time.time()


def _reserve(uid: int) -> int:
    """校验密码或验证码之前先原子记一次失败，返回这是第几次；0 表示已锁定。
    先记后算，同时发来的大量请求也只有前 MAX_FAILED 个能得到校验。上一次锁定到期后从头计数。"""
    now = int(time.time())
    with db() as c:
        r = c.execute("UPDATE users SET failed_logins=CASE WHEN locked_until>0 THEN 1 ELSE failed_logins+1 END,"
                      " locked_until=CASE WHEN locked_until=0 AND failed_logins+1>=?1 THEN ?2 ELSE 0 END WHERE id=?3 AND locked_until<=?4 RETURNING failed_logins",
                      (MAX_FAILED, now + LOCK_SECONDS, uid, now)).fetchall()
    return r[0][0] if r else 0


def _settle(uid: int, n: int, keep: bool = False) -> bool:
    """校验通过：清零（keep 时只退回这一次）。期间被别的失败请求锁定的，这次也不算通过。"""
    with db() as c:
        return c.execute("UPDATE users SET failed_logins=CASE WHEN ?1 THEN MAX(failed_logins-1,0) ELSE 0 END, locked_until=0 WHERE id=?2 AND (locked_until=0 OR ?3>=?4)",
                         (int(keep), uid, n, MAX_FAILED)).rowcount == 1


# --------------------------------------------------------------------------- #
# MFA / recovery codes
# --------------------------------------------------------------------------- #
def enable_totp(uid: int, secret: str, used: int = 0) -> None:
    with db() as c:
        c.execute("UPDATE users SET totp_secret=?, totp_enabled=1, totp_last=? WHERE id=?", (crypt.seal(secret), used, uid))


def disable_totp(uid: int) -> None:
    with db() as c:
        c.execute("UPDATE users SET totp_secret='', totp_enabled=0, totp_last=0 WHERE id=?", (uid,))
        c.execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))


def totp_enabled(uid: int) -> bool:
    row = _raw_user(uid)
    return bool(row and row["totp_enabled"])


def _hash_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def gen_recovery_codes(uid: int, count: int = 10) -> list[str]:
    codes = ["-".join(secrets.token_hex(2) for _ in range(3)).upper() for _ in range(count)]
    with db() as c:
        c.execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))
        c.executemany("INSERT INTO recovery_codes (user_id, code_hash) VALUES (?,?)",
                      [(uid, _hash_code(x)) for x in codes])
    return codes


def use_recovery_code(uid: int, code: str) -> bool:
    h = _hash_code(code.strip().upper())
    with db() as c:
        return c.execute("UPDATE recovery_codes SET used=1 WHERE user_id=? AND code_hash=? AND used=0", (uid, h)).rowcount > 0


# --------------------------------------------------------------------------- #
# Sessions
# --------------------------------------------------------------------------- #
def create_session(uid: int, request: Request | None = None, mfa_ok: bool = False,
                   ttl: int | None = None, strong: bool = False) -> str:
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    ua = ip = ""
    if request is not None:
        ua = (request.headers.get("user-agent") or "")[:300]
        ip = _client_ip(request)
    with db() as c:
        c.execute("INSERT INTO sessions (id, user_id, created_at, expires_at, mfa_ok, ua, ip, stepup_at, last_seen) VALUES (?,?,?,?,?,?,?,?,?)",
                  (_hash_code(token), uid, now, now + (ttl or SESSION_TTL), 1 if mfa_ok else 0, ua, ip, now if strong else 0, now))
        if mfa_ok:
            c.execute("UPDATE users SET last_login=? WHERE id=?", (now, uid))
    return token


def get_session(token: str) -> dict | None:
    if not token:
        return None
    with db() as c:
        row = c.execute(
            "SELECT s.id sid, s.user_id, s.mfa_ok, s.expires_at s_expires, s.stepup_at, s.last_seen, s.created_at s_created,"
            " (SELECT value FROM settings WHERE key='security.idle_hours') idle_hours, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.id=?",
            (_hash_code(token),),
        ).fetchone()
    if row is None:
        return None
    now, idle = int(time.time()), int(row["idle_hours"]) if (row["idle_hours"] or "").isdecimal() else IDLE_HOURS
    if row["s_expires"] < now or expired(row) or (idle and row["last_seen"] and row["last_seen"] < now - idle * 3600):
        delete_session(token)
        return None
    if row["last_seen"] < now - 300:
        with db() as c:
            c.execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, row["sid"]))
    return row


def touch_stepup(token: str) -> None:
    with db() as c:
        c.execute("UPDATE sessions SET stepup_at=? WHERE id=?", (int(time.time()), _hash_code(token)))


def delete_session(token: str) -> None:
    with db() as c:
        c.execute("DELETE FROM sessions WHERE id=?", (_hash_code(token),))


def delete_user_sessions(uid: int, keep: str | None = None) -> None:
    with db() as c:
        if keep:
            c.execute("DELETE FROM sessions WHERE user_id=? AND id!=?", (uid, _hash_code(keep)))
        else:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))


def list_sessions(uid: int) -> list[dict]:
    with db() as c:
        rows = c.execute(
            "SELECT id, created_at, expires_at, last_seen, ua, ip FROM sessions WHERE user_id=? AND mfa_ok=1 ORDER BY last_seen DESC",
            (uid,),
        ).fetchall()
    return [dict(r) for r in rows]


def clean_sessions() -> None:
    with db() as c:
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (int(time.time()),))
        c.execute("DELETE FROM webauthn_challenges WHERE created_at < ?", (int(time.time()) - 600,))


def _client_ip(request: Request) -> str:
    """uvicorn 只在直连方是本机反代时才采信 X-Forwarded-For 并写入 client，这里不再自己读请求头。"""
    return (request.client.host if request.client else "")[:60]


# --------------------------------------------------------------------------- #
# WebAuthn / passkeys (optional)
# --------------------------------------------------------------------------- #
def webauthn_available() -> bool:
    try:
        import webauthn  # noqa: F401
        return True
    except Exception:
        return False


# Device labels for passkeys: parse the registration User-Agent into a short,
# human-readable string (e.g. "iPhone · Safari") so users can tell which device
# a passkey belongs to. Kept here (not imported from visits) to avoid a circular
# dependency — visits.py already imports auth.
_PASSKEY_OS_RULES = (
    (re.compile(r"windows nt 10", re.I), "Windows 10/11"),
    (re.compile(r"windows nt 6\.3", re.I), "Windows 8.1"),
    (re.compile(r"windows", re.I), "Windows"),
    (re.compile(r"iphone", re.I), "iPhone"),
    (re.compile(r"ipad", re.I), "iPad"),
    (re.compile(r"ipod", re.I), "iPod"),
    (re.compile(r"mac os x|macintosh", re.I), "Mac"),
    (re.compile(r"android", re.I), "Android"),
    (re.compile(r"cros", re.I), "ChromeOS"),
    (re.compile(r"linux", re.I), "Linux"),
)
_PASSKEY_BROWSER_RULES = (
    (re.compile(r"edg/", re.I), "Edge"),
    (re.compile(r"opr/|opera", re.I), "Opera"),
    (re.compile(r"micromessenger", re.I), "微信"),
    (re.compile(r"firefox/", re.I), "Firefox"),
    (re.compile(r"chrome/|crios/", re.I), "Chrome"),
    (re.compile(r"safari/", re.I), "Safari"),
)


def passkey_device_label(ua: str) -> str:
    """Return a short device label from a User-Agent, e.g. 'iPhone · Safari'."""
    ua = ua or ""
    if not ua:
        return ""
    os_name = next((name for rx, name in _PASSKEY_OS_RULES if rx.search(ua)), "")
    browser = i18n.tr(next((name for rx, name in _PASSKEY_BROWSER_RULES if rx.search(ua)), ""))
    parts = [p for p in (os_name, browser) if p]
    return " · ".join(parts) if parts else i18n.tr("未知设备")


def _save_challenge(cid: str, uid: int | None, challenge: bytes, kind: str) -> None:
    with db() as c:
        c.execute("INSERT INTO webauthn_challenges (id, user_id, challenge, kind, created_at) VALUES (?,?,?,?,?)",
                  (cid, uid, challenge, kind, int(time.time())))


def _pop_challenge(cid: str, kind: str, uid: int | None = None) -> bytes | None:
    with db() as c:
        row = c.execute("SELECT challenge FROM webauthn_challenges WHERE id=? AND kind=? AND created_at>?"
                        " AND (? IS NULL OR user_id=?)", (cid, kind, int(time.time()) - 600, uid, uid)).fetchone()
        c.execute("DELETE FROM webauthn_challenges WHERE id=?", (cid,))
    return bytes(row["challenge"]) if row else None


def _descriptor(cred_id_hex: str):
    """webauthn requires ``PublicKeyCredentialDescriptor`` objects, not dicts."""
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor
    return PublicKeyCredentialDescriptor(id=bytes.fromhex(cred_id_hex), transports=[])


def passkey_register_options(uid: int, username: str, rp_id: str, rp_name: str) -> dict:
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement

    existing = list_passkeys(uid)
    opts = generate_registration_options(
        rp_id=rp_id,
        rp_name=rp_name,
        user_id=str(uid).encode(),
        user_name=username,
        user_display_name=username,
        exclude_credentials=[_descriptor(p["cred_id"]) for p in existing],
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    cid = secrets.token_urlsafe(16)
    _save_challenge(cid, uid, opts.challenge, "reg")
    out = json.loads(options_to_json(opts))
    out["challenge_id"] = cid
    return out


def passkey_register_verify(uid: int, cid: str, credential: dict, expected_origin: str, rp_id: str,
                            name: str = "", ua: str = "") -> bool:
    from webauthn import verify_registration_response

    challenge = _pop_challenge(cid, "reg", uid)
    if not challenge:
        raise ValueError("challenge_expired")
    cred = verify_registration_response(
        credential=credential,
        expected_challenge=challenge,
        expected_origin=expected_origin,
        expected_rp_id=rp_id,
        require_user_verification=True,
    )
    with db() as c:
        c.execute(
            "INSERT INTO webauthn_credentials"
            " (user_id, cred_id, public_key, sign_count, name, ua, created_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (uid, cred.credential_id.hex(), cred.credential_public_key, cred.sign_count,
             (name or "")[:64], (ua or "")[:300], int(time.time())),
        )
    return True


def passkey_auth_options(uid: int | None, rp_id: str) -> dict:
    """uid=None 为登录：不返回任何凭据列表，否则未登录者可以借此枚举账号。有 uid 为已登录者二次验证。"""
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers.structs import UserVerificationRequirement

    creds = list_passkeys(uid) if uid else []
    opts = generate_authentication_options(
        rp_id=rp_id,
        allow_credentials=[_descriptor(p["cred_id"]) for p in creds] or None,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    cid = secrets.token_urlsafe(16)
    _save_challenge(cid, uid, opts.challenge, "stepup" if uid else "login")
    out = json.loads(options_to_json(opts))
    out["challenge_id"] = cid
    return out


def passkey_auth_verify(uid: int | None, cid: str, credential: dict, expected_origin: str, rp_id: str) -> int:
    from webauthn import verify_authentication_response
    from webauthn.helpers import base64url_to_bytes

    challenge = _pop_challenge(cid, "stepup" if uid else "login", uid)
    if not challenge:
        raise ValueError("challenge_expired")
    # the browser returns the credential id base64url-encoded; we store it as hex
    raw = credential.get("rawId") or credential.get("id") or ""
    try:
        cred_id = base64url_to_bytes(raw).hex()
    except Exception:  # noqa: BLE001
        cred_id = raw
    with db() as c:
        row = c.execute("SELECT * FROM webauthn_credentials WHERE cred_id=?", (cred_id,)).fetchone()
    if row is None or (uid and row["user_id"] != uid):
        raise ValueError("unknown_credential")
    v = verify_authentication_response(
        credential=credential,
        expected_challenge=challenge,
        expected_rp_id=rp_id,
        expected_origin=expected_origin,
        credential_public_key=bytes(row["public_key"]),
        credential_current_sign_count=int(row["sign_count"]),
        require_user_verification=True,  # 通行密钥免密码登录，必须验过指纹/面容/PIN，只插钥匙不算
    )
    with db() as c:
        c.execute("UPDATE webauthn_credentials SET sign_count=?, last_used=? WHERE id=?",
                  (v.new_sign_count, int(time.time()), row["id"]))
    return int(row["user_id"])


def list_passkeys(uid: int) -> list[dict]:
    with db() as c:
        rows = c.execute(
            "SELECT cred_id, name, ua, created_at, last_used FROM webauthn_credentials"
            " WHERE user_id=? ORDER BY created_at",
            (uid,),
        ).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["device"] = passkey_device_label(d.get("ua") or "")
        out.append(d)
    return out


def rename_passkey(uid: int, cred_id: str, name: str) -> bool:
    with db() as c:
        cur = c.execute(
            "UPDATE webauthn_credentials SET name=? WHERE user_id=? AND cred_id=?",
            ((name or "")[:64], uid, cred_id),
        )
        return cur.rowcount > 0


def delete_passkey(uid: int, cred_id: str) -> bool:
    with db() as c:
        cur = c.execute("DELETE FROM webauthn_credentials WHERE user_id=? AND cred_id=?", (uid, cred_id))
        return cur.rowcount > 0


def passkey_count(uid: int) -> int:
    with db() as c:
        return c.execute("SELECT COUNT(*) n FROM webauthn_credentials WHERE user_id=?", (uid,)).fetchone()["n"]


# --------------------------------------------------------------------------- #
# Settings / audit / ip corrections
# --------------------------------------------------------------------------- #
def get_setting(key: str, default: str = "") -> str:
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    with db() as c:
        c.execute("INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                  (key, value, int(time.time())))


AUDIT_RETENTION_KEY = "audit.retention_days"
AUDIT_RETENTION_MAX = 3650
AUDIT_RETENTION_MIN = 30  # 最近 30 天的记录谁也清不掉，改设置也不行
_AUDIT_PRUNED_AT = [0.0]


def audit_retention_days() -> int:
    """0 means keep forever."""
    try:
        n = min(int(get_setting(AUDIT_RETENTION_KEY, "365") or 0), AUDIT_RETENTION_MAX)
        return max(AUDIT_RETENTION_MIN, n) if n > 0 else 0
    except (TypeError, ValueError):
        return 0


def prune_audit(days: int | None = None) -> int:
    """Delete entries older than `days` (default: the configured retention). Returns rows removed."""
    days = audit_retention_days() if days is None else int(days)
    if days <= 0:
        return 0
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        cur = c.execute("DELETE FROM audit WHERE ts < ?", (int(time.time()) - days * 86400,))
        if cur.rowcount and _audit_base_ok(c):  # 起点已经对不上就不重算，免得把篡改痕迹盖掉
            _audit_base(c)
        c.execute("COMMIT")
    return cur.rowcount or 0


def _audit_mac(prev: str, v) -> str:
    return crypt.mac(json.dumps([prev, *v], ensure_ascii=False))


def _audit_base(c, chain: int = 0) -> None:
    """登记最早一条的编号和从哪条开始有校验值：没有平台密钥，删开头或抹掉校验值都会露馅"""
    q = c.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()
    first = c.execute("SELECT MIN(id) FROM audit").fetchone()[0] or (q[0] if q else 0) + 1
    chain = chain or c.execute("SELECT chain FROM audit_base").fetchone()[0]
    c.execute("INSERT OR REPLACE INTO audit_base (id,first,chain,h) VALUES (1,?,?,?)", (first, chain, crypt.mac(f"base {first} {chain}")))


def _audit_base_ok(c) -> bool:
    r = c.execute("SELECT first,chain,h FROM audit_base").fetchone()
    return bool(r) and hmac.compare_digest(r["h"], crypt.mac(f"base {r['first']} {r['chain']}"))


def verify_audit() -> dict:
    """核对审计记录有没有被直接改过数据库。升级前的旧记录没有校验值，单独计数。"""
    n = old = 0
    bad: list[int] = []
    last = None
    with db() as c:
        c.execute("BEGIN")  # 全程看同一份快照
        base = c.execute("SELECT first,chain FROM audit_base").fetchone() if _audit_base_ok(c) else None
        low = c.execute("SELECT MIN(id) FROM audit").fetchone()[0]
        head = not base or (low is not None and low != base["first"])
        for r in c.execute("SELECT id,ts,actor,action,target,detail,ip,p,h FROM audit ORDER BY id"):
            if not r["h"] and base and r["id"] < base["chain"]:
                old += 1
                continue
            n += 1
            if (last is not None and r["p"] != last) or not hmac.compare_digest(r["h"], _audit_mac(r["p"], tuple(r)[1:7])):
                bad.append(r["id"])
            last = r["h"]
        top, seq = c.execute("SELECT MAX(id) FROM audit").fetchone()[0] or 0, c.execute("SELECT seq FROM sqlite_sequence WHERE name='audit'").fetchone()
    return {"ok": not bad and not head and (not seq or seq[0] <= top), "checked": n, "old": old, "bad": bad[:20], "tail": bool(seq and seq[0] > top), "head": head}


def audit_stats() -> dict:
    with db() as c:
        row = c.execute("SELECT COUNT(*) AS n, MIN(ts) AS oldest, MAX(ts) AS newest FROM audit").fetchone()
    return {"count": row["n"], "oldest": row["oldest"], "newest": row["newest"],
            "retention_days": audit_retention_days()}


def audit(actor: str, action: str, target: str = "", detail: str = "", ip: str = "") -> None:
    with db() as c:
        c.execute("BEGIN IMMEDIATE")  # 逐条相连：每条都带上一条的校验值，事后改动或删掉中间任何一条都能查出来
        v = (int(time.time()), actor[:64], action[:64], target[:128], detail[:500], ip[:60])
        r = c.execute("SELECT h FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        p = r["h"] if r else ""
        c.execute("INSERT INTO audit (ts, actor, action, target, detail, ip, p, h) VALUES (?,?,?,?,?,?,?,?)", (*v, p, _audit_mac(p, v)))
        c.execute("COMMIT")
    # apply the retention period at most once an hour
    now = time.time()
    if now - _AUDIT_PRUNED_AT[0] > 3600:
        _AUDIT_PRUNED_AT[0] = now
        try:
            prune_audit()
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# FastAPI dependencies
# --------------------------------------------------------------------------- #
def current_user(request: Request) -> dict | None:
    """The fully signed-in user, or None. A session that has passed the
    password step but not yet the MFA step does not count as signed in."""
    row = get_session(request.cookies.get(SESSION_COOKIE, ""))
    if row is None or not row["mfa_ok"]:
        return None
    return _row_user(row)


def _session_row(request: Request) -> sqlite3.Row | None:
    return get_session(request.cookies.get(SESSION_COOKIE, ""))


def require_user(request: Request) -> dict:
    row = _session_row(request)
    if row is None:
        raise HTTPException(status_code=401, detail="auth_required")
    if not row["mfa_ok"]:
        raise HTTPException(status_code=401, detail="mfa_required")
    return _row_user(row)


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user["role"] not in (ROLE_ADMIN, ROLE_SUPER):
        raise HTTPException(status_code=403, detail="forbidden")
    return user


def role_rank(role: str) -> int:
    return {ROLE_SUPER: 3, ROLE_ADMIN: 2, ROLE_AUDIT: 1, ROLE_USER: 1}.get(role, 0)


def rank_guard(actor: dict, target: dict) -> None:
    """同级保护：不能操作同级或更高级的账号（本人除外）。"""
    if actor["id"] != target["id"] and role_rank(target["role"]) >= role_rank(actor["role"]):
        raise HTTPException(403, "peer_protected")
