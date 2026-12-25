"""业务数据：设备、SSH 资产、授权、访问申请、会话、中继、AI 会话与确认卡。与账号同库（data/auth.db）。"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from datetime import datetime
from ipaddress import ip_address, ip_network
from zoneinfo import ZoneInfo, available_timezones

from fastapi import HTTPException

from . import auth, crypt

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL DEFAULT '', os TEXT NOT NULL DEFAULT '', os_name TEXT NOT NULL DEFAULT '',
  pubkey TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', grp TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '', cfg TEXT NOT NULL DEFAULT '{}', metrics TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS enroll_codes (
  code_hash TEXT PRIMARY KEY, label TEXT NOT NULL DEFAULT '', grp TEXT NOT NULL DEFAULT '', auto INTEGER NOT NULL DEFAULT 0,
  uses INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 22, username TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '', key TEXT NOT NULL DEFAULT '',
  hostkey TEXT NOT NULL DEFAULT '', grp TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ttype TEXT NOT NULL, tid TEXT NOT NULL,
  perms TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ttype TEXT NOT NULL, tid TEXT NOT NULL,
  perms TEXT NOT NULL, minutes INTEGER NOT NULL, reason TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
  decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS rsessions (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, username TEXT NOT NULL, kind TEXT NOT NULL, device_id TEXT NOT NULL, asset_id INTEGER,
  target TEXT NOT NULL, relay TEXT NOT NULL DEFAULT '', path TEXT NOT NULL DEFAULT '', ro INTEGER NOT NULL DEFAULT 0, rec INTEGER NOT NULL DEFAULT 0,
  p2p INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', reason TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, ended_at INTEGER NOT NULL DEFAULT 0, seconds INTEGER NOT NULL DEFAULT 0, up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0, rec_size INTEGER NOT NULL DEFAULT 0, summary TEXT NOT NULL DEFAULT '', beat INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_rs ON rsessions(created_at DESC);
CREATE TABLE IF NOT EXISTS relays (
  id TEXT PRIMARY KEY, url TEXT NOT NULL, label TEXT NOT NULL DEFAULT '', last_seen INTEGER NOT NULL DEFAULT 0, version TEXT NOT NULL DEFAULT '',
  rtt TEXT NOT NULL DEFAULT '{}', bytes INTEGER NOT NULL DEFAULT 0, live INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS metric_log (device_id TEXT NOT NULL, ts INTEGER NOT NULL, cpu INTEGER, mem INTEGER, disk INTEGER, PRIMARY KEY(device_id, ts)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ai_chats (
  id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, title TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'idle',
  error TEXT NOT NULL DEFAULT '', view TEXT NOT NULL DEFAULT '[]', convo TEXT NOT NULL DEFAULT '[]', updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ai_cards (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, chat_id TEXT NOT NULL, actions TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, last_used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS group_grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ugrp TEXT NOT NULL, ttype TEXT NOT NULL, tid TEXT NOT NULL,
  perms TEXT NOT NULL, expires_at INTEGER NOT NULL DEFAULT 0, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, users TEXT NOT NULL DEFAULT '[]', targets TEXT NOT NULL DEFAULT '[]',
  rules TEXT NOT NULL DEFAULT '{}', created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS commands (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, at INTEGER NOT NULL DEFAULT 0, sid TEXT NOT NULL DEFAULT '', user_id INTEGER NOT NULL, username TEXT NOT NULL,
  target TEXT NOT NULL, kind TEXT NOT NULL, cmd TEXT NOT NULL, level INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_cmd ON commands(ts DESC);
CREATE INDEX IF NOT EXISTS idx_cmd_sid ON commands(sid);
CREATE TABLE IF NOT EXISTS creds (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, username TEXT NOT NULL, secret TEXT NOT NULL DEFAULT '', key TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS scripts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, shell TEXT NOT NULL DEFAULT '', body TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, script_id INTEGER NOT NULL REFERENCES scripts(id) ON DELETE CASCADE, targets TEXT NOT NULL, timeout INTEGER NOT NULL DEFAULT 120,
  every TEXT NOT NULL DEFAULT '', at TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1, user_id INTEGER NOT NULL, next_at INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER, name TEXT NOT NULL, body TEXT NOT NULL, username TEXT NOT NULL, user_id INTEGER NOT NULL DEFAULT 0, started_at INTEGER NOT NULL, ended_at INTEGER NOT NULL DEFAULT 0,
  total INTEGER NOT NULL, ok INTEGER NOT NULL DEFAULT 0, fail INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS run_items (
  run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE, device_id TEXT NOT NULL, device TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'wait', code INTEGER, output TEXT NOT NULL DEFAULT '', seconds INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(run_id, device_id));
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, device_id TEXT NOT NULL, device TEXT NOT NULL, kind TEXT NOT NULL, level TEXT NOT NULL, value INTEGER NOT NULL DEFAULT 0,
  closed_at INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_alert ON alerts(ts DESC);
CREATE TABLE IF NOT EXISTS cloud_auth (store TEXT PRIMARY KEY, refresh TEXT NOT NULL, access TEXT NOT NULL, expires INTEGER NOT NULL, account TEXT NOT NULL DEFAULT '', err TEXT NOT NULL DEFAULT '', at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cloud_usage (month TEXT PRIMARY KEY, bytes INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS groups (name TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS unlocks (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE, secret TEXT NOT NULL, updated_at INTEGER NOT NULL, PRIMARY KEY(user_id, device_id));
CREATE TABLE IF NOT EXISTS ugroups (name TEXT PRIMARY KEY, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY, user_id INTEGER UNIQUE NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_by TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cmd_rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, act TEXT NOT NULL, users TEXT NOT NULL DEFAULT '[]', targets TEXT NOT NULL DEFAULT '[]',
  lines TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cmd_reviews (
  id INTEGER PRIMARY KEY AUTOINCREMENT, sid TEXT NOT NULL, rid TEXT NOT NULL, user_id INTEGER NOT NULL, username TEXT NOT NULL, target TEXT NOT NULL, cmd TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', created_at INTEGER NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER NOT NULL DEFAULT 0, UNIQUE(sid, rid));
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit(ts);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit(actor, id);
"""

PERMS = ("view", "control", "file", "terminal")
DEVICE_CFG = {"notify": True, "consent": False, "record": True, "p2p": False, "audio": True, "watermark": False, "tray": True}
# 资产类型 → (默认端口, 用途)。desk 为图形类，由装了相应客户端的 Linux 网关在虚拟屏幕里打开；db 由受控端内置客户端直连
ASSETS = {"ssh": (22, "term"), "telnet": (23, "term"), "rdp": (3389, "desk"), "vnc": (5900, "desk"), "mysql": (3306, "db"), "postgres": (5432, "db"), "sqlserver": (1433, "db"), "redis": (6379, "db")}

# 设置白名单：键 → (默认值, 校验)
SETTINGS: dict[str, tuple[str, str]] = {
    "brand.name": ("OpsReach", r".{1,30}"), "brand.sub": ("远程运维平台", r".{0,40}"),
    "security.stepup_minutes": ("30", r"\d{1,3}"), "security.idle_hours": (str(auth.IDLE_HOURS), r"\d{1,3}"), "security.allow_register": ("0", r"[01]"), "security.pw_min": ("8", r"[89]|[12]\d|3[0-2]"), "security.pw_days": ("0", r"\d{1,3}"), "security.inactive_days": ("0", r"\d{1,3}"), "security.terminal_deny": (
        "\n".join([r"\brm\s+(-[a-z]+\s+)*-[a-z]*(rf|fr)[a-z]*\s+(--no-preserve-root\s+)?/(\*|\s|$)", r"\bmkfs(\.\w+)?\s", r"\bdd\s.*\bof=/dev/(sd|nvme|vd|xvd)",
                   r":\(\)\s*\{\s*:\|:&\s*\}", r"\bformat\s+[a-z]:", r"\bformat-volume\b", r"\bclear-disk\b", r"\bvssadmin\s+delete\s+shadows", r"\bcipher\s+/w",
                   r"\bremove-item\b.*\s[a-z]:\\\*?(\s|$)"]), r"[\s\S]{0,8000}"),
    "security.terminal_alert": ("\n".join([r"\b(shutdown|reboot|poweroff|halt)\b", r"\brestart-computer\b", r"\bstop-computer\b", r"\b(useradd|userdel|usermod|passwd|visudo)\b", r"\bnet\s+(user|localgroup)\s.*/(add|delete)",
                                           r"\biptables\s+-F\b", r"\bchmod\s+(-R\s+)?777\b", r"\bdrop\s+(database|table|user)\b", r"\btruncate\s+table\b", r"\bflushall\b"]), r"[\s\S]{0,8000}"),
    "security.watermark": ("0", r"[01]"), "security.require_reason": ("0", r"[01]"), "system.tz": ("Asia/Shanghai", r"[A-Za-z_]+(/[A-Za-z_+\-0-9]+){0,2}"),
    "alert.offline_minutes": ("5", r"\d{1,4}"), "alert.cpu": ("95", r"\d{1,3}"), "alert.mem": ("95", r"\d{1,3}"), "alert.disk": ("90", r"\d{1,3}"), "alert.minutes": ("5", r"\d{1,3}"),
    "notify.kind": ("off", r"off|wecom|dingtalk|feishu|teams|slack|webhook"), "notify.url": ("", r"(https://\S{5,500})?"), "notify.sign": ("", r".{0,200}"),
    "notify.device": ("1", r"[01]"), "notify.security": ("1", r"[01]"), "notify.request": ("1", r"[01]"),
    "mail.host": ("", r"[\w.\-]{0,200}"), "mail.port": ("465", r"\d{1,5}"), "mail.tls": ("ssl", r"ssl|starttls|none"), "mail.user": ("", r".{0,200}"), "mail.password": ("", r".{0,300}"),
    "mail.from": ("", r"([^\s@]+@[^\s@]+)?"), "mail.to": ("", r"([^\s@,;]+@[^\s@,;]+([,;]\s*[^\s@,;]+@[^\s@,;]+)*)?"),
    "report.schedule": ("off", r"off|daily|weekly"), "report.hour": ("9", r"\d|1\d|2[0-3]"),
    **{"session." + k: ("0", r"[01]") for k in ("nofiles", "noup", "nodown", "noclip", "noaudio")},
    "session.max_minutes": ("480", r"\d{1,4}"), "session.idle_minutes": ("30", r"\d{1,3}"),
    "session.direct": ("lan", r"off|lan|all"), "rec.mode": ("device", r"device|all|term|off"), "rec.user_perm": ("own", r"none|own"), "rec.admin_perm": ("all", r"own|all|manage"),
    "rec.store": ("local", r"local|onedrive|gdrive|baidu|s3|webdav"), "rec.folder": ("OpsReach", r"[^\\:*?\"<>|'%#\x00-\x1f]{1,80}"), "rec.local_days": ("1", r"\d{1,4}"),
    "rec.up_mbps": ("0", r"\d{1,5}(\.\d)?"), "rec.up_hours": ("", r"(([01]?\d|2[0-3])-([01]?\d|2[0-3]))?"), "rec.up_idle": ("1", r"[01]"), "rec.up_jobs": ("1", r"[1-4]"), "rec.month_gb": ("0", r"\d{1,6}"),
    "rec.in_mbps": ("0", r"\d{1,5}(\.\d)?"), "rec.in_hours": ("", r"(([01]?\d|2[0-3])-([01]?\d|2[0-3]))?"),
    "rec.onedrive.cloud": ("global", r"global|cn"), "rec.onedrive.tenant": ("common", r"[\w.\-]{1,100}"), "rec.onedrive.id": ("", r"[\w\-]{0,100}"), "rec.onedrive.secret": ("", r".{0,300}"),
    "rec.gdrive.id": ("", r"[\w.\-]{0,200}"), "rec.gdrive.secret": ("", r".{0,300}"), "rec.baidu.app": ("OpsReach", r"[^/\\:*?\"<>|\x00-\x1f]{1,40}"), "rec.baidu.id": ("", r"\w{0,100}"), "rec.baidu.secret": ("", r".{0,300}"),
    "rec.s3.endpoint": ("", r"(https?://[^\s?#@]{3,200})?"), "rec.s3.bucket": ("", r"[\w.\-]{0,100}"), "rec.s3.region": ("", r"[\w\-]{0,60}"), "rec.s3.style": ("path", r"path|host"), "rec.s3.key": ("", r"\S{0,200}"), "rec.s3.secret": ("", r".{0,300}"),
    "rec.s3.via": ("", r"\w{0,40}"), "rec.s3.insecure": ("0", r"[01]"),
    "rec.webdav.url": ("", r"(https?://[^\s?#@]{3,300})?"), "rec.webdav.user": ("", r"[^:]{0,100}"), "rec.webdav.password": ("", r".{0,300}"), "rec.webdav.via": ("", r"\w{0,40}"), "rec.webdav.insecure": ("0", r"[01]"),
    "rec.retention_days": ("30", r"\d{1,4}"), "rec.max_gb": ("20", r"\d{1,4}"), "audit.retention_days": ("365", r"0|[3-9]\d|\d{3,4}"),
    "agent.auto_update": ("0", r"[01]"), "help.who": ("admin", r"off|admin|all"), "rtc.ice": ('[{"urls":["stun:stun.miwifi.com:3478","stun:stun.l.google.com:19302"]}]', r"[\s\S]{0,4000}"),
    "ai.enabled": ("1", r"[01]"), "ai.agent": ("1", r"[01]"), "ai.provider": ("deepseek", r"\w{1,40}"), "ai.base_url": ("", r"(https?://\S{3,300})?"),
    "ai.api_key": ("", r".{0,500}"), "ai.auth_style": ("auto", r"auto|bearer|api-key|x-api-key|none"), "ai.extra_headers": ("", r"[\s\S]{0,2000}"),
    "ai.model": ("", r".{0,120}"), "ai.vision": ("1", r"[01]"), "ai.temperature": ("", r"(off|[01](\.\d+)?|2)?"), "ai.max_tokens": ("", r"\d{0,6}"),
    "ai.prompt": ("", r"[\s\S]{0,4000}"), "ai.allow_upload": ("1", r"[01]"), "ai.max_upload_mb": ("5", r"([1-9]|1\d|20)"),
}
SECRETS = {"rec.onedrive.secret", "rec.gdrive.secret", "rec.baidu.secret", "rec.s3.secret", "rec.webdav.password", "ai.api_key", "ai.extra_headers", "notify.url", "notify.sign", "mail.password"}
AI_SECRETS = ("ai.api_key", "ai.extra_headers")


def init() -> None:
    auth.init_db()
    with auth.db() as c:
        c.executescript(SCHEMA)
        auth.add_column(c, "rsessions", "nofiles", "INTEGER NOT NULL DEFAULT 1")
        for t, col, ddl in (("rsessions", "watch", "TEXT NOT NULL DEFAULT ''"), ("rsessions", "note", "TEXT NOT NULL DEFAULT ''"), ("devices", "net", "TEXT NOT NULL DEFAULT '[]'"), ("users", "grps", "TEXT NOT NULL DEFAULT ''"),
                            ("assets", "type", "TEXT NOT NULL DEFAULT 'ssh'"), ("assets", "cred_id", "INTEGER NOT NULL DEFAULT 0"), ("assets", "db", "TEXT NOT NULL DEFAULT ''"), ("enroll_codes", "used", "INTEGER NOT NULL DEFAULT 0"),
                            ("devices", "code_hash", "TEXT NOT NULL DEFAULT ''"), ("devices", "guest", "INTEGER NOT NULL DEFAULT 0"),
                            ("users", "rec_perm", "TEXT NOT NULL DEFAULT ''"), ("rsessions", "rec_store", "TEXT NOT NULL DEFAULT ''"), ("rsessions", "rec_ref", "TEXT NOT NULL DEFAULT ''"), ("rsessions", "rec_err", "TEXT NOT NULL DEFAULT ''"),
                            *(("rsessions", x, f"INTEGER NOT NULL DEFAULT {d}") for x, d in (("rec_local", 1), ("rec_keep", 0), ("rec_tries", 0), ("rec_next", 0), ("rec_parts", 0)))):
            auth.add_column(c, t, col, ddl)
        if c.execute("DELETE FROM settings WHERE key='session.record' AND value='1'").rowcount:  # 1.4 的「所有会话强制录像」
            c.execute("INSERT INTO settings (key,value,updated_at) VALUES ('rec.mode','all',?) ON CONFLICT(key) DO NOTHING", (int(time.time()),))
        for t in ("devices", "assets"):  # 分组原来只是设备上的一段文字，登记后才能统一管理
            c.execute(f"INSERT OR IGNORE INTO groups (name,created_at) SELECT DISTINCT grp, ? FROM {t} WHERE grp<>''", (int(time.time()),))
        c.execute("UPDATE run_items SET state='lost' WHERE state IN ('wait','run')")
        c.execute("UPDATE runs SET ended_at=? WHERE ended_at=0", (int(time.time()),))
        # 重启恢复：卡在运行中的 AI 会话标成可重试，未结束的远程会话等中继心跳确认
        c.execute("UPDATE ai_chats SET status='error', error='interrupted' WHERE status='running'")
        for r in relay_env():
            c.execute("INSERT INTO relays (id,url,label) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET url=excluded.url, label=excluded.label",
                      (r["id"], r["url"].rstrip("/"), r.get("label", r["id"])))


def relay_env() -> list[dict]:
    try:
        v = json.loads(os.environ.get("OR_RELAYS", "[]"))
        return [r for r in v if r.get("id") and str(r.get("url", "")).startswith("http")]
    except (ValueError, AttributeError):
        return []


def rows(sql: str, *a) -> list[dict]:
    with auth.db() as c:
        return [dict(r) for r in c.execute(sql, a).fetchall()]


def one(sql: str, *a) -> dict | None:
    with auth.db() as c:
        r = c.execute(sql, a).fetchone()
        return dict(r) if r else None


def run(sql: str, *a) -> int:
    with auth.db() as c:
        cur = c.execute(sql, a)
        return cur.lastrowid if sql.lstrip()[:6].upper() == "INSERT" else cur.rowcount


def need(row: dict | None) -> dict:
    if row is None:
        raise HTTPException(404, "not_found")
    return row


def setting(k: str) -> str:
    v = auth.get_setting(k, SETTINGS[k][0])
    return crypt.unseal(v) if k in SECRETS else v


def setting_int(k: str) -> int:
    try:
        return int(setting(k))
    except ValueError:
        return int(SETTINGS[k][0] or 0)


def public_settings() -> dict:
    return {k: (crypt.mask(setting(k)) if k in SECRETS else setting(k)) for k in SETTINGS}


def save_settings(vals: dict) -> list[str]:
    ok = {}
    for k, v in vals.items():
        if k not in SETTINGS:
            raise HTTPException(400, "bad_setting:" + str(k)[:40])
        v = str(v).strip()
        if k in SECRETS and "•" in v:
            continue
        if not re.fullmatch(SETTINGS[k][1], v):
            raise HTTPException(400, "bad_setting:" + k)
        if k in ("rtc.ice", "ai.extra_headers") and v:
            try:
                j = json.loads(v)
            except ValueError:
                raise HTTPException(400, "bad_setting:" + k)
            if not isinstance(j, list if k == "rtc.ice" else dict):
                raise HTTPException(400, "bad_setting:" + k)
        if k == "system.tz":
            try:
                ZoneInfo(v)
            except (ValueError, KeyError, OSError):
                raise HTTPException(400, "bad_setting:" + k)
        if k in ("security.terminal_deny", "security.terminal_alert"):
            for ln in v.splitlines():
                try:
                    re.compile(ln)
                except re.error:
                    raise HTTPException(400, "bad_setting:" + k)
        ok[k] = v
    for a, b in (("rec.webdav.url", "rec.webdav.password"), ("rec.s3.endpoint", "rec.s3.secret")):  # 换了地址就作废旧密码，避免发给新地址
        if a in ok and ok[a] != setting(a) and b not in ok:
            ok[b] = ""
    ch = [k for k, v in ok.items() if v != setting(k)]
    if moved(ok):  # 换了接口地址就作废旧密钥，否则能改设置的人把地址指向自己就能收到密钥
        for k in AI_SECRETS:
            if setting(k) and k not in ok:
                ok[k] = ""
                ch.append(k)
    for k in ch:
        auth.set_setting(k, crypt.seal(ok[k]) if k in SECRETS else ok[k])
    return ch


def moved(v: dict) -> bool:
    return any(v.get(k) is not None and str(v[k]).strip() != setting(k) for k in ("ai.provider", "ai.base_url"))


def deny_rules() -> list[str]:
    return [x for x in setting("security.terminal_deny").splitlines() if x.strip()]


def is_admin(u: dict) -> bool:
    return auth.role_rank(u["role"]) >= 2


def groups_of(uid: int) -> list[str]:
    r = one("SELECT grps FROM users WHERE id=?", uid)
    return [g for g in (r["grps"] if r else "").split(",") if g]


def _grants(u: dict, ttype: str, tid: str, grp: str) -> list[dict]:
    """个人授权与所在用户组的授权，未过期的都算。"""
    w = "(expires_at=0 OR expires_at>?) AND ((ttype=? AND tid=?) OR (ttype='group' AND tid=? AND ?<>''))"
    p = (int(time.time()), ttype, str(tid), grp, grp)
    out = rows("SELECT perms,expires_at FROM grants WHERE user_id=? AND " + w, u["id"], *p)
    gs = groups_of(u["id"])
    if gs:
        out += rows(f"SELECT perms,expires_at FROM group_grants WHERE ugrp IN ({','.join('?' * len(gs))}) AND " + w, *gs, *p)
    return out


def perms_for(u: dict, ttype: str, tid: str, grp: str) -> set[str]:
    """管理员对全部目标有全部权限；普通用户取所有未过期授权的并集。"""
    if u.get("expires_at") and auth.expired(u):
        return set()
    if is_admin(u):
        return set(PERMS)
    out: set[str] = set()
    for g in _grants(u, ttype, tid, grp):
        out |= set(g["perms"].split(","))
    if "control" in out:
        out.add("view")
    return out & set(PERMS)


def access_until(u: dict, ttype: str, tid: str, grp: str, perm: str) -> int:
    """该权限最晚何时到期；0 表示不过期。会话时长不能超过授权期限。"""
    if is_admin(u):
        return 0
    want = {perm} | ({"control"} if perm == "view" else set())
    e = [g["expires_at"] for g in _grants(u, ttype, tid, grp) if want & set(g["perms"].split(","))]
    return 0 if not e or 0 in e else max(e)


# ---------------------------------------------------------------- 访问策略：在授权之上再加限制，命中的多条取最严
def records(t: dict):
    """这个目标平时录不录：True、False，或 term（只录终端）。访问策略的要求另算"""
    m = setting("rec.mode")
    return bool(t["record"]) if m == "device" else m == "all" or (m == "term" and t["kind"] not in ("rdp", "vnc") and ("term" if t["ttype"] == "device" else True))


FLAGS = ("approval", "reason", "record", "watermark", "nofiles", "noup", "nodown", "noclip", "noaudio")


def zones() -> list[list]:
    """可选时区：[名称, 与 UTC 相差的分钟数]"""
    now, out = datetime.now(ZoneInfo("UTC")), [["UTC", 0]]
    for z in sorted(available_timezones()):
        if "/" in z and not z.startswith(("Etc/", "US/", "Brazil/", "Canada/", "Chile/", "Mexico/", "posix", "right", "SystemV")):
            out.append([z, int(now.astimezone(ZoneInfo(z)).utcoffset().total_seconds() // 60)])  # type: ignore[union-attr]
    return out


def tz() -> ZoneInfo:
    try:
        return ZoneInfo(setting("system.tz"))
    except (ValueError, KeyError, OSError):
        return ZoneInfo("UTC")


def _scope(u: dict, ttype: str, tid: str, grp: str) -> tuple[set, set]:
    return {"user:" + str(u["id"])} | {"ugroup:" + g for g in groups_of(u["id"])}, {f"{ttype}:{tid}"} | ({"group:" + grp} if grp else set())


def policy_for(u: dict, ttype: str, tid: str, grp: str, ip: str) -> dict:
    out: dict = {**dict.fromkeys(FLAGS, False), "max_minutes": 0, "blocked": "", "names": [], "shell_user": "", "nonet": False}
    for k in ("nofiles", "noup", "nodown", "noclip", "noaudio"):  # 设置里的全局开关
        out[k] = setting("session." + k) == "1"
    me, here = _scope(u, ttype, tid, grp)
    now = datetime.now(tz())
    boss = u["role"] == auth.ROLE_SUPER  # 时段、来源、审批不限制超级管理员，避免把自己锁在外面；录像和水印照常
    for p in rows("SELECT * FROM policies WHERE enabled=1 ORDER BY id"):
        us, ts, r = set(json.loads(p["users"])), set(json.loads(p["targets"])), json.loads(p["rules"])
        if (us and not us & me) or (ts and not ts & here):
            continue
        out["names"].append(p["name"])
        for k in FLAGS:
            out[k] = out[k] or bool(r.get(k))
        if r.get("shell_user") and not boss:
            out["shell_user"], out["nonet"] = out["shell_user"] or r["shell_user"], out["nonet"] or bool(r.get("nonet"))
        if r.get("max_minutes"):
            out["max_minutes"] = min(out["max_minutes"] or 1 << 30, int(r["max_minutes"]))
        if not boss and not in_hours(r, now):
            out["blocked"] = "outside_hours"
        if not boss and r.get("cidrs") and not in_nets(ip, r["cidrs"]):
            out["blocked"] = "source_not_allowed"
    if boss:
        out["approval"] = False
    return out


def in_hours(r: dict, now: datetime) -> bool:
    """days 为 0（周一）到 6；from 晚于 to 表示跨夜，跨夜后半段算前一天的。"""
    days, a, b = r.get("days") or list(range(7)), r.get("from") or "00:00", r.get("to") or "24:00"
    t = now.strftime("%H:%M")
    if a <= b:
        return now.weekday() in days and a <= t < b
    return (now.weekday() in days and t >= a) or ((now.weekday() - 1) % 7 in days and t < b)


def in_nets(ip: str, nets: list[str]) -> bool:
    try:
        x = ip_address(ip)
        x = getattr(x, "ipv4_mapped", None) or x
        return any(x in ip_network(n, strict=False) for n in nets)
    except ValueError:
        return False


def approved_until(uid: int, ttype: str, tid: str) -> int:
    r = one("SELECT MAX(decided_at+minutes*60) t FROM requests WHERE user_id=? AND ttype=? AND tid=? AND status='approved'", uid, ttype, str(tid))
    return r["t"] if r and r["t"] and r["t"] > time.time() else 0


_rx: dict = {}


def command_level(cmd: str) -> int:
    """2 高危，1 需要留意，0 普通"""
    t = " ".join(cmd.split())
    for lv, k in ((2, "security.terminal_deny"), (1, "security.terminal_alert")):
        for ln in setting(k).splitlines():
            if ln.strip():
                rx = _rx.get(ln) or _rx.setdefault(ln, re.compile(ln, re.I))
                if rx.search(t):
                    return lv
    return 0


def new_id(n: int = 9) -> str:
    return secrets.token_urlsafe(n).replace("_", "a").replace("-", "b")


# ---------------------------------------------------------------- 命令规则：按人和目标决定哪些命令禁止、需审批、只允许、仅提醒
CMD_ACTS = ("deny", "review", "allow", "alert")


def rule_rx(line: str, act: str) -> str:
    """一行规则 → 正则。普通文字按「命令开头」匹配，re: 开头的是正则。"""
    line = line.strip()
    if line.lower().startswith("re:"):
        x = line[3:].strip()
        return f"^(?:{x})$" if act == "allow" else x
    x = r"\s+".join(re.escape(w) for w in line.split())
    if act == "allow":
        return rf"^(?:/(?:usr/(?:local/)?)?s?bin/)?{x}(?:[\s*(].*)?$"
    return rf"(?:^|[;&|(){{}}`\"']|\b(?:sudo|nohup|time|env|exec|xargs|eval|command|watch|setsid)\s(?:-\S+\s+|\w+=\S*\s+)*)\s*(?:[^\s;|&]*[/\\])?{x}(?:\.exe)?(?:[\s;&|(){{}}`\"']|$)"


def cmd_rules(u: dict, ttype: str, tid: str, grp: str) -> list[dict]:
    me, here = _scope(u, ttype, tid, grp)
    boss = u["role"] == auth.ROLE_SUPER  # 白名单和审批不限制超级管理员
    out = []
    for r in rows("SELECT * FROM cmd_rules WHERE enabled=1 ORDER BY id"):
        us, ts = set(json.loads(r["users"])), set(json.loads(r["targets"]))
        if (us and not us & me) or (ts and not ts & here) or (boss and r["act"] in ("review", "allow")):
            continue
        out.append(r)
    return out


def cmd_opts(u: dict, ttype: str, tid: str, grp: str) -> dict:
    """下发给受控端的命令规则"""
    o: dict = {"deny": deny_rules(), "review": [], "only": [], "strict": False}
    for r in cmd_rules(u, ttype, tid, grp):
        if r["act"] == "alert":
            continue
        o["strict"] = o["strict"] or r["act"] == "allow"
        o[{"deny": "deny", "review": "review", "allow": "only"}[r["act"]]] += [rule_rx(x, r["act"]) for x in r["lines"].splitlines() if x.strip()]
    return o


def alert_hit(uid: int, ttype: str, tid: str, cmd: str) -> bool:
    u = auth.get_user_by_id(uid)
    x = one(f"SELECT grp FROM {'assets' if ttype == 'asset' else 'devices'} WHERE id=?", tid)
    if not u or not x:
        return False
    t = " ".join(cmd.split())
    for r in cmd_rules(u, ttype, tid, x["grp"]):
        if r["act"] == "alert" and any(re.search(rule_rx(ln, "alert"), t, re.I) for ln in r["lines"].splitlines() if ln.strip()):
            return True
    return False
