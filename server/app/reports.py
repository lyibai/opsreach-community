"""运维报表：汇总、趋势、排行、安全与合规检查；CSV 导出；按日、按周定时发送。只做查询，权限在 ops.py。"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import time
from datetime import date, datetime, timedelta
from html import escape

from . import auth, i18n, notify, store

EV = {"file_download": "down", "file_upload": "up"}


def _ts(d: date) -> int:
    return int(datetime(d.year, d.month, d.day, tzinfo=store.tz()).timestamp())


def _span(f: date, t: date) -> tuple[int, int]:
    return _ts(f), _ts(t + timedelta(days=1))


def _day(ts: int, z) -> str:
    return datetime.fromtimestamp(ts, z).strftime("%Y-%m-%d")


def _totals(a: int, b: int) -> dict:
    s = store.one("SELECT COUNT(*) sessions, COUNT(DISTINCT user_id) users, COUNT(DISTINCT target) targets, COALESCE(SUM(seconds),0) seconds, COALESCE(SUM(up+down),0) bytes, COALESCE(SUM(rec_size>0),0) recorded FROM rsessions WHERE created_at>=? AND created_at<?", a, b)
    c = store.one("SELECT COUNT(*) commands, COALESCE(SUM(level=1),0) sensitive, COALESCE(SUM(level=2),0) blocked FROM commands WHERE ts>=? AND ts<?", a, b)
    x = store.one("SELECT COALESCE(SUM(action='file_upload'),0) uploads, COALESCE(SUM(action='file_download'),0) downloads, COALESCE(SUM(action='login_failed'),0) login_failed, COALESCE(SUM(action='session_refused'),0) refused FROM audit WHERE ts>=? AND ts<?", a, b)
    return {**s, **c, **x, "alerts": store.one("SELECT COUNT(*) n FROM alerts WHERE ts>=? AND ts<?", a, b)["n"]}


def build(f: date, t: date, lang: str = "zh") -> dict:
    a, b = _span(f, t)
    n, z = (t - f).days + 1, store.tz()
    days = {(f + timedelta(days=i)).isoformat(): {"sessions": 0, "seconds": 0, "bytes": 0, "commands": 0, "login_failed": 0} for i in range(n)}
    heat = [[0] * 24 for _ in range(7)]
    users: dict = {}
    targets: dict = {}
    kinds: dict = {}
    for s in store.rows("SELECT username,target,kind,created_at,seconds,up+down b FROM rsessions WHERE created_at>=? AND created_at<?", a, b):
        d = datetime.fromtimestamp(s["created_at"], z)
        k = days.get(d.strftime("%Y-%m-%d"))
        if k:
            k["sessions"] += 1
            k["seconds"] += s["seconds"]
            k["bytes"] += s["b"]
        heat[d.weekday()][d.hour] += 1
        for g, key in ((users, s["username"]), (targets, s["target"]), (kinds, s["kind"])):
            r = g.setdefault(key, {"name": key, "sessions": 0, "seconds": 0, "bytes": 0})
            r["sessions"] += 1
            r["seconds"] += s["seconds"]
            r["bytes"] += s["b"]
    for r in store.rows("SELECT ts FROM commands WHERE ts>=? AND ts<?", a, b):
        if k := days.get(_day(r["ts"], z)):
            k["commands"] += 1
    for r in store.rows("SELECT ts FROM audit WHERE action='login_failed' AND ts>=? AND ts<?", a, b):
        if k := days.get(_day(r["ts"], z)):
            k["login_failed"] += 1
    top = lambda g, m=10: sorted(g.values(), key=lambda r: (-r["seconds"], -r["sessions"], r["name"]))[:m]  # noqa: E731
    return {"from": f.isoformat(), "to": t.isoformat(), "tz": str(z), "days": [{"day": k, **v} for k, v in days.items()], "heat": heat, "total": _totals(a, b), "prev": _totals(*_span(f - timedelta(days=n), f - timedelta(days=1))),
            "users": top(users), "targets": top(targets), "kinds": top(kinds), "devices": devices(a, b), "risky": store.rows(
                "SELECT ts,username,target,cmd,level,sid FROM commands WHERE level>0 AND ts>=? AND ts<? ORDER BY id DESC LIMIT 50", a, b),
            "checks": checks(lang)}


def devices(a: int, b: int) -> list[dict]:
    """在线率按每 5 分钟一次的指标采样估算；指标只保留 14 天，更早的时段不计入分母。"""
    now = int(time.time())
    m = {r["device_id"]: r for r in store.rows("SELECT device_id, COUNT(*) n, MIN(ts) first, AVG(cpu) cpu, MAX(cpu) cpu_max, AVG(mem) mem, MAX(mem) mem_max, MAX(disk) disk FROM metric_log WHERE ts>=? AND ts<? GROUP BY device_id", a, b)}
    al = {r["device_id"]: r["n"] for r in store.rows("SELECT device_id, COUNT(*) n FROM alerts WHERE ts>=? AND ts<? GROUP BY device_id", a, b)}
    out = []
    for d in store.rows("SELECT id,name,grp,os_name,created_at,last_seen FROM devices WHERE status='active' AND guest=0 ORDER BY name"):
        x = m.get(d["id"]) or {}
        lo, hi = max(a, d["created_at"], now - 14 * 86400), min(b, now)
        exp = max(1, (hi - lo) // 300) if hi > lo else 0
        r = lambda v: None if v is None else round(v)  # noqa: E731
        out.append({"name": d["name"], "grp": d["grp"], "os": d["os_name"], "uptime": round(min(100, 100 * x.get("n", 0) / exp), 1) if exp else None, "cpu": r(x.get("cpu")), "cpu_max": x.get("cpu_max"), "mem": r(x.get("mem")),
                    "mem_max": x.get("mem_max"), "disk": x.get("disk"), "alerts": al.get(d["id"], 0)})
    return out


def checks(lang: str) -> list[dict]:
    """合规检查：现状，不随报表时间段变化。ok 为空表示仅提示。"""
    now, out = int(time.time()), []

    def add(k, bad, total=None):
        out.append({"key": k, "ok": not bad, "count": len(bad), "total": total, "items": [str(x) for x in bad[:12]]})
    us = [u for u in store.rows("SELECT * FROM users WHERE status='active'")]
    add("mfa", [u["username"] for u in us if not u["totp_enabled"] and not auth.passkey_count(u["id"])], len(us))
    add("idle_users", [u["username"] for u in us if (u["last_login"] or u["created_at"]) < now - 90 * 86400], len(us))
    ds = store.rows("SELECT * FROM devices WHERE status='active' AND guest=0")
    cfg = {d["id"]: {**store.DEVICE_CFG, **json.loads(d["cfg"] or "{}")} for d in ds}
    add("no_record", [d["name"] for d in ds if store.records({"ttype": "device", "kind": d["os"], "record": cfg[d["id"]]["record"]}) is not True], len(ds))
    add("gone", [d["name"] for d in ds if d["last_seen"] < now - 30 * 86400], len(ds))
    g = store.rows("SELECT g.*, u.username FROM grants g JOIN users u ON u.id=g.user_id WHERE g.expires_at=0") + [{**x, "username": x["ugrp"]} for x in store.rows("SELECT * FROM group_grants WHERE expires_at=0")]
    add("permanent", sorted({x["username"] for x in g}))
    add("hostkey", [x["name"] for x in store.rows("SELECT name FROM assets WHERE type='ssh' AND hostkey=''")])
    add("plain", [x["name"] for x in store.rows("SELECT name FROM assets WHERE type IN ('telnet','vnc')")])
    add("policy", [] if store.one("SELECT 1 x FROM policies WHERE enabled=1") else ["—"])
    add("stepup", [] if store.setting_int("security.stepup_minutes") else ["—"])
    return out


def _dt(ts: int) -> str:
    return datetime.fromtimestamp(ts, store.tz()).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


def _sessions(a, b):
    yield ("time", "user", "target", "type", "view_only", "seconds", "sent_bytes", "received_bytes", "recorded", "end_reason", "ip", "route", "purpose", "session_id")
    for s in store.rows("SELECT * FROM rsessions WHERE created_at>=? AND created_at<? ORDER BY created_at", a, b):
        yield _dt(s["created_at"]), s["username"], s["target"], s["kind"], s["ro"], s["seconds"], s["up"], s["down"], int(s["rec_size"] > 0), s["reason"], s["ip"], s["path"], s["note"], s["id"]


def _commands(a, b):
    yield "time", "user", "target", "type", "level", "command", "session_id"
    for c in store.rows("SELECT * FROM commands WHERE ts>=? AND ts<? ORDER BY id", a, b):
        yield _dt(c["ts"]), c["username"], c["target"], c["kind"], ("normal", "sensitive", "blocked")[c["level"]], c["cmd"], c["sid"]


def _audit(a, b):
    yield "time", "account", "action", "object", "detail", "ip"
    for x in store.rows("SELECT * FROM audit WHERE ts>=? AND ts<? ORDER BY id", a, b):
        yield _dt(x["ts"]), x["actor"], x["action"], i18n.detail(x["target"]), i18n.detail(x["detail"]), x["ip"]


def _devices(a, b):
    yield "device", "group", "os", "uptime_percent", "cpu_avg", "cpu_max", "mem_avg", "mem_max", "disk_max", "alerts"
    for d in devices(a, b):
        yield tuple("" if v is None else v for v in d.values())


def _access(_a, _b):
    yield "user_or_group", "object_type", "object", "permissions", "expires", "granted_by", "created"
    from . import ops
    for g in store.rows("SELECT u.username who, g.* FROM grants g JOIN users u ON u.id=g.user_id") + store.rows("SELECT ugrp who, g.* FROM group_grants g"):
        yield g["who"], g["ttype"], i18n.detail(ops.target_name(g["ttype"], g["tid"])), g["perms"], _dt(g["expires_at"]), g["created_by"], _dt(g["created_at"])


TABLES = {"sessions": _sessions, "commands": _commands, "audit": _audit, "devices": _devices, "access": _access}


def to_csv(rows) -> str:
    o = io.StringIO()
    o.write("\ufeff")  # Excel 靠它识别 UTF-8
    w = csv.writer(o)
    for r in rows:
        w.writerow(["'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v for v in r])  # 防止表格软件把内容当公式执行
    return o.getvalue()


def csv_of(k: str, f: date, t: date) -> str:
    return to_csv(TABLES[k](*_span(f, t)))


def _hm(s: int) -> str:
    return f"{s // 3600}h {s % 3600 // 60}m"


def summary(r: dict) -> tuple[str, str]:
    """通知里的文字版与邮件里的 HTML 版"""
    T, x, p = i18n.tr, r["total"], r["prev"]
    d = lambda k: "" if not p[k] else f" ({(x[k] - p[k]) / p[k] * 100:+.0f}%)"  # noqa: E731
    L = [(T("远程会话"), f"{x['sessions']}{d('sessions')}"), (T("远程时长"), _hm(x["seconds"]) + d("seconds")), (T("使用人数"), x["users"]), (T("被访问的目标"), x["targets"]), (T("文件传输"), x["uploads"] + x["downloads"]), (T("命令"), x["commands"]),
         (T("高危命令已拦截"), x["blocked"]), (T("敏感命令"), x["sensitive"]), (T("登录失败"), x["login_failed"]), (T("设备告警"), x["alerts"])]
    tb = lambda h, rows: f"<h3>{h}</h3><table cellpadding=6 style='border-collapse:collapse'>" + "".join("<tr>" + "".join(f"<td style='border-bottom:1px solid #dde4f0'>{escape(str(c))}</td>" for c in w) + "</tr>" for w in rows) + "</table>"  # noqa: E731
    html = f"<div style='font-family:sans-serif;color:#1b2a44'><h2>{T('运维报表')} {r['from']} – {r['to']}</h2>" + tb(T("汇总"), L) + tb(T("使用最多的账号"), [(u["name"], u["sessions"], _hm(u["seconds"])) for u in r["users"]]) + tb(
        T("访问最多的目标"), [(u["name"], u["sessions"], _hm(u["seconds"])) for u in r["targets"]]) + "</div>"
    return "\n".join(f"{k}: {v}" for k, v in L), html


async def send(f: date, t: date) -> list[str]:
    r = await asyncio.to_thread(build, f, t)
    txt, html = summary(r)
    files = [(f"{k}-{f}-{t}.csv", (await asyncio.to_thread(csv_of, k, f, t)).encode()) for k in ("sessions", "commands", "devices")] if store.setting("mail.host") else []
    return await notify.deliver(f"{i18n.tr('运维报表')} {f} – {t}", txt, html, files)


async def scheduled() -> None:
    """日报发昨天的，周报每周一发上一周的。每个周期只发一次。"""
    k = store.setting("report.schedule")
    now = datetime.now(store.tz())
    if k == "off" or not notify.configured() or now.hour < store.setting_int("report.hour") or (k == "weekly" and now.weekday()):
        return
    mark = f"{k}:{now.date()}"
    if auth.get_setting("report.sent", "") == mark:
        return
    auth.set_setting("report.sent", mark)
    t = now.date() - timedelta(days=1)
    await send(t if k == "daily" else t - timedelta(days=6), t)
