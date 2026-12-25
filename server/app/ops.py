"""业务操作。页面接口与 AI 工具都调用这里的同一批函数：权限、校验、审计完全一致，AI 没有专用通道。
约定：函数签名 op(user, args, ip)；user 是当前登录账号。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import time
from datetime import date, datetime, timedelta
from ipaddress import ip_address, ip_network

from fastapi import HTTPException

from . import auth, cloud, crypt, guard, hub, i18n, notify, pkg, reports, store


def admin(u: dict) -> None:
    if not store.is_admin(u):
        raise HTTPException(403, "forbidden")


def viewer(u: dict) -> None:
    """只读查看全局记录：管理员和审计员"""
    if not sees_all(u):
        raise HTTPException(403, "forbidden")


def sees_all(u: dict) -> bool:
    return store.is_admin(u) or u["role"] == auth.ROLE_AUDIT


def superadmin(u: dict) -> None:
    if u["role"] != auth.ROLE_SUPER:
        raise HTTPException(403, "forbidden")


def text(a: dict, k: str, n: int, must: bool = False, default: str = "") -> str:
    v = str(a.get(k) if a.get(k) is not None else default).strip()
    if must and not v:
        raise HTTPException(400, "missing:" + k)
    if len(v) > n:
        raise HTTPException(400, "too_long:" + k)
    return v


def integer(a: dict, k: str, lo: int, hi: int, default: int = 0) -> int:
    try:
        v = int(a.get(k) if a.get(k) not in (None, "") else default)
    except (TypeError, ValueError):
        raise HTTPException(400, "bad_value:" + k)
    if not lo <= v <= hi:
        raise HTTPException(400, "bad_value:" + k)
    return v


# ---------------------------------------------------------------- 设备
def dev_public(d: dict, pm: set[str], adm: bool) -> dict:
    out = {k: d[k] for k in ("id", "name", "host", "os", "os_name", "status", "grp", "note", "version", "last_seen", "created_at", "guest")}
    out.update(online=hub.online(d["id"]), perms=sorted(pm), metrics=json.loads(d["metrics"] or "{}"), cfg={**store.DEVICE_CFG, **json.loads(d["cfg"] or "{}")})
    if adm:
        out["outdated"] = pkg.outdated(pkg.build(d), d["version"])
        out["ip"] = d["ip"]
        out["owner"] = d["created_by"] if d["guest"] else ""
        out["fingerprint"] = hashlib.sha256(base64.b64decode(d["pubkey"])).hexdigest()[:16]
    return out


async def device_list(u, a, ip):
    q, adm = text(a, "q", 80).lower(), store.is_admin(u)
    out = []
    for d in store.rows("SELECT * FROM devices ORDER BY grp, name"):
        pm = store.perms_for(u, "device", d["id"], d["grp"])
        if not pm or (not adm and d["status"] != "active") or (d["guest"] and not d["created_by"]):
            continue
        if q and q not in (d["name"] + d["host"] + d["grp"] + d["note"] + d["os_name"]).lower():
            continue
        out.append(dev_public(d, pm, adm))
    return {"devices": out, "total": len(out)}


def find_device(u, ref: str, perm: str = "view") -> dict:
    """按 ID 或名称找设备；没有权限与不存在返回同一错误，避免探测。"""
    d = store.one("SELECT * FROM devices WHERE id=?", ref)
    if d is None:  # 临时协助的名称由对方自报，不参与按名称查找，防止冒充正式设备
        m = store.rows("SELECT * FROM devices WHERE guest=0 AND (name=? OR host=?)", ref, ref)
        if len(m) > 1:
            raise HTTPException(400, "ambiguous_device")
        d = m[0] if m else None
    if d is None:
        raise HTTPException(404, "device_not_found")
    pm = store.perms_for(u, "device", d["id"], d["grp"])
    if not pm:
        raise HTTPException(404, "device_not_found")
    if perm not in pm:
        raise HTTPException(403, "no_permission")
    return d


def gate(u, d: dict, ip: str) -> None:
    """访问策略同样约束命令、诊断和截图，不只是远程会话。"""
    pol = store.policy_for(u, "device", d["id"], d["grp"], ip)
    if pol["blocked"]:
        raise HTTPException(403, pol["blocked"])
    if pol["approval"] and not store.approved_until(u["id"], "device", d["id"]):
        raise HTTPException(403, "approval_required")


async def device_metrics(u, a, ip):
    d = find_device(u, text(a, "device", 128, True))
    h = integer(a, "hours", 1, 336, 24)
    r = store.rows("SELECT ts,cpu,mem,disk FROM metric_log WHERE device_id=? AND ts>? ORDER BY ts", d["id"], int(time.time()) - h * 3600)
    step = max(1, len(r) // 200)
    return {"device": d["name"], "now": json.loads(d["metrics"] or "{}"), "points": r[::step]}


async def device_update(u, a, ip):
    admin(u)
    d = find_device(u, text(a, "device", 128, True))
    ch = []
    for k, n in (("name", 64), ("grp", 40), ("note", 300)):
        if a.get(k) is not None:
            v = text(a, k, n, k == "name")
            store.run(f"UPDATE devices SET {k}=? WHERE id=?", v, d["id"])
            ch.append(k)
    if a.get("cfg") is not None:
        cfg = json.loads(d["cfg"] or "{}")
        for k, v in dict(a["cfg"]).items():
            if k not in store.DEVICE_CFG:
                raise HTTPException(400, "bad_value:cfg")
            cfg[k] = bool(v)
        store.run("UPDATE devices SET cfg=? WHERE id=?", json.dumps(cfg), d["id"])
        c = hub.AGENTS.get(d["id"])
        if c and "tray" in cfg:
            await c.send({"type": "tray", "tray": cfg["tray"]})
        ch.append("cfg:" + ",".join(f"{k}={int(bool(v))}" for k, v in dict(a["cfg"]).items()))
    if a.get("status") is not None:
        st = text(a, "status", 10)
        if st not in ("active", "disabled"):
            raise HTTPException(400, "bad_value:status")
        store.run("UPDATE devices SET status=? WHERE id=?", st, d["id"])
        ch.append("status=" + st)
        if st == "disabled":
            await hub.end_user_sessions(did=d["id"])
            c = hub.AGENTS.get(d["id"])
            if c:
                await c.ws.close(4003)
    auth.audit(u["username"], "device_update", target=d["name"], detail=" ".join(ch), ip=ip)
    return {"ok": True, "device": d["name"], "changed": ch}


async def device_delete(u, a, ip):
    """删除设备。uninstall 为真且设备在线时，同时卸载那台电脑上的受控端。"""
    admin(u)
    d = find_device(u, text(a, "device", 128, True))
    if a.get("uninstall"):
        r = await hub.agent(d["id"]).call({"type": "uninstall"}, 15)
        if not r.get("ok"):
            raise HTTPException(502, str(r.get("error") or "agent_error")[:200])
    await hub.end_user_sessions(did=d["id"])
    c = hub.AGENTS.get(d["id"])
    store.run("DELETE FROM grants WHERE ttype='asset' AND tid IN (SELECT id FROM assets WHERE device_id=?)", d["id"])
    store.run("DELETE FROM devices WHERE id=?", d["id"])
    store.run("DELETE FROM grants WHERE ttype='device' AND tid=?", d["id"])
    store.run("DELETE FROM group_grants WHERE (ttype='device' AND tid=?) OR (ttype='asset' AND tid NOT IN (SELECT CAST(id AS TEXT) FROM assets))", d["id"])
    store.run("DELETE FROM metric_log WHERE device_id=?", d["id"])
    if c:
        await c.ws.close(4003)
    auth.audit(u["username"], "device_delete", target=d["name"], ip=ip)
    return {"ok": True, "device": d["name"]}


_tried: dict[tuple, float] = {}


async def device_upgrade(u, a, ip):
    """让受控端换成控制台自带的版本。受控端自己下载、校验、试运行，连不上会退回旧版本。"""
    admin(u)
    d = find_device(u, text(a, "device", 128, True))
    c = hub.agent(d["id"])
    if not pkg.outdated(pkg.build(d), d["version"]):
        raise HTTPException(400, "already_latest")
    if not pkg.can_update(d["version"]):
        raise HTTPException(400, "agent_too_old")
    _tried[(d["id"], pkg.VERSION)] = time.time()
    r = await c.call({"type": "update", "version": pkg.VERSION, "sha256": pkg.sha(pkg.path(pkg.build(d)))}, 330)
    ok = bool(r.get("ok"))
    auth.audit(u["username"], "device_upgrade" if ok else "device_upgrade_failed", target=d["name"], detail=f"{d['version']} → {pkg.VERSION}" + ("" if ok else " " + str(r.get("error"))[:200]), ip=ip)
    if not ok:
        raise HTTPException(502, str(r.get("error") or "agent_error")[:200])
    return {"ok": True, "device": d["name"], "version": pkg.VERSION}


async def auto_upgrade() -> None:
    """开启自动更新后，每分钟最多挑 3 台空闲设备；同一版本失败后 24 小时内不再重试。"""
    if store.setting("agent.auto_update") != "1":
        return
    n = 0
    for d in store.rows("SELECT * FROM devices WHERE status='active' AND guest=0"):
        if n >= 3:
            return
        if not hub.online(d["id"]) or not pkg.outdated(pkg.build(d), d["version"]) or not pkg.can_update(d["version"]) or _tried.get((d["id"], pkg.VERSION), 0) > time.time() - 86400:
            continue
        if store.one("SELECT 1 x FROM rsessions WHERE device_id=? AND status<>'ended'", d["id"]):
            continue
        n += 1
        _tried[(d["id"], pkg.VERSION)] = time.time()
        t = asyncio.create_task(device_upgrade({"username": "system", "role": auth.ROLE_SUPER, "id": 0}, {"device": d["id"]}, ""))
        _tasks.add(t)
        t.add_done_callback(lambda t: (_tasks.discard(t), t.cancelled() or t.exception()))


_tasks: set = set()


async def enroll_code(u, a, ip):
    admin(u)
    code = "-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(5)) for _ in range(4))
    mins, uses = integer(a, "minutes", 5, 10080, 60), integer(a, "uses", 1, 200, 1)
    store.run("INSERT INTO enroll_codes (code_hash,label,grp,auto,uses,created_by,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?)", auth._hash_code(code), text(a, "label", 64), text(a, "grp", 40), 1 if a.get("auto") else 0,
              uses, u["username"], int(time.time()), int(time.time()) + mins * 60)
    auth.audit(u["username"], "enroll_code_create", target=text(a, "label", 64), detail=f"{mins} 分钟 {uses} 次{' 自动批准' if a.get('auto') else ''}", ip=ip)
    return {"ok": True, "code": code, "minutes": mins, "uses": uses}


async def enroll_status(u, a, ip):
    """安装向导用：这个注册码已经接入了哪些设备。"""
    admin(u)
    h = auth._hash_code(text(a, "code", 40, True).upper())
    c = store.one("SELECT uses,expires_at FROM enroll_codes WHERE code_hash=?", h)
    return {"left": c["uses"] if c else 0, "expired": not c or c["expires_at"] < time.time(),
            "devices": [{"id": d["id"], "name": d["name"], "host": d["host"], "os_name": d["os_name"], "status": d["status"], "online": hub.online(d["id"])} for d in store.rows("SELECT * FROM devices WHERE code_hash=? ORDER BY created_at DESC LIMIT 50", h)]}


# ---------------------------------------------------------------- 临时协助：对方不安装，报一个协助码
HELP_HOURS, HELP_MAX = 8, 200


def help_allowed(u) -> bool:
    w = store.setting("help.who")
    return w == "all" or (w == "admin" and store.is_admin(u))


def help_register(b: dict, ip: str) -> dict:
    try:
        pk = str(b.get("pubkey", ""))
        if len(base64.b64decode(pk, validate=True)) != 32:
            raise ValueError
    except ValueError:
        raise HTTPException(400, "bad_pubkey")
    if store.one("SELECT COUNT(*) n FROM devices WHERE guest>0")["n"] >= HELP_MAX:
        raise HTTPException(503, "too_many_attempts")
    did, host, now = store.new_id(12), text(b, "host", 4000)[:64], int(time.time())
    while True:
        code = f"{secrets.randbelow(900_000_000) + 100_000_000}"
        h = auth._hash_code("help:" + code)
        if not store.one("SELECT 1 x FROM devices WHERE code_hash=?", h):
            break
    store.run("INSERT INTO devices (id,name,host,os,os_name,pubkey,status,version,ip,created_at,code_hash,guest,cfg) VALUES (?,?,?,?,?,?,'active',?,?,?,?,?,?)", did, host or did, host, str(b.get("os", ""))[:16], str(b.get("os_name", ""))[:128],
              pk, str(b.get("version", ""))[:32], ip, now, h, now + HELP_HOURS * 3600, json.dumps({"consent": True, "notify": True, "p2p": False}))
    auth.audit("device:" + (host or did), "help_start", target=host, detail=str(b.get("os_name", ""))[:128], ip=ip)
    return {"id": did, "code": code}


async def help_claim(u, a, ip):
    """输入协助码。码只能用一次；之后只有输入的人和管理员能看到这台电脑，每次连接仍要对方点「允许」。"""
    if not help_allowed(u):
        raise HTTPException(403, "help_off" if store.setting("help.who") == "off" else "forbidden")
    k = f"claim:{u['id']}"
    guard.throttle(k, 10, 600)
    code = re.sub(r"[\s-]", "", text(a, "code", 30, True))
    d = store.one("SELECT * FROM devices WHERE guest>? AND created_by='' AND code_hash=?", int(time.time()), auth._hash_code("help:" + code)) if re.fullmatch(r"[0-9]{9}", code) else None
    if not d or not hub.online(d["id"]) or not store.run("UPDATE devices SET created_by=?, code_hash='' WHERE id=? AND created_by=''", u["username"], d["id"]):
        guard.hit(k, 600)
        raise HTTPException(404, "bad_help_code")
    store.run("INSERT INTO grants (user_id,ttype,tid,perms,expires_at,created_by,created_at) VALUES (?,'device',?,'view,control,file',?,'help',?)", u["id"], d["id"], d["guest"], int(time.time()))
    await hub.agent(d["id"]).send({"type": "claimed", "user": u["username"]})
    auth.audit(u["username"], "help_claim", target=d["name"], detail=f"{d['os_name']} {d['ip']}", ip=ip)
    return {"ok": True, "device": d["id"], "name": d["name"]}


async def help_end(u, a, ip):
    """结束临时协助，对方的程序随即失效。"""
    d = find_device(u, text(a, "device", 128, True))
    if not d["guest"]:
        raise HTTPException(400, "bad_value:device")
    await hub.end_user_sessions(did=d["id"])
    c = hub.AGENTS.get(d["id"])
    hub.drop_guest(d["id"])
    if c:
        await c.ws.close(4003)
    auth.audit(u["username"], "help_end", target=d["name"], ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 资产（凭据保管库）
async def asset_list(u, a, ip):
    out = []
    for x in store.rows("SELECT a.*, d.name gateway FROM assets a JOIN devices d ON d.id=a.device_id ORDER BY a.grp, a.name"):
        pm = store.perms_for(u, "asset", str(x["id"]), x["grp"])
        if ("view" if store.ASSETS[x["type"]][1] == "desk" else "terminal") not in pm:
            continue
        o = {k: x[k] for k in ("id", "name", "device_id", "gateway", "host", "port", "username", "grp", "note", "hostkey", "type", "cred_id", "db")}
        cr = store.one("SELECT name,username,key FROM creds WHERE id=?", x["cred_id"]) if x["cred_id"] else None
        if cr:
            o["username"], o["cred"] = cr["username"], cr["name"]
        o.update(auth="key" if (cr or x)["key"] else "password", online=hub.online(x["device_id"]), perms=sorted(pm))
        out.append(o)
    return {"assets": out}


async def asset_save(u, a, ip):
    admin(u)
    i = integer(a, "id", 0, 1 << 31)
    dev = find_device(u, text(a, "device_id", 128, True))
    if dev["guest"]:
        raise HTTPException(400, "help_only_desktop")
    ty = text(a, "type", 12, default="ssh")
    if ty not in store.ASSETS:
        raise HTTPException(400, "bad_value:type")
    cid = integer(a, "cred_id", 0, 1 << 31)
    if cid:
        store.need(store.one("SELECT id FROM creds WHERE id=?", cid))
    v = {"name": text(a, "name", 64, True), "device_id": dev["id"], "host": text(a, "host", 253, True), "port": integer(a, "port", 1, 65535, store.ASSETS[ty][0]), "type": ty, "cred_id": cid, "db": text(a, "db", 64),
         "username": text(a, "username", 64, not cid and ty not in ("vnc", "redis", "telnet")), "grp": text(a, "grp", 40), "note": text(a, "note", 300)}
    if any(c in v["host"] for c in " /\\@"):
        raise HTTPException(400, "bad_value:host")
    old = store.need(store.one("SELECT * FROM assets WHERE id=?", i)) if i else None
    if a.get("secret"):
        v["secret"] = crypt.seal(str(a["secret"])[:4096])
        if not a.get("key"):
            v["key"] = "" if not a.get("keep_key") else (old or {}).get("key", "")
    if a.get("key") and ty == "ssh":
        v["key"] = crypt.seal(str(a["key"])[:20000])
        v.setdefault("secret", "")
    if old:
        if (old["host"], old["port"]) != (v["host"], v["port"]) or a.get("reset_hostkey"):
            v["hostkey"] = "" if ty == "ssh" else secrets.token_hex(8)  # RDP、VNC 的证书记在网关上，换标记就重新信任
        store.run("UPDATE assets SET " + ",".join(k + "=?" for k in v) + " WHERE id=?", *v.values(), i)
    else:
        v["created_at"] = int(time.time())
        i = store.run(f"INSERT INTO assets ({','.join(v)}) VALUES ({','.join('?' * len(v))})", *v.values())
    auth.audit(u["username"], "asset_save", target=v["name"], detail=f"{ty} {v['username']}@{v['host']}:{v['port']} 网关 {dev['name']}", ip=ip)
    return {"ok": True, "id": i}


async def asset_delete(u, a, ip):
    admin(u)
    x = store.need(store.one("SELECT * FROM assets WHERE id=?", integer(a, "id", 1, 1 << 31)))
    for s in store.rows("SELECT id FROM rsessions WHERE asset_id=? AND status<>'ended'", x["id"]):
        await hub.end_session(s["id"])
    store.run("DELETE FROM assets WHERE id=?", x["id"])
    store.run("DELETE FROM grants WHERE ttype='asset' AND tid=?", str(x["id"]))
    store.run("DELETE FROM group_grants WHERE ttype='asset' AND tid=?", str(x["id"]))
    auth.audit(u["username"], "asset_delete", target=x["name"], ip=ip)
    return {"ok": True}


async def asset_test(u, a, ip):
    """从网关测试到资产端口是否连得通。"""
    x = _asset(u, a)
    r = await hub.agent(x["device_id"]).call({"type": "probe", "name": f"{x['host']}", "max": x["port"]}, 15)
    return {"ok": bool(r.get("ok")), "ms": r.get("ms"), "error": "" if r.get("ok") else str(r.get("error") or "")[:200]}


def _asset(u, a) -> dict:
    x = store.need(store.one("SELECT * FROM assets WHERE id=?", integer(a, "id", 1, 1 << 31)))
    if not store.perms_for(u, "asset", str(x["id"]), x["grp"]):
        raise HTTPException(404, "not_found")
    return x


async def asset_rotate(u, a, ip):
    """给 SSH 资产换随机密码：登录后修改，再用新密码重新登录验证，成功才保存。"""
    admin(u)
    x = _asset(u, a)
    c = hub.secret_of(x)
    if x["type"] != "ssh" or c["key"] or not c["pass"]:
        raise HTTPException(400, "rotate_password_only")
    pw = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789") for _ in range(20)) + "-" + str(secrets.randbelow(90) + 10)
    store.run("UPDATE assets SET note=note WHERE id=?", x["id"])
    # 先把新密码存成待生效，改完却没收到回复时还能找回来
    auth.set_setting(f"rotate.{x['id']}", crypt.seal(pw))
    r = await hub.agent(x["device_id"]).call({"type": "rotate", "name": pw, "opts": {"ssh": {"host": x["host"], "port": x["port"], "hostkey": x["hostkey"], **c}}}, 60)
    auth.audit(u["username"], "asset_rotate" if r.get("ok") else "asset_rotate_failed", target=x["name"], detail="" if r.get("ok") else str(r.get("error"))[:200], ip=ip)
    if not r.get("ok"):
        raise HTTPException(502, str(r.get("error") or "agent_error")[:200])
    store.run("UPDATE assets SET username=?, secret=?, key='', cred_id=0 WHERE id=?", c["user"], crypt.seal(pw), x["id"])
    store.run("DELETE FROM settings WHERE key=?", f"rotate.{x['id']}")
    return {"ok": True, "asset": x["name"]}


async def asset_reveal(u, a, ip):
    """超级管理员取出资产密码（平台不可用时的应急手段），留审计。"""
    superadmin(u)
    x = _asset(u, a)
    c = hub.secret_of(x)
    pend = auth.get_setting(f"rotate.{x['id']}", "")
    auth.audit(u["username"], "asset_reveal", target=x["name"], ip=ip)
    return {"username": c["user"], "password": c["pass"], "key": c["key"], "pending": crypt.unseal(pend) if pend else ""}


CSV_COLS = ("name", "type", "host", "port", "username", "password", "gateway", "group", "note", "database")


async def asset_import(u, a, ip):
    """CSV 批量导入。同名资产会更新；整批先校验，有错就一条都不写。"""
    import csv
    import io
    admin(u)
    rd = csv.DictReader(io.StringIO(text(a, "csv", 400000, True).lstrip("\ufeff")))
    if not rd.fieldnames or not {"name", "host", "gateway"} <= {str(f).strip().lower() for f in rd.fieldnames}:
        raise HTTPException(400, "bad_csv")
    todo, err = [], []
    for n, r in enumerate(rd, 2):
        r = {str(k).strip().lower(): str(v or "").strip() for k, v in r.items() if k}
        if not any(r.values()):
            continue
        try:
            d = find_device(u, r.get("gateway", ""))
            ty = (r.get("type") or "ssh").lower()
            if ty not in store.ASSETS or not r.get("name") or not r.get("host"):
                raise HTTPException(400, "bad_value:" + ("type" if ty not in store.ASSETS else "name" if not r.get("name") else "host"))
            old = store.one("SELECT id FROM assets WHERE name=?", r["name"])
            todo.append({"id": old["id"] if old else 0, "name": r["name"], "type": ty, "device_id": d["id"], "host": r["host"], "port": r.get("port") or store.ASSETS[ty][0], "username": r.get("username", ""), "secret": r.get("password", ""),
                         "grp": r.get("group", ""), "note": r.get("note", ""), "db": r.get("database", "")})
            integer(todo[-1], "port", 1, 65535)
        except HTTPException as e:
            err.append({"line": n, "error": e.detail})
        if len(todo) > 1000:
            raise HTTPException(400, "too_many_rows")
    if err or not todo:
        return {"ok": False, "errors": err[:50], "count": 0}
    for t in todo:
        await asset_save(u, t, ip)
    return {"ok": True, "count": len(todo), "errors": []}


async def cred_list(u, a, ip):
    admin(u)
    return {"creds": [{**{k: c[k] for k in ("id", "name", "username", "note", "created_at")}, "auth": "key" if c["key"] else "password", "used": c["n"]}
                      for c in store.rows("SELECT c.*, (SELECT COUNT(*) FROM assets WHERE cred_id=c.id) n FROM creds c ORDER BY name")]}


async def cred_save(u, a, ip):
    admin(u)
    i = integer(a, "id", 0, 1 << 31)
    v = {"name": text(a, "name", 64, True), "username": text(a, "username", 64), "note": text(a, "note", 300)}
    if store.one("SELECT 1 x FROM creds WHERE name=? AND id<>?", v["name"], i):
        raise HTTPException(409, "name_taken")
    if a.get("secret"):
        v["secret"] = crypt.seal(str(a["secret"])[:4096])
        if not a.get("key") and not a.get("keep_key"):
            v["key"] = ""
    if a.get("key"):
        v["key"] = crypt.seal(str(a["key"])[:20000])
        v.setdefault("secret", "")
    if i:
        store.need(store.one("SELECT id FROM creds WHERE id=?", i))
        store.run("UPDATE creds SET " + ",".join(k + "=?" for k in v) + " WHERE id=?", *v.values(), i)
    else:
        v["created_at"] = int(time.time())
        i = store.run(f"INSERT INTO creds ({','.join(v)}) VALUES ({','.join('?' * len(v))})", *v.values())
    auth.audit(u["username"], "cred_save", target=v["name"], detail=v["username"], ip=ip)
    return {"ok": True, "id": i}


async def cred_delete(u, a, ip):
    admin(u)
    c = store.need(store.one("SELECT * FROM creds WHERE id=?", integer(a, "id", 1, 1 << 31)))
    if store.one("SELECT 1 x FROM assets WHERE cred_id=?", c["id"]):
        raise HTTPException(409, "cred_in_use")
    store.run("DELETE FROM creds WHERE id=?", c["id"])
    auth.audit(u["username"], "cred_delete", target=c["name"], ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 访问策略
async def policy_list(u, a, ip):
    viewer(u)
    out = []
    for p in store.rows("SELECT * FROM policies ORDER BY id"):
        us, ts = json.loads(p["users"]), json.loads(p["targets"])
        out.append({**p, "users": us, "targets": ts, "rules": json.loads(p["rules"]), "who": [_who_name(x) for x in us], "what": [i18n.detail(target_name(*x.split(":", 1))) for x in ts]})
    return {"policies": out, "tz": store.setting("system.tz"), "now": f"{datetime.now(store.tz()):%Y-%m-%d %H:%M}"}


def _who_name(x: str) -> str:
    k, v = x.split(":", 1)
    if k == "ugroup":
        return i18n.detail("用户组「" + v + "」")
    r = auth.get_user_by_id(int(v)) if v.isdigit() else None
    return r["username"] if r else i18n.detail("（已删除）")


def _scope(a) -> tuple[list[str], list[str]]:
    """策略和命令规则适用的人、目标；空表示全部"""
    us, ts = [str(x)[:80] for x in a.get("users") or []][:200], [str(x)[:160] for x in a.get("targets") or []][:500]
    if any(x.partition(":")[0] not in ("user", "ugroup") or ":" not in x for x in us) or any(x.partition(":")[0] not in ("device", "asset", "group") or ":" not in x for x in ts):
        raise HTTPException(400, "bad_value:scope")
    return us, ts


async def policy_save(u, a, ip):
    admin(u)
    i = integer(a, "id", 0, 1 << 31)
    r = dict(a.get("rules") or {})
    us, ts = _scope(a)
    days = sorted({int(d) for d in r.get("days") or [] if str(d).isdigit() and int(d) < 7})
    out = {k: True for k in store.FLAGS if r.get(k)}
    if days and len(days) < 7:
        out["days"] = days
    for k in ("from", "to"):
        v = str(r.get(k) or "")
        if v:
            if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d|24:00", v):
                raise HTTPException(400, "bad_value:" + k)
            out[k] = v
    nets = [x.strip() for x in (r.get("cidrs") if isinstance(r.get("cidrs"), list) else str(r.get("cidrs") or "").replace(",", "\n").splitlines()) if str(x).strip()][:50]
    for x in nets:
        try:
            ip_network(x, strict=False)
        except ValueError:
            raise HTTPException(400, "bad_value:cidrs")
    if nets:
        out["cidrs"] = nets
    m = integer(r, "max_minutes", 0, 10080, 0)
    if m:
        out["max_minutes"] = max(5, m)
    su = text(r, "shell_user", 32)
    if su:
        if not re.fullmatch(r"[A-Za-z_][\w.-]{0,31}", su) or su == "root":
            raise HTTPException(400, "bad_value:shell_user")
        out["shell_user"] = su
        if r.get("nonet"):
            out["nonet"] = True
    n = text(a, "name", 64, True)
    v = (n, int(a.get("enabled", True) not in (False, 0, "0")), json.dumps(us), json.dumps(ts), json.dumps(out))
    if i:
        store.need(store.one("SELECT id FROM policies WHERE id=?", i))
        store.run("UPDATE policies SET name=?,enabled=?,users=?,targets=?,rules=? WHERE id=?", *v, i)
    else:
        i = store.run("INSERT INTO policies (name,enabled,users,targets,rules,created_by,created_at) VALUES (?,?,?,?,?,?,?)", *v, u["username"], int(time.time()))
    auth.audit(u["username"], "policy_save", target=n, detail=json.dumps(out)[:400], ip=ip)
    await hub.recheck_live()
    return {"ok": True, "id": i}


async def policy_delete(u, a, ip):
    admin(u)
    p = store.need(store.one("SELECT * FROM policies WHERE id=?", integer(a, "id", 1, 1 << 31)))
    store.run("DELETE FROM policies WHERE id=?", p["id"])
    auth.audit(u["username"], "policy_delete", target=p["name"], ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 授权与申请
def target_name(tt: str, tid: str) -> str:
    if tt == "group":
        return "分组「" + tid + "」"
    r = store.one("SELECT name FROM devices WHERE id=?", tid) if tt == "device" else store.one("SELECT name FROM assets WHERE id=?", tid)
    return r["name"] if r else "（已删除）"


def _target(a: dict) -> tuple[str, str]:
    tt, tid = text(a, "ttype", 10, True), text(a, "tid", 128, True)
    if tt == "device":
        d = store.one("SELECT id FROM devices WHERE guest=0 AND (id=? OR name=?)", tid, tid)
        tid = store.need(d)["id"]
    elif tt == "asset":
        d = store.one("SELECT id FROM assets WHERE id=? OR name=?", tid, tid)
        tid = str(store.need(d)["id"])
    elif tt != "group":
        raise HTTPException(400, "bad_value:ttype")
    return tt, tid


def _perms(a: dict) -> str:
    p = a.get("perms")
    p = p.split(",") if isinstance(p, str) else p or []
    p = [x for x in store.PERMS if x in p]
    if not p:
        raise HTTPException(400, "missing:perms")
    return ",".join(p)


def find_user(a: dict) -> dict:
    x = str(a.get("user_id") or a.get("user") or "")
    n = int(x) if x.isascii() and x.isdigit() and len(x) < 12 else 0
    u = auth.get_user_by_id(n) if a.get("user_id") else auth.get_user_by_name(x) or auth.get_user_by_id(n)
    if not u:
        raise HTTPException(404, "user_not_found")
    return u


async def grant_list(u, a, ip):
    adm = store.is_admin(u)
    r = store.rows("SELECT g.*, us.username FROM grants g JOIN users us ON us.id=g.user_id WHERE (? OR g.user_id=?) ORDER BY g.id DESC LIMIT 500", int(adm), u["id"])
    for x in r:
        x["id"] = str(x["id"])
    gs = store.groups_of(u["id"])
    r = [{**x, "id": "g" + str(x["id"]), "username": i18n.detail("用户组「" + x["ugrp"] + "」")} for x in store.rows("SELECT * FROM group_grants ORDER BY id DESC LIMIT 500") if adm or x["ugrp"] in gs] + r
    now = time.time()
    return {"grants": [{**x, "target": i18n.detail(target_name(x["ttype"], x["tid"])), "expired": bool(x["expires_at"] and x["expires_at"] < now)} for x in r]}


async def grant_create(u, a, ip):
    admin(u)
    ug = text(a, "ugroup", 40)
    who = {"username": "用户组「" + ug + "」"} if ug else find_user(a)
    tt, tid = _target(a)
    p, mins = _perms(a), integer(a, "minutes", 0, 525600, 0)
    exp = int(time.time()) + mins * 60 if mins else 0
    i = store.run("INSERT INTO group_grants (ugrp,ttype,tid,perms,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?,?)", ug, tt, tid, p, exp, u["username"], int(time.time())) if ug else store.run(
        "INSERT INTO grants (user_id,ttype,tid,perms,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?,?)", who["id"], tt, tid, p, exp, u["username"], int(time.time()))
    auth.audit(u["username"], "grant_create", target=who["username"], detail=f"{target_name(tt, tid)} {p} {'长期' if not mins else str(mins) + ' 分钟'}", ip=ip)
    return {"ok": True, "id": i}


async def grant_revoke(u, a, ip):
    admin(u)
    if str(a.get("id"))[:1] == "g":
        g = store.need(store.one("SELECT * FROM group_grants WHERE id=?", integer({"id": str(a["id"])[1:]}, "id", 1, 1 << 31)))
        store.run("DELETE FROM group_grants WHERE id=?", g["id"])
        await hub.recheck_live()
        auth.audit(u["username"], "grant_revoke", target="用户组「" + g["ugrp"] + "」", detail=target_name(g["ttype"], g["tid"]), ip=ip)
        return {"ok": True}
    g = store.need(store.one("SELECT * FROM grants WHERE id=?", integer(a, "id", 1, 1 << 31)))
    store.run("DELETE FROM grants WHERE id=?", g["id"])
    w = auth.get_user_by_id(g["user_id"])
    await hub.recheck_user(g["user_id"])
    auth.audit(u["username"], "grant_revoke", target=w["username"] if w else "", detail=target_name(g["ttype"], g["tid"]), ip=ip)
    return {"ok": True}


async def request_list(u, a, ip):
    adm = store.is_admin(u)
    r = store.rows("SELECT r.*, us.username FROM requests r JOIN users us ON us.id=r.user_id WHERE (? OR r.user_id=?) ORDER BY (r.status='pending') DESC, r.id DESC LIMIT 200", int(adm), u["id"])
    return {"requests": [{**x, "target": i18n.detail(target_name(x["ttype"], x["tid"]))} for x in r]}


async def request_targets(u, a, ip):
    """申请访问时可选的目标：只给名称，不暴露地址等细节。"""
    return {"targets": [{"ttype": "device", "tid": d["id"], "name": d["name"]} for d in store.rows("SELECT id,name FROM devices WHERE status='active' AND guest=0 ORDER BY name")]
            + [{"ttype": "asset", "tid": str(d["id"]), "name": d["name"] + i18n.detail("（SSH）")} for d in store.rows("SELECT id,name FROM assets ORDER BY name")]}


async def request_create(u, a, ip):
    tt, tid = _target(a)
    if store.one("SELECT COUNT(*) n FROM requests WHERE user_id=? AND status='pending'", u["id"])["n"] >= 10:
        raise HTTPException(429, "too_many_requests")
    i = store.run("INSERT INTO requests (user_id,ttype,tid,perms,minutes,reason,created_at) VALUES (?,?,?,?,?,?,?)", u["id"], tt, tid, _perms(a),
                  integer(a, "minutes", 10, 43200, 120), text(a, "reason", 300, True), int(time.time()))
    auth.audit(u["username"], "request_create", target=target_name(tt, tid), detail=text(a, "reason", 300), ip=ip)
    notify.fire("request", "新的访问申请", f"{u['username']} → {target_name(tt, tid)}\n{text(a, 'reason', 300)}")
    return {"ok": True, "id": i}


async def request_decide(u, a, ip):
    admin(u)
    r = store.need(store.one("SELECT * FROM requests WHERE id=? AND status='pending'", integer(a, "id", 1, 1 << 31)))
    ok = bool(a.get("approve"))
    if r["user_id"] == u["id"]:
        raise HTTPException(403, "self_approve")
    if not store.run("UPDATE requests SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'", "approved" if ok else "rejected", u["username"], int(time.time()), r["id"]):
        raise HTTPException(409, "already_decided")
    w = auth.get_user_by_id(r["user_id"])
    if ok:
        store.run("INSERT INTO grants (user_id,ttype,tid,perms,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?,?)", r["user_id"], r["ttype"], r["tid"], r["perms"],
                  int(time.time()) + r["minutes"] * 60, u["username"], int(time.time()))
    auth.audit(u["username"], "request_approve" if ok else "request_reject", target=w["username"] if w else "", detail=f"{target_name(r['ttype'], r['tid'])} {r['perms']} {r['minutes']} 分钟", ip=ip)
    return {"ok": True, "approved": ok}


# ---------------------------------------------------------------- 会话与录像
async def session_list(u, a, ip):
    adm, lim, off = sees_all(u), integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0)
    w, p = ["(? OR user_id=?)"], [int(adm), u["id"]]
    if a.get("live"):
        w.append("status<>'ended'")
    q = text(a, "q", 80)
    if q:
        w.append("(username LIKE ? OR target LIKE ? OR id=?)")
        p += [f"%{q}%", f"%{q}%", q]
    if a.get("kind"):
        w.append("kind=?")
        p.append(text(a, "kind", 12))
    wh = " AND ".join(w)
    return {"sessions": store.rows(f"SELECT id,username,kind,device_id,target,path,ro,rec,p2p,status,reason,note,watch,ip,created_at,ended_at,seconds,up,down,rec_size,(SELECT COUNT(*) FROM commands WHERE sid=rsessions.id) cmds,rec_keep,summary<>'' has_summary FROM rsessions WHERE {wh} ORDER BY created_at DESC LIMIT ? OFFSET ?", *p, lim, off),
            "total": store.one(f"SELECT COUNT(*) n FROM rsessions WHERE {wh}", *p)["n"], "rec_level": rec_level(u)}


def own_session(u, sid: str) -> dict:
    s = store.one("SELECT * FROM rsessions WHERE id=?", sid)
    if not s or (s["user_id"] != u["id"] and not sees_all(u)):
        raise HTTPException(404, "not_found")
    return s


async def session_end(u, a, ip):
    s = own_session(u, text(a, "id", 40, True))
    if s["user_id"] != u["id"]:
        admin(u)
    await hub.end_session(s["id"])
    auth.audit(u["username"], "session_terminate", target=s["target"], detail=f"会话 {s['id']}（{s['username']}）", ip=ip)
    return {"ok": True}


REC_LV = {"none": 0, "own": 1, "all": 2, "manage": 3}


def rec_level(u: dict) -> int:
    """录像权限：0 不能看，1 只看自己的，2 看全部，3 看全部并可删除。人员上单独设置的优先，其余按角色取设置里的默认值"""
    if u["role"] == auth.ROLE_SUPER:
        return 3
    x = u.get("rec_perm") if "rec_perm" in u.keys() else (store.one("SELECT rec_perm FROM users WHERE id=?", u["id"]) or {}).get("rec_perm")
    v = REC_LV.get(x or "", -1)
    if v < 0:
        v = REC_LV[store.setting("rec.admin_perm")] if store.is_admin(u) else 2 if u["role"] == auth.ROLE_AUDIT else REC_LV[store.setting("rec.user_perm")]
    return v if sees_all(u) else min(v, 1)


def rec_session(u: dict, sid: str) -> dict:
    """有权看录像的会话"""
    s, lv = store.one("SELECT * FROM rsessions WHERE id=?", sid), rec_level(u)
    if not s or not (lv >= 2 or lv == 1 and s["user_id"] == u["id"]):
        raise HTTPException(404, "not_found")
    return s


async def recording_list(u, a, ip):
    """录像管理：按条件筛选，附总量"""
    lv, lim, off, now = rec_level(u), integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0), int(time.time())
    if not lv:
        raise HTTPException(403, "forbidden")
    w, p = ["rec_size>0"], []
    if lv < 2:
        w.append("user_id=?")
        p.append(u["id"])
    q, kd, at = text(a, "q", 80), text(a, "kind", 12), text(a, "where", 12)
    if q:
        w.append("(username LIKE ? OR target LIKE ? OR id=?)")
        p += [f"%{q}%", f"%{q}%", q]
    if kd:
        w.append("kind IN ('desktop','rdp','vnc')" if kd == "desktop" else "kind NOT IN ('desktop','rdp','vnc')")
    if at:
        w.append({"local": "rec_store=''", "cloud": "rec_store<>''", "fail": "rec_err<>''", "keep": "rec_keep=1"}.get(at, "1=1"))
    d = integer(a, "days", 0, 3660, 0)
    if d:
        w.append("created_at>?")
        p.append(now - d * 86400)
    wh = " AND ".join(w)
    t = store.one(f"SELECT COUNT(*) n, COALESCE(SUM(rec_size),0) b FROM rsessions WHERE {wh}", *p)
    order = {"size": "rec_size DESC", "old": "created_at"}.get(text(a, "sort", 8), "created_at DESC")
    rs = store.rows(f"SELECT id,user_id,username,kind,target,status,created_at,ended_at,seconds,rec_size,rec_local,rec_store,rec_keep,rec_err,rec_parts,summary<>'' has_summary FROM rsessions WHERE {wh} ORDER BY {order} LIMIT ? OFFSET ?", *p, lim, off)
    days = store.setting_int("rec.retention_days")
    for r in rs:
        r["can_delete"] = lv == 3 and not r["rec_keep"] and (r["user_id"] != u["id"] or u["role"] == auth.ROLE_SUPER)
        r["expires"] = r["created_at"] + days * 86400 if days and not r["rec_keep"] else 0
        r["busy"] = r["id"] in cloud.BUSY
        r["partial"] = r["rec_parts"] == 1
        if not sees_all(u):
            r["rec_err"] = ""
        del r["user_id"]
    return {"items": rs, "total": t["n"], "bytes": t["b"], "level": lv, "store": store.setting("rec.store"), "stores": cloud.NAMES}


def _ids(a: dict) -> list[str]:
    v = a.get("ids") if isinstance(a.get("ids"), list) else [a.get("id")]
    v = list(dict.fromkeys(str(x) for x in v if x))
    if not v or len(v) > 200:
        raise HTTPException(400, "bad_value:ids")
    return v


def _rec_manage(u: dict, sid: str) -> dict:
    if rec_level(u) < 3:
        raise HTTPException(403, "forbidden")
    s = store.need(store.one("SELECT * FROM rsessions WHERE id=? AND rec_size>0", sid))
    if s["user_id"] == u["id"] and u["role"] != auth.ROLE_SUPER:  # 不能抹掉自己的操作记录
        raise HTTPException(403, "own_recording")
    return s


async def recording_delete(u, a, ip):
    """删除录像：本机和网盘上的一起删。必须写原因，留在审计里"""
    ss, why = [_rec_manage(u, x) for x in _ids(a)], text(a, "reason", 200, True)
    n, fail = 0, []
    for s in ss:
        e = "locked" if s["rec_keep"] else await cloud.remove(s, bool(a.get("force")))
        if e:
            fail.append({"id": s["id"], "target": s["target"], "error": e})
            continue
        n += 1
        auth.audit(u["username"], "recording_delete", target=s["target"], detail=f"{s['id']}（{s['username']}）{why}", ip=ip)
    return {"ok": not fail, "deleted": n, "failed": fail}


async def recording_keep(u, a, ip):
    """锁定的录像不会到期删除，也不能手动删除"""
    on, ss = bool(a.get("on")), [_rec_manage(u, x) for x in _ids(a)]
    for s in ss:
        store.run("UPDATE rsessions SET rec_keep=? WHERE id=?", int(on), s["id"])
        auth.audit(u["username"], "recording_keep" if on else "recording_unkeep", target=s["target"], detail=s["id"], ip=ip)
    return {"ok": True}


async def recording_upload(u, a, ip):
    """立即重试上传失败的录像"""
    if rec_level(u) < 3:
        raise HTTPException(403, "forbidden")
    if store.setting("rec.store") == "local":
        raise HTTPException(409, "store_not_ready")
    n = store.run("UPDATE rsessions SET rec_next=0, rec_tries=0, rec_err='' WHERE rec_size>0 AND rec_store='' AND rec_err<>''")
    auth.audit(u["username"], "recording_upload", detail=str(n), ip=ip)
    return {"ok": True, "n": n, "hold": cloud.why_hold()}


async def rec_store_status(u, a, ip):
    admin(u)
    return await cloud.status(guard.ORIGIN.get())


def _store(a: dict) -> str:
    k = text(a, "store", 12, True)
    if k not in cloud.DRV:
        raise HTTPException(400, "bad_value:store")
    return k


async def rec_store_connect(u, a, ip):
    superadmin(u)
    return {"url": cloud.connect(_store(a), guard.ORIGIN.get(), u["username"])}


async def rec_store_test(u, a, ip):
    superadmin(u)
    k = _store(a)
    r = await cloud.test(k)
    auth.audit(u["username"], "rec_store_test", target=cloud.NAMES[k], detail="" if r.get("ok") else str(r.get("error"))[:200], ip=ip)
    return r


async def rec_store_disconnect(u, a, ip):
    superadmin(u)
    k = _store(a)
    store.run("DELETE FROM cloud_auth WHERE store=?", k)
    auth.audit(u["username"], "rec_store_disconnect", target=cloud.NAMES[k], ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 用本机的面容、指纹解锁远端 Windows
# 生物特征数据不会离开操作者的设备。这里存的是操作者自己的 Windows 登录密码（加密），验证过身份才代填，只在锁屏界面生效
def _unlock_dev(u: dict, a: dict) -> dict:
    d = find_device(u, text(a, "device", 128, True), "control")
    if "unlock" not in (json.loads(d["metrics"] or "{}").get("caps") or []):
        raise HTTPException(409, "unlock_unsupported")
    return d


async def unlock_save(u, a, ip):
    d, s = _unlock_dev(u, a), str(a.get("secret") or "")
    if not 1 <= len(s) <= 128 or any(ord(c) < 32 for c in s):
        raise HTTPException(400, "bad_value:secret")
    store.run("INSERT INTO unlocks (user_id,device_id,secret,updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id,device_id) DO UPDATE SET secret=excluded.secret, updated_at=excluded.updated_at", u["id"], d["id"], crypt.seal(s), int(time.time()))
    auth.audit(u["username"], "unlock_save", target=d["name"], ip=ip)
    return {"ok": True}


async def unlock_forget(u, a, ip):
    n = store.run("DELETE FROM unlocks WHERE user_id=? AND device_id=?", u["id"], text(a, "device", 128, True))
    if n:
        auth.audit(u["username"], "unlock_forget", target=target_name("device", text(a, "device", 128)), ip=ip)
    return {"ok": True}


async def unlock_run(u, a, ip):
    s = store.need(store.one("SELECT * FROM rsessions WHERE id=? AND user_id=? AND status='live' AND kind='desktop' AND ro=0", text(a, "sid", 40, True), u["id"]))
    d = _unlock_dev(u, {"device": s["device_id"]})
    x = store.need(store.one("SELECT secret FROM unlocks WHERE user_id=? AND device_id=?", u["id"], d["id"]))
    r = await hub.agent(d["id"]).call({"type": "unlock", "sid": s["id"], "data": crypt.unseal(x["secret"])}, 15)
    if not r.get("ok"):
        raise HTTPException(409, "not_locked" if r.get("error") == "not_locked" else "unlock_failed")
    auth.audit(u["username"], "device_unlock", target=d["name"], detail=f"会话 {s['id']}", ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 诊断与命令
DIAGS = {"system": "系统概况", "processes": "进程占用", "disk": "磁盘", "services": "服务", "network": "网络", "events": "错误日志", "logins": "登录记录", "updates": "系统更新"}


async def run_diag(u, a, ip):
    d = find_device(u, text(a, "device", 128, True), "terminal")
    n = text(a, "name", 20, True)
    if n not in DIAGS:
        raise HTTPException(400, "bad_value:name")
    gate(u, d, ip)
    r = await hub.agent(d["id"]).call({"type": "diag", "name": n}, 75)
    auth.audit(u["username"], "diag", target=d["name"], detail=DIAGS[n], ip=ip)
    if not r.get("ok"):
        raise HTTPException(502, str(r.get("error") or "agent_error")[:200])
    return {"device": d["name"], "name": i18n.tr(DIAGS[n]), "output": crypt.redact(str(r.get("output", "")))}


async def _exec(who: str, uid: int, d: dict, cmd: str, shell: str, t: int, ip: str) -> dict:
    me = auth.get_user_by_id(uid)
    pol = store.policy_for(me, "device", d["id"], d["grp"], ip) if me else {"shell_user": "", "nonet": False}
    o, caps = store.cmd_opts(me, "device", d["id"], d["grp"]) if me else {"deny": store.deny_rules()}, json.loads(d["metrics"] or "{}").get("caps") or []
    if pol["shell_user"]:
        if "sandbox" not in caps:
            raise HTTPException(409, "sandbox_unsupported")
        o.update(shell_user=pol["shell_user"], nonet=pol["nonet"])
    if "guard" not in caps and me:
        if o["strict"]:
            raise HTTPException(409, "agent_too_old")
        o["deny"] += o["review"]
    r = await hub.agent(d["id"]).call({"type": "exec", "cmd": cmd, "shell": shell, "timeout": t, "opts": o}, t + 15)
    blocked = r.get("error") in ("command_blocked", "command_not_allowed", "command_review")
    auth.audit(who, "command_blocked" if blocked else "command_run", target=d["name"], detail=crypt.redact(cmd), ip=ip)
    hub.log_command({"id": "", "user_id": uid, "username": who, "target": d["name"], "kind": "exec", "ip": ip}, crypt.redact(cmd)[:2000], 2 if blocked else min(1, store.command_level(cmd) or int(store.alert_hit(uid, "device", d["id"], cmd))), 0)
    return {**r, "blocked": blocked, "output": crypt.redact(str(r.get("output") or ""))}


async def run_command(u, a, ip):
    d = find_device(u, text(a, "device", 128, True), "terminal")
    cmd, t = text(a, "command", 8000, True), integer(a, "timeout", 1, 600, 60)
    gate(u, d, ip)
    r = await _exec(u["username"], u["id"], d, cmd, text(a, "shell", 12), t, ip)
    if not r.get("ok"):
        raise HTTPException(400 if r["blocked"] else 502, (str(r.get("error") or "agent_error") + ("\n" + r["output"] if r["output"] else ""))[:2000])
    return {"device": d["name"], "exit_code": r.get("code"), "output": r["output"]}


async def _manage(u, a, ip, m: dict, timeout: int = 30) -> tuple[dict, dict]:
    """后台系统管理：和执行命令同一个权限、同样受访问策略约束。"""
    d = find_device(u, text(a, "device", 128, True), "terminal")
    gate(u, d, ip)
    if store.policy_for(u, "device", d["id"], d["grp"], ip)["shell_user"]:  # 只给了受限账号的人，不能借系统管理以 root 身份操作
        raise HTTPException(403, "restricted_shell")
    c = hub.agent(d["id"])
    if "manage" not in (json.loads(d["metrics"] or "{}").get("caps") or []):
        raise HTTPException(409, "agent_too_old")
    r = await c.call(m, timeout)
    if not r.get("ok"):
        raise HTTPException(502, str(r.get("error") or "agent_error")[:300])
    return d, r


def _items(r: dict, spec: dict) -> list[dict]:
    """受控端上报的内容按字段和类型收紧"""
    return [{k: str(x.get(k) or "")[:n] if isinstance(n, int) else n(x.get(k)) for k, n in spec.items()} for x in (r.get("items") if isinstance(r.get("items"), list) else [])[:2000] if isinstance(x, dict)]


async def proc_list(u, a, ip):
    num = lambda v: v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0  # noqa: E731
    d, r = await _manage(u, a, ip, {"type": "procs"})
    q, lim, L = text(a, "q", 80).lower(), integer(a, "limit", 1, 2000, 2000), _items(r, {"pid": num, "name": 260, "user": 100, "cpu": num, "mem": num, "path": 500})
    L = [x for x in L if q in (x["name"] + x["path"] + x["user"] + str(x["pid"])).lower()]
    return {"device": d["name"], "total": len(L), "items": L[:lim]}


async def proc_kill(u, a, ip):
    """结束进程。要同时给出 PID 和名称，对不上就不动手。"""
    pid, name = integer(a, "pid", 1, 1 << 31), text(a, "name", 260, True)
    d, _ = await _manage(u, a, ip, {"type": "kill", "pid": pid, "name": name})
    auth.audit(u["username"], "proc_kill", target=d["name"], detail=f"{name} ({pid})", ip=ip)
    return {"ok": True}


async def service_list(u, a, ip):
    d, r = await _manage(u, a, ip, {"type": "services"}, 60)
    q, L = text(a, "q", 80).lower(), _items(r, {"name": 260, "title": 300, "state": 10, "auto": bool})
    L = [x for x in L if q in (x["name"] + x["title"]).lower()]
    return {"device": d["name"], "total": len(L), "items": sorted(L, key=lambda x: (x["state"] != "running", x["title"].lower()))}


async def service_set(u, a, ip):
    name, act = text(a, "name", 260, True), text(a, "action", 10, True)
    if act not in ("start", "stop", "restart"):
        raise HTTPException(400, "bad_value:action")
    d, _ = await _manage(u, a, ip, {"type": "service", "name": name, "cmd": act}, 90)
    auth.audit(u["username"], "service_set", target=d["name"], detail=f"{act} {name}", ip=ip)
    return {"ok": True}


POWER = {"reboot": "重启", "shutdown": "关机", "logoff": "注销", "wake": "远程开机"}


async def device_power(u, a, ip):
    """电源操作。远程开机由同一局域网里在线的另一台设备代发唤醒包。"""
    d = find_device(u, text(a, "device", 128, True), "control")
    act = text(a, "action", 10, True)
    if act not in POWER:
        raise HTTPException(400, "bad_value:action")
    if "terminal" not in store.perms_for(u, "device", d["id"], d["grp"]):
        raise HTTPException(403, "no_permission")
    gate(u, d, ip)
    if act == "wake":
        mine = json.loads(d["net"] or "[]")
        via = None
        for x in store.rows("SELECT * FROM devices WHERE status='active' AND guest=0 AND id<>? AND ip=?", d["id"], d["ip"]):  # 出口地址相同才可能在同一处
            if hub.online(x["id"]) and any(_same_net(p["ip"], q["ip"]) for p in mine for q in json.loads(x["net"] or "[]")):
                via = x
                break
        if hub.online(d["id"]):
            raise HTTPException(400, "already_online")
        if not mine or not via:
            raise HTTPException(409, "no_wake_helper")
        r = await hub.agent(via["id"]).call({"type": "wake", "macs": [p["mac"] for p in mine if p["mac"]]}, 15)
    else:
        r = await hub.agent(d["id"]).call({"type": "power", "name": act}, 20)
    auth.audit(u["username"], "device_power", target=d["name"], detail=POWER[act], ip=ip)
    if not r.get("ok"):
        raise HTTPException(502, "agent_too_old" if r.get("error") == "unknown" else str(r.get("error") or "agent_error")[:200])
    return {"ok": True, "device": d["name"], "action": i18n.tr(POWER[act])}


def _same_net(a: str, b: str) -> bool:
    try:
        return ip_address(a) in ip_network(b + "/24", strict=False)
    except ValueError:
        return False


async def screenshot(u, a, ip):
    d = find_device(u, text(a, "device", 128, True), "view")
    gate(u, d, ip)
    r = await hub.agent(d["id"]).call({"type": "screenshot", "max": integer(a, "max", 320, 2560, 1568), "display": integer(a, "display", 0, 15, 0)}, 20)
    if not r.get("ok"):
        raise HTTPException(502, str(r.get("error") or "agent_error")[:200])
    auth.audit(u["username"], "screenshot", target=d["name"], ip=ip)
    return {"device": d["name"], "w": r["w"], "h": r["h"], "jpeg": r["jpeg"]}


# ---------------------------------------------------------------- 用户
USER_COLS = "id,username,name,note,email,role,status,totp_enabled,created_at,last_login,grps,locked_until,expires_at,must_change_pw,rec_perm"


def _user_public(x: dict) -> dict:
    now = time.time()
    x["locked"] = x.pop("locked_until") > now
    return {**x, "passkeys": auth.passkey_count(x["id"]), "expired": auth.expired(x), "invited": bool(store.one("SELECT 1 x FROM invites WHERE user_id=? AND expires_at>?", x["id"], int(now)))}


async def user_list(u, a, ip):
    viewer(u)
    n = {r["user_id"]: r["n"] for r in store.rows("SELECT user_id, COUNT(*) n FROM grants WHERE expires_at=0 OR expires_at>? GROUP BY user_id", int(time.time()))}
    return {"users": [{**_user_public(x), "grants": n.get(x["id"], 0)} for x in store.rows(f"SELECT {USER_COLS} FROM users ORDER BY (status='pending') DESC, (status='disabled'), id")]}


def _groups(v) -> list[str]:
    v = v if isinstance(v, list) else str(v or "").replace("，", ",").split(",")
    return sorted({str(x).replace(",", " ").strip()[:40] for x in v if str(x).strip()})[:20]


def _join(uid: int, gs: list[str]) -> None:
    store.run("UPDATE users SET grps=? WHERE id=?", ",".join(gs), uid)
    for g in gs:
        store.run("INSERT OR IGNORE INTO ugroups (name,created_at) VALUES (?,?)", g, int(time.time()))


def _expiry(a: dict) -> int:
    """账号到期日：到那一天结束为止，按平台时区。空表示长期"""
    v = text(a, "until", 10)
    if not v:
        return 0
    try:
        t = int((datetime.combine(date.fromisoformat(v), datetime.min.time(), tzinfo=store.tz()) + timedelta(days=1)).timestamp())
    except ValueError:
        raise HTTPException(400, "bad_value:until")
    if t < time.time():
        raise HTTPException(400, "date_passed")
    return t


def _email(a: dict) -> str:
    e = text(a, "email", 128)
    if e and not re.fullmatch(r"[^@\s<>\"',;]{1,64}@[^@\s<>\"',;]{1,63}", e):
        raise HTTPException(400, "bad_value:email")
    return e


async def user_create(u, a, ip):
    """开通账号：资料、用户组、到期日、授权一次办完。invite 为真时返回邀请链接，由本人设置密码。"""
    admin(u)
    n, role = text(a, "username", 32, True), text(a, "role", 12, default="user")
    if not auth.name_ok(n):
        raise HTTPException(400, "bad_username")
    if role not in auth.ROLES or auth.role_rank(role) >= auth.role_rank(u["role"]):
        raise HTTPException(403, "peer_protected")
    if auth.name_taken(n):
        raise HTTPException(409, "username_taken")
    email, gs, exp, inv = _email(a), _groups(a.get("grps")), _expiry(a), bool(a.get("invite"))
    name, note = text(a, "name", 64), text(a, "note", 300)
    todo = []
    if a.get("targets"):
        p, mins = _perms(a), integer(a, "minutes", 0, 525600, 0)
        todo = [_target({"ttype": str(t).partition(":")[0], "tid": str(t).partition(":")[2]}) for t in list(a["targets"])[:200]]
    pw = secrets.token_urlsafe(9) + "a7"
    uid = await asyncio.to_thread(auth.create_user, n, pw, role, email, auth.ST_ACTIVE)
    await asyncio.to_thread(auth.set_password, uid, pw, True)
    store.run("UPDATE users SET name=?,note=?,expires_at=? WHERE id=?", name, note, exp, uid)
    _join(uid, gs)
    auth.audit(u["username"], "user_create", target=n, detail=" ".join(filter(None, (role, "groups=" + ",".join(gs) if gs else "", "until=" + text(a, "until", 10) if exp else ""))), ip=ip)
    for tt, tid in todo:
        store.run("INSERT INTO grants (user_id,ttype,tid,perms,expires_at,created_by,created_at) VALUES (?,?,?,?,?,?,?)", uid, tt, tid, p, int(time.time()) + mins * 60 if mins else 0, u["username"], int(time.time()))
        auth.audit(u["username"], "grant_create", target=n, detail=f"{target_name(tt, tid)} {p} {'长期' if not mins else str(mins) + ' 分钟'}", ip=ip)
    out = {"ok": True, "id": uid, "username": n}
    return {**out, **await _invite(u, uid, n, email, bool(a.get("mail")))} if inv else {**out, "temp_password": pw}


INVITE_HOURS = 72


async def _invite(u, uid: int, n: str, email: str, send: bool) -> dict:
    tk = secrets.token_urlsafe(32)
    store.run("INSERT INTO invites (token_hash,user_id,created_by,expires_at) VALUES (?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET token_hash=excluded.token_hash,created_by=excluded.created_by,expires_at=excluded.expires_at",
              auth._hash_code(tk), uid, u["username"], int(time.time()) + INVITE_HOURS * 3600)
    path, sent = "/#invite=" + tk, ""
    if send and email:
        base = (guard.hosts() or [""])[0]
        if not base or not store.setting("mail.host"):
            sent = "no"
        else:
            b = store.setting("brand.name")
            try:
                await asyncio.to_thread(notify.mail, f"[{b}] " + i18n.tr("账号邀请"), i18n.tr("账号") + f": {n}\nhttps://{base}{path}\n\n" + i18n.tr("打开链接设置密码，72 小时内有效，只能用一次。"), rcpt=email)
                sent = "yes"
            except Exception:  # noqa: BLE001  邮件发不出去不影响开通，页面上照样给出链接
                sent = "no"
    return {"invite_link": path, "hours": INVITE_HOURS, "mailed": sent}


async def user_invite(u, a, ip):
    """重新生成邀请链接：旧密码作废，本人通过链接设置新密码。"""
    admin(u)
    t = _other(u, a)
    if t["status"] != auth.ST_ACTIVE:
        raise HTTPException(409, "not_active")
    await _shut(t)
    await asyncio.to_thread(auth.set_password, t["id"], secrets.token_urlsafe(24) + "a7", True)
    auth.audit(u["username"], "user_invite", target=t["username"], ip=ip)
    return {"ok": True, "username": t["username"], **await _invite(u, t["id"], t["username"], t["email"], bool(a.get("mail")))}


def _other(u, a) -> dict:
    t = find_user(a)
    if t["id"] == u["id"]:
        raise HTTPException(400, "cannot_edit_self")
    auth.rank_guard(u, t)
    return t


async def _shut(t: dict) -> int:
    """登录、接入令牌、进行中的远程会话一并失效"""
    auth.delete_user_sessions(t["id"])
    store.run("DELETE FROM api_tokens WHERE user_id=?", t["id"])
    return await hub.end_user_sessions(uid=t["id"])


async def user_update(u, a, ip):
    admin(u)
    t = _other(u, a)
    ch = []
    for k, n in (("name", 64), ("note", 300)):
        if a.get(k) is not None and text(a, k, n) != t[k]:
            store.run(f"UPDATE users SET {k}=? WHERE id=?", text(a, k, n), t["id"])
            ch.append(k)
    if a.get("email") is not None and _email(a) != t["email"]:
        store.run("UPDATE users SET email=? WHERE id=?", _email(a), t["id"])
        ch.append("email")
    if a.get("until") is not None:
        store.run("UPDATE users SET expires_at=? WHERE id=?", _expiry(a), t["id"])
        ch.append("until=" + (text(a, "until", 10) or "-"))
    if a.get("unlock"):
        store.run("UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?", t["id"])
        ch.append("unlock")
    if a.get("grps") is not None:
        gs = _groups(a["grps"])
        _join(t["id"], gs)
        ch.append("groups=" + (",".join(gs) or "-"))
    if a.get("rec_perm") is not None and text(a, "rec_perm", 8) != t["rec_perm"]:
        superadmin(u)
        r = text(a, "rec_perm", 8)
        if r and r not in REC_LV:
            raise HTTPException(400, "bad_value:rec_perm")
        store.run("UPDATE users SET rec_perm=? WHERE id=?", r, t["id"])
        ch.append("rec_perm=" + (r or "-"))
    if a.get("role"):
        r = text(a, "role", 12)
        if r not in auth.ROLES or auth.role_rank(r) >= auth.role_rank(u["role"]):
            raise HTTPException(403, "peer_protected")
        auth.set_role(t["id"], r)
        ch.append("role=" + r)
    if a.get("status"):
        s = text(a, "status", 12)
        if s not in (auth.ST_ACTIVE, auth.ST_DISABLED):
            raise HTTPException(400, "bad_value:status")
        auth.set_status(t["id"], s, u["username"])
        ch.append("status=" + s)
        if s == auth.ST_DISABLED:
            auth.delete_user_sessions(t["id"])
            await hub.end_user_sessions(uid=t["id"])
    if not ch:
        raise HTTPException(400, "nothing_to_change")
    await hub.recheck_user(t["id"])
    auth.audit(u["username"], "user_update", target=t["username"], detail=" ".join(ch), ip=ip)
    return {"ok": True, "username": t["username"], "changed": ch}


async def user_reset(u, a, ip):
    admin(u)
    t = _other(u, a)
    pw = secrets.token_urlsafe(9) + "a7"
    await asyncio.to_thread(auth.set_password, t["id"], pw, True)
    await _shut(t)  # 重置通常意味着账号可能已泄露
    store.run("DELETE FROM invites WHERE user_id=?", t["id"])
    store.run("DELETE FROM unlocks WHERE user_id=?", t["id"])  # 拿到临时密码的人不能借它进别人的 Windows
    if a.get("clear_mfa"):
        auth.disable_totp(t["id"])
        store.run("DELETE FROM webauthn_credentials WHERE user_id=?", t["id"])
    auth.audit(u["username"], "password_reset", target=t["username"], detail="同时清除两步验证" if a.get("clear_mfa") else "", ip=ip)
    return {"ok": True, "username": t["username"], "temp_password": pw}


async def user_signout(u, a, ip):
    """登出这个账号的全部设备，断开进行中的会话。密码和授权不变。"""
    admin(u)
    t = _other(u, a)
    n = await _shut(t)
    auth.audit(u["username"], "user_signout", target=t["username"], detail=f"断开 {n} 个会话", ip=ip)
    return {"ok": True, "sessions": n}


async def user_offboard(u, a, ip):
    """离职处理：停用、下线、收回全部授权和用户组、停掉他名下的定时任务，并列出他看过明文密码的资产。记录全部保留。"""
    admin(u)
    t = _other(u, a)
    auth.set_status(t["id"], auth.ST_DISABLED)
    n = await _shut(t)
    g = store.run("DELETE FROM grants WHERE user_id=?", t["id"])
    store.run("UPDATE requests SET status='rejected', decided_by=?, decided_at=? WHERE user_id=? AND status='pending'", u["username"], int(time.time()), t["id"])
    store.run("UPDATE users SET grps='' WHERE id=?", t["id"])
    store.run("DELETE FROM invites WHERE user_id=?", t["id"])
    j = store.run("UPDATE jobs SET enabled=0 WHERE user_id=? AND enabled=1", t["id"])
    seen = [r["target"] for r in store.rows("SELECT DISTINCT target FROM audit WHERE actor=? AND action='asset_reveal' ORDER BY target", t["username"])]
    auth.audit(u["username"], "user_offboard", target=t["username"], detail=f"断开 {n} 个会话，收回 {g} 条授权，停用 {j} 个定时任务", ip=ip)
    return {"ok": True, "username": t["username"], "sessions": n, "grants": g, "jobs": j, "revealed": seen}


async def user_delete(u, a, ip):
    superadmin(u)
    t = _other(u, a)
    await hub.end_user_sessions(uid=t["id"])
    auth.delete_user(t["id"])
    auth.audit(u["username"], "user_delete", target=t["username"], ip=ip)
    return {"ok": True}


async def user_get(u, a, ip):
    """一个人的全貌：资料、近 30 天用量、登录设备。能访问什么见 access_view，做过什么见 user_activity。"""
    viewer(u)
    t = find_user(a)
    x = _user_public(store.one(f"SELECT {USER_COLS} FROM users WHERE id=?", t["id"]) or {})
    s = store.one("SELECT COUNT(*) sessions, COALESCE(SUM(seconds),0) seconds, COUNT(DISTINCT target) targets, COALESCE(SUM(rec_size>0),0) recorded FROM rsessions WHERE user_id=? AND created_at>?", t["id"], int(time.time()) - 30 * 86400)
    c = store.one("SELECT COUNT(*) commands, COALESCE(SUM(level=1),0) sensitive, COALESCE(SUM(level=2),0) blocked FROM commands WHERE user_id=? AND ts>?", t["id"], int(time.time()) - 30 * 86400)
    return {"user": x, "month": {**(s or {}), **(c or {})}, "tokens": store.one("SELECT COUNT(*) n FROM api_tokens WHERE user_id=?", t["id"])["n"],
            "logins": store.rows("SELECT ua,ip,created_at,last_seen FROM sessions WHERE user_id=? AND mfa_ok=1 AND expires_at>? ORDER BY last_seen DESC LIMIT 20", t["id"], int(time.time()))}


async def user_activity(u, a, ip):
    """一个人的操作时间线：登录、远程、文件、命令、管理操作合在一起，新的在前。"""
    viewer(u)
    t = find_user(a)
    lim, off, only = integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0), text(a, "kind", 10)
    au = "SELECT ts,action,target,detail,ip,'' sid,0 at,0 rec FROM audit WHERE actor=? AND action NOT IN ('command_run','command_blocked','command_alert')"
    cm = "SELECT ts,CASE level WHEN 2 THEN 'command_blocked' WHEN 1 THEN 'command_alert' ELSE 'command_run' END action,target,cmd detail,'' ip,sid,at,(SELECT rec_size>0 FROM rsessions WHERE id=c.sid) rec FROM commands c WHERE user_id=?"
    q, p = {"command": (cm, [t["id"]]), "file": (au + " AND action LIKE 'file_%'", [t["username"]]), "login": (au + " AND (action LIKE 'login%' OR action LIKE 'mfa%' OR action LIKE 'pass%' OR action='logout')", [t["username"]])}.get(
        only, (au + " UNION ALL " + cm, [t["username"], t["id"]]))
    r = store.rows(f"SELECT * FROM ({q}) ORDER BY ts DESC LIMIT ? OFFSET ?", *p, lim, off)
    return {"items": [{**x, "target": i18n.detail(x["target"]), "detail": x["detail"] if x["sid"] else i18n.detail(x["detail"])} for x in r], "total": store.one(f"SELECT COUNT(*) n FROM ({q})", *p)["n"]}


# ---------------------------------------------------------------- 用户组
def _json_has(tbl: str, ref: str) -> list[dict]:
    return [r for r in store.rows(f"SELECT id,users FROM {tbl}") if ref in json.loads(r["users"])]


async def ugroup_list(u, a, ip):
    viewer(u)
    now, us = int(time.time()), store.rows("SELECT id,username,name,grps,status FROM users")
    names = {r["name"]: r["note"] for r in store.rows("SELECT * FROM ugroups")}
    for g in {g for x in us for g in x["grps"].split(",") if g} | {r["ugrp"] for r in store.rows("SELECT DISTINCT ugrp FROM group_grants")}:
        names.setdefault(g, "")
    return {"groups": [{"name": g, "note": names[g], "members": [{"id": x["id"], "username": x["username"], "status": x["status"]} for x in us if g in x["grps"].split(",")],
                        "grants": store.one("SELECT COUNT(*) n FROM group_grants WHERE ugrp=? AND (expires_at=0 OR expires_at>?)", g, now)["n"], "policies": len(_json_has("policies", "ugroup:" + g)), "rules": len(_json_has("cmd_rules", "ugroup:" + g))} for g in sorted(names)]}


async def ugroup_save(u, a, ip):
    """新建、改名、调整成员。改名时授权、策略、命令规则一起跟着改。"""
    admin(u)
    old, g = text(a, "old", 40), text(a, "name", 40, True).replace(",", " ").strip()
    if g != old and (store.one("SELECT 1 x FROM ugroups WHERE name=?", g) or store.one("SELECT 1 x FROM users WHERE ','||grps||',' LIKE ?", f"%,{g},%")):
        raise HTTPException(409, "name_taken")
    ids = {int(x) for x in a.get("members") or [] if str(x).isdigit()}
    ch = []
    for x in store.rows("SELECT id,username,role,grps FROM users"):
        cur = [v for v in x["grps"].split(",") if v]
        new = sorted({v for v in cur if v not in (old, g)} | ({g} if x["id"] in ids else set()))
        if new == sorted(cur):
            continue
        if (x["id"] in ids) != (old in cur or g in cur):  # 只是改名不算调整成员
            if x["id"] != u["id"]:
                auth.rank_guard(u, x)
            elif u["role"] != auth.ROLE_SUPER:
                raise HTTPException(400, "cannot_edit_self")
            ch.append(("+" if x["id"] in ids else "-") + x["username"])
        store.run("UPDATE users SET grps=? WHERE id=?", ",".join(new), x["id"])
    if old and old != g:
        store.run("DELETE FROM ugroups WHERE name=?", old)
        store.run("UPDATE group_grants SET ugrp=? WHERE ugrp=?", g, old)
        for tbl in ("policies", "cmd_rules"):
            for r in _json_has(tbl, "ugroup:" + old):
                store.run(f"UPDATE {tbl} SET users=? WHERE id=?", json.dumps(["ugroup:" + g if x == "ugroup:" + old else x for x in json.loads(r["users"])]), r["id"])
        ch.insert(0, f"{old} → {g}")
    store.run("INSERT INTO ugroups (name,note,created_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET note=excluded.note", g, text(a, "note", 200), int(time.time()))
    await hub.recheck_live()
    auth.audit(u["username"], "ugroup_save", target=g, detail=" ".join(ch)[:400], ip=ip)
    return {"ok": True, "name": g}


async def ugroup_delete(u, a, ip):
    """删除用户组：成员退出，组授权收回。还有策略或命令规则在用的先不让删，否则限制会悄悄消失。"""
    admin(u)
    g = text(a, "name", 40, True)
    if _json_has("policies", "ugroup:" + g) or _json_has("cmd_rules", "ugroup:" + g):
        raise HTTPException(409, "group_in_use")
    for x in store.rows("SELECT id,username,role,grps FROM users WHERE ','||grps||',' LIKE ?", f"%,{g},%"):
        store.run("UPDATE users SET grps=? WHERE id=?", ",".join(v for v in x["grps"].split(",") if v != g), x["id"])
    n = store.run("DELETE FROM group_grants WHERE ugrp=?", g)
    store.run("DELETE FROM ugroups WHERE name=?", g)
    await hub.recheck_live()
    auth.audit(u["username"], "ugroup_delete", target=g, detail=f"收回 {n} 条授权", ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 设备分组：设备和资产共用，授权、策略、命令规则、定时任务都可以按分组设置
def _grp_uses(g: str) -> dict:
    ref = "group:" + g
    return {t: [r for r in store.rows(f"SELECT id,targets FROM {t}") if ref in json.loads(r["targets"])] for t in ("policies", "cmd_rules", "jobs")}


async def group_list(u, a, ip):
    viewer(u)
    now, out = int(time.time()), {r["name"]: {**r, "devices": [], "assets": []} for r in store.rows("SELECT name,note FROM groups ORDER BY name")}
    for t in ("devices", "assets"):
        for r in store.rows(f"SELECT id,name,grp FROM {t} WHERE grp<>''" + (" AND guest=0" if t == "devices" else "") + " ORDER BY name"):
            out.setdefault(r["grp"], {"name": r["grp"], "note": "", "devices": [], "assets": []})[t].append({"id": r["id"], "name": r["name"]})
    for g, x in out.items():
        w = "ttype='group' AND tid=? AND (expires_at=0 OR expires_at>?)"
        x["grants"] = store.one(f"SELECT (SELECT COUNT(*) FROM grants WHERE {w}) + (SELECT COUNT(*) FROM group_grants WHERE {w}) n", g, now, g, now)["n"]
        us = _grp_uses(g)
        x |= {"policies": len(us["policies"]), "rules": len(us["cmd_rules"]), "jobs": len(us["jobs"])}
    return {"groups": sorted(out.values(), key=lambda x: x["name"])}


async def group_save(u, a, ip):
    """新建、改名、调整成员。改名时引用它的授权、策略、规则、任务一起改。devices、assets 不传就不动成员"""
    admin(u)
    old, g = text(a, "old", 40), text(a, "name", 40, True)
    if g != old and (store.one("SELECT 1 x FROM groups WHERE name=?", g) or any(store.one(f"SELECT 1 x FROM {t} WHERE grp=?", g) for t in ("devices", "assets"))):
        raise HTTPException(409, "name_taken")
    ch, now = [], int(time.time())
    if old and old != g:
        for t in ("devices", "assets", "enroll_codes"):
            store.run(f"UPDATE {t} SET grp=? WHERE grp=?", g, old)
        for t in ("grants", "group_grants", "requests"):
            store.run(f"UPDATE {t} SET tid=? WHERE ttype='group' AND tid=?", g, old)
        for t, rs in _grp_uses(old).items():
            for r in rs:
                store.run(f"UPDATE {t} SET targets=? WHERE id=?", json.dumps(["group:" + g if x == "group:" + old else x for x in json.loads(r["targets"])], ensure_ascii=False), r["id"])
        store.run("DELETE FROM groups WHERE name=?", old)
        ch.append(f"{old} → {g}")
    for t in ("devices", "assets"):
        if isinstance(a.get(t), list):
            want = {str(x) for x in a[t]}
            for r in store.rows(f"SELECT id,name,grp FROM {t}" + (" WHERE guest=0" if t == "devices" else "")):
                on = str(r["id"]) in want
                if on != (r["grp"] == g):
                    store.run(f"UPDATE {t} SET grp=? WHERE id=?", g if on else "", r["id"])
                    ch.append(("+" if on else "-") + r["name"])
    store.run("INSERT INTO groups (name,note,created_at) VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET note=excluded.note", g, text(a, "note", 200), now)
    await hub.recheck_live()
    auth.audit(u["username"], "group_save", target=g, detail=" ".join(ch)[:400], ip=ip)
    return {"ok": True, "name": g}


async def group_delete(u, a, ip):
    """删除分组：设备和资产保留，只是不再属于这个组；按组的授权收回。还有策略、规则、任务在用时不让删，否则限制会悄悄消失"""
    admin(u)
    g = text(a, "name", 40, True)
    if any(_grp_uses(g).values()):
        raise HTTPException(409, "group_in_use")
    for t in ("devices", "assets", "enroll_codes"):
        store.run(f"UPDATE {t} SET grp='' WHERE grp=?", g)
    n = sum(store.run(f"DELETE FROM {t} WHERE ttype='group' AND tid=?", g) for t in ("grants", "group_grants"))
    store.run("DELETE FROM groups WHERE name=?", g)
    await hub.recheck_live()
    auth.audit(u["username"], "group_delete", target=g, detail=f"收回 {n} 条授权", ip=ip)
    return {"ok": True}


# ---------------------------------------------------------------- 权限总览：谁能访问什么
def _targets_all() -> list[dict]:
    return [{"ttype": "device", "tid": d["id"], "target": d["name"], "grp": d["grp"], "kind": d["os"], "record": {**store.DEVICE_CFG, **json.loads(d["cfg"] or "{}")}["record"]} for d in store.rows("SELECT id,name,grp,os,cfg FROM devices WHERE guest=0 AND status='active' ORDER BY name")] \
        + [{"ttype": "asset", "tid": str(x["id"]), "target": x["name"], "grp": x["grp"], "kind": x["type"], "record": {**store.DEVICE_CFG, **json.loads(x["cfg"] or "{}")}["record"]} for x in store.rows("SELECT a.id,a.name,a.grp,a.type,d.cfg FROM assets a JOIN devices d ON d.id=a.device_id ORDER BY a.name")]


def _access(users: list[dict], targets: list[dict], limits: bool = True) -> list[dict]:
    now, out = int(time.time()), []
    gg, ug = store.rows("SELECT * FROM grants WHERE expires_at=0 OR expires_at>?", now), store.rows("SELECT * FROM group_grants WHERE expires_at=0 OR expires_at>?", now)
    for u in users:
        adm, mine = store.is_admin(u), [g for g in gg if g["user_id"] == u["id"]] + [g for g in ug if g["ugrp"] in u["grps"].split(",")]
        for t in targets:
            via = [{"id": ("g" if "ugrp" in g else "") + str(g["id"]), "ugroup": g.get("ugrp", ""), "group": g["tid"] if g["ttype"] == "group" else "", "perms": g["perms"].split(","), "expires_at": g["expires_at"], "by": g["created_by"]}
                   for g in mine if (g["ttype"], g["tid"]) == (t["ttype"], t["tid"]) or (g["ttype"] == "group" and t["grp"] and g["tid"] == t["grp"])]
            if not adm and not via:
                continue
            pm = set(store.PERMS) if adm else {p for v in via for p in v["perms"]} | ({"view"} if any("control" in v["perms"] for v in via) else set())
            r = {"user_id": u["id"], "username": u["username"], "name": u["name"], "role": u["role"], **t, "perms": [p for p in store.PERMS if p in pm], "via": [] if adm else via, "admin": adm}
            if limits:
                pol = store.policy_for(u, t["ttype"], t["tid"], t["grp"], "")
                r["limits"] = pol["names"] + [x["name"] for x in store.cmd_rules(u, t["ttype"], t["tid"], t["grp"])]
                r["record"] = pol["record"] or store.records(t)
            out.append(r)
    return out


async def access_view(u, a, ip):
    """给 user_id 看这个人能访问哪些资源；给 ttype+tid 看这个资源谁能访问。普通用户只能看自己的。"""
    cols = "id,username,name,role,grps,status,expires_at"
    if a.get("ttype"):
        viewer(u)
        tt, tid = _target(a)
        ts = [t for t in _targets_all() if (t["ttype"], t["tid"]) == (tt, tid)]
        us = [x for x in store.rows(f"SELECT {cols} FROM users WHERE status='active' ORDER BY username") if not auth.expired(x)]
    else:
        t = find_user(a) if a.get("user_id") or a.get("user") else u
        if t["id"] != u["id"]:
            viewer(u)
        us, ts = store.rows(f"SELECT {cols} FROM users WHERE id=? AND status='active'", t["id"]), _targets_all()
        us = [x for x in us if not auth.expired(x)]
    r = await asyncio.to_thread(_access, us, ts)
    return {"items": r[:1000], "total": len(r)}


async def access_csv(u, a, ip):
    """导出权限清单，供定期复核。管理员默认能访问全部，只列一行。"""
    viewer(u)
    us = [x for x in store.rows("SELECT id,username,name,role,grps,status,expires_at FROM users WHERE status='active' ORDER BY username") if not auth.expired(x)]

    def build():
        yield "account", "name", "role", "resource", "resource_group", "type", "permissions", "granted_via", "expires", "granted_by"
        for x in us:
            if store.is_admin(x):
                yield x["username"], x["name"], x["role"], "*", "", "", ",".join(store.PERMS), "role", "", ""
        for r in _access([x for x in us if not store.is_admin(x)], _targets_all(), False):
            for v in r["via"]:
                yield r["username"], r["name"], r["role"], r["target"], r["grp"], r["kind"], ",".join(v["perms"]), ("user group: " + v["ugroup"] if v["ugroup"] else "direct") + (", resource group: " + v["group"] if v["group"] else ""), reports._dt(v["expires_at"]), v["by"]
    c = await asyncio.to_thread(lambda: reports.to_csv(build()))
    auth.audit(u["username"], "report_export", detail="access", ip=ip)
    return {"name": f"access-{datetime.now(store.tz()):%Y%m%d}.csv", "csv": c}


# ---------------------------------------------------------------- 命令规则与命令审批
async def cmd_rule_list(u, a, ip):
    viewer(u)
    out = []
    for r in store.rows("SELECT * FROM cmd_rules ORDER BY id"):
        us, ts = json.loads(r["users"]), json.loads(r["targets"])
        out.append({**r, "users": us, "targets": ts, "who": [_who_name(x) for x in us], "what": [i18n.detail(target_name(*x.split(":", 1))) for x in ts]})
    return {"rules": out}


async def cmd_rule_save(u, a, ip):
    """act: deny 禁止, review 需审批, allow 只允许这些（白名单）, alert 仅提醒。lines 每行一条，re: 开头为正则。"""
    admin(u)
    i, n, act, lines = integer(a, "id", 0, 1 << 31), text(a, "name", 64, True), text(a, "act", 10, True), text(a, "lines", 8000, True)
    if act not in store.CMD_ACTS:
        raise HTTPException(400, "bad_value:act")
    us, ts = _scope(a)
    if act == "allow" and not ts:  # 不同系统的命令完全不同，白名单铺到全部目标会把数据库、交换机一起锁死
        raise HTTPException(400, "allow_needs_targets")
    for ln in lines.splitlines():
        if ln.strip():
            try:
                re.compile(store.rule_rx(ln, act))
            except re.error:
                raise HTTPException(400, "bad_rule:" + ln.strip()[:80])
            if re.search(r"\(\?[=!<]|\\[1-9]", ln):  # 受控端用 RE2，不支持环视和反向引用；放过去就等于规则失效
                raise HTTPException(400, "bad_rule:" + ln.strip()[:80])
    v = (n, int(a.get("enabled", True) not in (False, 0, "0")), act, json.dumps(us), json.dumps(ts), "\n".join(x.strip() for x in lines.splitlines() if x.strip()))
    if i:
        store.need(store.one("SELECT id FROM cmd_rules WHERE id=?", i))
        store.run("UPDATE cmd_rules SET name=?,enabled=?,act=?,users=?,targets=?,lines=? WHERE id=?", *v, i)
    else:
        i = store.run("INSERT INTO cmd_rules (name,enabled,act,users,targets,lines,created_by,created_at) VALUES (?,?,?,?,?,?,?,?)", *v, u["username"], int(time.time()))
    auth.audit(u["username"], "cmd_rule_save", target=n, detail=(act + ": " + v[5].replace("\n", " | "))[:400], ip=ip)
    return {"ok": True, "id": i}


async def cmd_rule_delete(u, a, ip):
    admin(u)
    r = store.need(store.one("SELECT * FROM cmd_rules WHERE id=?", integer(a, "id", 1, 1 << 31)))
    store.run("DELETE FROM cmd_rules WHERE id=?", r["id"])
    auth.audit(u["username"], "cmd_rule_delete", target=r["name"], ip=ip)
    return {"ok": True}


def _waiting() -> list[dict]:
    return store.rows("SELECT r.*, s.device_id FROM cmd_reviews r JOIN rsessions s ON s.id=r.sid WHERE r.status='pending' AND s.status<>'ended' AND r.created_at>? ORDER BY r.id DESC", int(time.time()) - 660)


async def cmd_review_list(u, a, ip):
    viewer(u)
    w = _waiting()
    ids = {x["id"] for x in w}
    return {"pending": w, "recent": [x for x in store.rows("SELECT * FROM cmd_reviews ORDER BY id DESC LIMIT 50") if x["id"] not in ids]}


async def cmd_review_decide(u, a, ip):
    admin(u)
    i, ok = integer(a, "id", 1, 1 << 31), bool(a.get("approve"))
    r = next((x for x in _waiting() if x["id"] == i), None)
    if not r:
        raise HTTPException(409, "already_decided")
    if r["user_id"] == u["id"]:
        raise HTTPException(403, "self_approve")
    c = hub.agent(r["device_id"])
    if not store.run("UPDATE cmd_reviews SET status=?, decided_by=?, decided_at=? WHERE id=? AND status='pending'", "approved" if ok else "rejected", u["username"], int(time.time()), i):
        raise HTTPException(409, "already_decided")
    auth.audit(u["username"], "command_approve" if ok else "command_reject", target=r["target"], detail=f"{r['username']}: {r['cmd']}"[:400], ip=ip)
    await c.send({"type": "cmd_decide", "sid": r["sid"], "name": r["rid"], "ok": ok})
    return {"ok": True, "approved": ok}


# ---------------------------------------------------------------- 审计与设置
AI_ACTIONS = ("ai_%", "identity_verified")


async def audit_list(u, a, ip):
    viewer(u)
    lim, off = integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0)
    w, p = ["1=1"], []
    cat = text(a, "category", 20)
    cats = {"ai": "(action LIKE 'ai_%' OR action='identity_verified')", "auth": "(action LIKE 'login%' OR action LIKE 'mfa%' OR action LIKE 'passkey%' OR action LIKE 'password%' OR action IN ('logout','register','session_revoked','invite_used'))",
            "session": "(action LIKE 'session_%' OR action LIKE 'file_%' OR action LIKE 'command_%' OR action IN ('diag','screenshot','consent_denied','relay_failed','ssh_hostkey','message','message_in','privacy_on','device_power','proc_kill','service_set') OR action LIKE 'help_%')",
            "admin": "(action LIKE 'user_%' OR action LIKE 'ugroup_%' OR action LIKE 'cmd_rule_%' OR action LIKE 'device_%' OR action LIKE 'asset_%' OR action LIKE 'grant_%' OR action LIKE 'request_%' OR action LIKE 'settings_%' OR action LIKE 'enroll%' OR action LIKE 'audit_%' OR action LIKE 'recording_%' OR action LIKE 'token_%' OR action LIKE 'policy_%' OR action LIKE 'cred_%' OR action LIKE 'script_%' OR action LIKE 'job_%' OR action LIKE 'report_%' OR action='notify_failed')"}
    if cat in cats:
        w.append(cats[cat])
    q = text(a, "q", 80)
    if q:
        w.append("(actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ? OR ip LIKE ?)")
        p += [f"%{q}%"] * 5
    if text(a, "actor", 64):
        w.append("actor=?")
        p.append(text(a, "actor", 64))
    if a.get("hours"):
        w.append("ts>?")
        p.append(int(time.time()) - integer(a, "hours", 1, 87600) * 3600)
    for k, c, n in (("from", "ts>=?", 0), ("to", "ts<?", 1)):
        if text(a, k, 10):
            try:
                d = date.fromisoformat(text(a, k, 10)) + timedelta(days=n)
            except ValueError:
                raise HTTPException(400, "bad_value:" + k)
            w.append(c)
            p.append(int(datetime(d.year, d.month, d.day, tzinfo=store.tz()).timestamp()))
    wh = " AND ".join(w)
    items = [{**r, "target": i18n.detail(r["target"]), "detail": i18n.detail(r["detail"])} for r in store.rows(f"SELECT id,ts,actor,action,target,detail,ip FROM audit WHERE {wh} ORDER BY id DESC LIMIT ? OFFSET ?", *p, lim, off)]
    return {"items": items,
            "total": store.one(f"SELECT COUNT(*) n FROM audit WHERE {wh}", *p)["n"], "stats": auth.audit_stats()}


async def audit_verify(u, a, ip):
    viewer(u)
    r = await asyncio.to_thread(auth.verify_audit)
    auth.audit(u["username"], "audit_verify", detail="ok" if r["ok"] else "failed", ip=ip)
    return r


async def audit_clear(u, a, ip):
    """只能清理旧记录，最近 30 天的谁也清不掉。"""
    superadmin(u)
    d = integer(a, "days", 30, 3650, 90)
    n = await asyncio.to_thread(auth.prune_audit, d)
    auth.audit(u["username"], "audit_clear", detail=f"清理 {n} 条", ip=ip)
    return {"ok": True, "removed": n}


async def space_status(u, a, ip):
    admin(u)
    return await asyncio.to_thread(cloud.space)


async def space_clean(u, a, ip):
    """立即清理超过指定天数的录像、日志。dry 只统计不删。锁定的录像和最近 30 天的日志不会删"""
    superadmin(u)
    rd, ld, dry = integer(a, "rec_days", 0, 3650, 0), integer(a, "log_days", 0, 3650, 0), bool(a.get("dry"))
    if not rd and not ld:
        raise HTTPException(400, "bad_value:rec_days")
    if ld and ld < auth.AUDIT_RETENTION_MIN:
        raise HTTPException(400, "logs_30_days")
    if cloud.CLEAN["left"]:
        raise HTTPException(409, "cleaning")
    recs, cut = cloud.old_recs(rd) if rd else [], int(time.time()) - ld * 86400
    r = {"ok": True, "recs": len(recs), "bytes": sum(x["rec_size"] for x in recs), "logs": store.one("SELECT (SELECT COUNT(*) FROM audit WHERE ts<?)+(SELECT COUNT(*) FROM commands WHERE ts<?) n", cut, cut)["n"] if ld else 0}
    if dry:
        return r
    why = text(a, "reason", 200, True)
    if ld:
        r["logs"] = await asyncio.to_thread(auth.prune_audit, ld) + hub.prune_commands(ld)
    auth.audit(u["username"], "space_clean", detail=f"录像 {len(recs)} 个（超过 {rd} 天），日志 {r['logs']} 条（超过 {ld} 天）：{why}", ip=ip)
    cloud.CLEAN["left"] = len(recs)
    cloud.CLEAN["task"] = asyncio.create_task(cloud.clean(recs, bool(ld)))
    return r


async def settings_get(u, a, ip):
    admin(u)
    return {"settings": store.public_settings(), "zones": store.zones(), "now": int(time.time())}


async def settings_save(u, a, ip):
    admin(u)
    v = dict(a.get("values") or {})
    if u["role"] != auth.ROLE_SUPER and any(k.startswith(("security.", "audit.", "rec.", "agent.", "notify.", "mail.", "session.no", "session.direct")) for k in v):
        cur = store.public_settings()
        if any(str(v[k]).strip() != cur.get(k) for k in v if k.startswith(("security.", "audit.", "rec.", "agent.", "notify.", "mail.", "session.no", "session.direct"))):
            raise HTTPException(403, "superadmin_only")
    if any(k in v and str(v[k]) != store.setting(k) for k in ("mail.host", "mail.port", "mail.tls")) and "•" in str(v.get("mail.password", "•")):
        v["mail.password"] = ""  # 换了邮件服务器就作废旧密码，避免把密码发给新地址
    ch = store.save_settings(v)
    if ch:
        auth.audit(u["username"], "settings_save", detail=" ".join(f"{k}={store.setting(k)[:60] or '-'}" if k.startswith(("rec.", "session.")) and k not in store.SECRETS else k for k in ch), ip=ip)
    return {"ok": True, "changed": ch}


async def overview(u, a, ip):
    now, day = int(time.time()), int(time.time()) - 86400
    devs = (await device_list(u, {}, ip))["devices"]
    act = [d for d in devs if d["status"] == "active" and not d["guest"]]
    alerts = []
    for d in act:
        m = d["metrics"]
        if not d["online"]:
            if d["last_seen"] > now - 7 * 86400:
                alerts.append({"level": "warn", "device": d["name"], "id": d["id"], "text": i18n.tr("已离线")})
            continue
        for k, n, w, e in (("cpu", "CPU", 90, 98), ("mem", "内存", 88, 96), ("disk", "磁盘", 85, 95)):
            v = m.get(k)
            if v is not None and v >= w:
                alerts.append({"level": "err" if v >= e else "warn", "device": d["name"], "id": d["id"], "text": f"{i18n.tr(n)} {v}%"})
    adm = sees_all(u)
    s = store.one("SELECT COUNT(*) n, COALESCE(SUM(seconds),0) sec, COALESCE(SUM(down+up),0) bytes FROM rsessions WHERE created_at>? AND (? OR user_id=?)", day, int(adm), u["id"])
    out = {"help": help_allowed(u), "guests": [{"id": d["id"], "name": d["name"], "online": d["online"]} for d in devs if d["guest"]], "devices": len(act), "online": sum(d["online"] for d in act), "pending": sum(d["status"] == "pending" for d in devs), "alerts": alerts[:50],
           "live": store.one("SELECT COUNT(*) n FROM rsessions WHERE status='live' AND (? OR user_id=?)", int(adm), u["id"])["n"], "day_sessions": s["n"], "day_seconds": s["sec"], "day_bytes": s["bytes"],
           "relays": relays_public()}
    if adm:
        out["requests"] = store.one("SELECT COUNT(*) n FROM requests WHERE status='pending'")["n"]
        out["reviews"] = len(_waiting())
        out["pending_users"] = store.one("SELECT COUNT(*) n FROM users WHERE status='pending'")["n"]
        out["rec_bytes"] = cloud.local_bytes()
        out["failed_logins"] = store.one("SELECT COUNT(*) n FROM audit WHERE action='login_failed' AND ts>?", day)["n"]
    return out


def relays_public() -> list[dict]:
    now = time.time()
    return [{**r, "label": i18n.tr(r["label"]), "rtt": json.loads(r["rtt"] or "{}"), "online": r["last_seen"] > now - 60} for r in store.rows("SELECT * FROM relays ORDER BY id")]


async def relay_status(u, a, ip):
    return {"relays": relays_public()}


# ---------------------------------------------------------------- 命令审计
async def command_list(u, a, ip):
    """会话里敲过的和批量执行的命令。普通用户只看自己的。"""
    adm, lim, off = sees_all(u), integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0)
    w, p = ["(? OR user_id=?)"], [int(adm), u["id"]]
    q = text(a, "q", 80)
    if q:
        w.append("(cmd LIKE ? OR username LIKE ? OR target LIKE ?)")
        p += [f"%{q}%"] * 3
    if a.get("sid"):
        w.append("sid=?")
        p.append(text(a, "sid", 40))
    if a.get("level"):
        w.append("level>=?")
        p.append(integer(a, "level", 0, 2))
    if a.get("hours"):
        w.append("ts>?")
        p.append(int(time.time()) - integer(a, "hours", 1, 87600) * 3600)
    wh = " AND ".join(w)
    return {"items": store.rows(f"SELECT c.*, (SELECT rec_size>0 FROM rsessions WHERE id=c.sid) rec FROM commands c WHERE {wh} ORDER BY id DESC LIMIT ? OFFSET ?", *p, lim, off),
            "total": store.one(f"SELECT COUNT(*) n FROM commands WHERE {wh}", *p)["n"]}


# ---------------------------------------------------------------- 脚本库、批量执行、定时任务
async def script_list(u, a, ip):
    admin(u)
    return {"scripts": store.rows("SELECT * FROM scripts ORDER BY name")}


async def script_save(u, a, ip):
    admin(u)
    i, n, body, sh = integer(a, "id", 0, 1 << 31), text(a, "name", 64, True), text(a, "body", 8000, True), text(a, "shell", 12)
    if store.command_level(body) == 2:
        raise HTTPException(400, "command_blocked")
    v = (n, sh, body, text(a, "note", 300), u["username"], int(time.time()))
    if i:
        store.need(store.one("SELECT id FROM scripts WHERE id=?", i))
        store.run("UPDATE scripts SET name=?,shell=?,body=?,note=?,created_by=?,updated_at=? WHERE id=?", *v, i)
    else:
        i = store.run("INSERT INTO scripts (name,shell,body,note,created_by,updated_at) VALUES (?,?,?,?,?,?)", *v)
    auth.audit(u["username"], "script_save", target=n, detail=crypt.redact(body)[:400], ip=ip)
    return {"ok": True, "id": i}


async def script_delete(u, a, ip):
    admin(u)
    x = store.need(store.one("SELECT * FROM scripts WHERE id=?", integer(a, "id", 1, 1 << 31)))
    store.run("DELETE FROM scripts WHERE id=?", x["id"])
    auth.audit(u["username"], "script_delete", target=x["name"], ip=ip)
    return {"ok": True}


def _devices(u, ts) -> list[dict]:
    """目标列表 → 设备：device:ID、group:分组、os:windows|linux"""
    out = {}
    for t in ts or []:
        k, _, v = str(t).partition(":")
        if k == "device":
            d = find_device(u, v, "terminal")
            out[d["id"]] = d
        elif k in ("group", "os"):
            for d in store.rows(f"SELECT * FROM devices WHERE status='active' AND guest=0 AND {'grp' if k == 'group' else 'os'}=?", v):
                if "terminal" in store.perms_for(u, "device", d["id"], d["grp"]):
                    out[d["id"]] = d
        else:
            raise HTTPException(400, "bad_value:targets")
    if not out:
        raise HTTPException(400, "missing:targets")
    if len(out) > 500:
        raise HTTPException(400, "too_many_targets")
    return list(out.values())


def _launch(u: dict, name: str, body: str, shell: str, t: int, devs: list[dict], ip: str, job: int | None = None) -> int:
    rid = store.run("INSERT INTO runs (job_id,name,body,username,user_id,started_at,total) VALUES (?,?,?,?,?,?,?)", job, name, crypt.redact(body), u["username"], u["id"], int(time.time()), len(devs))  # 库里只存打码后的内容
    for d in devs:
        store.run("INSERT INTO run_items (run_id,device_id,device) VALUES (?,?,?)", rid, d["id"], d["name"])
    sem = asyncio.Semaphore(10)

    async def one(d):
        async with sem:
            t0 = time.time()
            store.run("UPDATE run_items SET state='run' WHERE run_id=? AND device_id=?", rid, d["id"])
            try:
                r = await _exec(u["username"], u["id"], d, body, shell, t, ip)
                ok = bool(r.get("ok")) and r.get("code") == 0
                st, code, out = ("ok" if ok else "fail"), r.get("code"), (r["output"] if r.get("ok") else str(r.get("error") or "agent_error") + "\n" + r["output"])
            except HTTPException as e:
                st, code, out = "fail", None, str(e.detail)
            except Exception as e:  # noqa: BLE001
                st, code, out = "fail", None, type(e).__name__
            store.run("UPDATE run_items SET state=?,code=?,output=?,seconds=? WHERE run_id=? AND device_id=?", st, code, out[:60000], int(time.time() - t0), rid, d["id"])
            store.run(f"UPDATE runs SET {'ok=ok+1' if st == 'ok' else 'fail=fail+1'} WHERE id=?", rid)

    async def all_():
        await asyncio.gather(*(one(d) for d in devs), return_exceptions=True)
        store.run("UPDATE runs SET ended_at=? WHERE id=?", int(time.time()), rid)
        r = store.one("SELECT * FROM runs WHERE id=?", rid)
        if job and r and r["fail"]:
            notify.fire("device", "定时任务有失败", f"{name}: {r['fail']}/{r['total']}")
    k = asyncio.create_task(all_())
    _tasks.add(k)
    k.add_done_callback(_tasks.discard)
    return rid


async def batch_run(u, a, ip):
    """在多台设备上执行同一段脚本，后台并行，返回执行编号。"""
    sc = store.need(store.one("SELECT * FROM scripts WHERE id=?", integer(a, "script_id", 1, 1 << 31))) if a.get("script_id") else None
    if sc:
        admin(u)
    body = sc["body"] if sc else text(a, "command", 8000, True)
    if store.command_level(body) == 2:
        raise HTTPException(400, "command_blocked")
    devs = _devices(u, a.get("targets"))
    for d in devs:
        gate(u, d, ip)
    name = sc["name"] if sc else " ".join(crypt.redact(body).split())[:60]
    rid = _launch(u, name, body, sc["shell"] if sc else text(a, "shell", 12), integer(a, "timeout", 5, 600, 120), devs, ip)
    auth.audit(u["username"], "job_run", target=name, detail=f"{len(devs)} 台设备", ip=ip)
    return {"ok": True, "run": rid, "total": len(devs)}


async def run_list(u, a, ip):
    lim, off = integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0)
    adm = int(store.is_admin(u))
    return {"runs": store.rows("SELECT id,job_id,name,username,started_at,ended_at,total,ok,fail FROM runs WHERE (? OR user_id=?) ORDER BY id DESC LIMIT ? OFFSET ?", adm, u["id"], lim, off),
            "total": store.one("SELECT COUNT(*) n FROM runs WHERE (? OR user_id=?)", adm, u["id"])["n"]}


async def run_get(u, a, ip):
    r = store.need(store.one("SELECT * FROM runs WHERE id=? AND (? OR user_id=?)", integer(a, "id", 1, 1 << 31), int(store.is_admin(u)), u["id"]))
    return {**r, "items": store.rows("SELECT * FROM run_items WHERE run_id=? ORDER BY (state='fail') DESC, device", r["id"])}


EVERY = re.compile(r"|hourly|daily|weekly:[0-6]|monthly:([1-9]|1\d|2[0-8])")


def next_time(every: str, at: str, after: float | None = None) -> int:
    """按设置的时区算下一次执行时间；每小时一次只用 at 的分钟部分。"""
    now = datetime.fromtimestamp(after or time.time(), store.tz())
    h, m = (int(x) for x in (at or "00:00").split(":"))
    k, _, v = every.partition(":")
    for i in range(0, 24 * 2 if k == "hourly" else 63):
        t = now.replace(minute=m, second=0, microsecond=0) + timedelta(hours=i) if k == "hourly" else (now + timedelta(days=i)).replace(hour=h, minute=m, second=0, microsecond=0)
        if t.timestamp() > now.timestamp() and (k in ("hourly", "daily") or (k == "weekly" and t.weekday() == int(v)) or (k == "monthly" and t.day == int(v))):
            return int(t.timestamp())
    return 0


async def job_list(u, a, ip):
    admin(u)
    return {"jobs": [{**j, "targets": json.loads(j["targets"]), "what": [i18n.detail(target_name(*x.split(":", 1))) if x[:3] != "os:" else x[3:] for x in json.loads(j["targets"])]} for j in store.rows(
        "SELECT j.*, s.name script, us.username, (SELECT id FROM runs WHERE job_id=j.id ORDER BY id DESC LIMIT 1) last_run FROM jobs j JOIN scripts s ON s.id=j.script_id LEFT JOIN users us ON us.id=j.user_id ORDER BY j.name")]}


async def job_save(u, a, ip):
    admin(u)
    i, n, ev, at = integer(a, "id", 0, 1 << 31), text(a, "name", 64, True), text(a, "every", 12), text(a, "at", 5, default="02:00")
    sc = store.need(store.one("SELECT * FROM scripts WHERE id=?", integer(a, "script_id", 1, 1 << 31)))
    if not EVERY.fullmatch(ev) or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise HTTPException(400, "bad_value:every")
    ts = [str(x)[:160] for x in a.get("targets") or []]
    if not ts or any(x.split(":", 1)[0] not in ("device", "group", "os") for x in ts):
        raise HTTPException(400, "missing:targets")
    on = int(a.get("enabled", True) not in (False, 0, "0"))
    v = (n, sc["id"], json.dumps(ts), integer(a, "timeout", 5, 600, 120), ev, at, on, u["id"], next_time(ev, at) if ev and on else 0)
    if i:
        store.need(store.one("SELECT id FROM jobs WHERE id=?", i))
        store.run("UPDATE jobs SET name=?,script_id=?,targets=?,timeout=?,every=?,at=?,enabled=?,user_id=?,next_at=? WHERE id=?", *v, i)
    else:
        i = store.run("INSERT INTO jobs (name,script_id,targets,timeout,every,at,enabled,user_id,next_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)", *v, int(time.time()))
    auth.audit(u["username"], "job_save", target=n, detail=f"{sc['name']} {ev} {at}", ip=ip)
    return {"ok": True, "id": i}


async def job_delete(u, a, ip):
    admin(u)
    j = store.need(store.one("SELECT * FROM jobs WHERE id=?", integer(a, "id", 1, 1 << 31)))
    store.run("DELETE FROM jobs WHERE id=?", j["id"])
    auth.audit(u["username"], "job_delete", target=j["name"], ip=ip)
    return {"ok": True}


async def job_run(u, a, ip):
    admin(u)
    j = store.need(store.one("SELECT * FROM jobs WHERE id=?", integer(a, "id", 1, 1 << 31)))
    auth.audit(u["username"], "job_run", target=j["name"], ip=ip)
    return {"ok": True, "run": _start_job(j, u, ip)}


def _start_job(j: dict, u: dict, ip: str) -> int:
    sc = store.need(store.one("SELECT * FROM scripts WHERE id=?", j["script_id"]))
    return _launch(u, j["name"], sc["body"], sc["shell"], j["timeout"], _devices(u, json.loads(j["targets"])), ip, j["id"])


async def run_due_jobs() -> None:
    """到点的定时任务。错过超过 10 分钟（服务停机）就跳过这一次。以创建人的身份执行，他不再是管理员时任务停用。"""
    now = int(time.time())
    for j in store.rows("SELECT * FROM jobs WHERE enabled=1 AND next_at>0 AND next_at<=?", now):
        store.run("UPDATE jobs SET next_at=? WHERE id=?", next_time(j["every"], j["at"], now), j["id"])
        u = auth.get_user_by_id(j["user_id"])
        if not u or u["status"] != auth.ST_ACTIVE or auth.expired(u) or not store.is_admin(u):
            store.run("UPDATE jobs SET enabled=0 WHERE id=?", j["id"])
            auth.audit("system", "job_disabled", target=j["name"], detail="创建人已停用或不再是管理员")
            continue
        if j["next_at"] < now - 600:
            continue
        try:
            _start_job(j, u, "")
            auth.audit(u["username"], "job_run", target=j["name"], detail="定时执行")
        except HTTPException as e:
            auth.audit("system", "job_failed", target=j["name"], detail=str(e.detail))


# ---------------------------------------------------------------- 告警与通知
_hot: dict[tuple, float] = {}
ALERT = {"offline": "设备离线", "cpu": "CPU 过高", "mem": "内存过高", "disk": "磁盘将满"}


def check_alerts() -> None:
    """每分钟检查一次：离线、CPU、内存持续超过阈值、磁盘快满。恢复后自动关闭并通知。"""
    now, open_ = int(time.time()), {(a["device_id"], a["kind"]): a for a in store.rows("SELECT * FROM alerts WHERE closed_at=0")}
    lim = {k: store.setting_int("alert." + k) for k in ("cpu", "mem", "disk", "offline_minutes", "minutes")}
    seen = set()
    for d in store.rows("SELECT * FROM devices WHERE status='active' AND guest=0 AND last_seen>0"):
        m, on = json.loads(d["metrics"] or "{}"), hub.online(d["id"])
        hit = {"offline": (now - d["last_seen"]) // 60 if lim["offline_minutes"] and not on and d["last_seen"] < now - lim["offline_minutes"] * 60 else 0}
        for k in ("cpu", "mem", "disk"):
            v = m.get(k) if on else None
            bad = bool(v is not None and lim[k] and v >= lim[k])
            if bad:
                _hot.setdefault((d["id"], k), now)
            else:
                _hot.pop((d["id"], k), None)
            hit[k] = v if bad and (k == "disk" or now - _hot[(d["id"], k)] >= lim["minutes"] * 60) else 0
            if not on and (d["id"], k) in open_:
                hit[k] = open_[(d["id"], k)]["value"]  # 离线时不知道现状，保持原状态
        for k, v in hit.items():
            key = (d["id"], k)
            if v:
                seen.add(key)
                if key not in open_:
                    store.run("INSERT INTO alerts (ts,device_id,device,kind,level,value) VALUES (?,?,?,?,?,?)", now, d["id"], d["name"], k, "err" if k == "offline" or v >= 98 else "warn", v)
                    notify.fire("device", ALERT[k], d["name"] + ("" if k == "offline" else f" {v}%"))
    for key, x in open_.items():
        if key not in seen:
            store.run("UPDATE alerts SET closed_at=? WHERE id=?", now, x["id"])
            if now - x["ts"] > 60:
                notify.fire("device", "已恢复", f"{x['device']} · {ALERT[x['kind']]}")


async def alert_list(u, a, ip):
    admin(u)
    lim, off = integer(a, "limit", 1, 200, 50), integer(a, "offset", 0, 1 << 30, 0)
    w = "closed_at=0" if a.get("open") else "1=1"
    return {"alerts": [{**x, "text": i18n.tr(ALERT.get(x["kind"], x["kind"]))} for x in store.rows(f"SELECT * FROM alerts WHERE {w} ORDER BY (closed_at=0) DESC, id DESC LIMIT ? OFFSET ?", lim, off)],
            "total": store.one(f"SELECT COUNT(*) n FROM alerts WHERE {w}")["n"]}


async def notify_test(u, a, ip):
    superadmin(u)
    if not notify.configured():
        raise HTTPException(400, "notify_not_configured")
    err = await notify.deliver(i18n.tr("测试通知"), i18n.tr("收到这条消息说明通知已配置正确。"))
    if err:
        raise HTTPException(502, "; ".join(err)[:300])
    return {"ok": True}


# ---------------------------------------------------------------- 报表
def _range(a) -> tuple[date, date]:
    today = datetime.now(store.tz()).date()
    try:
        t = date.fromisoformat(text(a, "to", 10)) if a.get("to") else today
        f = date.fromisoformat(text(a, "from", 10)) if a.get("from") else t - timedelta(days=integer(a, "days", 1, 366, 30) - 1)
    except ValueError:
        raise HTTPException(400, "bad_value:date")
    if f > t or (t - f).days > 366:
        raise HTTPException(400, "bad_value:date")
    return f, t


async def report(u, a, ip):
    viewer(u)
    f, t = _range(a)
    return await asyncio.to_thread(reports.build, f, t, i18n.LANG.get())


async def report_csv(u, a, ip):
    viewer(u)
    f, t = _range(a)
    k = text(a, "kind", 12, True)
    if k not in reports.TABLES:
        raise HTTPException(400, "bad_value:kind")
    auth.audit(u["username"], "report_export", target=k, detail=f"{f} – {t}", ip=ip)
    return {"name": f"opsreach-{k}-{f}-{t}.csv", "csv": await asyncio.to_thread(reports.csv_of, k, f, t)}


async def report_send(u, a, ip):
    """把报表发到通知渠道；邮件带 CSV 附件。"""
    admin(u)
    if not notify.configured():
        raise HTTPException(400, "notify_not_configured")
    f, t = _range(a)
    err = await reports.send(f, t)
    auth.audit(u["username"], "report_send", detail=f"{f} – {t}", ip=ip)
    if err:
        raise HTTPException(502, "; ".join(err)[:300])
    return {"ok": True}
