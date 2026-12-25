"""受控端长连接、会话编排、选路、中继接口、录像入库。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import heapq
import hmac
import itertools
import json
import os
import secrets
import struct
import threading
import time
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect

from . import auth, crypt, guard, i18n, notify, store

router = APIRouter(include_in_schema=False)
REC_DIR = Path(os.environ.get("OR_REC_DIR") or crypt.DATA_DIR / "recordings")  # 可指到挂载的大容量磁盘
AGENTS: dict[str, "Conn"] = {}
KILL: set[str] = set()
UNWATCH: set[tuple[str, str]] = set()
_join = threading.Lock()


def relay_secret() -> str:
    return os.environ.get("OR_RELAY_SECRET", "")


def ticket(claims: dict) -> str:
    key = relay_secret()
    if len(key) < 32:
        raise HTTPException(503, "relay_not_configured")
    body = base64.urlsafe_b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode().rstrip("=")
    return body + "." + hmac.new(key.encode(), b"opsreach-ticket-v1|" + body.encode(), hashlib.sha256).hexdigest()


class Conn:
    def __init__(self, ws: WebSocket, dev: dict):
        self.ws, self.dev = ws, dev
        self.lock = asyncio.Lock()
        self.wait: dict[str, asyncio.Future] = {}
        self.rtt: dict[str, int] = {}
        self.logged = 0

    async def send(self, m: dict) -> None:
        async with self.lock:
            await asyncio.wait_for(self.ws.send_text(json.dumps(m)), 15)

    async def call(self, m: dict, timeout: float) -> dict:
        i = secrets.token_hex(8)
        f = asyncio.get_running_loop().create_future()
        self.wait[i] = f
        try:
            await self.send({**m, "id": i, "lang": i18n.LANG.get()})
            return await asyncio.wait_for(f, timeout)
        except asyncio.TimeoutError:
            raise HTTPException(504, "agent_timeout")
        finally:
            self.wait.pop(i, None)


def online(did: str) -> bool:
    return did in AGENTS


def agent(did: str) -> Conn:
    c = AGENTS.get(did)
    if c is None:
        raise HTTPException(409, "device_offline")
    return c


def relay_list() -> list[dict]:
    return store.rows("SELECT id,url,label FROM relays ORDER BY id")


@router.websocket("/ws/agent")
async def ws_agent(ws: WebSocket):
    await ws.accept()
    did = (ws.headers.get("x-agent-id") or "")[:64]
    dev = store.one("SELECT * FROM devices WHERE id=?", did)
    nonce = secrets.token_urlsafe(32)
    try:
        await ws.send_text(json.dumps({"type": "challenge", "nonce": nonce}))
        m = json.loads(await asyncio.wait_for(ws.receive_text(), 15))
        if dev is None:
            raise ValueError
        Ed25519PublicKey.from_public_bytes(base64.b64decode(dev["pubkey"])).verify(
            base64.b64decode(m.get("sig", "")), f"opsreach-agent-v1|{did}|{nonce}".encode())
    except (InvalidSignature, ValueError, KeyError, AttributeError, asyncio.TimeoutError, WebSocketDisconnect):
        try:
            await ws.send_text(json.dumps({"type": "deny", "reason": "auth_failed"}))
            await ws.close(4003)
        except Exception:  # noqa: BLE001
            pass
        return
    if m.get("probe"):  # 安装程序和自检只确认身份，不顶替正在运行的服务
        await ws.send_text(json.dumps({"type": "ready", "relays": relay_list()}))
        await ws.close()
        return
    ip = guard.client_ip(ws)  # type: ignore[arg-type]
    store.run("UPDATE devices SET last_seen=?, ip=? WHERE id=?", int(time.time()), ip, did)
    if dev["status"] != "active":
        await ws.send_text(json.dumps({"type": "deny", "reason": "not_approved" if dev["status"] == "pending" else "disabled"}))
        await ws.close(4003)
        return
    c = Conn(ws, dev)
    old = AGENTS.get(did)
    AGENTS[did] = c
    if old:
        try:
            await old.ws.close(4001)
        except Exception:  # noqa: BLE001
            pass
    await c.send({"type": "ready", "relays": relay_list(), "tray": bool(json.loads(dev["cfg"] or "{}").get("tray", store.DEVICE_CFG["tray"]))})
    if dev["guest"] and dev["created_by"]:  # 断线重连后窗口上仍显示是谁在协助
        await c.send({"type": "claimed", "user": dev["created_by"]})

    async def ping():
        while True:
            await asyncio.sleep(25)
            await c.send({"type": "ping"})

    t = asyncio.create_task(ping())
    try:
        while True:
            m = json.loads(await asyncio.wait_for(ws.receive_text(), 90))
            await on_agent(c, did, m)
    except Exception:  # noqa: BLE001  断线、超时、坏消息都按离线处理
        pass
    finally:
        t.cancel()
        for f in c.wait.values():
            if not f.done():
                f.set_exception(HTTPException(409, "device_offline"))
        if AGENTS.get(did) is c:
            del AGENTS[did]
            store.run("UPDATE devices SET last_seen=? WHERE id=?", int(time.time()), did)
        try:
            await ws.close()
        except Exception:  # noqa: BLE001
            pass


def _pct(v):
    return max(0, min(100, int(v))) if isinstance(v, (int, float)) else None


def _num(v):
    return max(0, min(1 << 60, int(v))) if isinstance(v, (int, float)) else None


async def on_agent(c: Conn, did: str, m: dict) -> None:
    t, now = m.get("type"), int(time.time())
    if c.dev["guest"] and (t == "bye" or c.dev["guest"] < now):
        drop_guest(did)
        await c.ws.close()
        return
    if t == "status":
        c.rtt = {str(k)[:32]: int(v) for k, v in (m.get("rtt") or {}).items() if isinstance(v, (int, float))}
        # 受控端上报的内容会显示在管理员页面上，按类型收紧，不原样保存
        mt = {**{k: _pct(m.get(k)) for k in ("cpu", "mem", "disk")}, **{k: _num(m.get(k)) for k in ("mem_total", "disk_total", "uptime", "sessions")}, "user": str(m.get("user") or "")[:64],
              "build": str(m.get("build") or "")[:16], "caps": [str(x)[:12] for x in (m.get("caps") if isinstance(m.get("caps"), list) else [])[:12]]}
        mt["rtt"] = c.rtt
        if isinstance(m.get("nics"), list):
            store.run("UPDATE devices SET net=? WHERE id=?", json.dumps([{k: str(n.get(k, ""))[:45] for k in ("ip", "mac")} for n in m["nics"][:8] if isinstance(n, dict)]), did)
        store.run("UPDATE devices SET last_seen=?, metrics=?, version=?, host=?, os_name=? WHERE id=?", now, json.dumps(mt)[:4000],
                  str(m.get("version", ""))[:32], str(m.get("host", ""))[:128], str(m.get("os_name", ""))[:128], did)
        if now - c.logged >= 300 and mt["cpu"] is not None:
            c.logged = now
            store.run("INSERT OR IGNORE INTO metric_log VALUES (?,?,?,?,?)", did, now, _pct(mt["cpu"]), _pct(mt["mem"]), _pct(mt["disk"]))
    elif t == "result":
        f = c.wait.get(str(m.get("id")))
        if f and not f.done():
            f.set_result(m)
    elif t == "event":
        s = store.one("SELECT * FROM rsessions WHERE id=? AND device_id=?", str(m.get("sid")), did)
        if not s:
            return
        act, det = str(m.get("action"))[:40], str(m.get("detail", ""))[:480]
        if act == "cmd":
            det = crypt.redact(str(m.get("detail", ""))[:2000])
            log_command(s, det, min(1, store.command_level(det) or int(store.alert_hit(s["user_id"], "asset" if s["asset_id"] else "device", str(s["asset_id"] or did), det))), _num(m.get("at")) or 0)  # 被拦下的走 command_blocked
            return
        if act == "cmd_review":  # 命中「需审批」的命令：受控端停在回车前，等管理员决定
            rid, _, cmd = str(m.get("detail", ""))[:2100].partition("\n")
            if s["status"] == "ended" or not cmd.strip():
                return
            cmd = crypt.redact(cmd[:2000])
            store.run("INSERT OR IGNORE INTO cmd_reviews (sid,rid,user_id,username,target,cmd,created_at) VALUES (?,?,?,?,?,?,?)", s["id"], rid[:32], s["user_id"], s["username"], s["target"], cmd, now)
            auth.audit(s["username"], "command_review", target=s["target"], detail=cmd[:400], ip=s["ip"])
            notify.fire("request", "有命令等待审批", f"{s['username']} @ {s['target']}: {cmd[:300]}")
            return
        if act == "cmd_cancel":
            store.run("UPDATE cmd_reviews SET status='gone' WHERE sid=? AND rid=? AND status='pending'", s["id"], det[:32])
            return
        if act == "ssh_hostkey" and s["asset_id"]:
            store.run("UPDATE assets SET hostkey=? WHERE id=? AND hostkey=''", det[:120], s["asset_id"])
        elif act in ("consent_denied", "relay_failed"):
            store.run("UPDATE rsessions SET status='ended', reason=?, ended_at=? WHERE id=? AND status<>'ended'", act, now, s["id"])
        elif act in ("p2p_on", "p2p_off"):
            store.run("UPDATE rsessions SET p2p=? WHERE id=?", int(act == "p2p_on"), s["id"])
            return
        elif act == "rec_part":
            store.run("UPDATE rsessions SET rec_parts=1 WHERE id=? AND rec=1", s["id"])
            return
        elif act not in ("file_download", "file_upload", "file_mkdir", "file_rename", "file_delete", "message", "message_in", "privacy_on", "command_blocked"):
            return
        if act == "command_blocked":
            log_command(s, crypt.redact(str(m.get("cmd") or det)[:2000]), 2, _num(m.get("at")) or 0)
        auth.audit(s["username"], act, target=s["target"], detail=det, ip=s["ip"])


def log_command(s: dict, cmd: str, level: int, at: int) -> None:
    store.run("INSERT INTO commands (ts,at,sid,user_id,username,target,kind,cmd,level) VALUES (?,?,?,?,?,?,?,?,?)", int(time.time()), at, s["id"], s["user_id"], s["username"], s["target"], s["kind"], cmd, level)
    if level:
        if level == 1:
            auth.audit(s["username"], "command_alert", target=s["target"], detail=cmd[:400], ip=s["ip"])
        notify.fire("security", "高危命令已拦截" if level == 2 else "敏感命令", f"{s['username']} @ {s['target']}: {cmd[:300]}")


def choose(agent_rtt: dict, view_rtt: dict, relays: list[dict]) -> tuple[str, str, list[str]]:
    """选路：枚举（被控端所在中继 h，操作者所在中继 v），取总时延最小；双跳加 3 ms 处理开销。"""
    now = int(time.time())
    live = [r for r in relays if r["last_seen"] > now - 60]
    if not live:
        raise HTTPException(503, "no_relay_online")
    best = None
    for h in live:
        for v in live:
            a, w = agent_rtt.get(h["id"], 400), view_rtt.get(v["id"], 400)
            mid = 0 if h is v else json.loads(v["rtt"] or "{}").get(h["id"], json.loads(h["rtt"] or "{}").get(v["id"], 1000)) + 3
            s = a + w + mid
            if best is None or s < best[0]:
                best = (s, h["id"], v["id"])
    path = [best[2]] if best[1] == best[2] else [best[2], best[1]]
    return best[1], best[2], path


def view_rtt(body: dict) -> dict:
    return {str(k): int(v) for k, v in (body["rtt"] if isinstance(body.get("rtt"), dict) else {}).items() if isinstance(v, (int, float)) and 0 <= v < 5000}


async def open_session(user: dict, body: dict, ip: str) -> dict:
    kind, ref = body.get("kind"), str(body.get("target") or "")
    if kind not in ("desktop", "terminal", "ssh", "asset"):
        raise HTTPException(400, "bad_kind")
    asset, use = None, "desk" if kind == "desktop" else "term"
    if kind in ("ssh", "asset"):
        asset = store.need(store.one("SELECT * FROM assets WHERE id=?", int(ref) if ref.isascii() and ref.isdigit() and len(ref) < 12 else 0))
        dev = store.need(store.one("SELECT * FROM devices WHERE id=?", asset["device_id"]))
        kind, use = asset["type"], store.ASSETS[asset["type"]][1]
        tt, tid, grp = "asset", str(asset["id"]), asset["grp"]
    else:
        dev = store.need(store.one("SELECT * FROM devices WHERE id=?", ref))
        tt, tid, grp = "device", dev["id"], dev["grp"]
    pm = store.perms_for(user, tt, tid, grp)
    need_p = "view" if use == "desk" else "terminal"
    if need_p not in pm:
        raise HTTPException(403, "no_permission")
    if dev["status"] != "active":
        raise HTTPException(409, "device_disabled")
    pol = store.policy_for(user, tt, tid, grp, ip)
    if pol["blocked"]:
        auth.audit(user["username"], "session_refused", target=asset["name"] if asset else dev["name"], detail=pol["blocked"], ip=ip)
        raise HTTPException(403, pol["blocked"])
    now, limit = int(time.time()), 0
    if pol["approval"]:
        limit = store.approved_until(user["id"], tt, tid)
        if not limit:
            raise HTTPException(403, "approval_required")
    why = str(body.get("reason") or "").strip()[:300]
    if not why and (pol["reason"] or store.setting("security.require_reason") == "1"):
        raise HTTPException(400, "reason_required")
    c = agent(dev["id"])
    if use == "desk" and asset and kind not in (json.loads(dev["metrics"] or "{}").get("caps") or []):
        raise HTTPException(409, "gateway_no_" + kind)
    if use == "db" and "db" not in (json.loads(dev["metrics"] or "{}").get("caps") or []):
        raise HTTPException(409, "agent_too_old")
    cfg = {**store.DEVICE_CFG, **json.loads(dev["cfg"] or "{}")}
    ro = use == "desk" and (bool(body.get("ro")) or "control" not in pm)
    caps, term = json.loads(dev["metrics"] or "{}").get("caps") or [], use != "desk"
    ctl = store.cmd_opts(user, tt, tid, grp) if term else {}
    if term and "guard" not in caps:  # 旧受控端只会禁止：需审批的当作禁止，白名单和受限账号做不到就不放行
        if ctl["strict"] or (pol["shell_user"] and not asset):
            raise HTTPException(409, "agent_too_old")
        ctl["deny"] += ctl["review"]
    box = bool(pol["shell_user"]) and not asset
    if box and term and "sandbox" not in caps:
        raise HTTPException(409, "sandbox_unsupported")
    nofiles = box or ((pol["noup"] or pol["nodown"]) and "guard" not in caps) or ro or "file" not in pm or pol["nofiles"] or (bool(asset) and kind != "ssh")  # 其他资产没有文件通道，不能退化成操作网关本机的文件
    mode = store.setting("rec.mode")  # 默认按设备；访问策略里要求录像的，任何模式下都录
    rec = pol["record"] or mode == "all" or (mode == "term" and use != "desk") or (mode == "device" and bool(cfg["record"]))
    noclip, noaudio = ro or pol["noclip"], use != "desk" or bool(asset) or not cfg["audio"] or pol["noaudio"]
    if dev["guest"] and (kind != "desktop" or not dev["created_by"]):
        raise HTTPException(409, "help_only_desktop")
    # 直连：默认只在同一局域网（或 VPN 内网）内进行，画面不出外网。只读、禁剪贴板要由中继把关，不直连；要录像时直连那段由受控端录，旧版受控端做不到就走中继
    direct = "all" if cfg["p2p"] or store.setting("session.direct") == "all" else store.setting("session.direct")
    p2p = kind == "desktop" and direct != "off" and not ro and not noclip and (("prec" in caps and not dev["guest"]) or (not rec and bool(cfg["p2p"])))
    relays = store.rows("SELECT * FROM relays")
    home, near, path = choose(c.rtt, view_rtt(body), relays)
    urls = {r["id"]: r["url"] for r in relays}
    sid = store.new_id(12)
    target = asset["name"] if asset else dev["name"]
    until = now + max(5, min(store.setting_int("session.max_minutes"), pol["max_minutes"] or 1 << 30)) * 60
    for e in (limit, dev["guest"], store.access_until(user, tt, tid, grp, need_p if ro or use != "desk" else "control")):
        if e:
            until = min(until, e)
    base = {"sid": sid, "relay": home, "kind": "desktop" if use == "desk" else "terminal", "exp": now + 90, "until": until, "idle": store.setting_int("session.idle_minutes") * 60,
            "rec": rec, "ro": ro, "nf": nofiles, "nc": noclip, "dev": dev["id"], "usr": user["username"]}
    tv, ta = ticket({**base, "role": "view"}), ticket({**base, "role": "agent"})
    opts = {"kind": kind, "lang": i18n.LANG.get(), "ro": ro, "nofiles": nofiles, "noclip": noclip, "noaudio": noaudio, "p2p": p2p, "ice": json.loads(store.setting("rtc.ice") or "[]") if p2p and direct == "all" else [],
            "user": user["username"], "notify": bool(cfg["notify"]), "consent": bool(cfg["consent"]), **ctl, "shell_user": pol["shell_user"] if box and term else "", "nonet": box and pol["nonet"],
            "noup": pol["noup"], "nodown": pol["nodown"]}
    if p2p and rec:
        opts["prec"] = {"key": base64.b64encode(crypt.derive("prec|" + sid)).decode(), "token": crypt.derive("prec-token|" + sid).hex()}
    if asset:
        opts["ssh"] = {"host": asset["host"], "port": asset["port"], "db": asset["db"], "hostkey": asset["hostkey"], **secret_of(asset)}
    store.run("INSERT INTO rsessions (id,user_id,username,kind,device_id,asset_id,target,relay,path,ro,rec,p2p,nofiles,ip,created_at,beat,note) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              sid, user["id"], user["username"], kind, dev["id"], asset["id"] if asset else None, target, home, ">".join(path), int(ro), int(rec), int(p2p and "prec" not in caps), int(nofiles), ip, now, now, why)
    try:
        await c.send({"type": "session", "sid": sid, "relay": urls[home], "ticket": ta, "opts": opts})
    except Exception:  # noqa: BLE001
        store.run("UPDATE rsessions SET status='ended', reason='device_offline', ended_at=? WHERE id=?", now, sid)
        raise HTTPException(409, "device_offline")
    auth.audit(user["username"], "session_open", target=target, detail=f"{kind}{' 只读' if ro else ''} 线路 {'→'.join(path)} 会话 {sid}" + (f" 事由 {why}" if why else ""), ip=ip)
    mark = cfg["watermark"] or pol["watermark"] or store.setting("security.watermark") == "1"
    return {"sid": sid, "url": urls[near], "ticket": tv, "path": path, "ro": ro, "rec": rec, "p2p": p2p, "ice": opts["ice"], "nofiles": nofiles, "noclip": noclip, "noaudio": noaudio,
            "kind": "desktop" if use == "desk" else "terminal", "device": dev["id"], "power": bool(not asset and "control" in pm and "terminal" in pm), "watermark": f"{user['username']} {ip} {datetime.now(store.tz()):%Y-%m-%d %H:%M}" if mark else "",
            "target": target, "consent": bool(cfg["consent"] or dev["guest"]), "perms": sorted(pm), "unlock": bool(not ro and not asset and store.one("SELECT 1 x FROM unlocks WHERE user_id=? AND device_id=?", user["id"], dev["id"]))}


def secret_of(asset: dict) -> dict:
    """资产自己的凭据，或引用的共享凭据"""
    x = store.one("SELECT * FROM creds WHERE id=?", asset["cred_id"]) if asset["cred_id"] else None
    x = x or asset
    return {"user": x["username"], "pass": crypt.unseal(x["secret"]), "key": crypt.unseal(x["key"])}


async def watch_session(user: dict, body: dict, ip: str) -> dict:
    """管理员旁观进行中的会话；help 为真时可以协助操作。操作者会看到有人在旁观。"""
    if not store.is_admin(user):
        raise HTTPException(403, "forbidden")
    s = store.need(store.one("SELECT * FROM rsessions WHERE id=?", str(body.get("sid") or "")))
    if s["status"] != "live":
        raise HTTPException(409, "session_not_live")
    if s["p2p"]:  # 画面没经过中继：让受控端退回中继再看
        c = AGENTS.get(s["device_id"])
        if not c or "prec" not in (json.loads(c.dev.get("metrics") or "{}").get("caps") or json.loads((store.one("SELECT metrics FROM devices WHERE id=?", s["device_id"]) or {}).get("metrics") or "{}").get("caps") or []):
            raise HTTPException(409, "p2p_not_watchable")
        await c.send({"type": "relay", "sid": s["id"]})
    asst = bool(body.get("help")) and not s["ro"]
    relays, now = store.rows("SELECT * FROM relays"), int(time.time())
    vr = view_rtt(body)
    home = next((r for r in relays if r["id"] == s["relay"]), None)
    if not home:
        raise HTTPException(503, "no_relay_online")
    mid = lambda v: 0 if v is home else json.loads(v["rtt"] or "{}").get(home["id"], 1000) + 3  # noqa: E731
    near = min([r for r in relays if r["last_seen"] > now - 60] or [home], key=lambda v: vr.get(v["id"], 400) + mid(v))
    path = [near["id"]] if near is home else [near["id"], home["id"]]
    desk = s["kind"] in DESK
    t = ticket({"sid": s["id"], "relay": home["id"], "kind": "desktop" if desk else "terminal", "exp": now + 90, "until": now + 8 * 3600, "idle": 0, "rec": False, "ro": not asst, "nf": True, "nc": True,
                "dev": s["device_id"], "usr": user["username"], "role": "watch"})
    auth.audit(user["username"], "session_watch", target=s["target"], detail=f"会话 {s['id']}（{s['username']}）" + (" 协助" if asst else ""), ip=ip)
    return {"sid": s["id"], "url": near["url"], "ticket": t, "path": path, "ro": not asst, "rec": False, "p2p": False, "ice": [], "nofiles": True, "noclip": True, "noaudio": not desk, "kind": "desktop" if desk else "terminal",
            "device": s["device_id"], "power": False, "watermark": f"{user['username']} {ip}" if store.setting("security.watermark") == "1" else "", "target": s["target"], "consent": False, "perms": ["view"]}


async def end_session(sid: str) -> None:
    s = store.need(store.one("SELECT * FROM rsessions WHERE id=?", sid))
    KILL.add(sid)
    c = AGENTS.get(s["device_id"])
    if c:
        try:
            await c.send({"type": "end", "sid": sid})
        except Exception:  # noqa: BLE001
            pass
    # 操作者还没连上的会话，中继不会上报结束，这里直接收尾；已接通的由中继断开后上报
    store.run("UPDATE rsessions SET status='ended', reason='terminated', ended_at=? WHERE id=? AND status NOT IN ('ended','live')", int(time.time()), sid)


async def end_user_sessions(uid: int | None = None, did: str | None = None) -> int:
    """停用账号、撤销授权、停用设备后，正在进行的会话也要立即断开。"""
    n = 0
    if uid:
        stop_watching((auth.get_user_by_id(uid) or {"username": ""})["username"])
    for s in store.rows("SELECT id FROM rsessions WHERE status<>'ended' AND (?1 IS NULL OR user_id=?1) AND (?2 IS NULL OR device_id=?2)", uid, did):
        await end_session(s["id"])
        n += 1
    return n


DESK = ("desktop", "rdp", "vnc")


def stop_watching(name: str, _uid: int = 0) -> None:
    """不再是管理员的人立即停止旁观。中继下次心跳时执行。"""
    if name:
        UNWATCH.update((s["id"], name) for s in store.rows("SELECT id FROM rsessions WHERE status<>'ended'"))


async def recheck_user(uid: int) -> None:
    """授权变化后逐个复核进行中的会话，失去权限的立即断开。"""
    u = auth.get_user_by_id(uid)
    for s in store.rows("SELECT * FROM rsessions WHERE status<>'ended' AND user_id=?", uid):
        tt, tid = ("asset", str(s["asset_id"])) if s["asset_id"] else ("device", s["device_id"])
        x = store.one("SELECT grp FROM assets WHERE id=?", s["asset_id"]) if s["asset_id"] else store.one("SELECT grp FROM devices WHERE id=?", s["device_id"])
        pm = store.perms_for(u, tt, tid, x["grp"]) if u and x else set()
        want = "terminal" if s["kind"] not in DESK else "view" if s["ro"] else "control"
        if want not in pm or (not s["nofiles"] and "file" not in pm) or store.policy_for(u, tt, tid, x["grp"], s["ip"])["blocked"]:
            await end_session(s["id"])
    if not u or not store.is_admin(u):
        stop_watching(u["username"] if u else "", uid)


async def recheck_live() -> None:
    """定期复核全部进行中的会话：授权到期、设备换分组后也会断开，不只在撤销授权时。"""
    for r in store.rows("SELECT DISTINCT user_id FROM rsessions WHERE status<>'ended'"):
        await recheck_user(r["user_id"])


# ---------------------------------------------------------------- 中继接口
def _relay(request: Request) -> str:
    if len(relay_secret()) < 32 or not hmac.compare_digest(request.headers.get("x-relay-token", "").encode(), relay_secret().encode()):
        raise HTTPException(403, "forbidden")
    rid = request.headers.get("x-relay-id", "")
    if not store.one("SELECT 1 x FROM relays WHERE id=?", rid):
        raise HTTPException(403, "unknown_relay")
    return rid


@router.post("/api/relay/heartbeat")
async def relay_heartbeat(request: Request):
    rid = _relay(request)
    m = json.loads(await request.body())
    now = int(time.time())
    live = m.get("sessions") or {}
    store.run("UPDATE relays SET last_seen=?, version=?, rtt=?, bytes=?, live=? WHERE id=?", now, str(m.get("version", ""))[:32],
              json.dumps(m.get("rtt") or {})[:1000], int(m.get("bytes") or 0), len(live), rid)
    for sid, s in live.items():
        store.run("UPDATE rsessions SET beat=?, up=?, down=?, watch=?, status=CASE WHEN ? THEN 'live' ELSE status END WHERE id=? AND status<>'ended'",
                  now, int(s.get("up") or 0), int(s.get("down") or 0), ",".join(str(x)[:64] for x in (s.get("watch") or []))[:400], 1 if s.get("live") else 0, sid)
    out = [k for k in UNWATCH if k[0] in live]
    UNWATCH.difference_update(out)
    far = not (request.client and request.client.host in ("127.0.0.1", "::1") and not request.headers.get("x-forwarded-for"))
    from . import cloud
    return {"rec": cloud.inbound() if far else {}, "relays": relay_list(), "kill": [k for k in live if k in KILL], "unwatch": [{"sid": a, "user": b} for a, b in out]}


@router.post("/api/relay/ended")
async def relay_ended(request: Request):
    _relay(request)
    m = json.loads(await request.body())
    s = store.one("SELECT * FROM rsessions WHERE id=?", str(m.get("sid")))
    # 刚接通、心跳还没报到就被断开的，已先标成 terminated，这里补上时长、流量和审计
    if s and (s["status"] != "ended" or (s["reason"] == "terminated" and not s["seconds"] and m.get("seconds"))):
        store.run("UPDATE rsessions SET status='ended', reason=?, up=?, down=?, seconds=?, ended_at=? WHERE id=?", str(m.get("reason", ""))[:40],
                  int(m.get("up") or 0), int(m.get("down") or 0), int(m.get("seconds") or 0), int(time.time()), s["id"])
        auth.audit(s["username"], "session_end", target=s["target"], detail=f"会话 {s['id']} 时长 {int(m.get('seconds') or 0)} 秒 原因 {str(m.get('reason'))[:40]}", ip=s["ip"])
    KILL.discard(str(m.get("sid")))
    return {"ok": True}


def rec_path(sid: str) -> Path:
    if not sid.isalnum():
        raise HTTPException(404, "not_found")
    return REC_DIR / (sid + ".orx")


@router.put("/api/relay/recording/{sid}")
async def relay_recording(sid: str, request: Request):
    _relay(request)
    s = store.one("SELECT * FROM rsessions WHERE id=? AND rec=1", sid)
    if not s:
        raise HTTPException(404, "not_found")
    if s["rec_size"]:
        return {"ok": True}
    REC_DIR.mkdir(parents=True, exist_ok=True)
    p = rec_path(sid)
    tmp = p.with_suffix(".tmp" + secrets.token_hex(4))
    n, i, buf = 0, 0, bytearray()
    try:
        with open(tmp, "wb") as f:
            os.chmod(tmp, 0o600)
            async for ch in request.stream():
                buf += ch
                n += len(ch)
                if n > 1 << 30:
                    raise HTTPException(413, "too_large")
                while len(buf) >= 262144:
                    f.write(crypt.seal_chunk(bytes(buf[:262144]), f"{sid}|{i}".encode()))
                    del buf[:262144]
                    i += 1
            if buf:
                f.write(crypt.seal_chunk(bytes(buf), f"{sid}|{i}".encode()))
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)
    store.run("UPDATE rsessions SET rec_size=?, rec_local=1 WHERE id=?", n, sid)
    if s["rec_parts"] and part_path(sid).exists():
        await asyncio.to_thread(join, sid)
    return {"ok": True}


# ---------------------------------------------------------------- 直连那一段录像：受控端会话结束后补传
def part_path(sid: str) -> Path:
    return rec_path(sid).with_suffix(".orp")


@router.put("/api/agent/recording/{sid}")
async def agent_recording(sid: str, off: int, size: int, request: Request):
    if not sid.isalnum() or not hmac.compare_digest(request.headers.get("x-rec-token", "").encode(), crypt.derive("prec-token|" + sid).hex().encode()):
        raise HTTPException(403, "forbidden")
    s = store.one("SELECT * FROM rsessions WHERE id=? AND rec=1", sid)
    if not s or s["rec_parts"] == 0:
        raise HTTPException(404, "not_found")
    p = part_path(sid)
    if p.exists():
        return {"done": True, "next": size}
    if not 0 <= off <= size <= 900 << 20:
        raise HTTPException(413, "too_large")
    from . import cloud
    lim = cloud.inbound()
    REC_DIR.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".up")
    have = tmp.stat().st_size if tmp.exists() else 0
    if lim["hold"] or have != off:  # 断点续传：告诉受控端从哪里接着传
        return {"next": min(have, size), "hold": lim["hold"], "bps": lim["bps"]}
    n = 0
    with open(tmp, "ab") as f:
        os.chmod(tmp, 0o600)
        async for ch in request.stream():
            n += len(ch)
            if off + n > size or n > 8 << 20:
                f.truncate(off)
                raise HTTPException(413, "too_large")
            f.write(ch)
    if off + n < size:
        return {"next": off + n, "bps": lim["bps"]}
    os.replace(tmp, p)
    if s["rec_size"]:
        await asyncio.to_thread(join, sid)
    return {"done": True, "next": size}


def _frames(it):
    """从连续的字节块里取出 (毫秒, 原始帧)"""
    buf = b""
    for ch in it:
        buf += ch
        o = 0
        while len(buf) - o >= 8:
            n, t = struct.unpack_from("<II", buf, o)
            if len(buf) - o < 8 + n:
                break
            yield t, buf[o:o + 8 + n]
            o += 8 + n
        buf = buf[o:]


def _part(sid: str):
    try:
        with open(part_path(sid), "rb") as f:
            yield from crypt.open_chunks(f, f"{sid}|p".encode(), crypt.derive("prec|" + sid))
    except (InvalidTag, struct.error):
        return  # 断电留下的半截：能解开多少算多少


def _body(sid: str, head: list):
    """中继那份录像去掉文件头"""
    buf, on = b"", False
    if not rec_path(sid).exists():
        return
    for ch in rec_stream(sid):
        if on:
            yield ch
            continue
        buf += ch
        if len(buf) >= 8 and len(buf) >= 8 + struct.unpack_from("<I", buf, 4)[0]:
            k, on = 8 + struct.unpack_from("<I", buf, 4)[0], True
            head.append(buf[:k])
            yield buf[k:]


def join(sid: str) -> None:
    """中继录的和受控端录的按时间拼成一份"""
    with _join:
        s = store.one("SELECT * FROM rsessions WHERE id=?", sid)
        if not s or not part_path(sid).exists():
            return
        p, tmp, head = rec_path(sid), rec_path(sid).with_suffix(".join"), []
        a = _frames(_body(sid, head))
        first = next(a, None)
        n, i, buf = 0, 0, bytearray(head[0] if head else b"ORR1\x02\0\0\0{}")
        try:
            with open(tmp, "wb") as f:
                os.chmod(tmp, 0o600)
                for _, fr in heapq.merge(itertools.chain([first] if first else [], a), _frames(_part(sid)), key=lambda x: x[0]):
                    buf += fr
                    while len(buf) >= 262144:
                        f.write(crypt.seal_chunk(bytes(buf[:262144]), f"{sid}|{i}".encode()))
                        del buf[:262144]
                        i, n = i + 1, n + 262144
                if buf:
                    f.write(crypt.seal_chunk(bytes(buf), f"{sid}|{i}".encode()))
                    n += len(buf)
            os.replace(tmp, p)
        finally:
            tmp.unlink(missing_ok=True)
        if not store.run("UPDATE rsessions SET rec_size=?, rec_local=1, rec_parts=2 WHERE id=? AND rec_parts>0", n, sid):  # 合并期间被删掉了
            p.unlink(missing_ok=True)
        part_path(sid).unlink(missing_ok=True)


def join_late() -> None:
    """中继那份一直没到（中继坏了、录像上限）时，单独用受控端那份；受控端 7 天没补传就不再等"""
    for p in REC_DIR.glob("*.orp") if REC_DIR.exists() else []:
        if p.stat().st_mtime < time.time() - 3600:
            join(p.stem)
    for p in REC_DIR.glob("*.up") if REC_DIR.exists() else []:
        if p.stat().st_mtime < time.time() - 14 * 86400:
            p.unlink(missing_ok=True)
    store.run("UPDATE rsessions SET rec_parts=2 WHERE rec_parts=1 AND status='ended' AND ended_at<?", int(time.time()) - 7 * 86400)


def rec_stream(sid: str):
    p = rec_path(sid)
    if not p.exists():
        raise HTTPException(404, "not_found")

    def it():
        with open(p, "rb") as f:
            yield from crypt.open_chunks(f, sid.encode())
    return it()


def drop_guest(did: str) -> None:
    """临时协助结束：设备和授权一起删除，会话记录与审计保留。"""
    store.run("DELETE FROM grants WHERE ttype='device' AND tid=?", did)
    store.run("DELETE FROM metric_log WHERE device_id=?", did)
    store.run("DELETE FROM devices WHERE id=? AND guest>0", did)


def prune_commands(days: int) -> int:
    """清理到期的命令记录。0 表示永久保留"""
    return store.run("DELETE FROM commands WHERE ts<?", int(time.time()) - days * 86400) if days else 0


def retire_idle() -> None:
    """长期不登录的账号自动停用（设置里开启）。超级管理员除外，免得没人能进来。"""
    d, now = store.setting_int("security.inactive_days"), int(time.time())
    if not d:
        return
    for u in store.rows("SELECT id,username FROM users WHERE status='active' AND role<>'superadmin' AND MAX(COALESCE(last_login,0),COALESCE(approved_at,0),created_at)<?", now - d * 86400):
        auth.set_status(u["id"], auth.ST_DISABLED)
        auth.audit("system", "user_update", target=u["username"], detail="长期未登录，自动停用")


def housekeeping() -> None:
    now = int(time.time())
    for d in store.rows("SELECT id,guest,last_seen,created_at FROM devices WHERE guest>0"):
        if d["guest"] < now or (not online(d["id"]) and max(d["last_seen"], d["created_at"]) < now - 600):
            drop_guest(d["id"])
    # 中继 3 分钟没提到的会话视为已断
    store.run("UPDATE rsessions SET status='ended', reason=CASE WHEN reason='' THEN 'lost' ELSE reason END, ended_at=? WHERE status<>'ended' AND beat<?", now, now - 180)
    prune_commands(auth.audit_retention_days())
    store.run("DELETE FROM runs WHERE started_at<?", now - 90 * 86400)
    store.run("DELETE FROM alerts WHERE ts<?", now - 180 * 86400)
    store.run("DELETE FROM metric_log WHERE ts<?", now - 14 * 86400)
    store.run("DELETE FROM enroll_codes WHERE expires_at<?", now - 86400)
    store.run("DELETE FROM ai_cards WHERE expires_at<?", now)
    store.run("DELETE FROM grants WHERE expires_at>0 AND expires_at<?", now - 30 * 86400)
    store.run("DELETE FROM webauthn_challenges WHERE created_at<?", now - 600)
    auth.clean_sessions()
    auth.prune_audit()
    retire_idle()
    join_late()  # 录像的到期清理在 cloud.prune，网盘上的要一起删
