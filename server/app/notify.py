"""对外通知：企业微信、钉钉、飞书、Teams、Slack、通用 Webhook 与邮件。发不出去只记审计，不影响业务。"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import smtplib
import ssl
import time
import urllib.parse
from email.message import EmailMessage

import httpx

from . import auth, i18n, store

_tasks: set = set()
_last: dict[str, float] = {}


def payload(kind: str, title: str, text: str, sign: str, url: str) -> tuple[str, dict]:
    """各平台机器人的消息格式"""
    t = str(int(time.time()))
    if kind == "wecom":
        return url, {"msgtype": "markdown", "markdown": {"content": f"**{title}**\n{text}"[:4000]}}
    if kind == "dingtalk":
        if sign:
            ms = str(int(time.time() * 1000))
            g = base64.b64encode(hmac.new(sign.encode(), f"{ms}\n{sign}".encode(), hashlib.sha256).digest()).decode()
            url += f"{'&' if '?' in url else '?'}timestamp={ms}&sign={urllib.parse.quote_plus(g)}"
        return url, {"msgtype": "markdown", "markdown": {"title": title, "text": f"### {title}\n\n" + text.replace("\n", "\n\n")}}
    if kind == "feishu":
        b = {"msg_type": "text", "content": {"text": f"{title}\n{text}"}}
        if sign:
            b.update(timestamp=t, sign=base64.b64encode(hmac.new(f"{t}\n{sign}".encode(), b"", hashlib.sha256).digest()).decode())
        return url, b
    if kind == "teams":
        return url, {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": [
            {"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}, {"type": "TextBlock", "text": text.replace("\n", "\n\n"), "wrap": True}]}}]}
    if kind == "slack":
        return url, {"text": f"*{title}*\n{text}"}
    return url, {"title": title, "text": text, "time": int(t), "source": store.setting("brand.name")}


async def post(title: str, text: str) -> None:
    k, url, sign = store.setting("notify.kind"), store.setting("notify.url"), store.setting("notify.sign")
    if k == "off" or not url:
        return
    u, b = payload(k, title, text, sign, url)
    async with httpx.AsyncClient(timeout=15, follow_redirects=False) as c:
        h = {"Content-Type": "application/json"}
        raw = json.dumps(b, ensure_ascii=False).encode()
        if k == "webhook" and sign:
            h["X-OpsReach-Signature"] = hmac.new(sign.encode(), raw, hashlib.sha256).hexdigest()
        r = await c.post(u, content=raw, headers=h)
    if r.status_code >= 300:
        raise RuntimeError(f"HTTP {r.status_code}")
    try:  # 这几家出错也返回 200，错误码在正文里
        j = r.json()
        e = j.get("errcode") or j.get("code") or 0
    except (ValueError, AttributeError):
        e = 0
    if k in ("wecom", "dingtalk", "feishu") and e:
        raise RuntimeError(f"{k} {e} {str(j.get('errmsg') or j.get('msg') or '')[:120]}")


def mail(title: str, text: str, html: str = "", files: list | None = None, rcpt: str = "") -> None:
    host, to = store.setting("mail.host"), [rcpt] if rcpt else [x.strip() for x in store.setting("mail.to").replace(";", ",").split(",") if x.strip()]
    if not host or not to:
        return
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = " ".join(title.split()), store.setting("mail.from") or store.setting("mail.user"), ", ".join(to)
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for n, b in files or []:
        m.add_attachment(b, maintype="text", subtype="csv", filename=n)
    port, tls, ctx = store.setting_int("mail.port"), store.setting("mail.tls"), ssl.create_default_context()
    with (smtplib.SMTP_SSL(host, port, timeout=20, context=ctx) if tls == "ssl" else smtplib.SMTP(host, port, timeout=20)) as c:
        if tls == "starttls":
            c.starttls(context=ctx)
        if store.setting("mail.user") and store.setting("mail.password"):
            c.login(store.setting("mail.user"), store.setting("mail.password"))
        c.send_message(m)


async def deliver(title: str, text: str, html: str = "", files: list | None = None) -> list[str]:
    """两个渠道都试，返回错误列表"""
    err = []
    title = f"[{store.setting('brand.name')}] {title}"
    for n, f in (("webhook", post(title, text)), ("mail", asyncio.to_thread(mail, title, text, html, files))):
        try:
            await f
        except Exception as e:  # noqa: BLE001
            err.append(f"{n}: {str(e)[:200] or type(e).__name__}")
    if err:
        auth.audit("system", "notify_failed", detail="; ".join(err)[:400])
    return err


def configured() -> bool:
    return (store.setting("notify.kind") != "off" and bool(store.setting("notify.url"))) or bool(store.setting("mail.host") and store.setting("mail.to"))


def fire(kind: str, title: str, text: str) -> None:
    """后台发送。同一条内容 60 秒内只发一次，避免刷屏。kind: device / security / request"""
    if store.setting("notify." + kind) != "1" or not configured():
        return
    now = time.time()
    if _last.get(title + text, 0) > now - 60:
        return
    for k in [k for k, v in _last.items() if v < now - 60]:
        del _last[k]
    _last[title + text] = now
    try:
        t = asyncio.get_running_loop().create_task(deliver(i18n.tr(title), text))
    except RuntimeError:  # 在工作线程里调用
        asyncio.run(deliver(i18n.tr(title), text))
        return
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
