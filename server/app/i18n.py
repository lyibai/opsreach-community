"""中英文界面。源码只写中文，英文来自 lang/en.json：
- 页面脚本与 HTML 在下发时按「文案片段」替换（引号、标签、${} 之间的一段文字为一个片段），浏览器端没有额外开销；
- 服务端产生的文字用 tr()；审计等已入库的中文用 detail() 在显示时替换。
新增中文文案后跑 tests/test_i18n.py，缺译会直接报出来。同一片段在不同文件要用不同译法时，键写成「文件名|片段」。"""
from __future__ import annotations

import json
import re
from contextvars import ContextVar
from pathlib import Path

from fastapi import Request

COOKIE = "or_lang"
LANG: ContextVar[str] = ContextVar("lang", default="zh")
EN: dict[str, str] = json.loads((Path(__file__).parent / "lang" / "en.json").read_text("utf-8"))
_C = "\u3000-\u303f\u4e00-\u9fff\uff00-\uffef"
_SRC = re.compile(r"/\*.*?\*/|(?:^|(?<=\s))//[^\n]*|\\.|(?:(?!/\*|\s//)[^`'\"<>{}$\\\n])*[" + _C + r"](?:(?!/\*|\s//)[^`'\"<>{}$\\\n])*", re.S | re.M)
_cache: dict = {}


def pick(request: Request) -> str:
    """用户选过就用选的；否则看浏览器语言，中文优先级高于英文时用中文，其他语言一律英文。"""
    c = request.cookies.get(COOKIE)
    if c in ("zh", "en"):
        return c
    al = request.headers.get("accept-language", "").lower()
    for t in al.split(","):
        if t.strip()[:2] in ("zh", "en"):
            return t.strip()[:2]
    return "en" if al.strip(" *") else "zh"


def source(text: str, name: str, missing: list | None = None) -> str:
    """把脚本或 HTML 源码换成英文。"""
    def rep(m: re.Match) -> str:
        s = m.group(0)
        if s.startswith("/*") or s.startswith("//"):
            return "" if re.search(f"[{_C}]", s) else s
        if s[0] == "\\":
            return s
        k = s.strip()
        v = EN.get(f"{name}|{k}", EN.get(k))
        if v is None:
            if missing is not None:
                missing.append(k)
            return s
        i = s.index(k)
        return s[:i] + v.replace("'", "’").replace('"', "”").replace("`", "’") + s[i + len(k):]
    return _SRC.sub(rep, text).replace('lang="zh-CN"', 'lang="en"')


def served(p: Path, lang: str) -> str:
    k = (str(p), p.stat().st_mtime_ns, lang)
    if k not in _cache:
        t = p.read_text("utf-8")
        _cache[k] = source(t, p.name) if lang == "en" else t
    return _cache[k]


def en() -> bool:
    return LANG.get() == "en"


def tr(s: str) -> str:
    return EN.get(s, s) if en() else s


# 审计详情、对象名里的固定句式；用户自己填的内容不动
_DETAIL = [(re.compile(a), b) for a, b in (
    (r"^(\d+) 分钟 (\d+) 次( 自动批准)?$", lambda m: f"{m[1]} min, {m[2]} use(s)" + (", auto-approve" if m[3] else "")),
    (r"^(.*) (自动批准|等待批准) 注册码创建人 (.*)$", lambda m: f"{m[1]} {'auto-approved' if m[2] == '自动批准' else 'awaiting approval'}, code created by {m[3]}"),
    (r" 网关 (.+)$", r" via \1"), (r"分组「(.+?)」", r"group “\1”"), (r"（已删除）", "(deleted)"), (r"（SSH）$", " (SSH)"),
    (r" (\d+) 分钟$", r" \1 min"), (r"^(\d+) 天$", r"\1 days"), (r"( |^)长期$", r"\1no expiry"),
    (r"^(\w+)( 只读)? 线路 (\S+) 会话 (\w+)", lambda m: f"{m[1]}{' view-only' if m[2] else ''} route {m[3]} session {m[4]}"), (r"(session \w+) 事由 ", r"\1 reason: "), (r"用户组「(.+?)」", r"group “\1”"), (r"^(\d+) 台设备$", r"\1 device(s)"),
    (r"^会话 (\w+) 时长 (\d+) 秒 原因 (\w*)$", r"session \1, \2 s, reason \3"), (r"^会话 (\w+)（([^）]*)）( 协助)?$", lambda m: f"session {m[1]} ({m[2]})" + (", assisting" if m[3] else "")),
    (r"^录像 (\d+) 个（超过 (\d+) 天），日志 (\d+) 条（超过 (\d+) 天）：", r"\1 recordings (over \2 days), \3 log entries (over \4 days): "), (r"^会话 (\w+)$", r"session \1"), (r"^同时清除两步验证$", "2FA also cleared"), (r"^清理 (\d+) 条$", r"\1 entries removed"),
    (r"^断开 (\d+) 个会话$", r"\1 session(s) ended"), (r"^收回 (\d+) 条授权$", r"\1 grant(s) removed"), (r"^断开 (\d+) 个会话，收回 (\d+) 条授权，停用 (\d+) 个定时任务$", r"\1 session(s) ended, \2 grant(s) removed, \3 job(s) disabled"),
    (r"^模型 (.*) (Agent|对话) 工具 (\d+) 次", lambda m: f"model {m[1]} {'agent' if m[2] == 'Agent' else 'chat'}, {m[3]} tool call(s)"), (r" 错误 (\S+)$", r", error \1"),
    (r"^(操作建议|看屏问答) (\w+) 会话 (\w+)$", lambda m: f"{'next step' if m[1] == '操作建议' else 'screen question'} {m[2]} session {m[3]}"),
    (r"^(\d+) 字节 (\d+) 字 (.*)$", r"\1 bytes, \2 chars, \3"), (r" 验证方式 (\w+)$", r", verified by \1"), (r"^页面操作$", "Console action"), (r"^AI 操作卡$", "AI action card"))]


def detail(s: str) -> str:
    if not en() or not s:
        return s
    if s in EN:
        return EN[s]
    for rx, rep in _DETAIL:
        s = rx.sub(rep, s)
    if "=ok" in s or "=fail" in s:  # AI 操作卡：工具名=结果
        s = re.sub(r"([^=\s,][^=,]*?)=(ok|fail)", lambda m: EN.get(m[1].strip(), m[1].strip()) + "=" + m[2], s)
    return s
