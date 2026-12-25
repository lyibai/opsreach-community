"""使用说明：页面上的「这是什么」和 AI 助手读的是同一份，写在 help/zh.md、help/en.md"""
import re
from pathlib import Path

from . import i18n

_DIR = Path(__file__).parent / "help"
_C: dict[str, dict] = {}


def book() -> dict[str, dict]:
    k = "en" if i18n.en() else "zh"
    if k not in _C:
        _C[k] = {m[1]: {"title": m[2].strip(), "body": m[3].strip()} for m in re.finditer(r"^## (\w+) \| (.+)\n([\s\S]*?)(?=^## |\Z)", (_DIR / f"{k}.md").read_text("utf-8"), re.M)}
    return _C[k]


def search(q: str, n: int = 3) -> list[str]:
    """按词和相邻两个汉字打分，标题命中算五倍"""
    ws = set(re.findall(r"[a-z0-9]{2,}", q.lower()))
    for s in re.findall(r"[\u4e00-\u9fff]+", q):
        ws |= {s[i:i + 2] for i in range(len(s) - 1)}
    pts = {}
    for k, x in book().items():
        t, b = x["title"].lower(), x["body"].lower()
        if v := sum(5 * (w in t) + min(3, b.count(w)) for w in ws):
            pts[k] = v
    return sorted(pts, key=lambda k: -pts[k])[:n]


def text(k: str) -> str:
    x = book()[k]
    return f"# {x['title']}\n{x['body']}"
