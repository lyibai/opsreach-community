"""受控端安装包：版本、位置、校验值。"""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import crypt

_V = Path(__file__).resolve().parents[2] / "VERSION"
VERSION = _V.read_text().strip() if _V.exists() else "dev"
AGENT_DIR = Path(os.environ.get("OR_AGENT_DIR", str(crypt.DATA_DIR / "agents")))
# linux 为带远程桌面的完整版；linux-lite、linux-arm64 是不依赖图形库的轻量版
FILES = {"windows": "opsreach-agent.exe", "linux": "opsreach-agent-linux", "linux-lite": "opsreach-agent-linux-lite", "linux-arm64": "opsreach-agent-linux-arm64"}
_cache: dict = {}


def path(osn: str) -> Path | None:
    p = AGENT_DIR / FILES.get(osn, "-")
    return p if p.is_file() else None


def sha(p: Path) -> str:
    k = (str(p), p.stat().st_mtime_ns, p.stat().st_size)
    if k not in _cache:
        _cache[k] = hashlib.sha256(p.read_bytes()).hexdigest()
    return _cache[k]


def ver(v: str) -> tuple:
    return tuple(map(int, v.split("."))) if re.fullmatch(r"\d{1,5}(\.\d{1,5}){1,3}", v or "") else ()


def build(d: dict) -> str:
    """设备装的是哪一种受控端；1.2 之前的版本不上报，按系统判断"""
    b = json.loads(d["metrics"] or "{}").get("build")
    return b if b in FILES else d["os"]


def outdated(osn: str, v: str) -> bool:
    return bool(ver(v) and ver(v) < ver(VERSION) and path(osn))


def can_update(v: str) -> bool:
    return ver(v) >= (1, 1)  # 1.1.0 起受控端才认识更新指令
