"""静态加密与脱敏：保管库凭据、TOTP 密钥、AI Key、录像文件都用 AES-256-GCM 加密后落盘。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DATA_DIR = Path(os.environ.get("OR_DATA_DIR", str(Path(__file__).resolve().parent.parent.parent / "data")))
_key: bytes | None = None


def _k() -> bytes:
    global _key
    if _key is None:
        s = os.environ.get("OR_SECRET_KEY", "")
        if not s:
            f = DATA_DIR / "secret.key"
            if not f.exists():
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                fd = os.open(f, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
                os.write(fd, secrets.token_hex(32).encode())
                os.close(fd)
            s = f.read_text().strip()
        _key = hashlib.sha256(b"opsreach-v1|" + s.encode()).digest()
    return _key


def mac(text: str) -> str:
    """审计记录的校验值：没有平台密钥就伪造不出来"""
    return hmac.new(hashlib.sha256(b"audit|" + _k()).digest(), text.encode("utf-8", "replace"), hashlib.sha256).hexdigest()


def seal(text: str) -> str:
    if not text:
        return ""
    n = os.urandom(12)
    return "enc1:" + base64.b64encode(n + AESGCM(_k()).encrypt(n, text.encode(), b"field")).decode()


def unseal(v: str) -> str:
    if not v or not v.startswith("enc1:"):
        return v or ""
    b = base64.b64decode(v[5:])
    return AESGCM(_k()).decrypt(b[:12], b[12:], b"field").decode()


def derive(label: str) -> bytes:
    """由主密钥派生的单用途密钥"""
    return hmac.new(_k(), b"opsreach|" + label.encode(), hashlib.sha256).digest()


def seal_chunk(data: bytes, aad: bytes) -> bytes:
    n = os.urandom(12)
    ct = AESGCM(_k()).encrypt(n, data, aad)
    return struct.pack("<I", len(ct)) + n + ct


def open_chunks(f, aad: bytes, key: bytes | None = None):
    i = 0
    while True:
        h = f.read(16)
        if len(h) < 16:
            return
        ln = struct.unpack("<I", h[:4])[0]
        yield AESGCM(key or _k()).decrypt(h[4:], f.read(ln), aad + b"|%d" % i)
        i += 1


_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[私钥已隐藏]"),
    (re.compile(r"(?i)\b(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|credential|authorization)(\"?\s*[=:]\s*\"?)(?:bearer\s+)?([^\s\"',;]{3,})"), r"\1\2••••••"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})"), "••••••"),
    (re.compile(r"(?i)(://[^/\s:@]+:)[^@\s/]+@"), r"\1••••••@"),
]


def redact(s: str) -> str:
    """命令输出、终端录像文字交给大模型之前先打码。"""
    for rx, rep in _PATTERNS:
        s = rx.sub(rep, s)
    return s


def mask(v: str) -> str:
    if not v:
        return ""
    return v[:3] + "•" * 6 + v[-3:] if len(v) > 9 else "•" * 6
