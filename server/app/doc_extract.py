"""Text extraction for AI-assistant attachments (stdlib only; PDF needs pypdf).

Runs as a separate, resource-limited child process (see ai_files._extract) so a
malformed or hostile document cannot stall or exhaust the web worker:

    python doc_extract.py <path> <ext>   ->  stdout JSON {"text": ...} | {"error": code}

Office files are ZIP containers, so every archive is checked against
decompression-bomb limits *before* anything is inflated, and encrypted members
are refused. Extracted text is capped; spreadsheets read the first rows only.
"""
from __future__ import annotations

import io
import json
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

MAX_TEXT = 600_000           # characters kept from one document
MAX_UNZIPPED = 200 * 1024 * 1024
MAX_RATIO = 200              # uncompressed / compressed
MAX_ENTRIES = 5000
XLSX_ROWS = 20_000           # rows read per worksheet
PDF_PAGES = 500

TEXT_EXT = {"txt", "log", "csv", "tsv", "md", "markdown", "json", "yaml", "yml", "xml", "ini", "conf", "cfg",
            "toml", "html", "htm", "sh", "py", "js", "sql", "env.example"}
OFFICE_EXT = {"docx", "xlsx", "pptx"}
LEGACY_EXT = {"doc", "xls", "ppt"}
IMAGE_EXT = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}


class ExtractError(Exception):
    """Carries a short error code the UI translates."""


def image_mime(data: bytes) -> str | None:
    """Sniff the real image type; the file name is not trusted."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def decode_text(data: bytes) -> str:
    if b"\x00" in data[:4096] and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ExtractError("binary_file")
    for enc in ("utf-8-sig", "utf-16") if data.startswith((b"\xff\xfe", b"\xfe\xff")) else ("utf-8-sig", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1", "ignore")


def _safe_zip(data: bytes) -> zipfile.ZipFile:
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ExtractError("corrupt_file")
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise ExtractError("archive_too_large")
    total = 0
    for i in infos:
        if i.flag_bits & 0x1:
            raise ExtractError("encrypted_file")
        total += i.file_size
        if i.file_size > 1024 * 1024 and i.file_size > MAX_RATIO * max(i.compress_size, 1):
            raise ExtractError("archive_too_large")
    if total > MAX_UNZIPPED or total > MAX_RATIO * max(len(data), 1) and total > 1024 * 1024:
        raise ExtractError("archive_too_large")
    return zf


def _read(zf: zipfile.ZipFile, name: str) -> bytes | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    with zf.open(info) as fh:  # bounded read: never trust the declared size
        out = fh.read(info.file_size + 1)
    if len(out) > info.file_size:
        raise ExtractError("archive_too_large")
    return out


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _xml(data: bytes):
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        raise ExtractError("corrupt_file")


def _docx(zf: zipfile.ZipFile) -> str:
    root = _xml(_read(zf, "word/document.xml") or b"")
    lines: list[str] = []

    def para(p) -> str:
        buf = []
        for el in p.iter():
            n = _local(el.tag)
            if n == "t" and el.text:
                buf.append(el.text)
            elif n == "tab":
                buf.append("\t")
            elif n in ("br", "cr"):
                buf.append("\n")
        return "".join(buf)

    body = next((el for el in root if _local(el.tag) == "body"), root)
    for el in body:
        n = _local(el.tag)
        if n == "p":
            lines.append(para(el))
        elif n == "tbl":
            for tr in el.iter():
                if _local(tr.tag) != "tr":
                    continue
                cells = [" ".join(para(p) for p in tc.iter() if _local(p.tag) == "p").strip()
                         for tc in tr if _local(tc.tag) == "tc"]
                lines.append("| " + " | ".join(cells) + " |")
        if sum(len(x) for x in lines) > MAX_TEXT:
            break
    return "\n".join(lines)


def _pptx(zf: zipfile.ZipFile) -> str:
    names = [n for n in zf.namelist() if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)]
    names.sort(key=lambda n: int(re.search(r"(\d+)", n.rsplit("/", 1)[-1]).group(1)))
    out: list[str] = []
    for idx, name in enumerate(names, 1):
        root = _xml(_read(zf, name) or b"")
        paras = []
        for p in root.iter():
            if _local(p.tag) == "p":
                t = "".join(el.text or "" for el in p.iter() if _local(el.tag) == "t")
                if t.strip():
                    paras.append(t)
        out.append(f"## 第 {idx} 页\n" + "\n".join(paras))
        if sum(len(x) for x in out) > MAX_TEXT:
            break
    return "\n\n".join(out)


def _col_index(ref: str) -> int:
    n = 0
    for ch in re.match(r"[A-Z]*", ref or "").group(0):
        n = n * 26 + (ord(ch) - 64)
    return max(n - 1, 0)


def _xlsx(zf: zipfile.ZipFile) -> str:
    shared: list[str] = []
    raw = _read(zf, "xl/sharedStrings.xml")
    if raw:
        for si in _xml(raw):
            shared.append("".join(el.text or "" for el in si.iter() if _local(el.tag) == "t"))
    sheets: list[tuple[str, str]] = []
    wb = _read(zf, "xl/workbook.xml")
    rels = _read(zf, "xl/_rels/workbook.xml.rels")
    target = {}
    if rels:
        for r in _xml(rels):
            target[r.get("Id")] = r.get("Target", "")
    if wb:
        for el in _xml(wb).iter():
            if _local(el.tag) == "sheet":
                rid = next((v for k, v in el.attrib.items() if _local(k) == "id"), "")
                t = target.get(rid, "")
                t = t.lstrip("/") if t.startswith("/") else "xl/" + t
                sheets.append((el.get("name") or "", t))
    if not sheets:
        sheets = [(n.rsplit("/", 1)[-1], n) for n in sorted(zf.namelist())
                  if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)]
    out: list[str] = []
    size = 0
    for name, path in sheets:
        data = _read(zf, path)
        if not data:
            continue
        rows = []
        for row in _xml(data).iter():
            if _local(row.tag) != "row":
                continue
            cells: dict[int, str] = {}
            for c in row:
                if _local(c.tag) != "c":
                    continue
                typ = c.get("t")
                val = ""
                if typ == "inlineStr":
                    val = "".join(el.text or "" for el in c.iter() if _local(el.tag) == "t")
                else:
                    v = next((el.text for el in c if _local(el.tag) == "v"), None) or ""
                    if typ == "s":
                        try:
                            val = shared[int(v)]
                        except (ValueError, IndexError):
                            val = ""
                    else:
                        val = v
                cells[_col_index(c.get("r", ""))] = val.replace("\t", " ").replace("\n", " ")
            if cells:
                rows.append("\t".join(cells.get(i, "") for i in range(max(cells) + 1)))
            if len(rows) >= XLSX_ROWS:
                rows.append(f"…（只读取前 {XLSX_ROWS} 行）")
                break
        block = f"## 工作表 {name}\n" + "\n".join(rows)
        out.append(block)
        size += len(block)
        if size > MAX_TEXT:
            break
    return "\n\n".join(out)


def _pdf(data: bytes) -> str:
    try:
        from pypdf import PdfReader  # type: ignore
    except ImportError:
        raise ExtractError("pdf_unsupported")
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ExtractError("encrypted_file")
        out = []
        size = 0
        for i, page in enumerate(reader.pages):
            if i >= PDF_PAGES:
                out.append(f"…（只读取前 {PDF_PAGES} 页）")
                break
            t = page.extract_text() or ""
            out.append(f"## 第 {i + 1} 页\n{t}")
            size += len(t)
            if size > MAX_TEXT:
                break
    except ExtractError:
        raise
    except Exception:  # noqa: BLE001
        raise ExtractError("corrupt_file")
    text = "\n\n".join(out)
    if not text.replace("## 第", "").strip(" \n0123456789页"):
        raise ExtractError("pdf_no_text")
    return text


def extract(data: bytes, ext: str) -> str:
    ext = ext.lower().lstrip(".")
    if ext in LEGACY_EXT:
        raise ExtractError("legacy_office_format")
    if ext in OFFICE_EXT:
        zf = _safe_zip(data)
        text = {"docx": _docx, "xlsx": _xlsx, "pptx": _pptx}[ext](zf)
    elif ext == "pdf":
        text = _pdf(data)
    elif ext in TEXT_EXT or not ext:
        text = decode_text(data)
    else:
        raise ExtractError("unsupported_type")
    return text[:MAX_TEXT]


def _limit_resources() -> None:  # pragma: no cover - only in the child
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024, 1024 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CPU, (40, 40))
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":  # pragma: no cover - exercised through ai_files
    _limit_resources()
    try:
        with open(sys.argv[1], "rb") as fh:
            payload = fh.read()
        result = {"text": extract(payload, sys.argv[2] if len(sys.argv) > 2 else "")}
    except ExtractError as e:
        result = {"error": str(e)}
    except MemoryError:
        result = {"error": "file_too_complex"}
    except Exception:  # noqa: BLE001
        result = {"error": "parse_failed"}
    sys.stdout.write(json.dumps(result, ensure_ascii=False))
