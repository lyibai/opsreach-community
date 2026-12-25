"""英文界面：每一段中文都有译文，换完之后脚本仍然合法。不需要启动服务。"""
import re, shutil, subprocess, sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import ai, ai_providers, i18n, ops  # noqa: E402

ST = Path(i18n.__file__).parent / "static"
FILES = sorted(p for p in ST.iterdir() if p.suffix in (".js", ".html"))


@pytest.mark.parametrize("p", FILES, ids=lambda p: p.name)
def test_every_string_translated(p, tmp_path):
    miss = []; out = i18n.source(p.read_text("utf-8"), p.name, miss); assert not miss, miss
    assert not re.search("[\u4e00-\u9fff]", out.replace("中文", "")), "有没翻译的中文"
    if p.suffix == ".js" and shutil.which("node"):
        (tmp_path / p.name).write_text(out, "utf-8"); r = subprocess.run(["node", "--check", str(tmp_path / p.name)], capture_output=True, text=True); assert r.returncode == 0, r.stderr


def test_server_strings():
    tok = i18n.LANG.set("en")
    try:
        for s in [t[2] for t in ai.TOOLS.values()] + list(ops.DIAGS.values()) + [p["label"] for p in ai_providers.public_presets()] + [p["note"] for p in ai_providers.public_presets() if p.get("note")]:
            assert not re.search("[\u4e00-\u9fff]", i18n.tr(s)), s
        for s in ("60 分钟 1 次 自动批准", "Windows 11 等待批准 注册码创建人 sam", "root@h:22 网关 pc", "分组「A」 view 长期", "pc view 60 分钟", "desktop 只读 线路 seoul→guangzhou 会话 abc", "会话 abc 时长 12 秒 原因 viewer_left",
                  "会话 abc（sam）", "同时清除两步验证", "清理 5 条", "30 天", "长期", "模型 m Agent 工具 2 次 错误 timeout", "操作建议 click 会话 abc", "10 字节 5 字 text/plain", "修改设备=ok 创建用户=fail 验证方式 totp", "AI 操作卡", "页面操作"):
            assert not re.search("[\u4e00-\u9fff]", i18n.detail(s)), (s, i18n.detail(s))
    finally:
        i18n.LANG.reset(tok)
