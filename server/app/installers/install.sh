#!/bin/sh
# OpsReach 受控端安装脚本（Linux x86_64 / arm64）。有图形桌面的装完整版，服务器和旧系统自动装不依赖图形库的轻量版。OR_LITE=1 强制轻量版，OR_FULL=1 强制完整版（当 RDP、VNC 网关时用）
set -eu
SERVER='__SERVER__'; CODE="${OR_CODE:-}"; BIN=/usr/local/bin/opsreach-agent; CFG=/etc/opsreach/agent.json
L="${OR_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}"; case "$L" in ''|C*|POSIX) L=$(sed -n 's/^LANG=//p' /etc/default/locale /etc/locale.conf 2>/dev/null | tr -d '"' | head -n 1);; esac
t() { case "$L" in zh*) echo "$1";; *) echo "$2";; esac; }
[ "$(id -u)" = 0 ] || { t '请用 root 执行（sudo）' 'Please run as root (sudo)'; exit 1; }
[ -n "$CODE" ] || [ -f "$CFG" ] || { t '缺少注册码，请从控制台「设备 → 添加设备」复制完整命令' 'Enrolment code missing. Copy the full command from "Devices > Add device" in the console'; exit 1; }
mkdir -p /usr/local/bin; T=/usr/local/bin/.opsreach-setup.$$; trap 'rm -f "$T"' EXIT
get() {
  [ -n "$2" ] || { t "控制台没有这个版本的安装包：$1" "The console has no package for: $1"; return 1; }
  t "下载受控端（$1）…" "Downloading the agent ($1)..."
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 "$SERVER/api/agent/download/$1" -o "$T"; else wget -qO "$T" "$SERVER/api/agent/download/$1"; fi
  [ "$(sha256sum "$T" | cut -d' ' -f1)" = "$2" ] || { t '文件校验失败，已中止' 'The file failed verification. Stopped'; exit 1; }
  chmod 755 "$T"
}
desk() { ls /tmp/.X11-unix/X* /usr/share/xsessions/*.desktop >/dev/null 2>&1; }
libs() {
  t '安装图形相关的系统库…' 'Installing the display libraries...'
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get install -y -q libx11-6 libxext6 libxtst6 libxfixes3 libxdamage1 libxrandr2 xclip pulseaudio-utils >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q libX11 libXext libXtst libXfixes libXdamage libXrandr xclip pulseaudio-utils >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then yum install -y -q libX11 libXext libXtst libXfixes libXdamage libXrandr xclip pulseaudio-utils >/dev/null 2>&1
  elif command -v zypper >/dev/null 2>&1; then zypper -nq install libX11-6 libXext6 libXtst6 libXfixes3 libXdamage1 libXrandr2 xclip pulseaudio-utils >/dev/null 2>&1; fi || true
}
case "$(uname -m)" in
  aarch64|arm64) get linux-arm64 '__SHA_linux-arm64__';;
  x86_64|amd64)
    if [ -n "${OR_FULL:-}" ] || { [ -z "${OR_LITE:-}" ] && desk; }; then
      get linux '__SHA_linux__'; "$T" version >/dev/null 2>&1 || libs
      "$T" version >/dev/null 2>&1 || { t '系统库不满足完整版的要求，改装轻量版（没有远程桌面）' 'The system libraries do not meet the full version. Installing the lite version (no remote desktop)'; get linux-lite '__SHA_linux-lite__'; }
    else get linux-lite '__SHA_linux-lite__' || get linux '__SHA_linux__'; fi;;
  *) t "不支持的处理器：$(uname -m)" "Unsupported processor: $(uname -m)"; exit 1;;
esac
if [ -n "$CODE" ]; then "$T" setup --quiet --server "$SERVER" --code "$CODE" --config "$CFG"; else "$T" setup --quiet --config "$CFG"; fi
t "完成。回到控制台查看设备状态。自检：$BIN doctor　卸载：$BIN uninstall" "Done. Check the device status in the console. Self-check: $BIN doctor. Uninstall: $BIN uninstall"
