#!/usr/bin/env bash
# OpsReach 安装/升级（Ubuntu 22.04+ / Debian 12+，root）。可重复执行；已有配置和数据不会被覆盖。
#   主服务器（控制台+中继）： ./deploy/install.sh control
#   边缘服务器（仅中继）：      ./deploy/install.sh relay
#   回滚到上一版：        ./deploy/install.sh rollback
# 首次执行生成 /etc/opsreach/*.env 后会停下，填好再执行一次。
set -euo pipefail
cd "$(dirname "$0")/.."; SRC=$PWD; ROLE=${1:-}; B=/opt/opsreach; C=/etc/opsreach; D=/var/lib/opsreach; NS=${OR_NO_SYSTEMD:-}
[ "$(id -u)" = 0 ] || { echo "请用 root 执行"; exit 1; }
say() { echo "== $*"; }; ctl() { [ -n "$NS" ] || systemctl "$@"; }
units() { ls /etc/systemd/system 2>/dev/null | grep -E '^opsreach-(control|relay)\.service$' || true; }
if [ "$ROLE" = rollback ]; then
  P=$(ls -1dt $B/releases/* | grep -v "^$(readlink -f $B/current)$" | head -1); [ -n "$P" ] || { echo "没有可回滚的版本"; exit 1; }
  ln -sfn "$P" $B/current; for u in $(units); do ctl restart "$u"; done; say "已回滚到 $P（数据库结构向后兼容，未改动数据；如需恢复数据见 $D/backups）"; exit 0
fi
[ "$ROLE" = control ] || [ "$ROLE" = relay ] || { sed -n 2,7p "$0"; exit 1; }
[ -f dist/relay-linux ] || { echo "缺少 dist/ 里的程序。请使用发布包，或先执行 ./build.sh"; exit 1; }
(cd dist && sha256sum -c --quiet SHA256SUMS) || { echo "dist 文件校验失败"; exit 1; }
id opsreach >/dev/null 2>&1 || useradd -r -m -d $D -s /usr/sbin/nologin opsreach
install -d -m 750 -o root -g opsreach $C; install -d -m 700 -o opsreach -g opsreach $D $D/data $D/spool $D/backups; install -d $B/releases
NEW=
if [ ! -f $C/relay.env ]; then NEW=1; sed "s/^OR_RELAY_SECRET=.*/OR_RELAY_SECRET=$([ $ROLE = control ] && openssl rand -hex 32 || echo 从主服务器的relay.env复制)/; s/^OR_RELAY_ID=.*/OR_RELAY_ID=$([ $ROLE = control ] && echo main || echo edge)/" deploy/relay.example.env > $C/relay.env; fi
if [ $ROLE = control ] && [ ! -f $C/control.env ]; then NEW=1; S=$(grep ^OR_RELAY_SECRET= $C/relay.env | cut -d= -f2-); sed "s/^OR_SECRET_KEY=.*/OR_SECRET_KEY=$(openssl rand -hex 32)/; s/^OR_RELAY_SECRET=.*/OR_RELAY_SECRET=$S/" deploy/control.example.env > $C/control.env; fi
chown root:opsreach $C/*.env; chmod 640 $C/*.env
[ -z "$NEW" ] || { say "已生成配置：$(ls $C/*.env | tr '\n' ' ')"; echo "请把里面的域名改成实际值（边缘服务器还要填中继密钥），然后重新执行本命令。"; exit 0; }
grep -qE 'example\.com|从主服务器' $C/*.env && { echo "配置里还有示例域名或未填的密钥，请先修改 $C/*.env"; exit 1; }
R=$B/releases/$(cat VERSION)-$(date +%Y%m%d%H%M%S); install -d $R; cp VERSION $R/; install -m 755 dist/relay-linux $R/relay
if [ $ROLE = control ]; then
  say "安装控制台依赖"; command -v python3 >/dev/null && python3 -c 'import venv,ensurepip,sys; assert sys.version_info>=(3,10)' 2>/dev/null || { apt-get update -qq; apt-get install -y -qq python3 python3-venv; }
  install -d $R/server; cp -r server/app server/requirements.txt $R/server/; python3 -m venv $R/venv; $R/venv/bin/pip install -q --disable-pip-version-check -r $R/server/requirements.txt ${PIP_ARGS:-}
  install -d $R/agents; cp dist/opsreach-agent* $R/agents/
  if [ -f $D/data/auth.db ]; then say "备份数据库"; F=$D/backups/auth-$(date +%Y%m%d%H%M%S).db; $R/venv/bin/python - "$D/data/auth.db" "$F" <<'P'
import sqlite3,sys
a,b=sqlite3.connect(sys.argv[1]),sqlite3.connect(sys.argv[2]); a.backup(b)
P
    chmod 600 $F; ls -1t $D/backups/auth-*.db | tail -n +11 | xargs -r rm -f; fi
  (cd $R/server && OR_DATA_DIR=$(mktemp -d) $R/venv/bin/python -c 'import app.main') || { echo "新版本自检失败，未切换"; exit 1; }
fi
ln -sfn $R $B/current
H="NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$D
Restart=always
RestartSec=3
LimitNOFILE=65536"
if [ -z "$NS" ]; then
cat > /etc/systemd/system/opsreach-relay.service <<U
[Unit]
Description=OpsReach Relay
After=network-online.target
Wants=network-online.target
[Service]
User=opsreach
EnvironmentFile=$C/relay.env
Environment=OR_SPOOL_DIR=$D/spool
ExecStart=$B/current/relay
$H
[Install]
WantedBy=multi-user.target
U
[ $ROLE = control ] && cat > /etc/systemd/system/opsreach-control.service <<U
[Unit]
Description=OpsReach Control
After=network-online.target
Wants=network-online.target
[Service]
User=opsreach
EnvironmentFile=$C/control.env
Environment=OR_DATA_DIR=$D/data OR_AGENT_DIR=$B/current/agents
WorkingDirectory=$B/current/server
# 只能单进程：受控端长连接在内存里
ExecStart=$B/current/venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8470 --workers 1 --no-access-log --no-server-header --timeout-graceful-shutdown 5
$H
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload
fi
[ $ROLE = control ] && { ctl enable opsreach-control; ctl restart opsreach-control; }; ctl enable opsreach-relay; ctl restart opsreach-relay
ls -1dt $B/releases/* | tail -n +4 | xargs -r rm -rf
if [ -z "$NS" ]; then sleep 3; [ $ROLE = relay ] || curl -fsS http://127.0.0.1:8470/healthz; curl -fsS -o /dev/null -w '中继 HTTP %{http_code}\n' http://127.0.0.1:8471/ping; fi
say "完成，版本 $(cat VERSION)"; [ ! -f $D/data/initial-password.txt ] || echo "首次登录账号密码在 $D/data/initial-password.txt（登录改密后请删除该文件）"
[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" = bbr ] || echo "建议（可选，跨境线路明显受益）：开启 BBR，见 docs/部署手册.md 第 5 节"
