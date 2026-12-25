# OpsReach 远程运维平台

**English**: self-hosted remote desktop, bastion host and AI operations platform for Windows and Linux machines. The web console is fully bilingual (Chinese / English); the documents in this repository are in Chinese.

堡垒机 + 浏览器远程桌面 + AI。受控电脑不需要公网地址，只主动外连；登录网页就能操作。

- **远程桌面**：AV1 4:4:4 全色度，静止零码流，停下后自动补清，切回旧窗口几乎不花流量；声音与喊话、键鼠、中文输入、剪贴板（含图片）、文件与断点续传、多屏、隐私屏、Ctrl+Alt+Del、登录界面与 UAC
- **iPhone、iPad**：添加到主屏幕全屏使用，触控板与直接触控两种方式，照片和文件双向互传，iPad 可跨 App 拖放
- **临时协助**：对方不用安装，双击后报 9 位协助码即可远程，每次都要对方同意；会话里可聊天、在对方屏幕上画线标注；被控方随时能看到谁在远程并结束
- **后台管理**：不打开桌面就能看进程、结束进程、启停服务
- **线路**：主服务器 + 边缘服务器两个中继，按实测时延自动选单跳或双跳；同一局域网自动直连
- **录像**：检索、导出、锁定、按权限删除，可加密存到 OneDrive、Google 云端硬盘、百度网盘、群晖 NAS、S3，带宽可控
- **堡垒机**：SSH、RDP、VNC、Telnet、数据库资产与凭据保管，按人/组/设备授权，访问策略（时段、来源、审批、水印），录像与命令审计，旁观与协助，批量与定时任务
- **人员与审计**：邀请开通、有效期、用户组、审计员角色、离职处理；权限总览；命令规则（禁止、审批、白名单）；受限终端；防篡改操作日志
- **报表与告警**：使用情况、安全事件、设备状况、合规检查，导出与定时发送；离线与资源告警发到企业微信、钉钉、飞书、Teams、Slack、邮件
- **登录**：密码 + 两步验证 + 通行密钥；连接设备前再次验证身份
- **AI 原生**：运维助手（查询直接做，修改走确认卡 + 身份验证）、屏幕副驾（看屏问答、逐步带操作）、录像摘要、设备诊断、MCP 接入外部 AI

| 看什么 | 去哪 |
|---|---|
| 部署、升级、回滚 | [docs/部署手册.md](docs/部署手册.md) |
| 架构、协议、标准对照与取舍、实测数据、已知限制 | [docs/设计说明.md](docs/设计说明.md) |

目录：`server/` 控制台（FastAPI + SQLite + 原生前端），`go/` 受控端与中继，`deploy/` 安装脚本与 Nginx 配置，`build.sh` 构建。

## 快速开始
1. 构建：`./build.sh`（首次会从源码编译编码库，约 10–20 分钟；依赖见脚本开头），或在 Releases 下载发布包。
2. 部署：按 [docs/部署手册.md](docs/部署手册.md)，最少一台有域名和 HTTPS 证书的 Linux 服务器。
3. 测试：`./build.sh relay linux && cd server && python -m pytest -q tests`，系统依赖见 `.github/workflows/ci.yml`。

## 参与
欢迎提 Issue 和 PR。只接受宽松许可的依赖，新增依赖要更新 [THIRD_PARTY.md](THIRD_PARTY.md)；修改界面文字要同时补 `server/app/lang/en.json`。安全问题请按 [SECURITY.md](SECURITY.md) 私下报告，不要公开提 Issue。

已知限制见 [docs/设计说明.md](docs/设计说明.md) 第 7 节。命令规则是防误操作和留痕的手段，不是权限边界。

## 许可证
Copyright (C) 2026 Lyibai.com

[GNU AGPL-3.0](LICENSE)（AGPL-3.0-only）。可以自由使用、修改和分发；分发修改版，或让别人通过网络使用你的修改版时，要向他们提供完整的对应源码。第三方组件按各自许可证使用，见 [THIRD_PARTY.md](THIRD_PARTY.md)。
