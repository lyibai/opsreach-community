# 第三方组件

选型规则：只用 MIT / BSD / ISC / Apache-2.0 等宽松许可的依赖。增删依赖时更新本表；对外分发时附上各组件许可证原文。

| 组件 | 用途 | 许可证 |
|---|---|---|
| libaom 3.14.1 | AV1 编码 | BSD-2-Clause + AOMedia 专利许可 1.0 |
| libvpx 1.17.0 | VP9 编码 | BSD-3-Clause |
| dav1d 1.5.1、libvpx（WebAssembly，网页软件解码） | AV1、VP9 解码 | BSD-2-Clause / BSD-3-Clause（原文在 server/app/static/vendor） |
| Emscripten 运行时 | 软件解码的运行环境 | MIT（原文在 server/app/static/vendor） |
| libopus 1.5.2 | 声音编码 | BSD-3-Clause |
| pion/webrtc 及 pion/* | 直连数据通道 | MIT |
| coder/websocket | WebSocket | ISC |
| creack/pty | Linux 终端 | MIT |
| jackc/pgx、puddle、pgpassfile、pgservicefile | PostgreSQL | MIT |
| go-mysql-org/go-mysql、shopspring/decimal、go.uber.org/zap、atomic、multierr、natefinch/lumberjack、google/uuid | MySQL | MIT / BSD |
| pingcap/errors、log、tidb/pkg/parser、coreos/go-semver | MySQL 驱动的依赖 | Apache-2.0 / BSD |
| microsoft/go-mssqldb、golang-sql/civil、sqlexp | SQL Server | BSD-3-Clause / Apache-2.0 |
| pkg/sftp、kr/fs | SFTP | BSD |
| golang.org/x/*、google/uuid、wlynxg/anet | 基础库、SSH | BSD-3-Clause |
| FastAPI、Pydantic、qrcode | 控制台 | MIT / BSD |
| Uvicorn、Starlette、HTTPX、websockets、webauthn、pypdf | 控制台 | BSD-3-Clause |
| tzdata | 时区数据 | Apache-2.0 |
| cryptography、python-multipart | 加密、上传 | Apache-2.0 / BSD |
| xterm.js、addon-fit | 网页终端 | MIT（原文在 server/app/static/vendor） |
| mingw-w64、winpthreads、libgcc | Windows 运行时（静态链接） | 公有领域 / MIT / GPL 带运行时例外 |

**不随产品分发、由客户在网关上自行安装**：FreeRDP（Apache-2.0）、TigerVNC viewer（GPL-2.0，作为独立进程调用，不链接、不打包）、Xvfb（MIT）、PulseAudio 工具（LGPL，同样是独立进程）。**不要把 TigerVNC、PulseAudio 打进安装包**。

不使用 H.264 / H.265，避开其专利池许可。AV1、VP9 以免版税方式发布，但第三方专利主张无法完全排除，商业分发前建议做一次专利意见咨询。
