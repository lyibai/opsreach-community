package agent

import (
	"os"
	"strings"
)

// 源码只写中文，英文在这里对照。给操作者看的文字用会话带来的语言，给本机用户看的（命令行、弹窗、日志）用本机系统语言
var enText = strings.NewReplacer(
	"  opsreach-agent setup --server https://控制台地址 --code 注册码 [--quiet]\n                              安装、注册并启动服务；已安装过则更新程序\n", "  opsreach-agent setup --server https://CONSOLE --code CODE [--quiet]\n                              Install, enrol and start the service. Updates the program if already installed\n",
	"  opsreach-agent help --server https://控制台地址\n                              临时协助：不安装，显示协助码，关闭即失效\n", "  opsreach-agent help --server https://CONSOLE\n                              One-off support: nothing is installed. Shows a support code, which expires on close\n",
	"本机界面启动失败: ", "The local window could not be started: ",
	"OpsReach 远程协助", "OpsReach Remote Support",
	"结束远程", "End session",
	"打开状态窗口", "Open status window",
	"以管理员身份重新打开（可操作更多窗口）", "Reopen as administrator (allows control of more windows)",
	"正在远程中，退出会立即断开。确定退出？", "A remote session is in progress. Closing will disconnect it now. Close anyway?",
	"正在连接控制台…", "Connecting to the console…",
	"管理员可以从控制台远程协助这台电脑。", "Administrators can support this computer remotely from the console.",
	"控制台没有开启临时协助", "One-off support is turned off on the console",
	"控制台：", "Console: ",
	"版本 ", "Version ",
	"对方已输入协助码。对方发起远程时会弹出窗口，由你决定是否允许。关闭本窗口即结束协助。", "They have entered your support code. When they start a session you will be asked to allow it. Close this window to end support.",
	"对方已输入协助码：", "Support code entered by: ",
	"协助码已过期或已被管理员结束", "The support code has expired or was ended by an administrator",
	"把协助码告诉对方", "Read this code to your support person",
	"只告诉你信任的人。对方连接时会再次征求你的同意，关闭本窗口即结束协助。", "Only share it with someone you trust. You will be asked again when they connect. Close this window to end support.",
	"只告诉你信任的人。对方连接时会再次征求你的同意，按 Ctrl+C 结束协助。", "Only share it with someone you trust. You will be asked again when they connect. Press Ctrl+C to end support.",
	"正在获取协助码…", "Getting a support code…",
	"获取协助码失败（HTTP ", "Could not get a support code (HTTP ",
	"协助码：", "Support code: ",
	"协助已结束", "Support has ended",
	"需要时请重新打开本程序。", "Open this program again when you need it.",
	"网络恢复后自动重连。", "It will reconnect when the network is back.",
	"不能结束系统或受控端自己的进程", "System processes and the agent itself cannot be ended",
	"进程已经不在了，请刷新", "The process has already gone. Please refresh",
	"这台设备没有 systemd", "This device does not use systemd",
	"服务名不正确", "Invalid service name",
	"不能停止受控端自己的服务", "The agent’s own service cannot be stopped",
	"服务没有在 30 秒内完成操作", "The service did not finish within 30 seconds",
	"停止服务，删除程序和配置", "Stop the service and remove the program and settings",
	"检查本机到控制台和中继的连接", "Check the connection to the console and relays",
	"只注册，不安装服务", "Enrol only, without installing the service",
	"连接目标失败：", "Could not connect to the target: ",
	"用户名或密码不正确", "Wrong user name or password",
	"账号已锁定", "The account is locked",
	"密码已过期", "The password has expired",
	"连不上目标地址", "The target address cannot be reached",
	"安全协商失败", "Security negotiation failed",
	"目标证书与上次不同，已拒绝连接", "The target certificate has changed since last time. Connection refused",
	"目标关闭了连接", "The target closed the connection",
	"网关上的客户端无法启动：", "The client on the gateway could not start: ",
	"唤醒包发送失败", "The wake packet could not be sent",
	"新密码格式不正确", "Invalid new password format",
	"修改密码超时", "Changing the password timed out",
	"目标主机拒绝修改密码", "The target host refused to change the password",
	"新密码无法登录，请人工检查目标主机", "The new password does not work. Please check the target host by hand",
	"注销失败", "Sign-out failed",
	"可用命令：\\l 数据库　\\dt 表　\\d 表名 看结构　\\du 用户　\\q 退出。语句以分号结束，Ctrl+C 取消。", "Commands: \\l databases  \\dt tables  \\d NAME structure  \\du users  \\q quit. End statements with a semicolon. Ctrl+C cancels.",
	"完成，影响 ", "Done, rows affected: ",
	"只显示前 ", "Only the first ",
	" 行，请加条件缩小范围", " rows are shown. Add a condition to narrow the result",
	" 行（", " rows (",
	" 秒）", " s)",
	"不支持持续输出的命令", "Commands with continuous output are not supported",
	"引号没有配对", "Unbalanced quotes",
	"需要管理员权限才能安装，请在弹出的窗口里点「是」", "Administrator rights are needed to install. Choose Yes in the prompt",
	"安装完成。这台电脑已连接到控制台，可以关闭此窗口。", "Installed. This computer is connected to the console. You can close this window.",
	"安装失败：", "Installation failed: ",
	"请用 root 执行（sudo）", "Please run as root (sudo)",
	"没有 systemd，请自行设置开机启动：", "systemd was not found. Set up automatic start yourself: ",
	"缺少控制台地址或注册码", "The console address or enrolment code is missing",
	"正在安装…", "Installing...",
	"系统服务", "Service",
	"控制台连接", "Console connection",
	"系统时间", "System clock",
	"设备身份", "Device identity",
	"中继", "Relay",
	"屏幕采集", "Screen capture",
	"功能：", "Features: ",
	"控制台要求卸载", "The console requested removal",
	"网关会话开始 ", "Gateway session started ",
	"不弹出提示", "Do not show prompts",
	"已卸载", "Removed",
	"配置不完整，请重新注册", "The configuration is incomplete. Please enrol again",
	"控制台地址必须是 https://", "The console address must start with https://",
	"注册失败（HTTP ", "Enrolment failed (HTTP ",
	"注册成功，设备已启用", "Enrolled. This device is now enabled",
	"注册成功，请管理员在控制台「设备」里批准本机", "Enrolled. An administrator must approve this device under \"Devices\" in the console",
	"与控制台断开: ", "Disconnected from the console: ",
	"握手异常", "Unexpected handshake",
	"设备密钥损坏，请重新注册", "The device key is damaged. Please enrol again",
	"控制台拒绝: ", "Rejected by the console: ",
	"已连接控制台 ", "Connected to the console ",
	"会话开始 ", "Session started ", "操作者=", "operator=", "会话结束 ", "Session ended ",
	"直连协商失败: ", "Direct connection failed: ",
	"编码错误，重建编码器: ", "Encoder error, restarting it: ",
	"编码器初始化失败", "The encoder could not be started", "编码失败", "Encoding failed",
	"没有取到画面", "No screen image was captured",
	"无法采集屏幕（没有图形桌面或权限不足）", "Cannot capture the screen (no graphical desktop, or not enough permission)",
	"没有文件传输权限", "You do not have file transfer permission",
	"没有权限", "Permission denied", "路径不存在", "Path not found", "已存在同名项", "An item with that name already exists", "不能移到这里", "Cannot move to this location",
	"不是普通文件", "Not a regular file", "文件名或大小不合法", "Invalid file name or size",
	"Linux 请使用安装脚本（systemd）", "On Linux, use the install script (systemd)",
	"启动工作进程失败: ", "Could not start the worker process: ",
	"请用管理员身份运行", "Please run as administrator",
	"\n…[输出过长，已截断]", "\n…[output truncated]",
	"OpsReach 远程运维", "OpsReach Remote Support",
	" 正在远程控制本机。\n如果不是你授权的操作，请立即断开网络并联系管理员。", " is remotely controlling this computer.\nIf you did not authorise this, disconnect from the network now and contact your administrator.",
	" 正在远程控制本机", " is remotely controlling this computer",
	" 请求远程控制本机，是否允许？\n30 秒内不选择视为拒绝。", " is asking to control this computer remotely. Allow it?\nNo answer within 30 seconds counts as No.",
	" 请求远程控制本机，是否允许？", " is asking to control this computer remotely. Allow it?",
	"系统不支持 ConPTY（需要 Windows 10 1809 及以上）", "This system does not support ConPTY (Windows 10 1809 or later is required)",
	"无法切换到这个分辨率", "This resolution could not be set",
	"这台设备不支持隐私屏（需要 Windows 10 2004 及以上）", "This device does not support the privacy screen (Windows 10 2004 or later is required)",
	"这台设备不支持屏蔽本机键鼠", "This device does not support blocking local input",
	"没有可用的声音输出设备", "No audio output device is available",
	"本机没有声音组件（需要 pulseaudio-utils）", "Audio tools are missing on this device (pulseaudio-utils is required)",
	"声音编码器初始化失败", "The audio encoder could not be started", "声音解码器初始化失败", "The audio decoder could not be started",
	"来自运维人员的消息：", "Message from support: ",
	"这个文件正在上传", "This file is already being uploaded", "文件过多", "Too many files",
	"对方没有开启 SFTP，不能传文件", "The host does not offer SFTP, so files cannot be transferred",
	"私钥无法解析", "The private key could not be read",
	"主机指纹已变化（现为 ", "The host key has changed (now ",
	"），可能是重装或中间人攻击，已拒绝连接", "). The host may have been reinstalled, or the connection intercepted. Connection refused",
	"正在通过 ", "Connecting through ", " 连接 ", " to ", "连接失败：", "Connection failed: ",
	" 只能执行管理员允许的命令，这条未执行，已记入审计", " Only commands allowed by the administrator can run. This one was not run, and the attempt was logged",
	" 等待审批 ", " AWAITING APPROVAL ",
	" 已通知管理员，批准后自动执行。按 Ctrl+C 放弃", " An administrator has been notified. It runs once approved. Press Ctrl+C to give up",
	" 已批准 ", " APPROVED ",
	" 已驳回 ", " REJECTED ",
	" 命令未执行", " The command was not run",
	"等待审批超时，命令未执行", "No approval in time; the command was not run",
	"管理员不允许下载文件", "Downloading files is not allowed by the administrator",
	"管理员不允许上传或修改文件", "Uploading or changing files is not allowed by the administrator",
	"Windows 不支持指定终端账号", "A specific terminal account is not supported on Windows",
	"受控端没有以 root 运行，不能切换终端账号", "The agent is not running as root, so it cannot switch the terminal account",
	"这台电脑上没有指定的终端账号", "The specified terminal account does not exist on this computer",
	"终端账号不能是 root", "The terminal account cannot be root",
	" 已拦截 ", " BLOCKED ", " 该命令命中高危规则，未执行，已记入审计", " This command matches a high-risk rule. It was not run, and the attempt was logged",
	"已更新到 ", "Updated to ", "新版本 3 分钟内没有连上控制台，已退回旧版本", "The new version did not reach the console within 3 minutes. Restored the previous version",
	"OpsReach 受控端 ", "OpsReach agent ", "错误:", "Error:", "服务已安装并启动", "The service is installed and running",
	"https://控制台地址", "https://CONSOLE", "--code 注册码", "--code CODE",
	"安装并启动系统服务（Windows，管理员）", "Install and start the service (Windows, administrator)",
	"停止并删除系统服务（Windows，管理员）", "Stop and remove the service (Windows, administrator)",
	"前台运行", "Run in the foreground", "配置文件", "Configuration file", "控制台地址", "Console address", "一次性注册码", "One-time enrolment code",
	"已连接控制台", "Connected to the console", "控制台拒绝", "Rejected by the console",
	"聊天", "Chat", "发送", "Send", "复制", "Copy", "退出", "Exit", "我：", "Me: ", "、", ", ", "：", ": ",
	"）", ")",
)

// T 按语言返回文字
func T(lang, s string) string {
	if lang == "en" {
		return enText.Replace(s)
	}
	return s
}

var localLang = func() string {
	v := os.Getenv("OR_LANG")
	if v == "" {
		v = systemLang()
	}
	if strings.HasPrefix(strings.ToLower(v), "zh") {
		return "zh"
	}
	return "en"
}()

const cutNote = "\n…[输出过长，已截断]"

// tcut 只翻译我们自己加的截断提示，不碰命令输出里的内容
func tcut(lang, s string) string {
	if b, ok := strings.CutSuffix(s, cutNote); ok {
		return b + T(lang, cutNote)
	}
	return s
}

// L 本机系统语言
func L(s string) string { return T(localLang, s) }

// LogWriter 让日志也跟随本机语言
type LogWriter struct {
	W interface{ Write([]byte) (int, error) }
}

func (w LogWriter) Write(b []byte) (int, error) {
	if _, err := w.W.Write([]byte(L(string(b)))); err != nil {
		return 0, err
	}
	return len(b), nil
}
