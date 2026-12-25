package agent

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"

	"opsreach/internal/platform"
)

// uiCommand 准备界面子进程。自己是系统身份时换成登录用户的身份；没人登录返回 nil
func uiCommand(ctx context.Context, args []string) *exec.Cmd {
	exe, err := os.Executable()
	if err != nil {
		return nil
	}
	c := exec.CommandContext(ctx, exe, append([]string{"ui"}, args...)...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	c.Env = os.Environ()
	if u, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && u.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		var t windows.Token
		if windows.WTSQueryUserToken(activeSession(), &t) != nil {
			return nil
		}
		runtime.SetFinalizer(c, func(*exec.Cmd) { t.Close() })
		c.SysProcAttr.Token = syscall.Token(t)
		if e, err := t.Environ(false); err == nil {
			c.Env = e
		}
		c.Dir = env("SystemRoot", `C:\Windows`)
	}
	return c
}

func runUI(help bool, ev func(string, string)) {
	runtime.LockOSThread()
	platform.RunUI(help, Elevated(), []string{L("OpsReach 远程协助"), L("聊天"), L("结束远程"), L("发送"), L("复制"), L("以管理员身份重新打开（可操作更多窗口）"), L("打开状态窗口"), L("退出"), L("我："), L("正在远程中，退出会立即断开。确定退出？")}, ev)
}
func postUI(k, s string) { platform.PostUI(k, s) }

const hasUI = true

// askReply 没有聊天窗口时只能弹出提示，不能回复
func askReply(u, s string) string { messageUser(u, s); return "" }

// DropConsole 双击运行时关掉附带的命令行窗口
func DropConsole() { windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call() }
