package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const svcName = "OpsReachAgent"
const sasEvent = `Global\OpsReachSAS`

const uninstKey = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\OpsReach`

// activeSession 优先有人登录的活动会话（含 RDP），否则为物理控制台（登录界面）
func activeSession() uint32 {
	con := windows.WTSGetActiveConsoleSessionId()
	var p *windows.WTS_SESSION_INFO
	var n uint32
	if windows.WTSEnumerateSessions(0, 0, 1, &p, &n) == nil {
		defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(p)))
		best := uint32(0xFFFFFFFF)
		for _, s := range unsafe.Slice(p, n) {
			if s.State == windows.WTSActive && s.SessionID != 0 && (best == 0xFFFFFFFF || s.SessionID == con) {
				best = s.SessionID
			}
		}
		if best != 0xFFFFFFFF {
			return best
		}
	}
	return con
}

// spawn 以 SYSTEM 身份在指定会话里启动工作进程，才能采集登录界面与 UAC 桌面
func spawn(sess uint32, job windows.Handle, cfg string) (windows.Handle, error) {
	var tk, dup windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &tk); err != nil {
		return 0, err
	}
	defer tk.Close()
	if err := windows.DuplicateTokenEx(tk, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &dup); err != nil {
		return 0, err
	}
	defer dup.Close()
	if err := windows.SetTokenInformation(dup, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sess)), 4); err != nil {
		return 0, err
	}
	var eb *uint16
	windows.CreateEnvironmentBlock(&eb, dup, false)
	if eb != nil {
		defer windows.DestroyEnvironmentBlock(eb)
	}
	exe, _ := os.Executable()
	cl, _ := windows.UTF16PtrFromString(fmt.Sprintf(`"%s" run --managed --config "%s"`, exe, cfg))
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Desktop: desk}
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(dup, nil, cl, nil, nil, false, windows.CREATE_UNICODE_ENVIRONMENT|windows.CREATE_NO_WINDOW|windows.ABOVE_NORMAL_PRIORITY_CLASS|windows.CREATE_SUSPENDED, eb, nil, &si, &pi); err != nil {
		return 0, err
	}
	windows.AssignProcessToJobObject(job, pi.Process)
	windows.ResumeThread(pi.Thread)
	windows.CloseHandle(pi.Thread)
	return pi.Process, nil
}

type handler struct{ cfg string }

func (h handler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	job, _ := windows.CreateJobObject(nil, nil)
	li := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	li.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&li)), uint32(unsafe.Sizeof(li)))
	defer windows.CloseHandle(job)
	exe, _ := os.Executable()
	born, _ := os.Stat(exe)
	stop := make(chan struct{})
	go sasLoop(stop)
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange}
	var proc windows.Handle
	var cur uint32
	var next time.Time
	t := time.NewTicker(time.Second)
	defer t.Stop()
	kill := func() {
		if proc != 0 {
			windows.TerminateProcess(proc, 0)
			windows.CloseHandle(proc)
			proc = 0
		}
	}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				close(stop)
				s <- svc.Status{State: svc.StopPending}
				kill()
				return false, 0
			}
		case <-t.C:
			id := activeSession()
			if proc != 0 {
				if e, _ := windows.WaitForSingleObject(proc, 0); e == windows.WAIT_OBJECT_0 {
					windows.CloseHandle(proc)
					proc = 0
					if n, err := os.Stat(exe); err == nil && born != nil && (n.Size() != born.Size() || !n.ModTime().Equal(born.ModTime())) {
						os.Exit(1) // 工作进程换了新程序：服务自己也要换，异常退出后由服务恢复策略 5 秒内重启
					}
					next = time.Now().Add(3 * time.Second)
				} else if id != cur && id != 0xFFFFFFFF {
					kill() // 换了登录会话，换到新会话里去
				}
			}
			if proc == 0 && id != 0xFFFFFFFF && time.Now().After(next) {
				p, err := spawn(id, job, h.cfg)
				if err != nil {
					log.Printf("启动工作进程失败: %v", err)
					next = time.Now().Add(10 * time.Second)
					continue
				}
				proc, cur = p, id
			}
		}
	}
}

// Ctrl+Alt+Del 只能由服务发出；工作进程通过命名事件请求
func sasLoop(stop chan struct{}) {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)")
	if err != nil {
		return
	}
	n, _ := windows.UTF16PtrFromString(sasEvent)
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	h, err := windows.CreateEvent(&sa, 0, 0, n)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	p := windows.NewLazySystemDLL("sas.dll").NewProc("SendSAS")
	for {
		select {
		case <-stop:
			return
		default:
		}
		if e, _ := windows.WaitForSingleObject(h, 500); e == windows.WAIT_OBJECT_0 && p.Find() == nil {
			p.Call(0)
		}
	}
}
func sendSAS() {
	n, _ := windows.UTF16PtrFromString(sasEvent)
	if h, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, n); err == nil {
		windows.SetEvent(h)
		windows.CloseHandle(h)
	}
}

func IsService() bool { ok, _ := svc.IsWindowsService(); return ok }
func RunService(_ context.Context, cfg string) error {
	if l, err := eventlog.Open(svcName); err == nil {
		log.SetOutput(LogWriter{evw{l}})
	}
	return svc.Run(svcName, handler{cfg})
}

type evw struct{ l *eventlog.Log }

func (e evw) Write(b []byte) (int, error) { e.l.Info(1, string(b)); return len(b), nil }

func Install(cfg string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return installService(exe, cfg)
}

func InstallPath() string {
	return env("ProgramFiles", `C:\Program Files`) + `\OpsReach\opsreach-agent.exe`
}
func Elevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

// Elevate 弹出 UAC，以管理员身份重新运行自己
func Elevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = syscall.EscapeArg(a)
	}
	v, _ := windows.UTF16PtrFromString("runas")
	f, _ := windows.UTF16PtrFromString(exe)
	a, _ := windows.UTF16PtrFromString(strings.Join(q, " "))
	if windows.ShellExecute(0, v, f, a, nil, windows.SW_SHOWNORMAL) != nil {
		return errors.New("需要管理员权限才能安装，请在弹出的窗口里点「是」")
	}
	return nil
}

// Done 双击安装时用弹窗告诉结果，否则控制台窗口一闪而过
func Done(err error) {
	s, k := L("安装完成。这台电脑已连接到控制台，可以关闭此窗口。"), uint32(windows.MB_ICONINFORMATION)
	if err != nil {
		s, k = L("安装失败：")+L(err.Error()), windows.MB_ICONERROR
	}
	t, _ := windows.UTF16PtrFromString("OpsReach")
	m, _ := windows.UTF16PtrFromString(s)
	windows.MessageBox(0, m, t, k|windows.MB_SETFOREGROUND)
}
func serviceUp() bool {
	m, err := mgr.Connect()
	if err != nil {
		return false
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return false
	}
	defer s.Close()
	q, err := s.Query()
	return err == nil && q.State == svc.Running
}

// Purge 停止服务并删除程序和配置；正在运行的自己由一个延时命令删除
func Purge(cfg string) error {
	if !Elevated() {
		return errors.New("请用管理员身份运行")
	}
	Uninstall()
	os.Remove(cfg)
	dir := filepath.Dir(InstallPath())
	c := exec.Command("cmd.exe")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_BREAKAWAY_FROM_JOB, CmdLine: `cmd.exe /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "` + dir + `"`}
	if c.Start() != nil {
		c = exec.Command("cmd.exe")
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CmdLine: `cmd.exe /c ping -n 4 127.0.0.1 >nul & rmdir /s /q "` + dir + `"`}
		c.Start()
	}
	return nil
}

// selfRemove 由控制台发起：用计划任务在服务之外执行，停服务时不会连带结束
func selfRemove() {
	n := "OpsReachUninstall"
	exec.Command("schtasks.exe", "/create", "/f", "/tn", n, "/ru", "SYSTEM", "/sc", "once", "/st", "00:00", "/tr", `"`+InstallPath()+`" uninstall`).Run()
	exec.Command("schtasks.exe", "/run", "/tn", n).Run()
}

func installService(exe, cfg string) error {
	m, err := mgr.Connect()
	if err != nil {
		return errors.New("请用管理员身份运行")
	}
	defer m.Disconnect()
	Uninstall()
	s, err := m.CreateService(svcName, exe, mgr.Config{DisplayName: "OpsReach Agent", Description: "OpsReach 远程运维受控端 / remote support agent", StartType: mgr.StartAutomatic, DelayedAutoStart: false}, "service", "--config", cfg)
	if err != nil {
		return err
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: 5 * time.Second}, {Type: mgr.ServiceRestart, Delay: 15 * time.Second}, {Type: mgr.ServiceRestart, Delay: 60 * time.Second}}, 86400)
	eventlog.InstallAsEventCreate(svcName, eventlog.Info|eventlog.Error)
	// 允许服务发出 Ctrl+Alt+Del
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, registry.SET_VALUE); err == nil {
		k.SetDWordValue("SoftwareSASGeneration", 1)
		k.Close()
	}
	// 出现在「应用和功能」里，用户能自己卸载
	if k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstKey, registry.SET_VALUE); err == nil {
		k.SetStringValue("DisplayName", "OpsReach Agent")
		k.SetStringValue("DisplayVersion", Version)
		k.SetStringValue("Publisher", "OpsReach")
		k.SetStringValue("DisplayIcon", exe)
		k.SetStringValue("UninstallString", `"`+exe+`" uninstall`)
		k.SetDWordValue("NoModify", 1)
		k.SetDWordValue("NoRepair", 1)
		k.Close()
	}
	exec.Command("schtasks.exe", "/delete", "/f", "/tn", "OpsReachUninstall").Run()
	return s.Start()
}
func Uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return errors.New("请用管理员身份运行")
	}
	defer m.Disconnect()
	s, err := m.OpenService(svcName)
	if err != nil {
		return err
	}
	defer s.Close()
	s.Control(svc.Stop)
	for i := 0; i < 50; i++ {
		if q, err := s.Query(); err != nil || q.State == svc.Stopped {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	eventlog.Remove(svcName)
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstKey)
	err = s.Delete()
	time.Sleep(500 * time.Millisecond)
	return err
}
func DefaultConfig() string { return env("ProgramData", `C:\ProgramData`) + `\OpsReach\agent.json` }
