package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var diagCommands = map[string]string{
	"system":    `Get-CimInstance Win32_OperatingSystem | Format-List Caption,Version,BuildNumber,LastBootUpTime,FreePhysicalMemory,TotalVisibleMemorySize; Get-CimInstance Win32_ComputerSystem | Format-List Manufacturer,Model,UserName,Domain; Get-CimInstance Win32_Processor | Format-List Name,LoadPercentage`,
	"processes": `Get-Process | Sort-Object CPU -Descending | Select-Object -First 25 Name,Id,CPU,@{n='MemMB';e={[int]($_.WorkingSet64/1MB)}},Path | Format-Table -AutoSize | Out-String -Width 220`,
	"disk":      `Get-CimInstance Win32_LogicalDisk | Format-Table DeviceID,VolumeName,FileSystem,@{n='SizeGB';e={[int]($_.Size/1GB)}},@{n='FreeGB';e={[int]($_.FreeSpace/1GB)}} -AutoSize; Get-PhysicalDisk -ErrorAction SilentlyContinue | Format-Table FriendlyName,MediaType,HealthStatus -AutoSize`,
	"services":  `Get-CimInstance Win32_Service | Where-Object {$_.StartMode -eq 'Auto' -and $_.State -ne 'Running'} | Format-Table Name,DisplayName,State,ExitCode -AutoSize | Out-String -Width 200`,
	"network":   `ipconfig /all; Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort -Unique | Select-Object -First 60 LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize`,
	"events":    `Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2;StartTime=(Get-Date).AddDays(-3)} -MaxEvents 50 -ErrorAction SilentlyContinue | Format-List TimeCreated,ProviderName,Id,Message`,
	"logins":    `quser; Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625;StartTime=(Get-Date).AddDays(-1)} -MaxEvents 30 -ErrorAction SilentlyContinue | Format-Table TimeCreated,Id,@{n='User';e={$_.Properties[5].Value}},@{n='Type';e={$_.Properties[8].Value}} -AutoSize`,
	"updates":   `Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 20 | Format-Table HotFixID,Description,InstalledOn -AutoSize`,
}

var (
	k32         = windows.NewLazySystemDLL("kernel32.dll")
	u32         = windows.NewLazySystemDLL("user32.dll")
	wts         = windows.NewLazySystemDLL("wtsapi32.dll")
	pTimes      = k32.NewProc("GetSystemTimes")
	pMem        = k32.NewProc("GlobalMemoryStatusEx")
	pTick       = k32.NewProc("GetTickCount64")
	pGAlloc     = k32.NewProc("GlobalAlloc")
	pGFree      = k32.NewProc("GlobalFree")
	pGLock      = k32.NewProc("GlobalLock")
	pGUnlock    = k32.NewProc("GlobalUnlock")
	pGSize      = k32.NewProc("GlobalSize")
	pOpenClip   = u32.NewProc("OpenClipboard")
	pCloseClip  = u32.NewProc("CloseClipboard")
	pEmptyClip  = u32.NewProc("EmptyClipboard")
	pGetClip    = u32.NewProc("GetClipboardData")
	pSetClip    = u32.NewProc("SetClipboardData")
	pClipSeq    = u32.NewProc("GetClipboardSequenceNumber")
	pSendMsg    = wts.NewProc("WTSSendMessageW")
	lastT       [3]uint64
	osNameCache string
)

func osName() string {
	if osNameCache != "" {
		return osNameCache
	}
	osNameCache = "Windows"
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		defer k.Close()
		n, _, _ := k.GetStringValue("ProductName")
		b, _, _ := k.GetStringValue("CurrentBuildNumber")
		v, _, _ := k.GetStringValue("DisplayVersion")
		if b >= "22000" && len(b) == 5 { // 注册表里 Win11 仍写着 Windows 10
			n = strings.Replace(n, "Windows 10", "Windows 11", 1)
		}
		osNameCache = strings.TrimSpace(n + " " + v)
	}
	return osNameCache
}

func metrics() map[string]any {
	m := map[string]any{}
	var t [3]uint64
	pTimes.Call(uintptr(unsafe.Pointer(&t[0])), uintptr(unsafe.Pointer(&t[1])), uintptr(unsafe.Pointer(&t[2])))
	if tot := (t[1] - lastT[1]) + (t[2] - lastT[2]); lastT[1] > 0 && tot > 0 {
		m["cpu"] = int(100 * (tot - (t[0] - lastT[0])) / tot)
	}
	lastT = t
	var ms struct {
		Len, Load                 uint32
		Tot, Avail, A, B, C, D, E uint64
	}
	ms.Len = uint32(unsafe.Sizeof(ms))
	if r, _, _ := pMem.Call(uintptr(unsafe.Pointer(&ms))); r != 0 {
		m["mem"], m["mem_total"] = int(ms.Load), ms.Tot
	}
	var fr, tot, tf uint64
	p, _ := windows.UTF16PtrFromString(env("SystemDrive", "C:") + `\`)
	if windows.GetDiskFreeSpaceEx(p, &fr, &tot, &tf) == nil && tot > 0 {
		m["disk"], m["disk_total"] = int(100*(tot-fr)/tot), tot
	}
	r, _, _ := pTick.Call()
	m["uptime"] = int(r / 1000)
	m["user"] = consoleUser()
	return m
}

func consoleUser() string {
	id := activeSession()
	var buf *uint16
	var n uint32
	p := wts.NewProc("WTSQuerySessionInformationW")
	if r, _, _ := p.Call(0, uintptr(id), 5, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))); r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

const outLimit = 60000

type capped struct {
	mu  sync.Mutex
	b   []byte
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := outLimit - len(c.b); n < len(p) {
		c.b, c.cut = append(c.b, p[:max(n, 0)]...), true
	} else {
		c.b = append(c.b, p...)
	}
	return len(p), nil
}
func (c *capped) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := strings.ToValidUTF8(string(c.b), "?")
	if c.cut {
		s += cutNote
	}
	return s
}

func runCommand(ctx context.Context, cmd, shell string, to time.Duration) (string, int, error) {
	var c *exec.Cmd
	if shell == "cmd" {
		c = exec.Command("cmd.exe")
		c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /s /c "chcp 65001>nul & ` + cmd + `"`}
	} else {
		u := utf16.Encode([]rune("$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + cmd))
		b := make([]byte, len(u)*2)
		for i, v := range u {
			b[i*2], b[i*2+1] = byte(v), byte(v>>8)
		}
		c = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b))
		c.SysProcAttr = &syscall.SysProcAttr{}
	}
	c.SysProcAttr.HideWindow = true
	c.SysProcAttr.CreationFlags = windows.CREATE_NO_WINDOW
	var o capped
	c.Stdout, c.Stderr = &o, &o
	c.WaitDelay = 2 * time.Second
	if err := c.Start(); err != nil {
		return "", -1, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			return o.String(), -1, err
		}
		return o.String(), c.ProcessState.ExitCode(), nil
	case <-time.After(to):
	case <-ctx.Done():
	}
	k := exec.Command("taskkill", "/T", "/F", "/PID", itoa(c.Process.Pid))
	k.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	k.Run()
	<-done
	return o.String(), -1, errors.New("timeout")
}

/* ---- 剪贴板 ---- */
func clipboardSeq() uint32 { r, _, _ := pClipSeq.Call(); return uint32(r) }
func watchClipboard() (func() bool, func()) {
	last := clipboardSeq()
	return func() bool {
		s := clipboardSeq()
		c := s != last
		last = s
		return c
	}, func() {}
}
func openClip() bool {
	for i := 0; i < 10; i++ {
		if r, _, _ := pOpenClip.Call(0); r != 0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}
func getClipboard() string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !openClip() {
		return ""
	}
	defer pCloseClip.Call()
	h, _, _ := pGetClip.Call(13)
	if h == 0 {
		return ""
	}
	p, _, _ := pGLock.Call(h)
	if p == 0 {
		return ""
	}
	defer pGUnlock.Call(h)
	n, _, _ := pGSize.Call(h)
	if n > 2<<20 {
		return ""
	}
	return windows.UTF16ToString(unsafe.Slice((*uint16)(ptr(p)), n/2))
}
func setClipboard(s string) {
	if len(s) > 1<<20 {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	u, err := windows.UTF16FromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil || !openClip() {
		return
	}
	defer pCloseClip.Call()
	pEmptyClip.Call()
	h, _, _ := pGAlloc.Call(2, uintptr(len(u)*2))
	if h == 0 {
		return
	}
	p, _, _ := pGLock.Call(h)
	copy(unsafe.Slice((*uint16)(ptr(p)), len(u)), u)
	pGUnlock.Call(h)
	if r, _, _ := pSetClip.Call(13, h); r == 0 {
		pGFree.Call(h)
	}
}

var (
	pRegFmt  = u32.NewProc("RegisterClipboardFormatW")
	pLockWS  = u32.NewProc("LockWorkStation")
	pDragQry = windows.NewLazySystemDLL("shell32.dll").NewProc("DragQueryFileW")
)

func pngFormat() uintptr {
	n, _ := windows.UTF16PtrFromString("PNG")
	r, _, _ := pRegFmt.Call(uintptr(unsafe.Pointer(n)))
	return r
}

// clipBytes 读取某种剪贴板格式的原始内容；调用前须已打开剪贴板
func clipBytes(f uintptr) []byte {
	h, _, _ := pGetClip.Call(f)
	if h == 0 {
		return nil
	}
	p, _, _ := pGLock.Call(h)
	if p == 0 {
		return nil
	}
	defer pGUnlock.Call(h)
	n, _, _ := pGSize.Call(h)
	if n == 0 || n > 200<<20 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice((*byte)(ptr(p)), n)...)
}
func putClip(f uintptr, b []byte) {
	h, _, _ := pGAlloc.Call(2, uintptr(len(b)))
	if h == 0 {
		return
	}
	p, _, _ := pGLock.Call(h)
	copy(unsafe.Slice((*byte)(ptr(p)), len(b)), b)
	pGUnlock.Call(h)
	if r, _, _ := pSetClip.Call(f, h); r == 0 {
		pGFree.Call(h)
	}
}
func getClipboardImage() []byte {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !openClip() {
		return nil
	}
	b, d := clipBytes(pngFormat()), []byte(nil)
	if len(b) == 0 {
		d = clipBytes(8) // CF_DIB
	}
	pCloseClip.Call()
	if len(b) > 0 {
		return b
	}
	return dibToPNG(d)
}
func setClipboardImage(b []byte) {
	d := pngToDIB(b)
	if d == nil {
		return
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !openClip() {
		return
	}
	defer pCloseClip.Call()
	pEmptyClip.Call()
	putClip(8, d)
	putClip(pngFormat(), b)
}
func getClipboardFiles() (r []string) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !openClip() {
		return nil
	}
	defer pCloseClip.Call()
	h, _, _ := pGetClip.Call(15) // CF_HDROP
	if h == 0 {
		return nil
	}
	n, _, _ := pDragQry.Call(h, 0xFFFFFFFF, 0, 0)
	for i := uintptr(0); i < n && i < 200; i++ {
		var b [1024]uint16
		pDragQry.Call(h, i, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
		r = append(r, windows.UTF16ToString(b[:]))
	}
	return
}
func setClipboardFiles(ps []string) {
	b := make([]byte, 20) // DROPFILES：偏移 20，宽字符
	b[0], b[16] = 20, 1
	for _, p := range ps {
		u, err := windows.UTF16FromString(p)
		if err != nil {
			return
		}
		for _, c := range u {
			b = append(b, byte(c), byte(c>>8))
		}
	}
	b = append(b, 0, 0)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if !openClip() {
		return
	}
	defer pCloseClip.Call()
	pEmptyClip.Call()
	putClip(15, b)
}
func lockScreen() {
	if r, _, _ := pLockWS.Call(); r == 0 { // 以 SYSTEM 运行时该接口可能不生效，改为断开桌面会话，同样回到登录界面
		wts.NewProc("WTSDisconnectSession").Call(0, uintptr(activeSession()), 0)
	}
}
func messageUser(u, s string) {
	wtsMessage(L("来自运维人员的消息：")+u, s, 0x40|0x10000, 300, false)
}

var deskCaps = []string{"lock", "privacy", "block", "sas", "unlock", "mute"}

// locked 当前屏幕是否停在锁屏或登录界面
func locked() bool {
	if consoleUser() == "" {
		return true
	}
	var buf *[8]uint32
	var n uint32
	if r, _, _ := wts.NewProc("WTSQuerySessionInformationW").Call(0, uintptr(activeSession()), 25, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))); r == 0 || buf == nil { // 25 = WTSSessionInfoEx
		return false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf)))
	return n >= 20 && buf[0] == 1 && buf[4] == 0 // Level 1；SessionFlags 0 = 已锁定
}

func ptr(p uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&p)) }

/* ---- 本机提示 ---- */
func wtsMessage(title, msg string, style uint32, secs int, wait bool) uint32 {
	t, _ := windows.UTF16FromString(title)
	m, _ := windows.UTF16FromString(msg)
	var resp uint32
	w := uintptr(0)
	if wait {
		w = 1
	}
	pSendMsg.Call(0, uintptr(activeSession()), uintptr(unsafe.Pointer(&t[0])), uintptr((len(t)-1)*2), uintptr(unsafe.Pointer(&m[0])), uintptr((len(m)-1)*2), uintptr(style), uintptr(secs), uintptr(unsafe.Pointer(&resp)), w)
	return resp
}
func notifyUser(u string) {
	wtsMessage(L("OpsReach 远程运维"), u+L(" 正在远程控制本机。\n如果不是你授权的操作，请立即断开网络并联系管理员。"), 0x40, 10, false)
}
func askConsent(u string) bool {
	return wtsMessage(L("OpsReach 远程运维"), u+L(" 请求远程控制本机，是否允许？\n30 秒内不选择视为拒绝。"), 0x4|0x20|0x100, 30, true) == 6
}

/* ---- 终端：ConPTY ---- */
type conTTY struct {
	pc      windows.Handle
	in, out *os.File
	proc    windows.Handle
	once    sync.Once
}

func (t *conTTY) Read(b []byte) (int, error)  { return t.out.Read(b) }
func (t *conTTY) Write(b []byte) (int, error) { return t.in.Write(b) }
func (t *conTTY) Resize(c, r int) {
	windows.ResizePseudoConsole(t.pc, windows.Coord{X: int16(c), Y: int16(r)})
}
func (t *conTTY) Close() error {
	t.once.Do(func() {
		windows.TerminateProcess(t.proc, 0)
		windows.ClosePseudoConsole(t.pc)
		t.in.Close()
		t.out.Close()
		windows.CloseHandle(t.proc)
	})
	return nil
}
func runAs(ctx context.Context, o SessionOpts, cmd, sh string, to time.Duration) (string, int, error) {
	if o.User0 != "" {
		return "", -1, errors.New("Windows 不支持指定终端账号")
	}
	return runCommand(ctx, cmd, sh, to)
}
func Sandbox([]string) error { return errors.New("unsupported") }

func openShell(cols, rows int, o SessionOpts) (tty, error) {
	if o.User0 != "" {
		return nil, errors.New("Windows 不支持指定终端账号")
	}
	var ir, iw, or, ow windows.Handle
	if err := windows.CreatePipe(&ir, &iw, nil, 0); err != nil {
		return nil, err
	}
	if err := windows.CreatePipe(&or, &ow, nil, 0); err != nil {
		return nil, err
	}
	var pc windows.Handle
	if err := windows.CreatePseudoConsole(windows.Coord{X: int16(cols), Y: int16(rows)}, ir, ow, 0, &pc); err != nil {
		return nil, fmt.Errorf("系统不支持 ConPTY（需要 Windows 10 1809 及以上）: %w", err)
	}
	windows.CloseHandle(ir)
	windows.CloseHandle(ow)
	al, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer al.Delete()
	if err = al.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, ptr(uintptr(pc)), unsafe.Sizeof(pc)); err != nil {
		return nil, err
	}
	si := windows.StartupInfoEx{ProcThreadAttributeList: al.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	cl, _ := windows.UTF16PtrFromString("powershell.exe -NoLogo")
	dir, _ := windows.UTF16PtrFromString(env("SystemDrive", "C:") + `\`)
	var pi windows.ProcessInformation
	if err = windows.CreateProcess(nil, cl, nil, nil, false, windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, dir, &si.StartupInfo, &pi); err != nil {
		windows.ClosePseudoConsole(pc)
		return nil, err
	}
	windows.CloseHandle(pi.Thread)
	t := &conTTY{pc: pc, in: os.NewFile(uintptr(iw), "in"), out: os.NewFile(uintptr(or), "out"), proc: pi.Process}
	go func() {
		windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		time.Sleep(200 * time.Millisecond)
		t.Close()
	}()
	return t, nil
}

func protectFile(p string) {
	c := exec.Command("icacls", p, "/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F")
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	c.Run()
}
func useDesktopEnv() {}

const (
	osKey   = "windows"
	hasDesk = true
)

func systemLang() string {
	if r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultUILanguage").Call(); r&0x3ff == 4 {
		return "zh"
	}
	return "en"
}

// userPlaces 当前登录用户的桌面、下载等目录；被 OneDrive 重定向时也取得到真实位置
func userPlaces() []place {
	var t windows.Token
	if windows.WTSQueryUserToken(activeSession(), &t) != nil { // 不是以 SYSTEM 运行，或没人登录
		if windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, &t) != nil {
			return nil
		}
	}
	defer t.Close()
	r := []place{}
	for _, x := range []struct {
		n string
		f *windows.KNOWNFOLDERID
	}{{"desktop", windows.FOLDERID_Desktop}, {"downloads", windows.FOLDERID_Downloads}, {"documents", windows.FOLDERID_Documents}, {"pictures", windows.FOLDERID_Pictures}} {
		if p, err := t.KnownFolderPath(x.f, windows.KF_FLAG_DEFAULT); err == nil {
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				r = append(r, place{x.n, p})
			}
		}
	}
	return r
}

func ownLike(_, _ string) {} // Windows 按目录继承权限
