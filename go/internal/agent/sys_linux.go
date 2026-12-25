package agent

import (
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

var diagCommands = map[string]string{
	"system":    "uname -a; cat /etc/os-release | head -4; uptime; free -h; nproc",
	"processes": "ps aux --sort=-%cpu | head -25; echo; ps aux --sort=-%mem | head -15",
	"disk":      "df -hT -x tmpfs -x devtmpfs -x overlay; echo; lsblk 2>/dev/null",
	"services":  "systemctl --failed --no-pager 2>/dev/null; systemctl list-units --type=service --state=running --no-pager 2>/dev/null | head -60",
	"network":   "ip -br addr; ip route; ss -tulpn 2>/dev/null | head -50; cat /etc/resolv.conf",
	"events":    "journalctl -p warning -n 80 --no-pager 2>/dev/null || dmesg | tail -60",
	"logins":    "who; last -n 20 2>/dev/null",
	"updates":   "(apt list --upgradable 2>/dev/null || dnf check-update -q 2>/dev/null) | head -50",
}

func osName() string {
	b, _ := os.ReadFile("/etc/os-release")
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return "Linux"
}

var lastIdle, lastTotal uint64

func metrics() map[string]any {
	m := map[string]any{}
	b, _ := os.ReadFile("/proc/stat")
	if f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0]); len(f) > 5 {
		var tot, idle uint64
		for i, s := range f[1:min(len(f), 9)] {
			v, _ := strconv.ParseUint(s, 10, 64)
			tot += v
			if i == 3 || i == 4 {
				idle += v
			}
		}
		if dt := tot - lastTotal; lastTotal > 0 && dt > 0 {
			m["cpu"] = int(100 * (dt - (idle - lastIdle)) / dt)
		}
		lastIdle, lastTotal = idle, tot
	}
	b, _ = os.ReadFile("/proc/meminfo")
	mi := map[string]uint64{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 {
			mi[f[0]], _ = strconv.ParseUint(f[1], 10, 64)
		}
	}
	if t := mi["MemTotal:"]; t > 0 {
		m["mem"], m["mem_total"] = int(100*(t-mi["MemAvailable:"])/t), t*1024
	}
	var s syscall.Statfs_t
	if syscall.Statfs("/", &s) == nil && s.Blocks > 0 {
		m["disk"], m["disk_total"] = int(100*(s.Blocks-s.Bavail)/s.Blocks), s.Blocks*uint64(s.Bsize)
	}
	b, _ = os.ReadFile("/proc/uptime")
	if f := strings.Fields(string(b)); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		m["uptime"] = int(v)
	}
	if u, err := user.Current(); err == nil {
		m["user"] = u.Username
	}
	return m
}

const outLimit = 60000

type capped struct {
	b   []byte
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	if n := outLimit - len(c.b); n < len(p) {
		c.b, c.cut = append(c.b, p[:max(n, 0)]...), true
	} else {
		c.b = append(c.b, p...)
	}
	return len(p), nil
}
func (c *capped) String() string {
	s := strings.ToValidUTF8(string(c.b), "?")
	if c.cut {
		s += cutNote
	}
	return s
}

func runCommand(ctx context.Context, cmd, _ string, to time.Duration) (string, int, error) {
	c := exec.Command("/bin/sh", "-c", cmd)
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Env = append(os.Environ(), "LC_ALL=C.UTF-8", "TERM=dumb")
	return waitCmd(ctx, c, to, func() { syscall.Kill(-c.Process.Pid, syscall.SIGKILL) })
}

func waitCmd(ctx context.Context, c *exec.Cmd, to time.Duration, kill func()) (string, int, error) {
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
	kill()
	<-done
	return o.String(), -1, errors.New("timeout")
}

func xclip(in string, args ...string) (string, bool) {
	p, err := exec.LookPath("xclip")
	if err != nil || os.Getenv("DISPLAY") == "" {
		return "", false
	}
	ctx, c := context.WithTimeout(context.Background(), time.Second)
	defer c()
	x := exec.CommandContext(ctx, p, args...)
	if in != "" {
		x.Stdin = strings.NewReader(in)
		return "", x.Run() == nil
	}
	b, err := x.Output()
	return string(b), err == nil
}
func getClipboard() string  { s, _ := xclip("", "-o", "-selection", "clipboard"); return s }
func setClipboard(s string) { xclip(s, "-i", "-selection", "clipboard") }
func sendSAS()              {}
func getClipboardImage() []byte {
	s, _ := xclip("", "-o", "-selection", "clipboard", "-t", "image/png")
	return []byte(s)
}
func setClipboardImage(b []byte) {
	if len(b) > 0 {
		xclip(string(b), "-i", "-selection", "clipboard", "-t", "image/png")
	}
}
func getClipboardFiles() (r []string) {
	s, ok := xclip("", "-o", "-selection", "clipboard", "-t", "x-special/gnome-copied-files")
	if !ok {
		return nil
	}
	for _, l := range strings.Split(s, "\n") {
		if u, err := url.Parse(strings.TrimSpace(l)); err == nil && u.Scheme == "file" {
			r = append(r, u.Path)
		}
	}
	return
}
func setClipboardFiles(ps []string) {
	s := "copy"
	for _, p := range ps {
		s += "\n" + (&url.URL{Scheme: "file", Path: p}).String()
	}
	xclip(s, "-i", "-selection", "clipboard", "-t", "x-special/gnome-copied-files")
}
func lockScreen() {
	if exec.Command("loginctl", "lock-sessions").Run() != nil {
		exec.Command("xdg-screensaver", "lock").Run()
	}
}
func messageUser(u, s string) {
	if p, err := exec.LookPath("zenity"); err == nil {
		exec.Command(p, "--info", "--timeout=60", "--no-markup", "--title="+L("来自运维人员的消息：")+u, "--text="+s).Run()
		return
	}
	exec.Command("notify-send", "-u", "critical", L("来自运维人员的消息：")+u, s).Run()
}

// 桌面会话里能用的附加功能
var deskCaps = []string{"lock"}

func locked() bool { return false }

func notifyUser(u string) {
	exec.Command("notify-send", "-u", "critical", L("OpsReach 远程运维"), u+L(" 正在远程控制本机")).Run()
}
func askConsent(u string) bool {
	p, err := exec.LookPath("zenity")
	if err != nil {
		return false
	}
	return exec.Command(p, "--question", "--timeout=30", "--title=OpsReach", "--text="+u+L(" 请求远程控制本机，是否允许？")).Run() == nil
}

type ptyTTY struct {
	*os.File
	c *exec.Cmd
}

func (p ptyTTY) Resize(c, r int) { pty.Setsize(p.File, &pty.Winsize{Cols: uint16(c), Rows: uint16(r)}) }
func (p ptyTTY) Close() error {
	syscall.Kill(-p.c.Process.Pid, syscall.SIGHUP)
	err := p.File.Close()
	go p.c.Wait()
	return err
}
func openShell(cols, rows int, o SessionOpts) (tty, error) {
	if o.User0 != "" {
		return openSandbox(cols, rows, o)
	}
	sh := env("SHELL", "/bin/bash")
	if _, err := os.Stat(sh); err != nil {
		sh = "/bin/sh"
	}
	c := exec.Command(sh, "-l")
	c.Env = append(os.Environ(), "TERM=xterm-256color")
	c.Dir, _ = os.UserHomeDir()
	f, err := pty.StartWithSize(c, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return ptyTTY{f, c}, nil
}
func protectFile(string) {}

// useDesktopEnv 以 root 服务运行时，从已登录图形会话的进程环境里取得 DISPLAY 与授权文件
func useDesktopEnv() {
	if os.Getuid() != 0 {
		return
	}
	if d := os.Getenv("DISPLAY"); d != "" && os.Getenv("OR_KEEP_DISPLAY") != "" {
		return
	}
	es, _ := os.ReadDir("/proc")
	for _, e := range es {
		if n := e.Name(); n[0] < '0' || n[0] > '9' {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/environ")
		if err != nil {
			continue
		}
		var disp, xa, home string
		for _, kv := range strings.Split(string(b), "\x00") {
			if v, ok := strings.CutPrefix(kv, "DISPLAY="); ok {
				disp = v
			} else if v, ok := strings.CutPrefix(kv, "XAUTHORITY="); ok {
				xa = v
			} else if v, ok := strings.CutPrefix(kv, "HOME="); ok {
				home = v
			}
		}
		if disp == "" || strings.Contains(disp, "localhost") {
			continue
		}
		if xa == "" && home != "" {
			xa = home + "/.Xauthority"
		}
		if _, err := os.Stat(xa); err == nil {
			os.Setenv("XAUTHORITY", xa)
		}
		os.Setenv("DISPLAY", disp)
		return
	}
}

func systemLang() string {
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(k); v != "" && !strings.HasPrefix(v, "C") && v != "POSIX" {
			return v
		}
	}
	for _, f := range []string{"/etc/default/locale", "/etc/locale.conf"} { // systemd 服务没有 LANG，读系统设置
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(l), "LANG="); ok {
				return strings.Trim(v, `"'`)
			}
		}
	}
	return "en"
}

// deskHome 正在使用桌面的用户的主目录
func deskHome() string {
	useDesktopEnv()
	if os.Getuid() == 0 {
		if st, err := os.Stat(os.Getenv("XAUTHORITY")); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok && s.Uid != 0 {
				if u, err := user.LookupId(strconv.Itoa(int(s.Uid))); err == nil {
					return u.HomeDir
				}
			}
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

func userPlaces() []place {
	h := deskHome()
	if h == "" {
		return nil
	}
	dirs := map[string]string{"DESKTOP": h + "/Desktop", "DOWNLOAD": h + "/Downloads", "DOCUMENTS": h + "/Documents", "PICTURES": h + "/Pictures"}
	b, _ := os.ReadFile(h + "/.config/user-dirs.dirs") // 中文系统的目录名是「桌面」「下载」
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			k = strings.TrimSuffix(strings.TrimPrefix(k, "XDG_"), "_DIR")
			if _, ok := dirs[k]; ok {
				dirs[k] = strings.ReplaceAll(strings.Trim(v, `"`), "$HOME", h)
			}
		}
	}
	r := []place{}
	for _, x := range [][2]string{{"desktop", "DESKTOP"}, {"downloads", "DOWNLOAD"}, {"documents", "DOCUMENTS"}, {"pictures", "PICTURES"}} {
		if st, err := os.Stat(dirs[x[1]]); err == nil && st.IsDir() && filepath.Clean(dirs[x[1]]) != filepath.Clean(h) {
			r = append(r, place{x[0], dirs[x[1]]})
		}
	}
	return r
}

// ownLike 全程用句柄操作：目录中途被换成链接，也不会改到别处的文件
func ownLike(p, dir string) {
	if os.Getuid() != 0 {
		return
	}
	d, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(d)
	var a, b unix.Stat_t
	if unix.Fstat(d, &a) != nil || a.Uid == 0 {
		return
	}
	fd, err := unix.Openat(d, filepath.Base(p), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	if unix.Fstat(fd, &b) == nil && b.Uid == 0 && (b.Mode&unix.S_IFMT == unix.S_IFDIR || b.Nlink == 1) {
		unix.Fchown(fd, int(a.Uid), int(a.Gid))
	}
}
