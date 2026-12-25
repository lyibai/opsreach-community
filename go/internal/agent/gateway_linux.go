package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"opsreach/internal/platform"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// RDP、VNC 资产：网关上开一块虚拟屏幕，在里面运行标准客户端，再走与远程桌面完全相同的采集、编码、录像链路。
// 每个会话一个独立子进程；客户端以 nobody 身份运行，全屏且没有窗口管理器，操作者碰不到网关本身。

func gwTool(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func caps() []string {
	c := []string{"db", "manage", "guard", "sandbox"}
	if !hasDesk {
		return c
	}
	c = append(c, "desk")
	if gwTool("Xvfb") != "" {
		if gwTool("xfreerdp3", "xfreerdp") != "" {
			c = append(c, "rdp")
		}
		if gwTool("xtigervncviewer", "vncviewer") != "" {
			c = append(c, "vnc")
		}
	}
	return c
}

type childSpec struct {
	Relay  string      `json:"relay"`
	Ticket string      `json:"ticket"`
	Opts   SessionOpts `json:"opts"`
}

// gatewaySession 在父进程里：起虚拟屏幕和子进程，转发事件
func (a *Agent) gatewaySession(ctx context.Context, m inMsg, ev func(string, string)) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.mu.Lock()
	a.sess[m.SID] = &link{ctx: ctx, cancel: cancel}
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.sess, m.SID); a.mu.Unlock() }()
	r, w, err := os.Pipe()
	if err != nil {
		ev("relay_failed", err.Error())
		return
	}
	xv := exec.Command(gwTool("Xvfb"), "-displayfd", "3", "-screen", "0", "1920x1080x24", "-nolisten", "tcp", "-noreset")
	xv.ExtraFiles = []*os.File{w}
	xv.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	err = xv.Start()
	w.Close()
	if err != nil {
		ev("relay_failed", err.Error())
		return
	}
	defer func() { xv.Process.Kill(); xv.Wait() }()
	r.SetReadDeadline(time.Now().Add(15 * time.Second))
	d, _ := bufio.NewReader(r).ReadString('\n')
	r.Close()
	if d = strings.TrimSpace(d); d == "" {
		ev("relay_failed", "Xvfb")
		return
	}
	self, _ := os.Executable()
	c := exec.CommandContext(ctx, self, "session")
	c.Env = append(os.Environ(), "DISPLAY=:"+d, "OR_KEEP_DISPLAY=1", "XAUTHORITY=")
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = 5 * time.Second
	b, _ := json.Marshal(childSpec{m.Relay, m.Ticket, m.Opts})
	c.Stdin = bytes.NewReader(b)
	c.Stderr = os.Stderr
	out, _ := c.StdoutPipe()
	if err := c.Start(); err != nil {
		ev("relay_failed", err.Error())
		return
	}
	for s := bufio.NewScanner(out); s.Scan(); {
		var e [2]string
		if json.Unmarshal(s.Bytes(), &e) == nil {
			ev(e[0], e[1])
		}
	}
	c.Wait()
}

// RunChild 子进程入口：连接中继，启动客户端，采集虚拟屏幕
func RunChild(ctx context.Context) error {
	var s childSpec
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&s); err != nil {
		return err
	}
	ev := func(a, d string) { b, _ := json.Marshal([2]string{a, d}); fmt.Println(string(b)) }
	l, err := dialLink(ctx, strings.TrimRight(s.Relay, "/"), s.Ticket)
	if err != nil {
		ev("relay_failed", err.Error())
		return nil
	}
	defer l.Close("ended")
	tail := &lastLines{}
	c, err := gwClient(l.ctx, s.Opts, tail)
	if err != nil {
		l.JSON(map[string]any{"t": "note", "end": true, "m": T(s.Opts.Lang, err.Error())})
		time.Sleep(500 * time.Millisecond)
		return nil
	}
	go func() {
		t := time.Now()
		c.Wait()
		if l.ctx.Err() == nil && time.Since(t) < 25*time.Second {
			fmt.Fprintln(os.Stderr, "gateway client:", tail.String())
			l.JSON(map[string]any{"t": "note", "end": true, "m": T(s.Opts.Lang, "连接目标失败：") + gwReason(s.Opts.Lang, tail.String())})
			time.Sleep(time.Second)
		}
		l.Close("ended")
	}()
	go func() {
		for l.ctx.Err() == nil {
			platform.Focus()
			select {
			case <-l.ctx.Done():
			case <-time.After(700 * time.Millisecond):
			}
		}
	}()
	runDesktop(l, s.Opts, ev)
	syscall.Kill(-c.Process.Pid, syscall.SIGTERM)
	time.Sleep(200 * time.Millisecond)
	return nil
}

type lastLines struct{ b []byte }

func (l *lastLines) Write(p []byte) (int, error) {
	l.b = append(l.b, p...)
	l.b = l.b[max(0, len(l.b)-4096):]
	return len(p), nil
}
func (l *lastLines) String() string { return string(l.b) }

func gwReason(lang, s string) string {
	for _, k := range [][2]string{{"has changed", "目标证书与上次不同，已拒绝连接"}, {"ACCOUNT_LOCKED", "账号已锁定"}, {"PASSWORD_EXPIRED", "密码已过期"}, {"LOGON_FAILURE", "用户名或密码不正确"}, {"AUTHENTICATION_FAILED", "用户名或密码不正确"}, {"Authentication failure", "用户名或密码不正确"}, {"CONNECT_FAILED", "连不上目标地址"}, {"unable to connect", "连不上目标地址"}, {"Connection refused", "连不上目标地址"}, {"certificate", "目标证书与上次不同，已拒绝连接"}, {"SECURITY_NEGO", "安全协商失败"}} {
		if strings.Contains(s, k[0]) {
			return T(lang, k[1])
		}
	}
	return T(lang, "目标关闭了连接")
}

func gwClient(ctx context.Context, o SessionOpts, tail io.Writer) (*exec.Cmd, error) {
	h := sha256.Sum256([]byte(o.Kind + "|" + o.SSH.Host + "|" + itoa(o.SSH.Port) + "|" + o.SSH.HostKey))
	home := filepath.Join("/var/lib/opsreach/gateway", hex.EncodeToString(h[:8])) // 记住目标证书，变化时拒绝；「重新信任」会换 HostKey，等于从头记
	if os.Getuid() != 0 {
		c, _ := os.UserCacheDir()
		home = filepath.Join(c, "opsreach", hex.EncodeToString(h[:8]))
	}
	if err := os.MkdirAll(home, 0o755); err != nil {
		return nil, err
	}
	var c *exec.Cmd
	addr := o.SSH.Host + ":" + itoa(o.SSH.Port)
	if strings.Contains(o.SSH.Host, ":") {
		addr = "[" + o.SSH.Host + "]:" + itoa(o.SSH.Port)
	}
	if o.Kind == "rdp" {
		user, dom := o.SSH.User, o.SSH.DB
		if i := strings.IndexByte(user, '\\'); i > 0 {
			dom, user = user[:i], user[i+1:]
		}
		args := []string{"/v:" + addr, "/u:" + user, "/d:" + dom, "/f", "/bpp:32", "/gfx", "/network:lan", "/cert:tofu", "+auto-reconnect", "/auto-reconnect-max-retries:5", "/log-level:ERROR", "-decorations", "/dynamic-resolution"}
		args[len(args)-1] = "/size:1920x1080"
		if o.NoClip {
			args = append(args, "-clipboard")
		} else {
			args = append(args, "+clipboard")
		}
		args = append(args, "/from-stdin:force")
		c = exec.Command(gwTool("xfreerdp3", "xfreerdp"), args...)
		c.Stdin = strings.NewReader(o.SSH.Pass + "\n") // 不放在命令行里，其他用户看不到
	} else {
		c = exec.Command(gwTool("xtigervncviewer", "vncviewer"), "-FullScreen", "-MenuKey=", "-RemoteResize=0", "-AlertOnFatalError=0", "-ReconnectOnError=0", "-SecurityTypes=VeNCrypt,TLSVnc,VncAuth,None", "-SendClipboard="+vb(!o.NoClip), "-AcceptClipboard="+vb(!o.NoClip), strings.Replace(addr, ":"+itoa(o.SSH.Port), "::"+itoa(o.SSH.Port), 1))
		c.Env = append(c.Env, "VNC_USERNAME="+o.SSH.User, "VNC_PASSWORD="+o.SSH.Pass)
	}
	c.Env = append(c.Env, "HOME="+home, "XDG_CONFIG_HOME="+home, "DISPLAY="+os.Getenv("DISPLAY"), "PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8")
	c.Dir = home
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if os.Getuid() == 0 {
		if err := os.Chown(home, 65534, 65534); err != nil {
			return nil, err
		}
		c.SysProcAttr.Credential = &syscall.Credential{Uid: 65534, Gid: 65534}
	}
	c.Stdout, c.Stderr = tail, tail
	if err := c.Start(); err != nil {
		return nil, errors.New("网关上的客户端无法启动：" + err.Error())
	}
	go func() { <-ctx.Done(); syscall.Kill(-c.Process.Pid, syscall.SIGTERM) }()
	return c, nil
}
func vb(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func power(act string) error {
	c := map[string][]string{"reboot": {"systemctl", "reboot"}, "shutdown": {"systemctl", "poweroff"}, "logoff": {"sh", "-c", "loginctl list-sessions --no-legend | awk '{print $1}' | xargs -r -n1 loginctl terminate-session"}}[act]
	if c == nil {
		return errors.New("unknown")
	}
	return exec.Command(c[0], c[1:]...).Run()
}
