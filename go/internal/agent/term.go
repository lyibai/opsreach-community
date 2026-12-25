package agent

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"opsreach/internal/wire"
)

type tty interface {
	io.ReadWriteCloser
	Resize(cols, rows int)
}

type sshTTY struct {
	c *ssh.Client
	s *ssh.Session
	w io.WriteCloser
	r io.Reader
}

func (t *sshTTY) Read(b []byte) (int, error)  { return t.r.Read(b) }
func (t *sshTTY) Write(b []byte) (int, error) { return t.w.Write(b) }
func (t *sshTTY) Close() error                { t.s.Close(); return t.c.Close() }
func (t *sshTTY) Resize(c, r int)             { t.s.WindowChange(r, c) }

// dialSSH 以本机为网关连接内网 SSH 主机；首次记录主机指纹，之后指纹变化即拒绝
func dialSSH(o SSHOpts, ev func(string, string), cols, rows int) (tty, error) {
	var am []ssh.AuthMethod
	if o.Key != "" {
		var k ssh.Signer
		var err error
		if o.Pass != "" {
			k, err = ssh.ParsePrivateKeyWithPassphrase([]byte(o.Key), []byte(o.Pass))
		} else {
			k, err = ssh.ParsePrivateKey([]byte(o.Key))
		}
		if err != nil {
			return nil, errors.New("私钥无法解析")
		}
		am = append(am, ssh.PublicKeys(k))
	} else {
		am = append(am, ssh.Password(o.Pass), ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			a := make([]string, len(q))
			for i := range a {
				a[i] = o.Pass
			}
			return a, nil
		}))
	}
	c, err := ssh.Dial("tcp", net.JoinHostPort(o.Host, itoa(o.Port)), &ssh.ClientConfig{User: o.User, Auth: am, Timeout: 12 * time.Second, HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		fp := ssh.FingerprintSHA256(k)
		if o.HostKey == "" {
			ev("ssh_hostkey", fp)
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(fp), []byte(o.HostKey)) != 1 {
			return fmt.Errorf("主机指纹已变化（现为 %s），可能是重装或中间人攻击，已拒绝连接", fp)
		}
		return nil
	}})
	if err != nil {
		return nil, err
	}
	s, err := c.NewSession()
	if err != nil {
		c.Close()
		return nil, err
	}
	w, _ := s.StdinPipe()
	r, _ := s.StdoutPipe()
	if err = s.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1}); err == nil {
		err = s.Shell()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return &sshTTY{c, s, w, r}, nil
}

func runTerminal(l *link, o SessionOpts, ev func(string, string)) {
	defer l.Close("ended")
	fl := newFiles(l, o, ev)
	defer fl.close()
	cols, rows := 100, 30
	var t tty
	msgs := l.in
	// 等第一条 resize，拿到真实窗口尺寸再开终端
	select {
	case b := <-msgs:
		var m map[string]any
		if json.Unmarshal(b[1:], &m) == nil && num(m["cols"]) > 0 {
			l.zip.Store(m["z"] == true)
			cols, rows = clampi(int(num(m["cols"])), 10, 500), clampi(int(num(m["rows"])), 4, 300)
		}
	case <-time.After(5 * time.Second):
	case <-l.ctx.Done():
		return
	}
	l.JSON(map[string]any{"t": "info", "cols": cols, "rows": rows, "kind": o.Kind, "nofiles": o.NoFiles})
	var err error
	g := newGuard(o, false)
	g.db = isDB(o.Kind)
	if o.Kind != "terminal" && o.Kind != "ssh" {
		l.Send(append([]byte{wire.Term}, fmt.Sprintf(T(o.Lang, "\x1b[90m正在通过 %s 连接 %s@%s:%d …\x1b[0m\r\n"), hostname(), o.SSH.User, o.SSH.Host, o.SSH.Port)...))
	}
	if isDB(o.Kind) {
		t, err = dialDB(l, o.Kind, o.SSH, o.Lang, g, ev)
		g = &guard{} // 语句由数据库控制台自己检查和记录
	} else if o.Kind == "telnet" {
		t, err = dialTelnet(o.SSH, cols, rows)
	} else if o.Kind == "ssh" {
		l.Send(append([]byte{wire.Term}, fmt.Sprintf(T(o.Lang, "\x1b[90m正在通过 %s 连接 %s@%s:%d …\x1b[0m\r\n"), hostname(), o.SSH.User, o.SSH.Host, o.SSH.Port)...))
		t, err = dialSSH(o.SSH, ev, cols, rows)
	} else {
		t, err = openShell(cols, rows, o)
	}
	if err != nil {
		l.Send(append([]byte{wire.Term}, T(o.Lang, "\r\n\x1b[31m连接失败："+err.Error()+"\x1b[0m\r\n")...))
		time.Sleep(300 * time.Millisecond)
		return
	}
	defer t.Close()
	if st, ok := t.(*sshTTY); ok && !o.NoFiles { // 文件走同一条 SSH 连接的 SFTP
		fl.fs = nil
		if c, err := sftp.NewClient(st.c); err == nil {
			defer c.Close()
			fl.fs = sshFS{c}
		}
	}
	var mu sync.Mutex
	var tr *lineTrack
	if !isDB(o.Kind) {
		tr = &lineTrack{cols: cols, emit: func(s string) { go ev("cmd", s) }}
	}
	go func() {
		defer l.Close("ended")
		b := make([]byte, 32<<10)
		for {
			n, err := t.Read(b)
			if n > 0 && tr != nil {
				mu.Lock()
				tr.out(b[:n])
				mu.Unlock()
			}
			if n > 0 && l.Send(l.pack(append([]byte{wire.Term}, b[:n]...))) != nil {
				return
			}
			if err != nil {
				time.Sleep(100 * time.Millisecond)
				return
			}
		}
	}()
	say := func(s string) { l.Send(append([]byte{wire.Term}, T(o.Lang, s)...)) }
	send := func(p []byte) {
		if tr != nil {
			mu.Lock()
			tr.in(p)
			mu.Unlock()
		}
		t.Write(p)
	}
	g.screen = func() string { // 行内用过方向键、补全、历史时，以屏幕上实际显示的命令为准。先等回显停下来
		if tr == nil {
			return ""
		}
		last, still := -1, 0
		for i := 0; i < 30 && still < 4; i++ {
			mu.Lock()
			n := tr.seen
			mu.Unlock()
			if still++; n != last {
				last, still = n, 0
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		return tr.current()
	}
	var hold chan bool // 有命令在等审批
	var holdID string
	var till <-chan time.Time
	cancelLine := func() { send(killLine(o.Kind)); g.reset() }
	for {
		select {
		case <-l.ctx.Done():
			return
		case yes := <-hold:
			hold, till = nil, nil
			if yes {
				say("\r\n\x1b[42;97m 已批准 \x1b[0m\r\n")
				g.reset()
				send([]byte{'\r'})
			} else {
				say("\r\n\x1b[41;97m 已驳回 \x1b[0m\x1b[31m 命令未执行\x1b[0m\r\n")
				cancelLine()
			}
		case <-till:
			l.forget(holdID)
			hold, till = nil, nil
			ev("cmd_cancel", holdID)
			say("\r\n\x1b[31m等待审批超时，命令未执行\x1b[0m\r\n")
			cancelLine()
		case b := <-msgs:
			if b[0] == wire.Term && hold != nil { // 等审批时只认 Ctrl+C
				if !o.ReadOnly && bytes.IndexByte(b, 3) > 0 {
					l.forget(holdID)
					hold, till = nil, nil
					ev("cmd_cancel", holdID)
					cancelLine()
				}
			} else if b[0] == wire.Term && !o.ReadOnly {
				switch v, cmd := g.feed(b[1:], send); v {
				case blocked, notAllowed:
					ev("command_blocked", cmd)
					if v == blocked {
						say(msgBlocked + "\r\n")
					} else {
						say(msgNotAllowed + "\r\n")
					}
					cancelLine()
				case needReview:
					holdID, hold = l.review(ev, cmd)
					till = time.After(reviewWait)
					say(msgReview + "\r\n")
				}
			} else if b[0] == wire.File {
				fl.chunk(b)
			} else if b[0] == wire.JSON {
				var m map[string]any
				if json.Unmarshal(b[1:], &m) != nil {
					continue
				}
				switch k := str(m["t"]); {
				case k == "resize":
					cols, rows = clampi(int(num(m["cols"])), 10, 500), clampi(int(num(m["rows"])), 4, 300)
					t.Resize(cols, rows)
					if tr != nil {
						mu.Lock()
						tr.cols = cols
						mu.Unlock()
					}
				case k == "ping":
					l.JSON(m)
				case strings.HasPrefix(k, "f"):
					if fl.fs == nil {
						fl.fail(uint32(num(m["id"])), "对方没有开启 SFTP，不能传文件")
					} else {
						fl.handle(k, m)
					}
				}
			}
		}
	}
}
