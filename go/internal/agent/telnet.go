package agent

import (
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

// telnetTTY 内置 Telnet 客户端，给老交换机、串口服务器用。提示登录时自动填账号密码。
type telnetTTY struct {
	net.Conn
	mu         sync.Mutex
	o          SSHOpts
	st         int
	opt        byte
	sub        []byte
	cols, rows int
	naws       bool
	tail       string
	step       int
}

const (
	iac, dont, do, wont, will, sb, se = 255, 254, 253, 252, 251, 250, 240
)

func dialTelnet(o SSHOpts, cols, rows int) (tty, error) {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(o.Host, itoa(o.Port)), 12*time.Second)
	if err != nil {
		return nil, err
	}
	return &telnetTTY{Conn: c, o: o, cols: cols, rows: rows}, nil
}

func (t *telnetTTY) raw(b ...byte) { t.mu.Lock(); t.Conn.Write(b); t.mu.Unlock() }
func (t *telnetTTY) size() {
	b := []byte{iac, sb, 31}
	for _, v := range []byte{byte(t.cols >> 8), byte(t.cols), byte(t.rows >> 8), byte(t.rows)} {
		if b = append(b, v); v == iac {
			b = append(b, v)
		}
	}
	t.raw(append(b, iac, se)...)
}
func (t *telnetTTY) Resize(c, r int) {
	t.cols, t.rows = c, r
	if t.naws {
		t.size()
	}
}
func (t *telnetTTY) Write(b []byte) (int, error) {
	x := make([]byte, 0, len(b)+8)
	for _, c := range b {
		x = append(x, c)
		if c == iac {
			x = append(x, iac)
		} else if c == '\r' {
			x = append(x, 0)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	_, err := t.Conn.Write(x)
	return len(b), err
}

var reUser, rePass = regexp.MustCompile(`(?i)(login|user ?name|用户名|账号)\s*[:：]\s*$`), regexp.MustCompile(`(?i)(password|密码)\s*[:：]\s*$`)

func (t *telnetTTY) Read(p []byte) (int, error) {
	for {
		b := make([]byte, len(p))
		n, err := t.Conn.Read(b)
		k := 0
		for _, c := range b[:n] {
			switch t.st {
			case 0:
				if c == iac {
					t.st = 1
				} else if c != 0 {
					p[k] = c
					k++
				}
			case 1:
				switch c {
				case iac:
					p[k] = c
					k++
					t.st = 0
				case do, dont, will, wont:
					t.opt, t.st = c, 2
				case sb:
					t.sub, t.st = nil, 3
				default:
					t.st = 0
				}
			case 2:
				t.st = 0
				switch {
				case t.opt == do && c == 31:
					t.naws = true
					t.raw(iac, will, c)
					t.size()
				case t.opt == do && (c == 24 || c == 3):
					t.raw(iac, will, c)
				case t.opt == do:
					t.raw(iac, wont, c)
				case t.opt == will && (c == 1 || c == 3):
					t.raw(iac, do, c)
				case t.opt == will:
					t.raw(iac, dont, c)
				}
			case 3:
				if c == iac {
					t.st = 4
				} else if len(t.sub) < 256 {
					t.sub = append(t.sub, c)
				}
			case 4:
				t.st = 3
				if c == se {
					t.st = 0
					if len(t.sub) > 1 && t.sub[0] == 24 && t.sub[1] == 1 {
						t.raw(append(append([]byte{iac, sb, 24, 0}, "xterm"...), iac, se)...)
					}
				}
			}
		}
		if k > 0 && t.step < 2 {
			t.tail += string(p[:k])
			t.tail = t.tail[max(0, len(t.tail)-200):]
			if t.step == 0 && t.o.User != "" && reUser.MatchString(t.tail) {
				t.step, t.tail = 1, ""
				t.Write([]byte(t.o.User + "\r"))
			} else if t.o.Pass != "" && rePass.MatchString(t.tail) {
				t.step, t.tail = 2, ""
				t.Write([]byte(t.o.Pass + "\r"))
			}
		}
		if k > 0 || err != nil {
			return k, err
		}
	}
}

func isDB(k string) bool { return strings.Contains(" mysql postgres sqlserver redis ", " "+k+" ") }
