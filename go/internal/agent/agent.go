// Package agent 受控端：主动外连控制台，按指令建立桌面/终端/SSH 会话、执行诊断与已确认的命令
package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"opsreach/internal/wire"
)

var Version = "dev"

type ICE struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}
type SSHOpts struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	Pass    string `json:"pass"`
	Key     string `json:"key"`
	HostKey string `json:"hostkey"`
	DB      string `json:"db"` // 数据库名；RDP 为域
}
type SessionOpts struct {
	Lang     string   `json:"lang"` // 操作者界面语言
	Kind     string   `json:"kind"`
	ReadOnly bool     `json:"ro"`
	NoFiles  bool     `json:"nofiles"`
	NoClip   bool     `json:"noclip"`
	NoAudio  bool     `json:"noaudio"`
	P2P      bool     `json:"p2p"`
	ICE      []ICE    `json:"ice"`
	User     string   `json:"user"`
	Notify   bool     `json:"notify"`
	Consent  bool     `json:"consent"`
	Deny     []string `json:"deny"`
	Review   []string `json:"review"`     // 命中后等管理员审批
	Only     []string `json:"only"`       // 非空时只允许这些命令
	Strict   bool     `json:"strict"`     // 白名单生效（Only 可能为空，即什么都不允许）
	User0    string   `json:"shell_user"` // 终端和命令以这个系统账号运行
	NoNet    bool     `json:"nonet"`      // 终端和命令不能访问网络
	NoUp     bool     `json:"noup"`
	NoDown   bool     `json:"nodown"`
	SSH      SSHOpts  `json:"ssh"`
	PRec     *PRec    `json:"prec"` // 直连时由受控端录像
}

// Config 保存在受控端本机，仅含设备私钥；权限 0600
type Config struct {
	Server  string `json:"server"`
	ID      string `json:"id"`
	Key     string `json:"key"`
	path    string
	Managed bool `json:"-"` // 由系统服务拉起，可以自动更新
}

type relayRef struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

type inMsg struct {
	Lang    string      `json:"lang"`
	Version string      `json:"version"`
	SHA256  string      `json:"sha256"`
	Type    string      `json:"type"`
	ID      string      `json:"id"`
	Nonce   string      `json:"nonce"`
	Relays  []relayRef  `json:"relays"`
	SID     string      `json:"sid"`
	Relay   string      `json:"relay"`
	Ticket  string      `json:"ticket"`
	Opts    SessionOpts `json:"opts"`
	Reason  string      `json:"reason"`
	Cmd     string      `json:"cmd"`
	Shell   string      `json:"shell"`
	Name    string      `json:"name"`
	Timeout int         `json:"timeout"`
	Max     int         `json:"max"`
	Display int         `json:"display"`
	Macs    []string    `json:"macs"`
	User    string      `json:"user"`
	PID     int         `json:"pid"`
	Tray    *bool       `json:"tray"`
	OK      bool        `json:"ok"`

	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Head     map[string]string `json:"head"`
	Size     int64             `json:"size"`
	Data     string            `json:"data"`
	Blob     string            `json:"blob"`
	Sink     bool              `json:"sink"`
	Insecure bool              `json:"insecure"`
}

type Agent struct {
	cfg    Config
	mu     sync.Mutex
	ws     *websocket.Conn
	drop   context.CancelFunc // 断开当前控制台连接，马上重连
	relays []relayRef
	rtt    map[string]int
	sess   map[string]*link
	jobs   chan struct{}
	probe  bool
	gui    *gui // 本机界面，可能为空
	tray   context.CancelFunc
	help   *helper // 临时协助时非空
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func itoa(i int) string { return strconv.Itoa(i) }
func hostname() string  { h, _ := os.Hostname(); return h }

func LoadConfig(path string) (Config, error) {
	c := Config{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	c.path = path
	if err == nil && (c.ID == "" || c.Key == "" || c.Server == "") {
		err = errors.New("配置不完整，请重新注册")
	}
	return c, err
}

var errDenied = errors.New("控制台拒绝")

func secureURL(s string) bool {
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://127.0.0.1") || strings.HasPrefix(s, "http://localhost")
}

// Enroll 用一次性注册码登记本机；私钥只在本机生成和保存
func Enroll(server, code, path string) error {
	server = strings.TrimRight(server, "/")
	if !secureURL(server) {
		return errors.New("控制台地址必须是 https://")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]any{"code": code, "pubkey": base64.StdEncoding.EncodeToString(pub), "host": hostname(), "os": runtime.GOOS, "os_name": osName(), "version": Version})
	hc := &http.Client{Timeout: 20 * time.Second}
	res, err := hc.Post(server+"/api/agent/enroll", "application/json", strings.NewReader(string(b)))
	if err != nil {
		return err
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	var o struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Detail string `json:"detail"`
	}
	json.Unmarshal(rb, &o)
	if res.StatusCode != 200 || o.ID == "" {
		return fmt.Errorf("注册失败（HTTP %d %s）", res.StatusCode, o.Detail)
	}
	c, _ := json.MarshalIndent(Config{Server: server, ID: o.ID, Key: base64.StdEncoding.EncodeToString(priv.Seed())}, "", " ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, c, 0o600); err != nil {
		return err
	}
	protectFile(path)
	if o.Status == "active" {
		fmt.Println(L("注册成功，设备已启用"))
	} else {
		fmt.Println(L("注册成功，请管理员在控制台「设备」里批准本机"))
	}
	return nil
}

func newAgent(c Config) *Agent {
	return &Agent{cfg: c, rtt: map[string]int{}, sess: map[string]*link{}, jobs: make(chan struct{}, 4)}
}

func Run(ctx context.Context, c Config) {
	a := newAgent(c)
	go a.watch(ctx, 3*time.Minute)
	if hasUI && (c.Managed || os.Getenv("OR_GUI") == "1") {
		a.gui = newGUI(a)
		a.showState(false)
	}
	go a.spoolLoop(ctx)
	go allowDirect()
	a.loop(ctx)
}

// setTray 控制台按设备设置决定要不要本机界面；收到设置后才启动
func (a *Agent) setTray(ctx context.Context, on bool) {
	if a.gui == nil || a.help != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if on && a.tray == nil {
		x, c := context.WithCancel(ctx)
		a.tray = c
		go a.gui.run(x, false)
	} else if !on && a.tray != nil {
		a.tray()
		a.tray = nil
	}
}

// loop 保持与控制台的连接。临时协助被拒绝时直接返回，不再重试
func (a *Agent) loop(ctx context.Context) error {
	go a.measureLoop(ctx)
	go a.netLoop(ctx)
	back := time.Second
	for ctx.Err() == nil {
		t := time.Now()
		err := a.connect(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("与控制台断开: %v", err)
		a.showState(false)
		if a.help != nil && errors.Is(err, errDenied) {
			return err
		}
		if time.Since(t) > time.Minute {
			back = time.Second
		}
		select {
		case <-ctx.Done():
		case <-netGo: // 网络刚恢复或刚换线路，不再等
			back = time.Second
			continue
		case <-time.After(back):
		}
		back = min(back*2, 30*time.Second)
	}
	return ctx.Err()
}

func (a *Agent) send(v any) error {
	a.mu.Lock()
	ws := a.ws
	a.mu.Unlock()
	if ws == nil {
		return errors.New("offline")
	}
	b, _ := json.Marshal(v)
	ctx, c := context.WithTimeout(context.Background(), 20*time.Second)
	defer c()
	return ws.Write(ctx, websocket.MessageText, b)
}

// peek 只验证身份，不顶替正在运行的服务：控制台看到 probe 标记后答完即断
func (a *Agent) peek(ctx context.Context) ([]relayRef, error) {
	a.probe = true
	err := a.connect(ctx)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.relays != nil {
		err = nil
	}
	return a.relays, err
}

func (a *Agent) connect(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	dc, dcancel := context.WithTimeout(ctx, 20*time.Second)
	defer dcancel()
	ws, _, err := websocket.Dial(dc, "ws"+a.cfg.Server[len("http"):]+"/ws/agent", &websocket.DialOptions{HTTPHeader: http.Header{"X-Agent-Id": {a.cfg.ID}}})
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)
	read := func(c context.Context) (m inMsg, err error) {
		_, b, err := ws.Read(c)
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		return
	}
	m, err := read(dc)
	if err != nil {
		return err
	}
	if m.Type != "challenge" || len(m.Nonce) < 32 {
		return errors.New("握手异常")
	}
	seed, err := base64.StdEncoding.DecodeString(a.cfg.Key)
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("设备密钥损坏，请重新注册")
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte("opsreach-agent-v1|"+a.cfg.ID+"|"+m.Nonce))
	b, _ := json.Marshal(map[string]any{"type": "auth", "sig": base64.StdEncoding.EncodeToString(sig), "probe": a.probe})
	if err = ws.Write(dc, websocket.MessageText, b); err != nil {
		return err
	}
	if m, err = read(dc); err != nil {
		return err
	}
	if m.Type != "ready" {
		return fmt.Errorf("%w: %s", errDenied, m.Reason)
	}
	a.mu.Lock()
	a.ws, a.relays, a.drop = ws, m.Relays, cancel
	a.mu.Unlock()
	if a.probe {
		return nil
	}
	log.Printf("已连接控制台 %s", a.cfg.Server)
	a.settle()
	a.showState(true)
	a.setTray(parent, m.Tray == nil || *m.Tray)
	defer func() { a.mu.Lock(); a.ws = nil; a.mu.Unlock() }()
	go func() {
		a.status()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(20 * time.Second):
				if a.status() != nil {
					cancel()
					return
				}
			}
		}
	}()
	for {
		rc, c := context.WithTimeout(ctx, 75*time.Second) // 控制台每 25 秒发一次 ping，超时即判定断线
		m, err := read(rc)
		c()
		if err != nil {
			return err
		}
		a.handle(parent, m)
	}
}

func (a *Agent) status() error {
	a.mu.Lock()
	r := map[string]int{}
	for k, v := range a.rtt {
		r[k] = v
	}
	n := len(a.sess)
	a.mu.Unlock()
	s := metrics()
	s["type"], s["rtt"], s["sessions"], s["version"], s["host"], s["os"], s["os_name"] = "status", r, n, Version, hostname(), runtime.GOOS, osName()
	s["nics"], s["caps"], s["build"] = nics(), append(caps(), "prec", "store"), osKey
	return a.send(s)
}

func (a *Agent) handle(ctx context.Context, m inMsg) {
	job := func(f func() map[string]any) {
		go func() {
			select {
			case a.jobs <- struct{}{}:
				defer func() { <-a.jobs }()
			default:
				a.send(map[string]any{"type": "result", "id": m.ID, "ok": false, "error": "busy"})
				return
			}
			r := f()
			r["type"], r["id"] = "result", m.ID
			a.send(r)
		}()
	}
	if a.help != nil { // 临时协助只接受远程桌面
		switch m.Type {
		case "ping", "relays", "session", "end":
		case "claimed":
			a.help.mu.Lock()
			a.help.taker = m.User
			a.help.mu.Unlock()
			fmt.Println(L("对方已输入协助码：") + m.User)
			a.showState(true)
			return
		default:
			a.send(map[string]any{"type": "result", "id": m.ID, "ok": false, "error": "help_only_desktop"})
			return
		}
	}
	fail := func(e string) map[string]any { return map[string]any{"ok": false, "error": e} }
	switch m.Type {
	case "ping":
		a.send(map[string]any{"type": "pong"})
	case "relays":
		a.mu.Lock()
		a.relays = m.Relays
		a.mu.Unlock()
	case "session":
		go a.session(ctx, m)
	case "end":
		a.mu.Lock()
		l := a.sess[m.SID]
		a.mu.Unlock()
		if l != nil {
			l.Close("terminated")
		}
	case "relay": // 有人要旁观，直连的会话退回中继
		a.mu.Lock()
		l := a.sess[m.SID]
		a.mu.Unlock()
		if l != nil {
			l.noDirect.Store(true)
			l.undirect()
		}
	case "unlock":
		a.mu.Lock()
		l := a.sess[m.SID]
		a.mu.Unlock()
		r := map[string]any{"ok": true}
		if l == nil || !l.desk {
			r = fail("not_found")
		} else if !locked() {
			r = fail("not_locked")
		} else {
			b, _ := json.Marshal(map[string]any{"t": "unlock", "s": m.Data})
			select {
			case l.in <- append([]byte{wire.JSON}, b...):
			default:
				r = fail("busy")
			}
		}
		r["type"], r["id"] = "result", m.ID
		a.send(r)
	case "store":
		go func() {
			r, err := a.store(ctx, m)
			if err != nil {
				r = fail(err.Error())
			}
			r["type"], r["id"] = "result", m.ID
			a.send(r)
		}()
	case "cmd_decide":
		a.mu.Lock()
		l := a.sess[m.SID]
		a.mu.Unlock()
		if l != nil {
			l.decide(m.Name, m.OK)
		}
	case "diag":
		job(func() map[string]any {
			c, ok := diagCommands[m.Name]
			if !ok {
				return fail("unknown_diag")
			}
			out, code, err := runCommand(ctx, c, "", 60*time.Second)
			if err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true, "output": tcut(m.Lang, out), "code": code}
		})
	case "exec":
		job(func() map[string]any {
			switch newGuard(m.Opts, m.Shell == "cmd").check(m.Cmd) {
			case blocked:
				return fail("command_blocked")
			case notAllowed:
				return fail("command_not_allowed")
			case needReview:
				return fail("command_review")
			}
			out, code, err := runAs(ctx, m.Opts, m.Cmd, m.Shell, time.Duration(clampi(m.Timeout, 1, 600))*time.Second)
			if err != nil {
				return map[string]any{"ok": false, "error": T(m.Lang, err.Error()), "output": tcut(m.Lang, out)}
			}
			return map[string]any{"ok": true, "output": tcut(m.Lang, out), "code": code}
		})
	case "update":
		job(func() map[string]any {
			if err := a.update(ctx, m.Version, m.SHA256); err != nil {
				return fail(err.Error())
			}
			go restart()
			return map[string]any{"ok": true}
		})
	case "power":
		job(func() map[string]any {
			if err := power(m.Name); err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true}
		})
	case "uninstall":
		if !a.cfg.Managed {
			a.send(map[string]any{"type": "result", "id": m.ID, "ok": false, "error": "update_unsupported"})
			return
		}
		a.send(map[string]any{"type": "result", "id": m.ID, "ok": true})
		log.Printf("控制台要求卸载")
		go func() { time.Sleep(time.Second); selfRemove() }()
	case "wake":
		job(func() map[string]any {
			if err := wake(m.Macs); err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true}
		})
	case "probe":
		job(func() map[string]any {
			ms, err := probe(m.Name, m.Max)
			if err != nil {
				return fail(err.Error())
			}
			return map[string]any{"ok": true, "ms": ms}
		})
	case "rotate":
		job(func() map[string]any {
			if err := rotatePassword(ctx, m.Opts.SSH, m.Name); err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true}
		})
	case "tray":
		a.setTray(ctx, m.Tray == nil || *m.Tray)
	case "procs":
		job(func() map[string]any {
			l, err := procs()
			if err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true, "items": l}
		})
	case "kill":
		job(func() map[string]any {
			if err := killProc(m.PID, m.Name); err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true}
		})
	case "services":
		job(func() map[string]any {
			l, err := services()
			if err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true, "items": l}
		})
	case "service":
		job(func() map[string]any {
			if err := setService(m.Name, m.Cmd); err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true}
		})
	case "screenshot":
		job(func() map[string]any {
			b, w, h, err := Screenshot(m.Display, clampi(m.Max, 320, 2560))
			if err != nil {
				return fail(T(m.Lang, err.Error()))
			}
			return map[string]any{"ok": true, "jpeg": base64.StdEncoding.EncodeToString(b), "w": w, "h": h}
		})
	}
}

func (a *Agent) session(ctx context.Context, m inMsg) {
	t0 := time.Now()
	ev := func(action, detail string) {
		a.send(map[string]any{"type": "event", "sid": m.SID, "action": action, "detail": detail, "at": int(time.Since(t0).Seconds())})
	}
	if updating.Load() {
		ev("relay_failed", "updating")
		return
	}
	ask := askConsent
	if a.help != nil {
		if m.Opts.Kind != "desktop" {
			ev("relay_failed", "help_only_desktop")
			return
		}
		ask, m.Opts.Consent, m.Opts.Notify = a.help.consent, true, true
	}
	if m.Opts.Consent && !ask(m.Opts.User) {
		ev("consent_denied", "")
		if l, err := dialLink(ctx, strings.TrimRight(m.Relay, "/"), m.Ticket); err == nil { // 立刻告诉操作者，不让对方干等后反复重连
			l.Close("denied")
		}
		return
	}
	if m.Opts.Kind == "rdp" || m.Opts.Kind == "vnc" {
		log.Printf("网关会话开始 %s %s 操作者=%s", m.SID, m.Opts.Kind, m.Opts.User)
		a.gatewaySession(ctx, m, ev)
		return
	}
	l, err := dialLink(ctx, strings.TrimRight(m.Relay, "/"), m.Ticket)
	if err != nil {
		ev("relay_failed", err.Error())
		return
	}
	l.a, l.desk, l.sid = a, m.Opts.Kind == "desktop", m.SID
	a.mu.Lock()
	a.sess[m.SID] = l
	a.mu.Unlock()
	defer func() { a.mu.Lock(); delete(a.sess, m.SID); a.mu.Unlock(); l.Close("agent_left") }()
	log.Printf("会话开始 %s %s 操作者=%s", m.SID, m.Opts.Kind, m.Opts.User)
	if m.Opts.Notify {
		defer a.gui.present(m.SID, m.Opts.User)()
	}
	if a.help != nil {
		a.help.trust(m.Opts.User, time.Now().Add(24*time.Hour))
		defer func() {
			a.help.mu.Lock()
			if a.help.okUser != "" { // 本机用户主动结束后已清空，下次要重新征求同意
				a.help.okTill = time.Now().Add(time.Minute)
			}
			a.help.mu.Unlock()
		}()
	}
	if m.Opts.Kind == "desktop" {
		runDesktop(l, m.Opts, ev)
	} else {
		runTerminal(l, m.Opts, ev)
	}
	log.Printf("会话结束 %s", m.SID)
}

// measureLoop 定期测到各中继的往返时间，供控制台选路
func (a *Agent) measureLoop(ctx context.Context) {
	hc := &http.Client{Timeout: 4 * time.Second}
	for ctx.Err() == nil {
		a.mu.Lock()
		rs := append([]relayRef(nil), a.relays...)
		a.mu.Unlock()
		ch := false
		for _, r := range rs {
			best := -1
			for i := 0; i < 4; i++ {
				t := time.Now()
				res, err := hc.Get(strings.TrimRight(r.URL, "/") + "/ping")
				if err != nil {
					break
				}
				res.Body.Close()
				if d := int(time.Since(t).Milliseconds()); i > 0 && (best < 0 || d < best) {
					best = d
				}
			}
			a.mu.Lock()
			if _, had := a.rtt[r.ID]; best >= 0 {
				a.rtt[r.ID] = best
				ch = ch || !had
			} else {
				delete(a.rtt, r.ID)
			}
			a.mu.Unlock()
		}
		if ch {
			a.status()
		}
		d := 60 * time.Second
		if len(rs) == 0 {
			d = 2 * time.Second
		}
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
}
