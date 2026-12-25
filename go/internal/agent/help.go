package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

/*
临时协助：不安装、不写配置，运行时向控制台要一个一次性协助码，用户把码告诉操作者。
身份只在内存里，关掉程序就作废。每次连接都要本机用户点「允许」，除远程桌面外的指令一律拒绝。
*/
type helper struct {
	mu     sync.Mutex
	code   string
	taker  string // 已取得协助码的操作者
	over   string // 结束原因
	okUser string // 网络断开后短时间内重连，不必再点一次允许
	okTill time.Time
	stop   context.CancelFunc
	admin  bool
}

var reHelp = regexp.MustCompile(`(?i)OpsReach-Help-([a-z0-9.-]+?)(?:_(\d{1,5}))?(?: ?\(\d+\))?(?:\.exe)?$`)

// HelpName 从文件名取控制台地址
func HelpName(name string) (string, bool) {
	m := reHelp.FindStringSubmatch(filepath.Base(name))
	if m == nil {
		return "", false
	}
	s := "https://" + strings.ToLower(m[1])
	if m[2] != "" {
		s += ":" + m[2]
	}
	return s, true
}

func (h *helper) trust(u string, t time.Time) { h.mu.Lock(); h.okUser, h.okTill = u, t; h.mu.Unlock() }
func (h *helper) leave(admin bool)            { h.mu.Lock(); h.admin = admin; h.mu.Unlock(); h.stop() }

func (h *helper) words(def string, online bool) (head, big, sub string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.over != "":
		return h.over, L("协助已结束"), L("需要时请重新打开本程序。")
	case h.taker != "":
		return L("已连接控制台"), h.taker, L("对方已输入协助码。对方发起远程时会弹出窗口，由你决定是否允许。关闭本窗口即结束协助。")
	case h.code != "":
		if !online {
			return def, "…", L("网络恢复后自动重连。")
		}
		return L("把协助码告诉对方"), h.code[:3] + " " + h.code[3:6] + " " + h.code[6:], L("只告诉你信任的人。对方连接时会再次征求你的同意，关闭本窗口即结束协助。")
	}
	return def, "…", L("正在获取协助码…")
}

// consent 每次都问；60 秒内的断线重连除外
func (h *helper) consent(u string) bool {
	h.mu.Lock()
	ok := h.okUser == u && time.Now().Before(h.okTill)
	h.mu.Unlock()
	return ok || askConsent(u)
}

func (a *Agent) ticket() (Config, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Config{}, "", err
	}
	b, _ := json.Marshal(map[string]any{"pubkey": base64.StdEncoding.EncodeToString(pub), "host": hostname(), "os": runtime.GOOS, "os_name": osName(), "version": Version})
	res, err := (&http.Client{Timeout: 20 * time.Second}).Post(a.cfg.Server+"/api/agent/help", "application/json", bytes.NewReader(b))
	if err != nil {
		return Config{}, "", err
	}
	defer res.Body.Close()
	var o struct{ ID, Code, Detail string }
	rb, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	json.Unmarshal(rb, &o)
	if o.Detail == "help_off" {
		return Config{}, "", errors.New("控制台没有开启临时协助")
	}
	if res.StatusCode != 200 || len(o.Code) != 9 {
		return Config{}, "", fmt.Errorf("获取协助码失败（HTTP %d %s）", res.StatusCode, o.Detail)
	}
	return Config{Server: a.cfg.Server, ID: o.ID, Key: base64.StdEncoding.EncodeToString(priv.Seed())}, o.Code, nil
}

// Help 运行临时协助，直到用户关闭；返回是否要以管理员身份重开
func Help(parent context.Context, server string) (admin bool, err error) {
	server = strings.TrimRight(server, "/")
	if !secureURL(server) {
		return false, errors.New("控制台地址必须是 https://")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	h := &helper{stop: cancel}
	a := newAgent(Config{Server: server})
	a.help = h
	if hasUI {
		a.gui = newGUI(a)
		a.showState(false)
		go func() { a.gui.run(ctx, true, "--help-mode"); cancel() }()
	}
	c, code, err := a.ticket()
	if err != nil {
		if a.gui != nil { // 留着窗口把原因告诉用户
			h.mu.Lock()
			h.over = L(err.Error())
			h.mu.Unlock()
			a.showState(false)
			<-ctx.Done()
		}
		return h.admin, err
	}
	a.cfg = c
	h.mu.Lock()
	h.code = code
	h.mu.Unlock()
	fmt.Println(L("协助码：") + code[:3] + " " + code[3:6] + " " + code[6:])
	fmt.Println(L("只告诉你信任的人。对方连接时会再次征求你的同意，按 Ctrl+C 结束协助。"))
	lc, end := context.WithCancel(context.Background())
	defer end()
	go func() { // 先告诉控制台协助结束，再断开
		<-ctx.Done()
		a.send(map[string]any{"type": "bye"})
		end()
	}()
	err = a.loop(lc)
	if errors.Is(err, errDenied) {
		h.mu.Lock()
		h.over = L("协助码已过期或已被管理员结束")
		h.mu.Unlock()
		a.showState(false)
		if a.gui != nil {
			<-ctx.Done()
		}
		return h.admin, errors.New("协助码已过期或已被管理员结束")
	}
	return h.admin, nil
}
