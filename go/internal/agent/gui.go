package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

/*
被控电脑上看得见的部分：托盘图标、状态窗口、「正在被远程」提示条、聊天。
受控端以系统身份运行，界面单独放在一个以登录用户身份运行的子进程里，两边只用标准输入输出传几种固定消息，
界面能做的只有：发聊天、结束远程；临时协助时还可以退出。没有人登录时没有界面，提示退回系统弹窗。
*/
type gui struct {
	a     *Agent
	mu    sync.Mutex
	in    io.Writer
	state map[string]string // 最近的状态，界面重启后补发
	users map[string]string // 会话 → 操作者
}

type uiMsg struct {
	K string `json:"k"`
	S string `json:"s"`
}

func (g *gui) push(k, s string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if k != "log" && k != "show" {
		if g.state[k] == s {
			return g.in != nil
		}
		g.state[k] = s
	}
	return g.write(k, s)
}
func (g *gui) write(k, s string) bool {
	if g.in == nil {
		return false
	}
	b, _ := json.Marshal(uiMsg{k, s})
	_, err := g.in.Write(append(b, '\n'))
	return err == nil
}

// run 维持界面子进程；once 为真时界面关了就返回（临时协助）
func (g *gui) run(ctx context.Context, once bool, args ...string) {
	for ctx.Err() == nil {
		if c := uiCommand(ctx, args); c != nil {
			t := time.Now()
			err := g.serve(c)
			if once {
				return
			}
			if err != nil && time.Since(t) < 5*time.Second {
				log.Printf("本机界面启动失败: %v", err)
				sleep(ctx, time.Minute)
			}
		}
		sleep(ctx, 5*time.Second)
	}
}
func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (g *gui) serve(c *exec.Cmd) error {
	in, err := c.StdinPipe()
	if err != nil {
		return err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err = c.Start(); err != nil {
		return err
	}
	r := bufio.NewScanner(io.LimitReader(out, 64<<20))
	r.Buffer(nil, 64<<10)
	for r.Scan() {
		var m uiMsg
		if json.Unmarshal(r.Bytes(), &m) != nil {
			continue
		}
		if m.K == "ready" {
			g.mu.Lock()
			g.in = in
			for k, s := range g.state {
				g.write(k, s)
			}
			g.mu.Unlock()
			continue
		}
		g.a.fromLocal(m)
	}
	g.mu.Lock()
	g.in = nil
	g.mu.Unlock()
	in.Close()
	return c.Wait()
}

// fromLocal 本机用户在界面上的操作
func (a *Agent) fromLocal(m uiMsg) {
	switch m.K {
	case "chat":
		a.reply(m.S)
	case "end":
		a.mu.Lock()
		for _, l := range a.sess {
			go l.Close("local_end")
		}
		a.mu.Unlock()
		if a.help != nil {
			a.help.trust("", time.Time{})
		}
	case "quit", "admin":
		if a.help != nil {
			a.help.leave(m.K == "admin")
		}
	}
}

// reply 把本机用户说的话发给正在远程桌面的操作者，并记入审计
func (a *Agent) reply(s string) {
	if s = strings.TrimSpace(s); s == "" || len(s) > 4000 {
		return
	}
	a.mu.Lock()
	ls := map[string]*link{}
	for id, l := range a.sess {
		if l.desk {
			ls[id] = l
		}
	}
	a.mu.Unlock()
	for id, l := range ls {
		l.JSON(map[string]any{"t": "chat", "s": s})
		a.send(map[string]any{"type": "event", "sid": id, "action": "message_in", "detail": s})
	}
}

// chatIn 操作者发来的话：有界面就进聊天窗口，否则用系统弹窗
func (a *Agent) chatIn(user, s string) {
	if a == nil {
		messageUser(user, s)
	} else if !a.gui.push("log", user+L("：")+strings.ReplaceAll(s, "\n", "\r\n")) {
		if r := askReply(user, s); r != "" {
			a.reply(r)
		}
	}
}

// present 会话开始与结束时更新提示条；返回收尾函数
func (g *gui) present(sid, user string) func() {
	set := func(on bool) bool {
		g.mu.Lock()
		if on {
			g.users[sid] = user
		} else {
			delete(g.users, sid)
		}
		var us []string
		for _, u := range g.users {
			if !strings.Contains("\x00"+strings.Join(us, "\x00")+"\x00", "\x00"+u+"\x00") {
				us = append(us, u)
			}
		}
		g.mu.Unlock()
		t := ""
		if len(us) > 0 {
			t = strings.Join(us, L("、")) + L(" 正在远程控制本机")
		}
		return g.push("bar", t)
	}
	if g == nil {
		go notifyUser(user)
		return func() {}
	}
	if !set(true) {
		go notifyUser(user)
	}
	return func() { set(false) }
}

// showState 状态窗口里的文字
func (a *Agent) showState(online bool) {
	if a.gui == nil {
		return
	}
	host := a.cfg.Server
	if u, err := url.Parse(host); err == nil {
		host = u.Host
	}
	h, on := L("正在连接控制台…"), "0"
	if online {
		h, on = L("已连接控制台"), "1"
	}
	big, sub := hostname(), host+"  ·  "+L("版本 ")+Version+"\n"+L("管理员可以从控制台远程协助这台电脑。")
	if a.help != nil {
		h, big, sub = a.help.words(h, online)
		sub += "\n" + L("控制台：") + host
	}
	a.gui.push("on", on)
	a.gui.push("head", h)
	a.gui.push("big", big)
	a.gui.push("sub", sub)
	a.gui.push("tip", "OpsReach · "+h)
}

func newGUI(a *Agent) *gui { return &gui{a: a, state: map[string]string{}, users: map[string]string{}} }

// ServeUI 界面子进程的主体：标准输入来的显示，用户的操作写到标准输出
func ServeUI(help bool) {
	var mu sync.Mutex
	runUI(help, func(k, s string) {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(uiMsg{k, s})
		os.Stdout.Write(append(b, '\n'))
		if k == "ready" {
			go func() {
				r := bufio.NewScanner(os.Stdin)
				r.Buffer(nil, 256<<10)
				for r.Scan() {
					var m uiMsg
					if json.Unmarshal(r.Bytes(), &m) == nil {
						postUI(m.K, m.S)
					}
				}
				postUI("quit", "")
			}()
		}
	})
}
