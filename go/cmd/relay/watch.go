package main

import (
	"bytes"
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/coder/websocket"

	"opsreach/internal/ticket"
	"opsreach/internal/wire"
)

// 旁观：管理员或同事实时查看进行中的会话。旁观者不影响操作者——各自一条发送队列，
// 跟不上就丢画面并等下一个关键帧。中继留着规格、光标和终端最近输出，后来的人一进来就有内容。

type watcher struct {
	ws   *websocket.Conn
	c    ticket.Claims
	q    chan []byte
	need bool // 等关键帧
	stop context.CancelFunc
}

type audience struct {
	mu      sync.Mutex
	list    map[*watcher]bool
	info    []byte
	cursors map[string][]byte
	cur     []byte
	term    []byte
	askKey  func()
	kfAt    time.Time
}

const termTail = 128 << 10

// feed x 为解开后的消息，raw 为线上原文（可能是压缩的）
func (a *audience) feed(x, raw []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch x[0] {
	case wire.JSON:
		var m struct{ T, ID, Png string }
		if json.Unmarshal(x[1:], &m) != nil {
			return
		}
		switch m.T {
		case "info":
			a.info, a.cursors, a.cur = x, map[string][]byte{}, nil
			for w := range a.list {
				w.need = true
			}
		case "cursor":
			if m.Png != "" && len(a.cursors) < 64 {
				a.cursors[m.ID] = x
			}
			a.cur = x
		case "cur":
		default: // 剪贴板、文件列表等不给旁观者
			return
		}
	case wire.Term:
		if a.term = append(a.term, x[1:]...); len(a.term) > 2*termTail {
			a.term = append([]byte(nil), a.term[len(a.term)-termTail:]...)
		}
	case wire.File:
		return
	}
	lost := false
	for w := range a.list {
		if x[0] == wire.Video && w.need {
			if len(x) < 2 || x[1]&1 == 0 {
				lost = true
				continue
			}
			w.need = false
		}
		select {
		case w.q <- raw:
		default:
			w.need = x[0] == wire.Video || w.need
		}
	}
	if lost {
		a.key()
	}
}

// key 向受控端要关键帧，最多每秒一次
func (a *audience) key() {
	if a.askKey != nil && time.Since(a.kfAt) > time.Second {
		a.kfAt = time.Now()
		go a.askKey()
	}
}

func (a *audience) names() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := []string{}
	for w := range a.list {
		r = append(r, w.c.User)
	}
	sort.Strings(r)
	return r
}

func (a *audience) kick(user string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for w := range a.list {
		if w.c.User == user {
			go w.ws.Close(4000, "terminated")
			w.stop()
		}
	}
}

func jsonMsg(v any) []byte { b, _ := json.Marshal(v); return append([]byte{wire.JSON}, b...) }

func (rl *relay) watch(r *room, ws *websocket.Conn, c ticket.Claims) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &watcher{ws: ws, c: c, q: make(chan []byte, 200), need: true, stop: cancel}
	a := &r.aud
	a.mu.Lock()
	if len(a.list) >= 10 {
		a.mu.Unlock()
		ws.Close(4000, "too_many_watchers")
		return
	}
	if a.list == nil {
		a.list = map[*watcher]bool{}
	}
	a.askKey = func() {
		write(context.Background(), r.agent, websocket.MessageBinary, jsonMsg(map[string]string{"t": "kf"}))
	}
	if a.info != nil {
		w.q <- a.info
	}
	for _, b := range a.cursors {
		w.q <- b
	}
	if a.cur != nil {
		w.q <- a.cur
	}
	if len(a.term) > 0 {
		t := a.term[max(0, len(a.term)-termTail):]
		w.q <- append([]byte{wire.Term}, t...)
	}
	a.list[w] = true
	a.key()
	a.mu.Unlock()
	tell := func() {
		write(context.Background(), r.view, websocket.MessageBinary, jsonMsg(map[string]any{"t": "watch", "users": a.names()}))
	}
	go tell()
	defer func() {
		a.mu.Lock()
		delete(a.list, w)
		a.mu.Unlock()
		go tell()
	}()
	go func() {
		defer cancel()
		for {
			select {
			case b := <-w.q:
				if write(ctx, ws, websocket.MessageBinary, b) != nil {
					return
				}
				rl.bytesOut.Add(int64(len(b)))
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer cancel()
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if len(b) == 0 {
				continue
			}
			if b[0] == wire.JSON && bytes.HasPrefix(b[1:], []byte(`{"t":"ping"`)) { // 旁观者的延迟由中继直接回答
				select {
				case w.q <- b:
				default:
				}
				continue
			}
			if !c.RO && assist(b) {
				r.lastInput.Store(time.Now().Unix())
				write(ctx, r.agent, websocket.MessageBinary, b)
			}
		}
	}()
	select {
	case <-r.done:
		ws.Close(4000, r.reason)
	case <-ctx.Done():
		ws.Close(4000, "ended")
	case <-time.After(time.Until(time.Unix(c.Until, 0))):
		ws.Close(4000, "time_limit")
	}
}

// assist 协助者只能送键鼠和终端输入，不能改画面设置、传文件、动剪贴板
func assist(b []byte) bool {
	if b[0] == wire.Term {
		return true
	}
	if b[0] != wire.JSON {
		return false
	}
	var m struct{ T string }
	if json.Unmarshal(b[1:], &m) != nil {
		return false
	}
	switch m.T {
	case "mm", "mb", "wheel", "key", "text", "up":
		return true
	}
	return false
}
