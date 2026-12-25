// OpsReach 中继节点：把操作者与被控端撮合起来转发；跨节点时自动走「中继 → 中继」双跳；按需录像并上传控制台。
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"opsreach/internal/ticket"
	"opsreach/internal/wire"
)

var Version = "dev"

type peerInfo struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

type relay struct {
	id, secret, control, spool string
	maxRec                     int64
	mu                         sync.Mutex
	rooms                      map[string]*room
	peers                      map[string]string
	rtt                        map[string]int
	bytesOut                   atomic.Int64
	hc, up                     *http.Client
	recBps                     atomic.Int64 // 录像回传限速（字节/秒），0 不限
	recHold                    atomic.Bool  // 不在回传时段
}

type room struct {
	sid         string
	agent, view *websocket.Conn
	ready       chan struct{} // 双方到齐
	done        chan struct{}
	once        sync.Once
	reason      string
	claims      ticket.Claims
	start       time.Time
	up, down    atomic.Int64 // 上行=操作者→被控端
	lastInput   atomic.Int64
	rec         *recorder
	aud         audience
}

func (r *room) close(reason string) {
	r.once.Do(func() { r.reason = reason; close(r.done) })
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(Version)
		return
	}
	rl := &relay{id: env("OR_RELAY_ID", "main"), secret: os.Getenv("OR_RELAY_SECRET"), control: strings.TrimRight(os.Getenv("OR_CONTROL_URL"), "/"),
		spool: env("OR_SPOOL_DIR", "./spool"), rooms: map[string]*room{}, peers: map[string]string{}, rtt: map[string]int{}, maxRec: 800 << 20}
	if len(rl.secret) < 32 {
		log.Fatal("OR_RELAY_SECRET 未设置或太短（至少 32 位）")
	}
	rl.hc = &http.Client{Timeout: time.Minute}
	rl.up = &http.Client{} // 录像可能限速传很久，不设总时长
	os.MkdirAll(rl.spool, 0o700)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Timing-Allow-Origin", "*")
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /r", rl.serve)
	srv := &http.Server{Addr: env("OR_LISTEN", "127.0.0.1:8471"), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go rl.heartbeatLoop(ctx)
	go rl.uploadLoop(ctx)
	go func() {
		<-ctx.Done()
		rl.mu.Lock()
		for _, r := range rl.rooms {
			r.close("relay_restart")
		}
		rl.mu.Unlock()
		time.Sleep(500 * time.Millisecond)
		srv.Close()
	}()
	log.Printf("中继 %s 启动，监听 %s，版本 %s", rl.id, srv.Addr, Version)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func (rl *relay) serve(w http.ResponseWriter, req *http.Request) {
	// 票据优先走子协议头，不会进访问日志
	tk := ""
	for _, p := range strings.Split(req.Header.Get("Sec-WebSocket-Protocol"), ",") {
		if p = strings.TrimSpace(p); strings.HasPrefix(p, "t.") {
			tk = p[2:]
		}
	}
	c, err := ticket.Verify(rl.secret, tk)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{Subprotocols: []string{"opsreach"}, InsecureSkipVerify: true, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	ws.SetReadLimit(16 << 20)
	if c.Relay != rl.id {
		rl.forward(ws, c.Relay, tk)
		return
	}
	rl.join(ws, c)
}

// forward 双跳：操作者连本节点，本节点再连被控端所在节点
func (rl *relay) forward(ws *websocket.Conn, target, tk string) {
	rl.mu.Lock()
	u := rl.peers[target]
	rl.mu.Unlock()
	if u == "" {
		ws.Close(4004, "unknown_relay")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dc, dcancel := context.WithTimeout(ctx, 10*time.Second)
	defer dcancel()
	up, _, err := websocket.Dial(dc, wsURL(u)+"/r", &websocket.DialOptions{Subprotocols: []string{"opsreach", "t." + tk}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		ws.Close(4005, "relay_unreachable")
		return
	}
	up.SetReadLimit(16 << 20)
	res := make(chan error, 2)
	cp := func(dst, src *websocket.Conn) {
		for {
			t, b, err := src.Read(ctx)
			if err == nil {
				err = write(ctx, dst, t, b)
			}
			if err != nil {
				res <- err
				return
			}
			rl.bytesOut.Add(int64(len(b)))
		}
	}
	go cp(up, ws)
	go cp(ws, up)
	err = <-res
	code, reason := websocket.StatusCode(1000), "bye"
	var ce websocket.CloseError
	if errors.As(err, &ce) && ce.Code >= 4000 {
		code, reason = ce.Code, ce.Reason
	}
	go up.Close(code, reason)
	ws.Close(code, reason)
}

func wsURL(u string) string { return "ws" + strings.TrimPrefix(strings.TrimRight(u, "/"), "http") }

func write(ctx context.Context, c *websocket.Conn, t websocket.MessageType, b []byte) error {
	x, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return c.Write(x, t, b)
}

func (rl *relay) join(ws *websocket.Conn, c ticket.Claims) {
	rl.mu.Lock()
	r := rl.rooms[c.SID]
	if c.Role == "watch" {
		rl.mu.Unlock()
		if r == nil || r.start.IsZero() {
			ws.Close(4000, "ended")
			return
		}
		rl.watch(r, ws, c)
		return
	}
	if r == nil {
		r = &room{sid: c.SID, ready: make(chan struct{}), done: make(chan struct{}), claims: c}
		rl.rooms[c.SID] = r
		go rl.runRoom(r)
	}
	dup := false
	if c.Role == "agent" {
		if dup = r.agent != nil; !dup {
			r.agent = ws
		}
	} else {
		if dup = r.view != nil; !dup {
			r.view = ws
			r.claims = c // 操作者票据携带权限
		}
	}
	both := !dup && r.agent != nil && r.view != nil
	rl.mu.Unlock()
	if dup {
		ws.Close(4009, "already_joined")
		return
	}
	if both {
		close(r.ready)
	}
	<-r.done
	ws.Close(4000, r.reason)
}

func (rl *relay) runRoom(r *room) {
	defer func() {
		rl.mu.Lock()
		delete(rl.rooms, r.sid)
		rl.mu.Unlock()
	}()
	select {
	case <-r.ready:
	case <-r.done:
		return
	case <-time.After(40 * time.Second):
		r.close("peer_timeout")
		go rl.report(r)
		return
	}
	rl.mu.Lock()
	r.start = time.Now()
	rl.mu.Unlock()
	r.lastInput.Store(time.Now().Unix())
	if r.claims.Record {
		r.rec = newRecorder(rl.spool, r.claims, rl.maxRec)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { // 被控端 → 操作者
		for {
			t, b, err := r.agent.Read(ctx)
			if err != nil {
				r.close(closeReason(err, "agent_left"))
				return
			}
			x, uerr := wire.Unpack(b)
			if uerr != nil || len(x) == 0 {
				continue
			}
			if r.rec != nil {
				r.rec.add(x)
			}
			r.aud.feed(x, b)
			if err = write(ctx, r.view, t, b); err != nil {
				r.close("viewer_left")
				return
			}
			r.down.Add(int64(len(b)))
			rl.bytesOut.Add(int64(len(b)))
		}
	}()
	go func() { // 操作者 → 被控端
		for {
			t, b, err := r.view.Read(ctx)
			if err != nil {
				r.close("viewer_left")
				return
			}
			if len(b) == 0 || !allow(b, r.claims) {
				continue
			}
			if !isAck(b) {
				r.lastInput.Store(time.Now().Unix())
			}
			if err = write(ctx, r.agent, t, b); err != nil {
				r.close("agent_left")
				return
			}
			r.up.Add(int64(len(b)))
			rl.bytesOut.Add(int64(len(b)))
		}
	}()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
loop:
	for {
		select {
		case <-r.done:
			break loop
		case <-tick.C:
			now := time.Now().Unix()
			if r.claims.Until > 0 && now > r.claims.Until {
				r.close("time_limit")
			} else if r.claims.Idle > 0 && now-r.lastInput.Load() > r.claims.Idle {
				r.close("idle_timeout")
			}
		}
	}
	time.Sleep(100 * time.Millisecond)
	if r.rec != nil {
		r.rec.finish()
	}
	rl.report(r)
}

func closeReason(err error, def string) string {
	var ce websocket.CloseError
	if errors.As(err, &ce) && ce.Code >= 4000 && ce.Reason != "" {
		return ce.Reason
	}
	return def
}

func isAck(b []byte) bool {
	return b[0] == wire.JSON && (bytes.HasPrefix(b[1:], []byte(`{"t":"ack"`)) || bytes.HasPrefix(b[1:], []byte(`{"t":"vis"`)) || bytes.HasPrefix(b[1:], []byte(`{"t":"ping"`)))
}

// allow 只读会话在中继侧再拦一次输入，防止被改造过的前端越权
func allow(b []byte, c ticket.Claims) bool {
	b, err := wire.Unpack(b)
	if err != nil || len(b) == 0 {
		return false
	}
	if b[0] == wire.JSON && (c.RO || c.NoFiles || c.NoClip) {
		var m struct{ T string }
		if json.Unmarshal(b[1:], &m) != nil {
			return false
		}
		if c.NoFiles && strings.HasPrefix(m.T, "f") {
			return false
		}
		if c.NoClip && (m.T == "clip" || m.T == "cimg") {
			return false
		}
		if c.RO {
			switch m.T {
			case "ack", "vis", "ping", "kf", "set", "display", "rtc", "resize", "hello", "audio", "stat":
				return true
			}
			return false
		}
	}
	return !(c.RO && b[0] != wire.JSON) && !(c.NoFiles && b[0] == wire.File)
}

/* ---------------- 录像 ---------------- */

type recorder struct {
	mu   sync.Mutex
	f    *os.File
	t0   time.Time
	n    int64
	max  int64
	full bool
	path string
}

func newRecorder(dir string, c ticket.Claims, max int64) *recorder {
	p := filepath.Join(dir, safe(c.SID)+".part")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("录像文件创建失败: %v", err)
		return nil
	}
	h, _ := json.Marshal(map[string]any{"v": 1, "sid": c.SID, "kind": c.Kind, "start": time.Now().UnixMilli()})
	f.Write([]byte("ORR1"))
	binary.Write(f, binary.LittleEndian, uint32(len(h)))
	f.Write(h)
	return &recorder{f: f, t0: time.Now(), max: max, path: p}
}

func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
}

func (r *recorder) add(b []byte) {
	if len(b) < 2 || b[0] == wire.File {
		return
	}
	if b[0] == wire.JSON { // 只留画面相关信息；剪贴板、文件列表等内容不进录像
		var m struct{ T string }
		if json.Unmarshal(b[1:], &m) != nil || (m.T != "info" && m.T != "cursor" && m.T != "cur") {
			return
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil || r.full {
		return
	}
	if r.n+int64(len(b)) > r.max {
		r.full = true
		return
	}
	var h [8]byte
	binary.LittleEndian.PutUint32(h[:], uint32(len(b)))
	binary.LittleEndian.PutUint32(h[4:], uint32(time.Since(r.t0).Milliseconds()))
	r.f.Write(h[:])
	r.f.Write(b)
	r.n += int64(len(b)) + 8
}

func (r *recorder) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		r.f.Close()
		r.f = nil
		os.Rename(r.path, strings.TrimSuffix(r.path, ".part")+".orr")
	}
}

/* ---------------- 与控制台通信 ---------------- */

func (rl *relay) call(method, path string, body io.Reader, size int64, out any) error {
	req, err := http.NewRequest(method, rl.control+path, body)
	if err != nil {
		return err
	}
	if size > 0 {
		req.ContentLength = size
	}
	req.Header.Set("X-Relay-Id", rl.id)
	req.Header.Set("X-Relay-Token", rl.secret)
	req.Header.Set("Content-Type", "application/octet-stream")
	hc := rl.hc
	if size > 0 {
		hc = rl.up
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		return fmt.Errorf("http %d", res.StatusCode)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (rl *relay) report(r *room) {
	dur := int64(0)
	if !r.start.IsZero() {
		dur = int64(time.Since(r.start).Seconds())
	}
	b, _ := json.Marshal(map[string]any{"sid": r.sid, "reason": r.reason, "up": r.up.Load(), "down": r.down.Load(), "seconds": dur, "started": !r.start.IsZero()})
	for i := 0; i < 5; i++ {
		if rl.call("POST", "/api/relay/ended", bytes.NewReader(b), 0, nil) == nil {
			return
		}
		time.Sleep(time.Duration(1<<i) * time.Second)
	}
}

func (rl *relay) heartbeatLoop(ctx context.Context) {
	for {
		rl.mu.Lock()
		sess := map[string]any{}
		for id, r := range rl.rooms {
			sess[id] = map[string]any{"up": r.up.Load(), "down": r.down.Load(), "live": !r.start.IsZero(), "watch": r.aud.names()}
		}
		rtt := map[string]int{}
		for k, v := range rl.rtt {
			rtt[k] = v
		}
		rl.mu.Unlock()
		b, _ := json.Marshal(map[string]any{"version": Version, "sessions": sess, "rtt": rtt, "bytes": rl.bytesOut.Load()})
		var out struct {
			Relays  []peerInfo                   `json:"relays"`
			Kill    []string                     `json:"kill"`
			Unwatch []struct{ SID, User string } `json:"unwatch"`
			Rec     struct {
				Bps  int64 `json:"bps"`
				Hold bool  `json:"hold"`
			} `json:"rec"`
		}
		if err := rl.call("POST", "/api/relay/heartbeat", bytes.NewReader(b), 0, &out); err != nil {
			log.Printf("控制台心跳失败: %v", err)
		} else {
			rl.recBps.Store(out.Rec.Bps)
			rl.recHold.Store(out.Rec.Hold)
			rl.mu.Lock()
			for _, p := range out.Relays {
				if p.ID != rl.id {
					rl.peers[p.ID] = p.URL
				}
			}
			for _, k := range out.Kill {
				if r := rl.rooms[k]; r != nil {
					r.close("terminated")
				}
			}
			for _, k := range out.Unwatch {
				if r := rl.rooms[k.SID]; r != nil {
					r.aud.kick(k.User)
				}
			}
			rl.mu.Unlock()
			rl.measure(out.Relays)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (rl *relay) measure(ps []peerInfo) {
	hc := &http.Client{Timeout: 4 * time.Second}
	for _, p := range ps {
		if p.ID == rl.id {
			continue
		}
		if _, err := url.Parse(p.URL); err != nil {
			continue
		}
		best := -1
		for i := 0; i < 3; i++ {
			t := time.Now()
			res, err := hc.Get(strings.TrimRight(p.URL, "/") + "/ping")
			if err != nil {
				break
			}
			res.Body.Close()
			if d := int(time.Since(t).Milliseconds()); i > 0 && (best < 0 || d < best) {
				best = d
			}
		}
		rl.mu.Lock()
		if best >= 0 {
			rl.rtt[p.ID] = best
		} else {
			delete(rl.rtt, p.ID)
		}
		rl.mu.Unlock()
	}
}

// paced 按控制台设置的速度回传录像，把带宽留给远程会话
type paced struct {
	r    io.Reader
	bps  *atomic.Int64
	next time.Time
}

func (p *paced) Read(b []byte) (int, error) {
	n, err := p.r.Read(b[:min(len(b), 32<<10)])
	if v := p.bps.Load(); v > 0 {
		now := time.Now()
		if p.next.Before(now) {
			p.next = now
		}
		p.next = p.next.Add(time.Duration(float64(n) / float64(v) * float64(time.Second)))
		time.Sleep(time.Until(p.next))
	}
	return n, err
}

func (rl *relay) uploadLoop(ctx context.Context) {
	// 上次异常退出留下的半截录像也可播放，直接转正
	if fs, _ := filepath.Glob(filepath.Join(rl.spool, "*.part")); fs != nil {
		for _, f := range fs {
			os.Rename(f, strings.TrimSuffix(f, ".part")+".orr")
		}
	}
	for {
		fs, _ := filepath.Glob(filepath.Join(rl.spool, "*.orr"))
		for _, p := range fs {
			if rl.recHold.Load() {
				break
			}
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			st, _ := f.Stat()
			sid := strings.TrimSuffix(filepath.Base(p), ".orr")
			err = rl.call("PUT", "/api/relay/recording/"+sid, &paced{r: f, bps: &rl.recBps}, st.Size(), nil)
			f.Close()
			if err == nil || strings.Contains(err.Error(), "http 404") || time.Since(st.ModTime()) > 7*24*time.Hour {
				os.Remove(p)
			} else {
				log.Printf("录像上传失败，稍后重试: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
