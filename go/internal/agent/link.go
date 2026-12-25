package agent

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/pion/webrtc/v4"

	"opsreach/internal/wire"
)

// link 一次会话的双向数据通道：默认走中继 WebSocket；直连成功后切到 WebRTC 数据通道
type link struct {
	ctx    context.Context
	cancel context.CancelFunc
	ws     *websocket.Conn
	in     chan []byte
	mu     sync.Mutex
	pc     *webrtc.PeerConnection
	dc     *webrtc.DataChannel
	onP2P  func(up bool)
	zip    atomic.Bool // 对端能解压
	a      *Agent      // 网关子进程里为空
	desk   bool
	sid    string

	noDirect atomic.Bool
	rec      *spool // 直连那一段的录像
	info     []byte // 最近一次画面规格

	rmu     sync.Mutex
	reviews map[string]chan bool // 等管理员审批的命令
}

func (l *link) pack(b []byte) []byte {
	if l.zip.Load() {
		return wire.Pack(b)
	}
	return b
}

func dialLink(parent context.Context, base, ticket string) (*link, error) {
	ctx, cancel := context.WithCancel(parent)
	dc, dcancel := context.WithTimeout(ctx, 15*time.Second)
	defer dcancel()
	ws, _, err := websocket.Dial(dc, "ws"+base[len("http"):]+"/r", &websocket.DialOptions{Subprotocols: []string{"opsreach", "t." + ticket}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		cancel()
		return nil, err
	}
	ws.SetReadLimit(16 << 20)
	l := &link{ctx: ctx, cancel: cancel, ws: ws, in: make(chan []byte, 256)}
	go func() {
		defer cancel()
		for {
			_, b, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if b, err = wire.Unpack(b); err == nil && len(b) > 0 && !l.push(b) {
				return
			}
		}
	}()
	return l, nil
}

func (l *link) push(b []byte) bool {
	select {
	case l.in <- b:
		return true
	case <-l.ctx.Done():
		return false
	}
}

func (l *link) Close(reason string) {
	l.mu.Lock()
	if l.pc != nil {
		go l.pc.Close()
	}
	l.mu.Unlock()
	go func() { l.ws.Close(4000, reason); l.cancel() }()
}

const dcChunk = 48 << 10

func (l *link) Send(b []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.dc != nil {
		// 数据通道单条消息有大小限制，分片发送：首字节 1=最后一片
		ok := true
		for p := b; ok; {
			n, last := len(p), byte(1)
			if n > dcChunk {
				n, last = dcChunk, 0
			}
			if l.dc.Send(append([]byte{last}, p[:n]...)) != nil {
				ok = false
				break
			}
			if last == 1 {
				if l.rec != nil {
					l.rec.add(b)
				}
				return nil
			}
			p = p[n:]
		}
		l.dc = nil // 直连断了，回落到中继
		if l.onP2P != nil {
			go l.onP2P(false)
		}
	}
	ctx, c := context.WithTimeout(l.ctx, 20*time.Second)
	defer c()
	return l.ws.Write(ctx, websocket.MessageBinary, b)
}

func (l *link) JSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return l.Send(l.pack(append([]byte{wire.JSON}, b...)))
}

// Plain 不压缩：画面规格必须赶在画面之前被处理，而解压是异步的
func (l *link) Plain(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append([]byte{wire.JSON}, b...)
	l.mu.Lock()
	l.info = b
	l.mu.Unlock()
	return l.Send(b)
}

// undirect 关掉直连，回到中继
func (l *link) undirect() {
	l.mu.Lock()
	pc, was := l.pc, l.dc != nil
	l.pc, l.dc = nil, nil
	l.mu.Unlock()
	if pc != nil {
		go pc.Close()
	}
	if was && l.onP2P != nil {
		l.onP2P(false)
	}
}

// answer 应答浏览器发来的 WebRTC offer
func (l *link) answer(sdp string, ice []ICE) error {
	l.mu.Lock()
	if l.dc != nil || l.noDirect.Load() {
		l.mu.Unlock()
		return errors.New("busy")
	}
	if l.pc != nil {
		go l.pc.Close()
		l.pc = nil
	}
	l.mu.Unlock()
	cfg := webrtc.Configuration{}
	for _, s := range ice {
		cfg.ICEServers = append(cfg.ICEServers, webrtc.ICEServer{URLs: s.URLs, Username: s.Username, Credential: s.Credential})
	}
	pc, err := webrtc.NewPeerConnection(cfg)
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.pc = pc
	l.mu.Unlock()
	pc.OnICEConnectionStateChange(func(s webrtc.ICEConnectionState) { // 换了网络、拨了 VPN：不等超时，先回中继
		if s == webrtc.ICEConnectionStateDisconnected || s == webrtc.ICEConnectionStateFailed {
			l.mu.Lock()
			cur := l.pc == pc
			l.mu.Unlock()
			if cur {
				l.undirect()
			}
		}
	})
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		var acc []byte
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			if len(m.Data) < 2 || len(acc)+len(m.Data) > 16<<20 {
				acc = nil
				return
			}
			acc = append(acc, m.Data[1:]...)
			if m.Data[0] == 1 {
				b := acc
				acc = nil
				if b, err := wire.Unpack(b); err == nil {
					l.push(b)
				}
			}
		})
		dc.OnOpen(func() {
			l.mu.Lock()
			if l.pc != pc || l.noDirect.Load() {
				l.mu.Unlock()
				return
			}
			if l.rec != nil && l.info != nil {
				l.rec.add(l.info)
			}
			l.dc = dc
			l.mu.Unlock()
			if l.onP2P != nil {
				l.onP2P(true)
			}
		})
		dc.OnClose(func() {
			l.mu.Lock()
			was := l.dc == dc
			if was {
				l.dc = nil
			}
			l.mu.Unlock()
			if was && l.onP2P != nil {
				l.onP2P(false)
			}
		})
	})
	if err = pc.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeOffer, SDP: sdp}); err != nil {
		return err
	}
	an, err := pc.CreateAnswer(nil)
	if err != nil {
		return err
	}
	done := webrtc.GatheringCompletePromise(pc)
	if err = pc.SetLocalDescription(an); err != nil {
		return err
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	case <-l.ctx.Done():
		return l.ctx.Err()
	}
	return l.JSON(map[string]any{"t": "rtc", "sdp": pc.LocalDescription().SDP})
}
