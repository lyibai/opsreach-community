package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"log"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"opsreach/internal/codec"
	"opsreach/internal/platform"
	"opsreach/internal/wire"
)

// 画质档：运动时基准 q、静止后清晰化目标 q（0 最清晰，63 最省）
var tiers = map[string][2]int{"max": {16, 0}, "sharp": {24, 6}, "balanced": {34, 12}, "saver": {48, 34}}

type sent struct {
	at    time.Time
	bytes int
}

type desktop struct {
	l    *link
	opts SessionOpts

	mu      sync.Mutex
	flight  map[uint32]sent
	fbytes  int
	minRTT  time.Duration
	lastAck time.Time
	rttAt   time.Time
	bw      float64 // 字节/秒，链路带宽估计
	wake    chan struct{}
	want    string // 期望编码
	tier    string
	retier  bool // 刚换了画质档位
	fps     int
	disp    int
	hidden  bool
	limit   float64 // 操作者设定的带宽上限，字节/秒；0=不限
	stat    bool
	needKey bool
	reopen  bool
	stats   struct{ frames, bytes, refine int }

	ox, oy, w, h int
	pressed      map[string]bool
	btn          [5]bool
	kinds        map[uint64]bool
	snd          *sound
	atEnd        struct{ lock, mode, privacy, pen bool }
}

func (d *desktop) kick() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func runDesktop(l *link, o SessionOpts, ev func(string, string)) {
	useDesktopEnv()
	d := &desktop{l: l, opts: o, flight: map[uint32]sent{}, wake: make(chan struct{}, 1), tier: "balanced", fps: 30, pressed: map[string]bool{}, minRTT: 80 * time.Millisecond, bw: 400_000}
	l.onP2P = func(up bool) {
		d.mu.Lock()
		d.needKey, d.flight, d.fbytes, d.rttAt = true, map[uint32]sent{}, 0, time.Time{}
		d.mu.Unlock()
		d.kick()
		l.JSON(map[string]any{"t": "path", "p2p": up})
		if up {
			ev("p2p_on", "")
		} else {
			ev("p2p_off", "")
		}
	}
	hello, start := make(chan struct{}), time.Now()
	defer func() {
		l.mu.Lock()
		r := l.rec
		l.mu.Unlock()
		if r != nil {
			r.close()
		}
	}()
	inq := make(chan map[string]any, 1024)
	files := newFiles(l, o, ev)
	d.snd = newSound(l, o)
	idone := make(chan struct{})
	go func() { d.inputLoop(inq); close(idone) }()
	go clipLoop(l, o)
	go func() {
		defer l.cancel()
		var once sync.Once
		for {
			select {
			case <-l.ctx.Done():
				close(inq)
				return
			case b := <-l.in:
				if b[0] == wire.File {
					files.chunk(b)
					continue
				}
				if b[0] == wire.Audio {
					d.snd.voice(b)
					continue
				}
				if b[0] != wire.JSON {
					continue
				}
				var m map[string]any
				if json.Unmarshal(b[1:], &m) != nil {
					continue
				}
				switch t := str(m["t"]); t {
				case "ack":
					d.ack(uint32(num(m["s"])))
				case "ping":
					l.JSON(m)
				case "hello":
					l.zip.Store(m["z"] == true)
					d.mu.Lock()
					d.want = "jpeg"
					if cs, _ := m["codecs"].([]any); len(cs) > 0 {
						for _, c := range cs {
							if s := str(c); s == "av1-444" || s == "av1-420" || s == "vp9-444" || s == "vp9-420" || s == "jpeg" {
								d.want = s
								break
							}
						}
					}
					d.setOpts(m)
					d.needKey, d.reopen = true, true
					d.mu.Unlock()
					once.Do(func() { start = time.Now(); close(hello); go d.lockLoop() })
				case "set":
					d.mu.Lock()
					d.setOpts(m)
					d.mu.Unlock()
					d.kick()
				case "kf":
					d.mu.Lock()
					d.needKey = true
					d.flight, d.fbytes = map[uint32]sent{}, 0
					d.mu.Unlock()
					d.kick()
				case "vis":
					d.mu.Lock()
					d.hidden = m["on"] != true
					d.mu.Unlock()
					d.kick()
				case "display":
					d.mu.Lock()
					d.disp, d.reopen, d.needKey = int(num(m["i"])), true, true
					d.mu.Unlock()
					d.kick()
				case "audio":
					d.snd.set(m["on"] == true, str(m["c"]))
					d.snd.quiet(m["on"] == true && m["mute"] == true && !o.ReadOnly)
				case "stat":
					d.mu.Lock()
					d.stat = m["on"] == true
					d.mu.Unlock()
				case "rtc":
					if o.P2P {
						if o.PRec != nil && l.rec == nil { // 要录像的会话：先备好录像文件再直连，备不好就留在中继
							r, err := l.a.newSpool(l.sid, o.PRec)
							if err != nil {
								log.Printf("直连录像不可用，继续走中继: %v", err)
								break
							}
							r.t0 = start
							l.mu.Lock()
							l.rec = r
							l.mu.Unlock()
							ev("rec_part", "")
						}
						go func() {
							if err := l.answer(str(m["sdp"]), o.ICE); err != nil {
								log.Printf("直连协商失败: %v", err)
							}
						}()
					}
				case "clip":
					if !o.ReadOnly && !o.NoClip {
						setClipboard(str(m["s"]))
					}
				case "cimg":
					if b, err := base64.StdEncoding.DecodeString(str(m["png"])); err == nil && !o.ReadOnly && !o.NoClip {
						setClipboardImage(b)
					}
				case "msg":
					if s := strings.TrimSpace(str(m["s"])); !o.ReadOnly && s != "" && len(s) < 2000 {
						go l.a.chatIn(o.User, s)
						ev("message", s)
					}
				case "res":
					if w, h := int(num(m["w"])), int(num(m["h"])); !o.ReadOnly {
						d.mu.Lock()
						disp := d.disp
						d.mu.Unlock()
						ok := false
						if w == 0 {
							ok = platform.SetMode(disp, 0, 0)
						} else {
							for _, x := range platform.Modes(disp) {
								if x == [2]int{w, h} {
									ok = platform.SetMode(disp, w, h)
									d.atEnd.mode = d.atEnd.mode || ok
									break
								}
							}
						}
						if !ok {
							l.JSON(map[string]any{"t": "note", "m": T(o.Lang, "无法切换到这个分辨率")})
						}
					}
				case "pen":
					if o.ReadOnly || l.a == nil {
						break
					}
					if m["clear"] == true {
						platform.PenClear()
						d.atEnd.pen = false
						break
					}
					p, _ := m["p"].([]any)
					if len(p) < 4 || len(p) > 400 {
						break
					}
					d.mu.Lock()
					x, y := d.ox, d.oy
					d.mu.Unlock()
					for i := 0; i+3 < len(p); i += 2 {
						platform.Pen(x+penXY(p[i]), y+penXY(p[i+1]), x+penXY(p[i+2]), y+penXY(p[i+3]), int(num(m["c"]))&0xFFFFFF, clampi(int(num(m["w"])), 2, 40))
					}
					d.atEnd.pen = true
				case "privacy":
					if on := m["on"] == true; !o.ReadOnly {
						ok := platform.Privacy(on)
						d.atEnd.privacy = on && ok
						l.JSON(map[string]any{"t": "privacy", "on": on && ok})
						if on && ok {
							ev("privacy_on", "")
						} else if on {
							l.JSON(map[string]any{"t": "note", "m": T(o.Lang, "这台设备不支持隐私屏（需要 Windows 10 2004 及以上）")})
						}
					}
				case "endlock":
					d.atEnd.lock = m["on"] == true && !o.ReadOnly
				case "lock":
					if !o.ReadOnly {
						go lockScreen()
					}
				case "mm", "mb", "wheel", "key", "text", "up", "sas", "block":
					if !o.ReadOnly {
						select {
						case inq <- m:
						default:
						}
					}
				default:
					if strings.HasPrefix(t, "f") {
						files.handle(t, m)
					}
				}
			}
		}
	}()
	select {
	case <-hello:
	case <-l.ctx.Done():
		return
	case <-time.After(20 * time.Second):
		return
	}
	d.captureLoop()
	files.close()
	d.snd.set(false, "")
	d.snd.end()
	if d.atEnd.privacy {
		platform.Privacy(false)
	}
	if d.atEnd.pen {
		platform.PenClear()
	}
	if d.atEnd.mode {
		platform.SetMode(0, 0, 0)
	}
	if d.atEnd.lock {
		lockScreen()
	}
	select {
	case <-idone: // 确保按键已松开、本机键鼠已恢复
	case <-time.After(2 * time.Second):
	}
}

func (d *desktop) setOpts(m map[string]any) {
	if s := str(m["tier"]); tiers[s] != [2]int{} {
		if s != d.tier { // 整屏按新画质重发一遍，否则静止的画面看不出变化
			d.tier, d.retier, d.needKey = s, true, true
		}
	}
	if f := int(num(m["fps"])); f >= 5 && f <= 60 {
		d.fps = f
	}
	if v, ok := m["kbps"].(float64); ok {
		d.limit = math.Max(0, v) * 125
	}
}

/* ---------------- 流量控制：以确认为节拍，只保留「刚好填满链路」的在途数据，延迟不会越积越大 ---------------- */

func (d *desktop) ack(seq uint32) {
	now := time.Now()
	d.mu.Lock()
	s, ok := d.flight[seq]
	if ok {
		delete(d.flight, seq)
		d.fbytes -= s.bytes
		rtt := now.Sub(s.at)
		if rtt < d.minRTT || (now.Sub(d.rttAt) > 30*time.Second && len(d.flight) == 0) {
			d.minRTT, d.rttAt = max(rtt, time.Millisecond), now
		}
		// 瓶颈带宽 = 这一帧的字节数 ÷ 它独占链路的时间；链路开始传它的时刻 = max(上一帧确认, 发送+最小往返)
		start := s.at.Add(d.minRTT)
		if d.lastAck.After(start) {
			start = d.lastAck
		}
		d.lastAck = now
		if svc := now.Sub(start).Seconds(); s.bytes >= 3000 {
			if svc < 0.003 { // 传得太快测不准：说明带宽远大于估计，逐步探高
				d.bw *= 1.15
			} else {
				d.bw = d.bw*0.75 + float64(s.bytes)/svc*0.25
			}
		}
		d.bw = math.Min(math.Max(d.bw, 6_000), 40_000_000)
	}
	d.mu.Unlock()
	if ok {
		d.kick()
	}
}

func (d *desktop) canSend() bool {
	if d.hidden {
		return false
	}
	if len(d.flight) == 0 {
		return true
	}
	for _, s := range d.flight { // 超过 5 秒没确认：视为链路重置，避免卡死
		if time.Since(s.at) > 5*time.Second {
			d.flight, d.fbytes = map[uint32]sent{}, 0
			return true
		}
	}
	bdp := d.bw*d.minRTT.Seconds()*1.1 + math.Min(math.Max(d.bw*0.05, 3_000), 48_000)
	return len(d.flight) < 12 && float64(d.fbytes) < bdp
}

func penXY(v any) int { return clampi(int(num(v)), -100, 32000) }

// can 这台设备支持的附加功能，界面据此显示
func (d *desktop) can() []string {
	if d.l.a == nil {
		return deskCaps
	}
	return append([]string{"chat", "pen"}, deskCaps...)
}

func clampi(v, lo, hi int) int { return max(lo, min(hi, v)) }

func codecString(name string, w, h int) string {
	px := w * h
	if name == "jpeg" {
		return "jpeg"
	}
	p := 0
	if strings.HasSuffix(name, "444") {
		p = 1
	}
	if name[:3] == "av1" {
		lv := 8
		if px > 2359296 {
			lv = 12
		}
		if px > 8912896 {
			lv = 16
		}
		return fmt.Sprintf("av01.%d.%02dM.08", p, lv)
	}
	lv := 41
	if px > 2228224 {
		lv = 51
	}
	if px > 8912896 {
		lv = 61
	}
	if p == 1 {
		return fmt.Sprintf("vp09.01.%d.08.03", lv)
	}
	return fmt.Sprintf("vp09.00.%d.08", lv)
}

func (d *desktop) captureLoop() {
	runtime.LockOSThread() // 不解锁：线程的桌面归属已改变，退出时随 goroutine 销毁
	var (
		cap        *platform.Capture
		enc        *codec.Encoder
		prev       []byte
		dirty, bq  []byte
		seq        uint32
		q          = 34
		t0         = time.Now()
		last       time.Time // 上次发帧
		changed    time.Time // 上次画面变化
		speed      = 9
		encMs      float64
		refN       = 96
		refAt      time.Time // 上次清晰化
		chg        []int64   // 每块最近一次变化（毫秒）
		big        time.Time // 上次大面积变化
		hash       []uint64
		scenes     [codec.Slots]scene // 编码器里留着的历史画面
		slot       int
		reuse      int
		statAt     time.Time
		nextAt     time.Time
		cur        string
		curX, curY = -1, -1
		curAt      time.Time
		pend       bool
		keyAt      time.Time
		fails      int
	)
	threads := clampi(runtime.NumCPU()-1, 1, 8)
	if runtime.NumCPU() <= 2 {
		threads = 2
	}
	d.kinds = map[uint64]bool{}
	defer func() {
		if enc != nil {
			enc.Close()
		}
		if cap != nil {
			cap.Close()
		}
	}()
	for d.l.ctx.Err() == nil {
		d.mu.Lock()
		reopen, disp, ok := d.reopen, d.disp, d.canSend()
		d.reopen = false
		tier, fps := tiers[d.tier], d.fps
		want := d.want
		bw := d.bw
		if d.limit > 0 {
			bw = math.Min(bw, d.limit)
		}
		limit := d.limit
		stat, tname := d.stat, d.tier
		if d.retier {
			d.retier, q = false, tier[0]
		}
		d.mu.Unlock()
		if time.Since(statAt) > time.Second {
			d.snd.adapt(tname, bw)
			if stat {
				d.l.JSON(map[string]any{"t": "stat", "q": q, "bw": int(bw * 8 / 1000), "enc": math.Round(encMs*10) / 10, "sp": speed, "reuse": reuse, "ar": d.snd.rate.Load() / 1000})
			}
			statAt = time.Now()
		}

		if reopen || cap == nil {
			if cap != nil {
				cap.Close()
				cap = nil
			}
			c, err := platform.OpenCapture(disp)
			if err != nil {
				if fails++; fails == 1 || fails%20 == 0 {
					d.l.JSON(map[string]any{"t": "err", "m": T(d.opts.Lang, err.Error())})
				}
				d.sleep(300 * time.Millisecond)
				continue
			}
			fails = 0
			cap = c
			if enc != nil {
				enc.Close()
				enc = nil
			}
			prev = make([]byte, c.W*c.H*4)
			n := ((c.W + 63) / 64) * ((c.H + 63) / 64)
			dirty, bq = make([]byte, n), make([]byte, n)
			chg, hash, scenes, slot, seq = make([]int64, n), make([]uint64, n), [codec.Slots]scene{}, 0, 0
			for _, k := range []string{want, "vp9-420", "jpeg"} {
				cur = k
				if k == "jpeg" {
					break
				}
				if enc, err = codec.Open(k, c.W, c.H, threads, speed); err == nil {
					break
				}
			}
			d.mu.Lock()
			d.ox, d.oy, d.w, d.h, d.needKey = c.X, c.Y, c.W, c.H, true
			d.flight, d.fbytes = map[uint32]sent{}, 0
			d.mu.Unlock()
			d.kinds = map[uint64]bool{}
			host, _ := os.Hostname()
			d.l.Plain(map[string]any{"t": "info", "w": c.W, "h": c.H, "codec": codecString(cur, c.W, c.H), "name": cur, "cap": c.Kind, "displays": platform.Displays(), "display": disp, "host": host, "os": runtime.GOOS, "ro": d.opts.ReadOnly, "nofiles": d.opts.NoFiles, "modes": platform.Modes(disp), "can": d.can(), "aud": !d.opts.NoAudio})
		}
		if !ok || time.Until(nextAt) > 80*time.Millisecond {
			d.sleep(15 * time.Millisecond)
			continue
		}
		if gap := time.Second/time.Duration(fps) - time.Since(last); gap > time.Millisecond && !last.IsZero() {
			time.Sleep(gap)
		}
		wait := 40
		if pend {
			wait = 5
		}
		// 画面一直在动时，每 400 毫秒让出一帧给别处的清晰化（不取新画面，变化留到下一帧一起取）
		r, ptr, stride := 0, unsafe.Pointer(nil), 0
		if t := time.Now(); seq == 0 || t.Sub(changed) > 140*time.Millisecond || t.Sub(refAt) < 400*time.Millisecond || !stale(bq, chg, tier[1], t.UnixMilli()) {
			r, ptr, stride = cap.Next(wait)
		}
		if r < 0 {
			d.mu.Lock()
			d.reopen = true
			d.mu.Unlock()
			time.Sleep(30 * time.Millisecond)
			continue
		}
		if c := cap.Cursor(); c.RGBA != nil || c.X != curX || c.Y != curY {
			if c.RGBA != nil {
				d.sendCursor(c)
			}
			if (c.X != curX || c.Y != curY) && time.Since(curAt) > 90*time.Millisecond {
				curX, curY, curAt = c.X, c.Y, time.Now()
				d.l.JSON(map[string]any{"t": "cur", "x": c.X, "y": c.Y, "v": c.Visible})
			}
		}
		now := time.Now()
		n := 0
		if r == 1 {
			n = codec.Diff(ptr, stride, prev, cap.W, cap.H, dirty)
		}
		d.mu.Lock()
		key := d.needKey
		d.needKey = false
		d.mu.Unlock()
		if key && r != 1 && enc != nil && seq == 0 {
			d.mu.Lock()
			d.needKey = true
			d.mu.Unlock()
			continue
		}
		if n > 0 && enc != nil && now.Sub(keyAt) > 5*time.Minute { // 定期关键帧，录像拖动时不必从头解码
			key = true
		}
		refine := false
		useq := q
		ms := now.UnixMilli()
		var src []byte // 源画面变化的块（重新取色用）；编码的块由 mask 决定
		ref, dst := slot, slot
		if n > 0 || key {
			changed = now
			for i, v := range dirty {
				if v == 1 {
					chg[i] = ms
				}
			}
			if key {
				useq = clampi(max(q, tier[0]), 0, 60)
				if float64(cap.W*cap.H)/25 > bw { // 预计关键帧要传 1 秒以上：先糊后清
					useq = max(useq, 52)
				}
			} else if n > len(bq)/4 && now.Sub(last) > 250*time.Millisecond && float64(n*64*64)/25 > bw*0.3 { // 停顿后大面积变化（翻页、切窗口）
				useq = max(q, 48)
			} else if n <= 6 && len(bq) > 100 { // 小范围变化（打字、光标闪烁）直接给高清晰度，本来就没几个字节
				useq = clampi(min(q, tier[0]-8), tier[1], 60)
			}
			if enc != nil && cur[:3] == "av1" {
				codec.Hash(prev, cap.W, cap.H, pick(key, nil, dirty), hash)
				if !key && n > max(8, len(bq)/10) {
					src = append([]byte(nil), dirty...)
					// 大面积变化：先看是不是回到了以前的某个画面，是就只编码与它不同的块
					best, bn := -1, n*6/10
					for i := range scenes {
						if s := &scenes[i]; i != slot && s.hash != nil {
							k := 0
							for j, v := range hash {
								if s.hash[j] != v {
									if k++; k >= bn {
										break
									}
								}
							}
							if k < bn {
								best, bn = i, k
							}
						}
					}
					if best >= 0 {
						ref, dst = best, best
						reuse++
						for j, v := range hash {
							dirty[j] = 0
							if scenes[best].hash[j] != v {
								dirty[j] = 1
							}
						}
						copy(bq, scenes[best].q)
						n = bn
						if bn <= len(bq)/10 {
							useq = clampi(min(q, tier[0]), tier[1], 60)
						}
					} else if n > len(bq)/5 && now.Sub(big) > 600*time.Millisecond {
						// 稳定过一阵的画面即将被换掉：留在原槽里，新画面写进最久没用的槽
						for i := range scenes {
							if i != slot && (dst == slot || scenes[i].at.Before(scenes[dst].at)) {
								dst = i
							}
						}
					}
					if n > len(bq)/5 || best >= 0 {
						big = now
					}
				}
			}
		} else {
			pend = false
		}
		// 清晰化：静止超过 140 毫秒的块分批补清。别处还在动（视频、滚动）也照样进行，文字区不必等视频停
		if n == 0 && !key && ref == slot { // ref 不同表示整屏回到旧画面，没有块要编码但必须发出去
			lag := 140 * time.Millisecond
			if now.Sub(changed) < lag {
				pend = true
				if now.Sub(refAt) < 120*time.Millisecond {
					continue
				}
				lag = 200 * time.Millisecond
			}
			k := 0
			for i, v := range bq {
				dirty[i] = 0
				if int(v) > tier[1] && k < refN && ms-chg[i] > lag.Milliseconds() {
					dirty[i] = 1
					k++
				}
			}
			if k == 0 {
				continue
			}
			refine, n, useq, pend, refAt = true, k, tier[1], true, now
		}
		te := time.Now()
		var data []byte
		isKey := key
		var err error
		if enc != nil {
			p := ptr
			if r != 1 {
				p = nil
			}
			var mask []byte
			if !key {
				if mask = dirty; src == nil {
					src = dirty
				}
			}
			data, isKey, err = enc.Encode(p, stride, src, mask, useq, key, ref, dst)
		} else {
			if key {
				for i := range dirty {
					dirty[i] = 1
				}
			}
			data = jpegTiles(prev, cap.W, cap.H, dirty, clampi(92-useq, 30, 90))
		}
		if err != nil {
			log.Printf("编码错误，重建编码器: %v", err)
			d.mu.Lock()
			d.reopen = true
			d.mu.Unlock()
			continue
		}
		if isKey {
			keyAt = now
			for i := range scenes { // 关键帧会清空全部参考槽
				scenes[i] = scene{}
			}
			dst = 0
		}
		slot = dst
		for i := range bq {
			if isKey || dirty[i] == 1 {
				bq[i] = byte(useq)
			}
		}
		if enc != nil && cur[:3] == "av1" {
			scenes[slot] = scene{append(scenes[slot].hash[:0], hash...), append(scenes[slot].q[:0], bq...), now}
		}
		if enc != nil && !refine && !isKey { // 编码跟不上帧率就换更快的档，富余再换回来
			encMs = encMs*0.9 + float64(time.Since(te).Milliseconds())*0.1
			if budget := 1000 / float64(fps); encMs > budget*0.85 && speed < 11 {
				speed++
				enc.SetSpeed(speed)
				encMs = budget * 0.5
			} else if encMs < budget*0.2 && speed > 8 && len(data) > 20000 {
				speed--
				enc.SetSpeed(speed)
				encMs = budget * 0.4
			}
		}
		if len(data) == 0 {
			continue
		}
		seq++
		buf := make([]byte, wire.VideoHead+len(data))
		buf[0] = wire.Video
		if isKey {
			buf[1] |= 1
		}
		if refine {
			buf[1] |= 2
		}
		binary.LittleEndian.PutUint32(buf[2:], seq)
		binary.LittleEndian.PutUint32(buf[6:], uint32(time.Since(t0).Milliseconds()))
		buf[10] = byte(useq)
		copy(buf[wire.VideoHead:], data)
		target := bw / float64(fps)
		d.mu.Lock()
		d.flight[seq] = sent{time.Now(), len(buf)}
		d.fbytes += len(buf)
		d.mu.Unlock()
		if refine {
			if per := float64(len(data)) / float64(n); per > 0 {
				refN = clampi(int(bw*0.08/per), 16, 2000)
			}
		} else if !isKey && n > 6 {
			// 按超出目标的倍数一步到位地降画质：弱网下若逐级降，帧间位移越积越大，反而更费流量
			if ratio := float64(len(data)) / target; ratio > 1.1 {
				q = min(q+max(1, int(8*math.Log2(ratio))), 58)
			} else if ratio < 0.6 && q > tier[0] {
				q -= max(1, (q-tier[0])/12)
			}
			if q < tier[0] {
				q = tier[0]
			}
		}
		last = now
		if limit > 0 { // 操作者限了速：按字节数排队，超出的时间不发新帧
			if nextAt.Before(now) {
				nextAt = now
			}
			nextAt = nextAt.Add(time.Duration(float64(len(buf)) / limit * 1e9))
		}
		if d.l.Send(buf) != nil {
			return
		}
	}
}

// scene 编码器某个参考槽里的画面：每块内容指纹与已达到的清晰度
type scene struct {
	hash []uint64
	q    []byte
	at   time.Time
}

// stale 有没有「已经不动但还不够清晰」的块
func stale(bq []byte, chg []int64, want int, ms int64) bool {
	n := 0
	for i, v := range bq {
		if int(v) > want && ms-chg[i] > 200 {
			n++
		}
	}
	return n > 0
}

func pick(c bool, a, b []byte) []byte {
	if c {
		return a
	}
	return b
}

func (d *desktop) sleep(t time.Duration) {
	select {
	case <-d.wake:
	case <-time.After(t):
	case <-d.l.ctx.Done():
	}
}

func (d *desktop) sendCursor(c platform.Cursor) {
	if d.kinds[c.ID] && c.ID != 0 {
		d.l.JSON(map[string]any{"t": "cursor", "id": fmt.Sprint(c.ID)})
		return
	}
	if c.W <= 0 || c.H <= 0 || c.W*c.H*4 != len(c.RGBA) {
		return
	}
	im := &image.NRGBA{Pix: c.RGBA, Stride: c.W * 4, Rect: image.Rect(0, 0, c.W, c.H)}
	var b bytes.Buffer
	png.Encode(&b, im)
	d.kinds[c.ID] = true
	d.l.JSON(map[string]any{"t": "cursor", "id": fmt.Sprint(c.ID), "w": c.W, "h": c.H, "hx": c.HX, "hy": c.HY, "png": base64.StdEncoding.EncodeToString(b.Bytes())})
}

// jpegTiles 兜底方案（浏览器没有 WebCodecs 时）：每行相邻脏块合并成一张 JPEG。[x u16][y u16][len u32]数据…
func jpegTiles(p []byte, w, h int, dirty []byte, q int) []byte {
	bw := (w + 63) / 64
	var out bytes.Buffer
	for by := 0; by*64 < h; by++ {
		for bx := 0; bx < bw; bx++ {
			if dirty[by*bw+bx] == 0 {
				continue
			}
			e := bx
			for e < bw && dirty[by*bw+e] == 1 {
				e++
			}
			im := bgraImage(p, w, image.Rect(bx*64, by*64, min(e*64, w), min((by+1)*64, h)))
			var b bytes.Buffer
			jpeg.Encode(&b, im, &jpeg.Options{Quality: q})
			var hd [8]byte
			binary.LittleEndian.PutUint16(hd[:], uint16(bx*64))
			binary.LittleEndian.PutUint16(hd[2:], uint16(by*64))
			binary.LittleEndian.PutUint32(hd[4:], uint32(b.Len()))
			out.Write(hd[:])
			out.Write(b.Bytes())
			bx = e
		}
	}
	return out.Bytes()
}

func bgraImage(p []byte, w int, r image.Rectangle) *image.RGBA {
	im := image.NewRGBA(image.Rect(0, 0, r.Dx(), r.Dy()))
	for y := 0; y < r.Dy(); y++ {
		s := p[((r.Min.Y+y)*w+r.Min.X)*4:]
		o := im.Pix[y*im.Stride:]
		for x := 0; x < r.Dx()*4; x += 4 {
			o[x], o[x+1], o[x+2], o[x+3] = s[x+2], s[x+1], s[x], 255
		}
	}
	return im
}

// Screenshot 截图（JPEG，长边不超过 maxSide），供 AI 看屏
func Screenshot(disp, maxSide int) ([]byte, int, int, error) {
	useDesktopEnv()
	type res struct {
		b    []byte
		w, h int
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		runtime.LockOSThread()
		c, err := platform.OpenCapture(disp)
		if err != nil {
			ch <- res{err: err}
			return
		}
		defer c.Close()
		for i := 0; i < 20; i++ {
			r, p, st := c.Next(100)
			if r != 1 {
				continue
			}
			src := unsafe.Slice((*byte)(p), st*c.H)
			f := math.Max(1, float64(max(c.W, c.H))/float64(maxSide))
			w, h := int(float64(c.W)/f), int(float64(c.H)/f)
			im := image.NewRGBA(image.Rect(0, 0, w, h))
			for y := 0; y < h; y++ { // 区域平均缩小，小字仍可辨认
				y0, y1 := int(float64(y)*f), min(int(float64(y+1)*f)+1, c.H)
				for x := 0; x < w; x++ {
					x0, x1 := int(float64(x)*f), min(int(float64(x+1)*f)+1, c.W)
					var s [3]int
					n := 0
					for yy := y0; yy < y1; yy++ {
						for xx := x0; xx < x1; xx++ {
							o := yy*st + xx*4
							s[0] += int(src[o+2])
							s[1] += int(src[o+1])
							s[2] += int(src[o])
							n++
						}
					}
					o := y*im.Stride + x*4
					im.Pix[o], im.Pix[o+1], im.Pix[o+2], im.Pix[o+3] = byte(s[0]/n), byte(s[1]/n), byte(s[2]/n), 255
				}
			}
			var b bytes.Buffer
			err = jpeg.Encode(&b, im, &jpeg.Options{Quality: 80})
			ch <- res{b.Bytes(), w, h, err}
			return
		}
		ch <- res{err: fmt.Errorf("没有取到画面")}
	}()
	r := <-ch
	return r.b, r.w, r.h, r.err
}

/* ---------------- 输入 ---------------- */

func (d *desktop) inputLoop(q chan map[string]any) {
	runtime.LockOSThread()
	var lastSync time.Time
	blocked := false
	for m := range q {
		if time.Since(lastSync) > 200*time.Millisecond {
			platform.InputSync()
			lastSync = time.Now()
		}
		switch str(m["t"]) {
		case "mm":
			d.move(m)
		case "mb":
			d.move(m)
			if b := int(num(m["b"])); b >= 0 && b < 5 {
				d.btn[b] = m["d"] == true
				platform.MouseButton(b, d.btn[b])
			}
		case "wheel":
			platform.Wheel(clampi(int(num(m["x"])), -2400, 2400), clampi(int(num(m["y"])), -2400, 2400))
		case "key":
			c, dn := str(m["c"]), m["d"] == true
			if platform.Key(c, dn) {
				if dn {
					d.pressed[c] = true
				} else {
					delete(d.pressed, c)
				}
			}
		case "text":
			if s := str(m["s"]); len(s) < 20000 {
				platform.Text(s)
			}
		case "up":
			d.releaseAll()
		case "sas":
			sendSAS()
		case "unlock":
			d.unlock(str(m["s"]))
		case "block": // 必须由同一个线程屏蔽和恢复
			on := m["on"] == true
			blocked = platform.BlockInput(on) && on
			d.l.JSON(map[string]any{"t": "block", "on": blocked})
			if on && !blocked {
				d.l.JSON(map[string]any{"t": "note", "m": T(d.opts.Lang, "这台设备不支持屏蔽本机键鼠")})
			}
		}
		d.kick()
	}
	platform.InputSync()
	d.releaseAll()
	if blocked {
		platform.BlockInput(false)
	}
}

func (d *desktop) move(m map[string]any) {
	if _, ok := m["x"]; !ok {
		return
	}
	d.mu.Lock()
	ox, oy, w, h := d.ox, d.oy, d.w, d.h
	d.mu.Unlock()
	if w > 0 {
		platform.MouseMove(ox+clampi(int(num(m["x"])), 0, w-1), oy+clampi(int(num(m["y"])), 0, h-1))
	}
}

// unlock 操作者在自己的设备上刷过面容或指纹后，控制台把他存的登录密码发来，在锁屏界面代填
func (d *desktop) unlock(s string) {
	tap := func(ks ...string) {
		for _, k := range ks {
			platform.Key(k, true)
		}
		for i := len(ks) - 1; i >= 0; i-- {
			platform.Key(ks[i], false)
		}
	}
	d.releaseAll()
	platform.InputSync()
	tap("Space") // 掀开锁屏封面，露出密码框
	time.Sleep(1500 * time.Millisecond)
	if !locked() { // 等待期间已经解锁，不能把密码打到别的窗口里
		return
	}
	platform.InputSync()
	tap("ControlLeft", "KeyA")
	tap("Backspace")
	platform.Text(s)
	time.Sleep(100 * time.Millisecond)
	tap("Enter")
}

// lockLoop 锁屏状态变化时告诉操作者，界面据此显示「解锁」
func (d *desktop) lockLoop() {
	if !slices.Contains(deskCaps, "unlock") {
		return
	}
	old := false
	for d.l.ctx.Err() == nil {
		if on := locked(); on != old {
			old = on
			d.l.JSON(map[string]any{"t": "locked", "on": on})
		}
		sleep(d.l.ctx, 2*time.Second)
	}
}

func (d *desktop) releaseAll() {
	for c := range d.pressed {
		platform.Key(c, false)
		delete(d.pressed, c)
	}
	for i, b := range d.btn {
		if b {
			platform.MouseButton(i, false)
			d.btn[i] = false
		}
	}
}

func str(v any) string  { s, _ := v.(string); return s }
func num(v any) float64 { f, _ := v.(float64); return f }

// clipLoop 被控端复制的文字、图片、文件同步给操作者
func clipLoop(l *link, o SessionOpts) {
	if o.NoClip {
		return
	}
	changed, stop := watchClipboard()
	defer stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-time.After(600 * time.Millisecond):
		}
		if !changed() {
			continue
		}
		if fs := getClipboardFiles(); len(fs) > 0 {
			if !o.NoFiles {
				l.JSON(map[string]any{"t": "fcopied", "paths": fs[:min(len(fs), 50)]})
			}
		} else if t := getClipboard(); t != "" {
			if len(t) < 1<<20 {
				l.JSON(map[string]any{"t": "clip", "s": t})
			}
		} else if b := getClipboardImage(); len(b) > 0 && len(b) < 8<<20 {
			l.JSON(map[string]any{"t": "cimg", "png": base64.StdEncoding.EncodeToString(b)})
		}
	}
}
