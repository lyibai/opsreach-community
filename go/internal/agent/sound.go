package agent

import (
	"log"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"opsreach/internal/audio"
	"opsreach/internal/wire"
)

// sound 一次会话的声音：把本机播放的声音送给操作者；操作者喊话时在本机播放。
// 没有声音时完全不发数据；链路拥塞时丢声音帧而不是排队，延迟不会累积。
type sound struct {
	l     *link
	o     SessionOpts
	mu    sync.Mutex
	stop  chan struct{}
	rate  atomic.Int32 // Opus 目标码率
	talk  atomic.Int64 // 最近一次喊话时刻（毫秒）；喊话期间不回传，避免操作者听到自己
	mic   chan []byte
	micOn sync.Once
	muted bool // 由 muteMu 保护
	over  bool // 会话已结束，不再接受静音
}

func newSound(l *link, o SessionOpts) *sound {
	s := &sound{l: l, o: o, mic: make(chan []byte, 50)}
	s.rate.Store(96000)
	return s
}

// set 打开或关闭远程声音；codec: opus | pcm
func (s *sound) set(on bool, codec string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	if on && !s.o.NoAudio {
		s.stop = make(chan struct{})
		go s.capture(s.stop, codec == "pcm")
	}
}

var (
	muteMu sync.Mutex
	muteN  int // 有几路会话要求本机静音
)

// quiet 声音只送给操作者，被控电脑的扬声器静音；最后一路会话结束时恢复
func (s *sound) quiet(on bool) {
	muteMu.Lock()
	defer muteMu.Unlock()
	if on == s.muted || (on && (s.o.NoAudio || s.over)) {
		return
	}
	s.muted = on
	if on {
		muteN++
		audio.Mute(true)
	} else if muteN--; muteN == 0 {
		audio.Mute(false)
	}
}

// end 会话结束：恢复本机声音，之后再来的开关消息不再生效
func (s *sound) end() {
	s.quiet(false)
	muteMu.Lock()
	s.over = true
	muteMu.Unlock()
}

func (s *sound) capture(stop chan struct{}, pcm bool) {
	enc, err := audio.NewEncoder(int(s.rate.Load()))
	if err != nil {
		log.Print(err)
		return
	}
	defer enc.Close()
	out := make(chan []byte, 10) // 200 毫秒：发不出去就丢旧的
	go func() {
		for {
			select {
			case b := <-out:
				if s.l.Send(b) != nil {
					return
				}
			case <-stop:
				return
			case <-s.l.ctx.Done():
				return
			}
		}
	}()
	told, rate, frame := false, s.rate.Load(), make([]int16, audio.Frame*2)
	for {
		src, err := audio.OpenSource()
		muteMu.Lock()
		if muteN > 0 { // 默认设备可能刚换过
			audio.Mute(true)
		}
		muteMu.Unlock()
		quiet := 100
		for err == nil {
			if err = src.Read(frame); err != nil {
				break
			}
			select {
			case <-stop:
				src.Close()
				return
			case <-s.l.ctx.Done():
				src.Close()
				return
			default:
			}
			told = false
			if audio.Silent(frame) || time.Now().UnixMilli()-s.talk.Load() < 400 {
				quiet++
			} else {
				quiet = 0
			}
			if quiet > 10 { // 静音 200 毫秒后停发
				continue
			}
			if r := s.rate.Load(); r != rate {
				rate = r
				enc.Bitrate(int(r))
			}
			var b []byte
			if pcm {
				b = make([]byte, 2+audio.Frame)
				b[1] = 2
				for i := 0; i < audio.Frame/2; i++ {
					v := (int(frame[i*4]) + int(frame[i*4+1]) + int(frame[i*4+2]) + int(frame[i*4+3])) / 4
					b[2+i*2], b[3+i*2] = byte(v), byte(v>>8)
				}
			} else if b = append([]byte{0, 1}, enc.Encode(frame)...); len(b) < 3 {
				continue
			}
			b[0] = wire.Audio
			select {
			case out <- b:
			default:
				select {
				case <-out:
				default:
				}
				select {
				case out <- b:
				default:
				}
			}
		}
		if src != nil {
			src.Close()
		}
		if !told && err != nil {
			told = true
			s.l.JSON(map[string]any{"t": "aerr", "m": T(s.o.Lang, err.Error())})
		}
		select { // 设备被拔掉或切换：稍后重开
		case <-stop:
			return
		case <-s.l.ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

// voice 收到操作者的喊话
func (s *sound) voice(b []byte) {
	if len(b) < 3 || s.o.ReadOnly || s.o.NoAudio {
		return
	}
	s.talk.Store(time.Now().UnixMilli())
	s.micOn.Do(func() { go s.play() })
	select {
	case s.mic <- b[1:]:
	default:
	}
}

func (s *sound) play() {
	dec, err := audio.NewDecoder()
	if err != nil {
		return
	}
	defer dec.Close()
	var k *audio.Sink
	defer func() {
		if k != nil {
			k.Close()
		}
	}()
	for {
		select {
		case <-s.l.ctx.Done():
			return
		case b := <-s.mic:
			if k == nil {
				if k, err = audio.OpenSink(); err != nil {
					s.l.JSON(map[string]any{"t": "aerr", "m": T(s.o.Lang, err.Error())})
					k = nil
					time.Sleep(2 * time.Second)
					continue
				}
			}
			var p []int16
			if b[0] == 1 {
				p = dec.Decode(b[1:])
			} else { // PCM s16le 24k 单声道
				p = make([]int16, len(b[1:])/2*4)
				for i := 0; i+1 < len(b)-1; i += 2 {
					v := int16(uint16(b[1+i]) | uint16(b[2+i])<<8)
					p[i*2], p[i*2+1], p[i*2+2], p[i*2+3] = v, v, v, v
				}
			}
			if len(p) > 0 && k.Write(p) != nil {
				k.Close()
				k = nil
			}
		case <-time.After(20 * time.Second): // 长时间不喊话就把播放设备还给系统
			if k != nil {
				k.Close()
				k = nil
			}
		}
	}
}

// adapt 按画质档与带宽估计调整声音码率：声音最多占链路的两成
func (s *sound) adapt(tier string, bw float64) {
	top := map[string]float64{"max": 128000, "sharp": 128000, "saver": 40000}[tier]
	if top == 0 {
		top = 96000
	}
	r := int32(math.Max(20000, math.Min(top, bw*8*0.2))) / 8000 * 8000
	if r < 20000 {
		r = 20000
	}
	s.rate.Store(r)
}
