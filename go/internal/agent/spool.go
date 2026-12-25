package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"opsreach/internal/wire"
)

/*
直连时画面不经过中继，那一段录像由受控端记下来，会话结束后传给控制台，和中继录的部分拼成一份。
落盘即加密（密钥由控制台按会话下发，只在内存里），断电留下的半截下次启动照样补传。
文件：「ORP1」+ 上传凭证一行，之后每块 [u32 长度][12 字节随机数][密文]，明文是连续的 [u32 长度][u32 毫秒][消息]。
*/

const recMax = 800 << 20

type spool struct {
	mu    sync.Mutex
	f     *os.File
	g     cipher.AEAD
	sid   string
	t0    time.Time
	buf   bytes.Buffer
	i     int
	n     int64
	flush time.Time
}

// PRec 直连录像的凭证
type PRec struct {
	Key   string `json:"key"`
	Token string `json:"token"`
}

var sidOK = regexp.MustCompile(`^[0-9A-Za-z]{8,64}$`)

func (a *Agent) spoolDir() string { return filepath.Join(filepath.Dir(a.cfg.path), "spool") }

func (a *Agent) newSpool(sid string, p *PRec) (*spool, error) {
	k, err := base64.StdEncoding.DecodeString(p.Key)
	if err != nil || len(k) != 32 || !sidOK.MatchString(sid) || strings.ContainsAny(p.Token, "\r\n") {
		return nil, fmt.Errorf("录像凭证无效")
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(a.spoolDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(a.spoolDir(), sid+".part"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err = f.WriteString("ORP1" + p.Token + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	return &spool{f: f, g: g, sid: sid, t0: time.Now(), flush: time.Now()}, nil
}

func (s *spool) add(b []byte) {
	b, err := wire.Unpack(b)
	if err != nil || len(b) < 2 || b[0] == wire.File {
		return
	}
	if b[0] == wire.JSON { // 与中继一致：只留画面相关信息
		var m struct{ T string }
		if json.Unmarshal(b[1:], &m) != nil || (m.T != "info" && m.T != "cursor" && m.T != "cur") {
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil || s.n+int64(len(b)) > recMax {
		return
	}
	var h [8]byte
	binary.LittleEndian.PutUint32(h[:], uint32(len(b)))
	binary.LittleEndian.PutUint32(h[4:], uint32(time.Since(s.t0).Milliseconds()))
	s.buf.Write(h[:])
	s.buf.Write(b)
	s.n += int64(len(b)) + 8
	if s.buf.Len() > 128<<10 || time.Since(s.flush) > 2*time.Second {
		s.seal()
	}
}

func (s *spool) seal() {
	s.flush = time.Now()
	for s.buf.Len() > 0 {
		p := s.buf.Next(256 << 10)
		n := make([]byte, 12)
		rand.Read(n)
		c := s.g.Seal(nil, n, p, fmt.Appendf(nil, "%s|p|%d", s.sid, s.i))
		var h [4]byte
		binary.LittleEndian.PutUint32(h[:], uint32(len(c)))
		if _, err := s.f.Write(append(append(h[:], n...), c...)); err != nil {
			log.Printf("直连录像写入失败: %v", err)
			s.f.Close()
			s.f = nil
			return
		}
		s.i++
	}
}

func (s *spool) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return
	}
	s.seal()
	if s.f == nil {
		return
	}
	p := s.f.Name()
	s.f.Close()
	s.f = nil
	if s.i == 0 {
		os.Remove(p)
		return
	}
	os.Rename(p, strings.TrimSuffix(p, ".part")+".orp")
}

// spoolLoop 补传直连录像。只由常驻服务运行
func (a *Agent) spoolLoop(ctx context.Context) {
	ps, _ := filepath.Glob(filepath.Join(a.spoolDir(), "*.part"))
	for _, p := range ps { // 上次异常退出留下的
		os.Rename(p, strings.TrimSuffix(p, ".part")+".orp")
	}
	bad := map[string]time.Time{}
	for ctx.Err() == nil {
		ps, _ = filepath.Glob(filepath.Join(a.spoolDir(), "*.orp"))
		for _, p := range ps {
			if ctx.Err() != nil || time.Now().Before(bad[p]) {
				continue
			}
			gone, err := a.sendSpool(ctx, p)
			if st, e := os.Stat(p); err != nil && e == nil && time.Since(st.ModTime()) > 14*24*time.Hour {
				gone = true
			}
			if gone {
				os.Remove(p)
				delete(bad, p)
			} else if err != nil {
				log.Printf("直连录像上传失败，稍后重试: %v", err)
				bad[p] = time.Now().Add(time.Minute)
			}
		}
		sleep(ctx, 3*time.Second)
	}
}

func (a *Agent) sendSpool(ctx context.Context, p string) (gone bool, err error) {
	f, err := os.Open(p)
	if err != nil {
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	head := make([]byte, 256)
	n, _ := io.ReadFull(f, head)
	k := bytes.IndexByte(head[:n], '\n')
	if k < 5 || string(head[:4]) != "ORP1" {
		return true, nil
	}
	tok, base, size := string(head[4:k]), int64(k+1), st.Size()-int64(k+1)
	sid := strings.TrimSuffix(filepath.Base(p), ".orp")
	for off := int64(0); ; {
		n := min(int64(4<<20), size-off)
		c, cancel := context.WithTimeout(ctx, 3*time.Minute)
		q, err := http.NewRequestWithContext(c, "PUT", fmt.Sprintf("%s/api/agent/recording/%s?off=%d&size=%d", a.cfg.Server, sid, off, size), io.NewSectionReader(f, base+off, n))
		if err != nil {
			cancel()
			return false, err
		}
		q.ContentLength = n
		q.Header.Set("X-Rec-Token", tok)
		t := time.Now()
		r, err := http.DefaultClient.Do(q)
		if err != nil {
			cancel()
			return false, err
		}
		var o struct {
			Next int64 `json:"next"`
			Done bool  `json:"done"`
			Bps  int64 `json:"bps"`
			Hold bool  `json:"hold"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&o)
		r.Body.Close()
		cancel()
		switch {
		case r.StatusCode == 404 || r.StatusCode == 403: // 会话已删除或凭证失效
			return true, nil
		case r.StatusCode != 200:
			return false, fmt.Errorf("HTTP %d", r.StatusCode)
		case o.Done:
			return true, nil
		case o.Hold: // 控制台设置了上传时段
			sleep(ctx, time.Minute)
		case o.Next == off && n > 0:
			return false, fmt.Errorf("没有进展")
		}
		off = o.Next
		if off < 0 || off > size {
			return false, fmt.Errorf("位置不对")
		}
		if o.Bps > 0 { // 控制台限速
			sleep(ctx, time.Duration(float64(n)/float64(o.Bps)*float64(time.Second))-time.Since(t))
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
}
