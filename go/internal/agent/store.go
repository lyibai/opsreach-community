package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// store 替控制台访问内网里的 NAS 或对象存储：请求由控制台拼好（含授权），数据是已加密的录像，这里只搬运，不落盘
func (a *Agent) store(ctx context.Context, m inMsg) (map[string]any, error) {
	if !strings.HasPrefix(m.URL, "http://") && !strings.HasPrefix(m.URL, "https://") {
		return nil, errors.New("地址不对")
	}
	if m.Blob != "" && !strings.HasPrefix(m.Blob, "/api/agent/blob/") {
		return nil, errors.New("地址不对")
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
	defer cancel()
	var body io.Reader
	if b, _ := base64.StdEncoding.DecodeString(m.Data); len(b) > 0 {
		body = bytes.NewReader(b)
	}
	if m.Blob != "" && !m.Sink {
		q, err := http.NewRequestWithContext(ctx, "GET", a.cfg.Server+m.Blob, nil)
		if err != nil {
			return nil, err
		}
		r, err := http.DefaultClient.Do(q)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return nil, fmt.Errorf("控制台 HTTP %d", r.StatusCode)
		}
		body = r.Body
	}
	q, err := http.NewRequestWithContext(ctx, m.Method, m.URL, body)
	if err != nil {
		return nil, err
	}
	if m.Blob != "" && !m.Sink {
		q.ContentLength = m.Size
	}
	for k, v := range m.Head {
		q.Header.Set(k, v)
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // 授权信息不跟着跳转
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: m.Insecure}, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 3 * time.Minute, DisableCompression: true, DisableKeepAlives: true}}
	r, err := hc.Do(q)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	h := map[string]string{}
	for _, k := range []string{"ETag", "Content-Length", "Location"} {
		if v := r.Header.Get(k); v != "" {
			h[k] = v
		}
	}
	out := map[string]any{"ok": true, "status": r.StatusCode, "head": h}
	if m.Sink && r.StatusCode == 200 {
		buf, tot := make([]byte, 4<<20), int64(0)
		for {
			n, err := io.ReadFull(r.Body, buf)
			tot += int64(n)
			if n > 0 {
				p, e := http.NewRequestWithContext(ctx, "POST", a.cfg.Server+m.Blob, bytes.NewReader(buf[:n]))
				if e != nil {
					return nil, e
				}
				w, e := http.DefaultClient.Do(p)
				if e != nil {
					return nil, e
				}
				w.Body.Close()
				if w.StatusCode != 200 {
					return nil, fmt.Errorf("控制台 HTTP %d", w.StatusCode)
				}
			}
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				if r.ContentLength >= 0 && tot != r.ContentLength {
					return nil, io.ErrUnexpectedEOF
				}
				return out, nil
			}
			if err != nil {
				return nil, err
			}
		}
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	out["data"] = base64.StdEncoding.EncodeToString(b)
	return out, nil
}
