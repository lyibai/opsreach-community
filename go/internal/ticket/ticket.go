// Package ticket 签发/校验会话票据：控制台签发，中继校验。格式 base64url(json).hex(hmac-sha256)
package ticket

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type Claims struct {
	SID     string `json:"sid"`
	Role    string `json:"role"`  // agent | view | watch（旁观；RO=false 时可协助操作）
	Relay   string `json:"relay"` // 会合点：被控端所连的中继 ID
	Kind    string `json:"kind"`  // desktop | terminal | ssh
	Exp     int64  `json:"exp"`   // 票据有效期（仅限建立连接）
	Until   int64  `json:"until"` // 会话最晚结束时间
	Idle    int64  `json:"idle"`  // 空闲断开秒数，0=不限
	Record  bool   `json:"rec"`
	RO      bool   `json:"ro"`
	NoFiles bool   `json:"nf"`
	NoClip  bool   `json:"nc"`
	Dev     string `json:"dev"`
	User    string `json:"usr"`
}

func mac(key, body string) string {
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte("opsreach-ticket-v1|" + body))
	return hex.EncodeToString(m.Sum(nil))
}

func Sign(key string, c Claims) string {
	b, _ := json.Marshal(c)
	s := base64.RawURLEncoding.EncodeToString(b)
	return s + "." + mac(key, s)
}

func Verify(key, t string) (c Claims, err error) {
	body, sig, ok := strings.Cut(t, ".")
	if !ok || key == "" || !hmac.Equal([]byte(sig), []byte(mac(key, body))) {
		return c, errors.New("bad ticket")
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if time.Now().Unix() > c.Exp {
		return c, errors.New("ticket expired")
	}
	return c, nil
}
