package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

/*
自动更新。控制台通过已验证的长连接告诉受控端「版本 + SHA-256」，受控端自己下载、校验、试运行，再替换并重启。
新版本 3 分钟内连不上控制台就换回旧版本，避免一次坏更新让远端机器失联。
*/
var updating atomic.Bool

type slot struct{ exe, next, old, mark string }

var slots = func() (s slot, err error) {
	s.exe, err = os.Executable()
	x := filepath.Ext(s.exe)
	if x != ".exe" {
		x = ""
	}
	b := strings.TrimSuffix(s.exe, x)
	s.next, s.old, s.mark = b+".new"+x, b+".old"+x, b+".pending"
	return
}

func (a *Agent) update(ctx context.Context, version, sum string) error {
	if !a.cfg.Managed {
		return errors.New("update_unsupported")
	}
	if !updating.CompareAndSwap(false, true) {
		return errors.New("busy")
	}
	ok := false
	defer func() {
		if !ok {
			updating.Store(false)
		}
	}()
	a.mu.Lock()
	n := len(a.sess)
	a.mu.Unlock()
	if n > 0 {
		return errors.New("busy")
	}
	s, err := slots()
	if err != nil {
		return err
	}
	if err = download(ctx, a.cfg.Server+"/api/agent/download/"+osKey, s.next, sum); err != nil {
		os.Remove(s.next)
		return err
	}
	if err = s.trial(ctx, version); err == nil {
		err = s.swap(version)
	}
	if err != nil {
		os.Remove(s.next)
		return err
	}
	ok = true
	return nil
}

func download(ctx context.Context, url, to, sum string) error {
	c, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	q, err := http.NewRequestWithContext(c, "GET", url, nil)
	if err != nil {
		return err
	}
	r, err := http.DefaultClient.Do(q)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", r.StatusCode)
	}
	os.Remove(to)
	f, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, 200<<20))
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil && !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), sum) {
		err = errors.New("update_bad_hash")
	}
	return err
}

// trial 替换前先跑一次：系统库缺失、架构不对、版本不符都会在这里被发现
func (s slot) trial(ctx context.Context, version string) error {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(c, s.next, "version").Output()
	if err != nil || strings.TrimSpace(string(out)) != version {
		return errors.New("update_bad_version")
	}
	return nil
}

func rename(a, b string) (err error) {
	for i := 0; i < 10; i++ { // Windows 上杀毒软件可能短暂占用刚写完的文件
		if err = os.Rename(a, b); err == nil {
			return
		}
		time.Sleep(300 * time.Millisecond)
	}
	return
}

func (s slot) swap(version string) error {
	if err := os.WriteFile(s.mark, []byte(version), 0o600); err != nil {
		return err
	}
	os.Remove(s.old)
	err := rename(s.exe, s.old)
	if err == nil {
		if err = rename(s.next, s.exe); err != nil {
			rename(s.old, s.exe)
		}
	}
	if err != nil {
		os.Remove(s.mark)
	}
	return err
}

func (s slot) pending() bool { _, err := os.Stat(s.mark); return err == nil }

// settle 新版本已连上控制台：确认更新，清掉旧文件
func (a *Agent) settle() {
	if s, err := slots(); a.cfg.Managed && err == nil && !updating.Load() {
		if s.pending() {
			log.Printf("已更新到 %s", Version)
			os.Remove(s.mark)
		}
		os.Remove(s.old)
	}
}

func (s slot) rollback() error {
	os.Remove(s.next)
	if err := rename(s.exe, s.next); err != nil {
		return err
	}
	if err := rename(s.old, s.exe); err != nil {
		rename(s.next, s.exe)
		return err
	}
	os.Remove(s.mark)
	return nil
}

// watch 启动时若处于更新后的观察期，到点仍未连上就退回
func (a *Agent) watch(ctx context.Context, d time.Duration) {
	s, err := slots()
	if !a.cfg.Managed || err != nil || !s.pending() {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-time.After(d):
	}
	if _, err := os.Stat(s.old); err != nil || !s.pending() {
		return
	}
	if s.rollback() == nil {
		log.Print("新版本 3 分钟内没有连上控制台，已退回旧版本")
		restart()
	}
}

// restart 退出后由 systemd 或 Windows 服务重新拉起
var restart = func() { time.Sleep(500 * time.Millisecond); os.Exit(3) }
