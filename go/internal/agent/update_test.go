package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testSlot(t *testing.T) slot {
	d := t.TempDir()
	s := slot{filepath.Join(d, "a"), filepath.Join(d, "a.new"), filepath.Join(d, "a.old"), filepath.Join(d, "a.pending")}
	os.WriteFile(s.exe, []byte("v1"), 0o755)
	return s
}
func text(p string) string { b, _ := os.ReadFile(p); return string(b) }

func TestUpdateSwapRollback(t *testing.T) {
	s := testSlot(t)
	body := "v2"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
	defer srv.Close()
	h := sha256.Sum256([]byte(body))
	if download(context.Background(), srv.URL, s.next, strings.Repeat("0", 64)) == nil {
		t.Fatal("校验值不符也通过了")
	}
	if err := download(context.Background(), srv.URL, s.next, hex.EncodeToString(h[:])); err != nil {
		t.Fatal(err)
	}
	if s.trial(context.Background(), "2") == nil {
		t.Fatal("不能运行的文件通过了试运行")
	}
	if err := s.swap("2"); err != nil || text(s.exe) != "v2" || text(s.old) != "v1" || !s.pending() {
		t.Fatal("替换失败", err)
	}
	if err := s.rollback(); err != nil || text(s.exe) != "v1" || s.pending() {
		t.Fatal("回退失败", err)
	}
}

func TestSwapFailureKeepsOld(t *testing.T) {
	s := testSlot(t) // 没有 .new：替换第二步失败，必须还原
	if s.swap("2") == nil || text(s.exe) != "v1" || s.pending() {
		t.Fatal("替换失败后没有还原")
	}
}

func TestWatchRollsBackUnlessSettled(t *testing.T) {
	s, n := testSlot(t), 0
	oldSlots, oldRestart := slots, restart
	defer func() { slots, restart = oldSlots, oldRestart }()
	slots, restart = func() (slot, error) { return s, nil }, func() { n++ }
	a := &Agent{cfg: Config{Managed: true}}
	os.WriteFile(s.next, []byte("v2"), 0o755)
	s.swap("2")
	a.settle() // 连上了：不再回退
	a.watch(context.Background(), 0)
	if text(s.exe) != "v2" || n != 0 || text(s.old) != "" {
		t.Fatal("连上后仍然回退，或没有清理旧文件")
	}
	os.WriteFile(s.next, []byte("v3"), 0o755)
	s.swap("3")
	a.watch(context.Background(), 0)
	if text(s.exe) != "v2" || n != 1 {
		t.Fatal("连不上时没有退回旧版本")
	}
}

func TestEnglish(t *testing.T) {
	for _, s := range []string{"sam 正在远程控制本机。\n如果不是你授权的操作，请立即断开网络并联系管理员。", "主机指纹已变化（现为 SHA256:x），可能是重装或中间人攻击，已拒绝连接", "注册失败（HTTP 403 bad_code）", "没有文件传输权限", "OpsReach 受控端 1"} {
		for _, r := range T("en", s) {
			if r >= 0x3000 && r <= 0xffef {
				t.Fatalf("没翻译: %s", T("en", s))
			}
		}
	}
}
