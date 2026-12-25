package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestUserPlaces(t *testing.T) {
	h := t.TempDir()
	t.Setenv("HOME", h)
	t.Setenv("DISPLAY", ":77")
	t.Setenv("OR_KEEP_DISPLAY", "1")
	t.Setenv("XAUTHORITY", "")
	os.MkdirAll(h+"/桌面", 0o755)
	os.MkdirAll(h+"/Pictures", 0o755)
	os.MkdirAll(h+"/.config", 0o755)
	os.WriteFile(h+"/.config/user-dirs.dirs", []byte("# x\nXDG_DESKTOP_DIR=\"$HOME/桌面\"\nXDG_DOWNLOAD_DIR=\"$HOME/\"\n"), 0o644)
	p := userPlaces()
	if len(p) != 2 || p[0] != (place{"desktop", h + "/桌面"}) || p[1].N != "pictures" {
		t.Fatal(p)
	}
}

func TestOwnLike(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("需要 root")
	}
	d := t.TempDir()
	uid := func(p string) uint32 { s, _ := os.Lstat(p); return s.Sys().(*syscall.Stat_t).Uid }
	out := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(out, nil, 0o600)
	os.WriteFile(d+"/a", nil, 0o600)
	os.Symlink(out, d+"/link")
	os.Link(out, d+"/hard")
	os.Chown(d, 1234, 1234)
	for _, n := range []string{"a", "link", "hard"} {
		ownLike(d+"/"+n, d)
	}
	if uid(d+"/a") != 1234 || uid(d+"/link") != 0 || uid(out) != 0 {
		t.Fatal("归属不对：新文件要归目录主人，链接指向的文件不能动")
	}
}
