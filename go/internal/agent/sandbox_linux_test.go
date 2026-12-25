package agent

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// 真的以 nobody 运行一遍：身份、不能提权、没有网络
func TestSandbox(t *testing.T) {
	if len(os.Args) > 1 && os.Args[1] == "sandbox" {
		return
	}
	if os.Getuid() != 0 {
		t.Skip("需要 root")
	}
	bin := t.TempDir() + "/a"
	if out, err := exec.Command("go", "build", "-tags", "nodesk", "-o", bin, "opsreach/cmd/agent").CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	run := func(sh string) string {
		c, fl, err := sandboxCmd(SessionOpts{User0: "nobody", NoNet: true}, "/bin/sh", "-c", sh)
		if err != nil {
			t.Fatal(err)
		}
		c.Path = bin
		c.SysProcAttr = sandboxAttr(fl)
		out, _, _ := waitCmd(context.Background(), c, 20*time.Second, func() { c.Process.Kill() })
		return out
	}
	out := run("id -un; grep -E 'NoNewPrivs|CapEff' /proc/self/status; tail -n +3 /proc/net/dev; env")
	if !strings.HasPrefix(out, "nobody\n") || !strings.Contains(out, "NoNewPrivs:\t1") || !strings.Contains(out, "CapEff:\t0000000000000000") {
		t.Fatal(out)
	}
	if strings.Contains(out, "eth0") || strings.Contains(out, "OR_") {
		t.Fatal("网络或环境变量泄漏", out)
	}
	if o := run("cat /etc/shadow; su -c id; nsenter -t 1 -n id"); strings.Contains(o, "uid=0") || strings.Contains(o, "root:") {
		t.Fatal(o)
	}
	if _, err := sandboxUser("root"); err == nil {
		t.Fatal("不应允许 root")
	}
}
