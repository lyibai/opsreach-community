package agent

import "testing"

// 一行键入后得到的结论和实际送出的内容
func key(g *guard, s string) (verdict, string) {
	out := ""
	v, _ := g.feed([]byte(s), func(b []byte) { out += string(b) })
	return v, out
}

func TestGuard(t *testing.T) {
	g := newGuard(SessionOpts{Deny: []string{`\brm\s+-[a-z]*r[a-z]*f?\s+/(\s|$)`}}, false)
	if v, _ := key(g, "rm -rf"); v != pass {
		t.Fatal("未回车不应判断")
	}
	if v, out := key(g, "  /\r"); v != blocked || out != "  /" {
		t.Fatal("没有拦下", v, out)
	}
	g.reset()
	if v, _ := key(g, "rmx\x7f -rf /\r"); v != blocked {
		t.Fatal("退格后没有识别")
	}
	g.reset()
	if v, _ := key(g, "rm -rf /tmp/a\r"); v != pass {
		t.Fatal("误拦")
	}
	g.screen = func() string { return "rm -rf /" } // 用历史调出来的命令，看屏幕
	if v, _ := key(g, "\x1b[A\r"); v != blocked {
		t.Fatal("历史命令没有拦下")
	}
	g.reset()
	if v, _ := key(g, "\x1b[200~ls\x1b[201~\r"); v != pass { // 粘贴不算改动
		t.Fatal("粘贴误判")
	}
}

func TestReview(t *testing.T) {
	g := newGuard(SessionOpts{Review: []string{`^reboot`}, Deny: []string{`^reboot now`}}, false)
	if g.check("reboot") != needReview || g.check("reboot now") != blocked || g.check("ls") != pass {
		t.Fatal("审批规则不对")
	}
}

func TestAllowOnly(t *testing.T) {
	g := newGuard(SessionOpts{Strict: true, Only: []string{`^ls(\s.*)?$`, `^cat(\s.*)?$`, `^grep(\s.*)?$`, `^select\s.*$`}}, false)
	for _, s := range []string{"ls", "ls -la /etc | grep 'a|b;c'", "cat a 2>/dev/null", "ls 2>&1; ls", `grep "x;y" f`, "cat < f", ""} {
		if v := g.check(s); v != pass {
			t.Error("误拦", s)
		}
	}
	for _, s := range []string{"id", "ls; id", "ls | sh", "ls && id", "ls & id", "ls\nid", "ls $(id)", "ls `id`", "ls > f", "ls >> f", "cat 'a", "X=1 ls", "(ls)", "cat <(id)", "cat <<E", `ls "$(id)"`, `ls \; id`, "dir ”; id", "ls 2>/dev/null;id", "ls >/dev/nullx", "lsx", "$x", "ls ${x}"} {
		if g.check(s) != notAllowed {
			t.Error("放过了", s)
		}
	}
	if v, _ := key(g, "\x1b[A\r"); v != notAllowed { // 不知道要执行什么就不放行
		t.Fatal("白名单放过了未知命令")
	}
	g.reset()
	g.screen = func() string { return "ls -la" }
	if v, _ := key(g, "l\t\r"); v != pass {
		t.Fatal("补全后的命令误拦")
	}
	if v, _ := key(g, "id\x0f"); v != notAllowed {
		t.Fatal("Ctrl+O 绕过")
	}
	g.db = true
	for s, w := range map[string]verdict{"select 1;": pass, "select ';drop' ; select 2;": pass, "select 1; drop table a;": notAllowed, "/* a */ select 1;": pass, "select 1 /*! into outfile 'x' */;": notAllowed, "drop table a;": notAllowed} {
		if v := g.check(s); v != w {
			t.Error(s, v)
		}
	}
	c := newGuard(SessionOpts{Strict: true, Only: []string{`^dir(\s.*)?$`}}, true)
	if c.check("dir '&del x&'") != notAllowed {
		t.Error("cmd.exe 单引号绕过")
	}
}
