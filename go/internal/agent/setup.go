package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

/*
一步安装。控制台下载的安装包把控制台地址和注册码写在文件名里：
OpsReach-Setup-控制台域名-XXXXX-XXXXX-XXXXX-XXXXX.exe
程序内容不变，SHA-256 与控制台显示的一致；双击即完成提权、复制、注册、安装服务。
批量部署用 setup --server --code --quiet，可放进组策略、Intune 等。
*/
var reSetup = regexp.MustCompile(`(?i)OpsReach-Setup-([a-z0-9.-]+?)(?:_(\d{1,5}))?-((?:[A-Z2-9]{5}-){3}[A-Z2-9]{5})`)

// FromName 从文件名取控制台地址和注册码；浏览器给重名文件加的「 (1)」不影响
func FromName(name string) (server, code string, ok bool) {
	m := reSetup.FindStringSubmatch(filepath.Base(name))
	if m == nil {
		return "", "", false
	}
	server = "https://" + strings.ToLower(m[1])
	if m[2] != "" {
		server += ":" + m[2]
	}
	return server, strings.ToUpper(m[3]), true
}

// Setup 复制程序、注册、安装服务。已注册过的电脑不带注册码时只更新程序
func Setup(ctx context.Context, server, code, cfg string) error {
	old, err := LoadConfig(cfg)
	if err != nil && (server == "" || code == "") {
		return errors.New("缺少控制台地址或注册码")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	fmt.Println(L("正在安装…"))
	// 先注册成功再动旧服务：注册码失效时，正在用的受控端不受影响
	if code != "" && !(old.Server == strings.TrimRight(server, "/") && reachable(ctx, old)) {
		if err := Enroll(server, code, cfg); err != nil {
			return err
		}
	}
	bin := InstallPath()
	if !strings.EqualFold(self, bin) {
		Uninstall()
		if err := copyFile(self, bin); err != nil {
			return err
		}
	}
	if err := installService(bin, cfg); err != nil {
		return err
	}
	fmt.Println(L("服务已安装并启动"))
	return nil
}

// reachable 旧身份仍然有效就沿用，重复安装不会在控制台多出一台设备
func reachable(ctx context.Context, c Config) bool {
	x, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := (&Agent{cfg: c}).peek(x)
	return err == nil
}

func copyFile(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	tmp := to + ".tmp"
	w, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	if e := w.Close(); err == nil {
		err = e
	}
	if err == nil {
		os.Remove(to)
		err = rename(tmp, to)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Doctor 本机自检：逐项检查配置、网络、时间、中继、系统库与服务，给现场的人看
func Doctor(ctx context.Context, cfg string) bool {
	all := true
	p := func(ok bool, n, d string) {
		all = all && ok
		s := "OK  "
		if !ok {
			s = "FAIL"
		}
		fmt.Printf("[%s] %s  %s\n", s, L(n), d)
	}
	c, err := LoadConfig(cfg)
	p(err == nil, "配置文件", cfg+errText(err))
	p(serviceUp(), "系统服务", "")
	if err != nil {
		return false
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	t := time.Now()
	r, err := hc.Get(c.Server + "/healthz")
	p(err == nil && r.StatusCode == 200, "控制台连接", fmt.Sprintf("%s %d ms%s", c.Server, time.Since(t).Milliseconds(), errText(err)))
	if err != nil {
		return false
	}
	r.Body.Close()
	if d, e := http.ParseTime(r.Header.Get("Date")); e == nil {
		df := time.Since(d).Round(time.Second)
		p(df.Abs() < 2*time.Minute, "系统时间", df.String())
	}
	a := &Agent{cfg: c}
	x, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rs, err := a.peek(x)
	p(err == nil, "设备身份", c.ID+errText(err))
	for _, q := range rs {
		t := time.Now()
		r, err := hc.Get(strings.TrimRight(q.URL, "/") + "/ping")
		if err == nil {
			r.Body.Close()
		}
		p(err == nil, "中继", fmt.Sprintf("%s %d ms%s", q.ID, time.Since(t).Milliseconds(), errText(err)))
	}
	if hasDesk {
		_, w, h, err := Screenshot(0, 640)
		p(err == nil, "屏幕采集", fmt.Sprintf("%dx%d%s", w, h, errText(err)))
	}
	fmt.Println(L("功能："), strings.Join(caps(), " "))
	return all
}
func errText(e error) string {
	if e == nil {
		return ""
	}
	return " " + L(e.Error())
}
