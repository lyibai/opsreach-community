package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

const unit = "/etc/systemd/system/opsreach-agent.service"

func IsService() bool                          { return false }
func RunService(context.Context, string) error { return errors.New("not supported") }
func DefaultConfig() string {
	if os.Getuid() == 0 {
		return "/etc/opsreach/agent.json"
	}
	d, _ := os.UserConfigDir()
	return d + "/opsreach/agent.json"
}
func InstallPath() string { return "/usr/local/bin/opsreach-agent" }
func Elevated() bool      { return os.Getuid() == 0 }
func Elevate([]string) error {
	return errors.New("请用 root 执行（sudo）")
}
func Done(error) {}
func Install(cfg string) error {
	e, err := os.Executable()
	if err != nil {
		return err
	}
	return installService(e, cfg)
}

func installService(bin, cfg string) error {
	if os.Getuid() != 0 {
		return errors.New("请用 root 执行（sudo）")
	}
	if _, err := exec.LookPath("systemctl"); err != nil { // 没有 systemd 的系统（Alpine、旧发行版、容器）
		return fmt.Errorf("没有 systemd，请自行设置开机启动：%s run --managed --config %s", bin, cfg)
	}
	env := ""
	for _, k := range []string{"HTTPS_PROXY", "NO_PROXY"} { // 安装时设置了代理就让服务也用
		if v := os.Getenv(k); v != "" && !strings.ContainsAny(v, "\n\"") {
			env += "Environment=\"" + k + "=" + strings.ReplaceAll(v, "%", "%%") + "\"\n"
		}
	}
	u := "[Unit]\nDescription=OpsReach Agent\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart=" + bin + " run --managed --config " + cfg + "\n" + env + "Restart=always\nRestartSec=5\n[Install]\nWantedBy=multi-user.target\n"
	if err := os.WriteFile(unit, []byte(u), 0o600); err != nil {
		return err
	}
	for _, a := range [][]string{{"daemon-reload"}, {"enable", "opsreach-agent"}, {"restart", "opsreach-agent"}} {
		if b, err := exec.Command("systemctl", a...).CombinedOutput(); err != nil {
			return errors.New(strings.TrimSpace(string(b)) + " " + err.Error())
		}
	}
	return nil
}
func serviceUp() bool {
	return exec.Command("systemctl", "is-active", "--quiet", "opsreach-agent").Run() == nil
}
func Uninstall() error {
	exec.Command("systemctl", "disable", "--now", "opsreach-agent").Run()
	return os.Remove(unit)
}

// Purge 停止服务并删除程序和配置
func Purge(cfg string) error {
	if os.Getuid() != 0 {
		return errors.New("请用 root 执行（sudo）")
	}
	Uninstall()
	os.Remove(cfg)
	os.Remove("/etc/opsreach")
	os.RemoveAll("/var/lib/opsreach/gateway")
	b := InstallPath()
	for _, x := range []string{".old", ".new", ".pending", ""} {
		os.Remove(b + x)
	}
	return nil
}

// selfRemove 由控制台发起：放到服务之外执行，否则停服务时自己也会被结束
func selfRemove() {
	b := InstallPath()
	if exec.Command("systemd-run", "--collect", b, "uninstall").Run() != nil {
		c := exec.Command(b, "uninstall")
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		c.Start()
	}
}
