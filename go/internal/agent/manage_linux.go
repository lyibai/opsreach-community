package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func procName(pid int) string {
	b, _ := os.ReadFile("/proc/" + itoa(pid) + "/comm")
	return strings.TrimSpace(string(b))
}

// ticks 进程累计占用的 CPU 时间片与常驻内存页
func ticks(pid int) (uint64, uint64) {
	b, _ := os.ReadFile("/proc/" + itoa(pid) + "/stat")
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, 0
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 22 {
		return 0, 0
	}
	u, _ := strconv.ParseUint(f[11], 10, 64)
	s, _ := strconv.ParseUint(f[12], 10, 64)
	r, _ := strconv.ParseUint(f[21], 10, 64)
	return u + s, r
}

func procs() ([]procInfo, error) {
	list := func() map[int]uint64 {
		m := map[int]uint64{}
		es, _ := os.ReadDir("/proc")
		for _, e := range es {
			if pid, err := strconv.Atoi(e.Name()); err == nil {
				m[pid], _ = ticks(pid)
			}
		}
		return m
	}
	a, t := list(), time.Now()
	time.Sleep(500 * time.Millisecond)
	el, r, names := time.Since(t).Seconds(), []procInfo{}, map[uint32]string{}
	for pid := range list() {
		n := procName(pid)
		if n == "" {
			continue
		}
		c, rss := ticks(pid)
		p := procInfo{PID: pid, Name: n, Mem: rss * uint64(os.Getpagesize())}
		if o, ok := a[pid]; ok && c >= o {
			p.CPU = float64(int(float64(c-o)/100/el/float64(runtime.NumCPU())*1000)) / 10
		}
		if st, err := os.Stat("/proc/" + itoa(pid)); err == nil {
			id := st.Sys().(*syscall.Stat_t).Uid
			if _, ok := names[id]; !ok {
				names[id] = itoa(int(id))
				if u, err := user.LookupId(itoa(int(id))); err == nil {
					names[id] = u.Username
				}
			}
			p.User = names[id]
		}
		p.Path, _ = os.Readlink("/proc/" + itoa(pid) + "/exe")
		r = append(r, p)
	}
	return byLoad(r), nil
}

func systemctl(args ...string) (string, error) {
	c, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	x := exec.CommandContext(c, "systemctl", args...)
	x.Env = append(os.Environ(), "LC_ALL=C.UTF-8", "SYSTEMD_COLORS=0")
	b, err := x.CombinedOutput()
	if errors.Is(err, exec.ErrNotFound) {
		return "", errors.New("这台设备没有 systemd")
	}
	if err != nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return "", errors.New(s[:min(len(s), 300)])
		}
	}
	return string(b), err
}

func services() ([]svcInfo, error) {
	o, err := systemctl("list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", "--full")
	if err != nil {
		return nil, err
	}
	auto := map[string]bool{}
	if f, err := systemctl("list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full"); err == nil {
		for _, l := range strings.Split(f, "\n") {
			if w := strings.Fields(l); len(w) > 1 {
				auto[w[0]] = strings.HasPrefix(w[1], "enabled")
			}
		}
	}
	r := []svcInfo{}
	for _, l := range strings.Split(o, "\n") {
		w := strings.Fields(l)
		if len(w) < 4 || w[1] == "not-found" {
			continue
		}
		st := "stopped"
		if w[2] == "active" {
			st = "running"
		} else if w[2] != "inactive" {
			st = "other"
		}
		r = append(r, svcInfo{w[0], strings.Join(w[4:], " "), st, auto[w[0]]})
	}
	return r, nil
}

var reUnit = regexp.MustCompile(`^[A-Za-z0-9][\w@:.\\-]*\.service$`)

func setService(name, act string) error {
	if !reUnit.MatchString(name) || (act != "start" && act != "stop" && act != "restart") {
		return errors.New("服务名不正确")
	}
	if strings.HasPrefix(filepath.Base(name), "opsreach-agent") {
		return errors.New("不能停止受控端自己的服务")
	}
	_, err := systemctl(act, name)
	return err
}
