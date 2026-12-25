package agent

import (
	"errors"
	"os"
	"sort"
)

// 后台系统管理：看进程、结束进程、启停服务，不打扰正在用电脑的人

type procInfo struct {
	PID  int     `json:"pid"`
	Name string  `json:"name"`
	User string  `json:"user"`
	CPU  float64 `json:"cpu"` // 占整机百分比
	Mem  uint64  `json:"mem"` // 字节
	Path string  `json:"path"`
}
type svcInfo struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	State string `json:"state"` // running / stopped / other
	Auto  bool   `json:"auto"`
}

func byLoad(l []procInfo) []procInfo {
	sort.Slice(l, func(i, j int) bool {
		if l[i].CPU != l[j].CPU {
			return l[i].CPU > l[j].CPU
		}
		return l[i].Mem > l[j].Mem
	})
	return l[:min(len(l), 1500)]
}

// killProc 带上名称再核对一次：列表刷新后 PID 可能已换成别的进程
func killProc(pid int, name string) error {
	if pid < 5 || pid == os.Getppid() || procName(pid) == procName(os.Getpid()) { // 服务、桌面、托盘是同一个程序的几个进程
		return errors.New("不能结束系统或受控端自己的进程")
	}
	if n := procName(pid); n == "" || n != name {
		return errors.New("进程已经不在了，请刷新")
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer p.Release()
	return p.Kill()
}
