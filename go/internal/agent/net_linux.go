package agent

import (
	"net"
	"os"
	"strings"
	"syscall"
)

func bindIf(fd uintptr, i net.Interface, _ bool) error {
	return syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, i.Name)
}

// physical 有默认网关的物理网卡
func physical() (out []net.Interface) {
	b, _ := os.ReadFile("/proc/net/route")
	seen := map[string]bool{}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) < 8 || f[1] != "00000000" || seen[f[0]] || virtual.MatchString(f[0]) {
			continue
		}
		seen[f[0]] = true
		if i, err := net.InterfaceByName(f[0]); err == nil && i.Flags&net.FlagUp != 0 {
			out = append(out, *i)
		}
	}
	return
}

func allowDirect() {}
