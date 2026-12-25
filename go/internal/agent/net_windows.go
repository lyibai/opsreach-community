package agent

import (
	"log"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func bindIf(fd uintptr, i net.Interface, v6 bool) error {
	if v6 {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, i.Index) // IPV6_UNICAST_IF
	}
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(int32(bits.ReverseBytes32(uint32(i.Index))))) // IP_UNICAST_IF 要网络字节序
}

// physical 有默认网关的以太网和 Wi‑Fi 网卡；VPN 虚拟网卡也自称以太网，按描述排除
func physical() (out []net.Interface) {
	n := uint32(32 << 10)
	for k := 0; k < 3; k++ {
		b := make([]byte, n)
		p := (*windows.IpAdapterAddresses)(unsafe.Pointer(&b[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0x80, 0, p, &n) // 0x80 = 带上网关
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return
		}
		for a := p; a != nil; a = a.Next {
			d := windows.UTF16PtrToString(a.Description) + " " + windows.UTF16PtrToString(a.FriendlyName)
			if a.OperStatus != windows.IfOperStatusUp || (a.IfType != 6 && a.IfType != 71) || a.FirstGatewayAddress == nil || virtual.MatchString(d) {
				continue
			}
			if i, err := net.InterfaceByIndex(int(a.IfIndex)); err == nil {
				out = append(out, *i)
			}
		}
		return
	}
	return
}

// allowDirect 防火墙放行本程序在内网的 UDP，局域网直连要用。只对内网和 VPN 网段的来源生效
func allowDirect() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	run := func(a ...string) error {
		c := exec.Command("netsh.exe", append([]string{"advfirewall", "firewall"}, a...)...)
		c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		return c.Run()
	}
	if run("show", "rule", "name=OpsReach Direct") == nil {
		return
	}
	if err := run("add", "rule", "name=OpsReach Direct", "dir=in", "action=allow", "protocol=UDP", "program="+exe, "profile=any", "remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10"); err != nil {
		log.Printf("防火墙规则未添加，局域网直连可能不可用: %v", err)
	}
}
