package agent

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestVirtualNames(t *testing.T) {
	for _, n := range []string{"Tailscale", "tailscale0", "Cisco AnyConnect Secure Mobility Client", "cscotun0", "wg0", "OpenVPN TAP-Windows6", "vEthernet (WSL)", "docker0", "ZeroTier One", "tun0"} {
		if !virtual.MatchString(n) {
			t.Errorf("%s 应算虚拟网卡", n)
		}
	}
	for _, n := range []string{"eth0", "以太网", "WLAN", "Wi-Fi", "enp3s0", "Intel(R) Ethernet Connection I219-V", "Realtek PCIe GbE Family Controller"} {
		if virtual.MatchString(n) {
			t.Errorf("%s 应算物理网卡", n)
		}
	}
}

// VPN 改了 DNS、域名解析不出来时，用上次成功的地址
func TestDialFallsBackToLastAddress(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, e := l.Accept(); e == nil {
			c.Write([]byte("ok"))
			c.Close()
		}
	}()
	const host = "console.invalid"
	_, port, _ := net.SplitHostPort(l.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := dial(ctx, "tcp", net.JoinHostPort(host, port)); err == nil {
		t.Fatal("没有历史地址时应该失败")
	}
	ipMu.Lock()
	lastIP[host] = []string{"127.0.0.1"}
	ipMu.Unlock()
	defer func() { ipMu.Lock(); delete(lastIP, host); ipMu.Unlock() }()
	c, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if b, _ := io.ReadAll(c); string(b) != "ok" {
		t.Fatalf("收到 %q", b)
	}
}
