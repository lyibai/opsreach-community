package agent

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

/*
本机拨上 VPN（Tailscale、Cisco 等）、切换 Wi‑Fi 后仍要连得上控制台：
1. 先按系统路由连；VPN 把流量全部接管又不通时，再从各物理网卡直接连。VPN 软件明确禁止绕行时系统会拦下，不做对抗；
2. VPN 改了 DNS 导致域名解析失败时，用上次成功的地址（证书照常校验）；
3. 网络一变化就检查现有连接，不通立即重连，不等超时。
*/

var (
	ipMu   sync.Mutex
	lastIP = map[string][]string{}
	netGo  = make(chan struct{}, 1) // 网络变化时叫醒重连等待
)

func init() {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		t.DialContext = dial
	}
}

func resolve(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(c, host)
	ipMu.Lock()
	defer ipMu.Unlock()
	if err == nil && len(ips) > 0 {
		lastIP[host] = ips
		return ips, nil
	}
	if old := lastIP[host]; len(old) > 0 && ctx.Err() == nil {
		return old, nil
	}
	if err == nil {
		err = errors.New("no address")
	}
	return nil, err
}

func dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := resolve(ctx, host)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(ips, func(i, j int) bool { return !strings.Contains(ips[i], ":") && strings.Contains(ips[j], ":") }) // 先 IPv4：不少 VPN 只接管一半的 IPv6
	d := net.Dialer{Timeout: 6 * time.Second, KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 15 * time.Second, Interval: 5 * time.Second, Count: 4}}
	for _, ip := range ips {
		var c net.Conn
		if c, err = d.DialContext(ctx, network, net.JoinHostPort(ip, port)); err == nil {
			return c, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
	}
	p := net.ParseIP(ips[0])
	if p == nil || p.IsLoopback() || p.IsPrivate() {
		return nil, err
	}
	for _, i := range physical() {
		d := net.Dialer{Timeout: 4 * time.Second, KeepAliveConfig: d.KeepAliveConfig, Control: func(network, _ string, rc syscall.RawConn) (e error) {
			if x := rc.Control(func(fd uintptr) { e = bindIf(fd, i, strings.HasSuffix(network, "6")) }); x != nil {
				return x
			}
			return e
		}}
		for _, ip := range ips {
			if c, e := d.DialContext(ctx, network, net.JoinHostPort(ip, port)); e == nil {
				log.Printf("系统默认线路不通，改从网卡 %s 连接", i.Name)
				return c, nil
			}
			if ctx.Err() != nil {
				return nil, err
			}
		}
	}
	return nil, err
}

var virtual = regexp.MustCompile(`(?i)vpn|tun|tap|\bwg|wireguard|tailscale|zerotier|cisco|anyconnect|cscotun|fortinet|globalprotect|pangp|juniper|pulse|zscaler|warp|ppp|docker|veth|^br-|virbr|vethernet|vmware|virtualbox|vboxnet|hyper-v|loopback|bluetooth|npcap`)

// netKey 网络状态指纹：网卡地址，加上访问控制台实际走的本机地址（拨 VPN 往往只改路由）
func netKey(server string) string {
	var b strings.Builder
	is, _ := net.Interfaces()
	for _, i := range is {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if ip, _, e := net.ParseCIDR(a.String()); e == nil && (ip.IsLinkLocalUnicast() || ip.To4() == nil) { // IPv6 临时地址会定期更换，不算网络变化
				continue
			}
			fmt.Fprintf(&b, "%s=%s;", i.Name, a)
		}
	}
	ipMu.Lock()
	ips := lastIP[server]
	ipMu.Unlock()
	if len(ips) > 0 {
		if c, e := net.Dial("udp", net.JoinHostPort(ips[0], "443")); e == nil { // UDP 的 connect 不发包，只选路由
			b.WriteString(c.LocalAddr().(*net.UDPAddr).IP.String())
			c.Close()
		}
	}
	return b.String()
}

func (a *Agent) netLoop(ctx context.Context) {
	host := strings.TrimPrefix(strings.TrimPrefix(a.cfg.Server, "https://"), "http://")
	if h, _, e := net.SplitHostPort(host); e == nil {
		host = h
	}
	old := netKey(host)
	for ctx.Err() == nil {
		sleep(ctx, 2*time.Second)
		k := netKey(host)
		if k == old {
			continue
		}
		old = k
		log.Printf("网络有变化，检查连接")
		sleep(ctx, time.Second)
		select {
		case netGo <- struct{}{}:
		default:
		}
		a.probeLinks(ctx)
	}
}

// probeLinks 不通的连接立即断开，由各自的重连逻辑接上
func (a *Agent) probeLinks(ctx context.Context) {
	a.mu.Lock()
	ws, drop := a.ws, a.drop
	ls := make([]*link, 0, len(a.sess))
	for _, l := range a.sess {
		ls = append(ls, l)
	}
	a.mu.Unlock()
	alive := func(p interface{ Ping(context.Context) error }) bool {
		for i := 0; i < 2; i++ {
			c, cancel := context.WithTimeout(ctx, 4*time.Second)
			err := p.Ping(c)
			cancel()
			if err == nil {
				return true
			}
		}
		return false
	}
	for _, l := range ls {
		go func() {
			if !alive(l.ws) && ctx.Err() == nil {
				log.Printf("会话线路已断，等待重新连接")
				l.cancel()
			}
		}()
	}
	if ws != nil && !alive(ws) && drop != nil && ctx.Err() == nil {
		log.Printf("控制台连接已断，立即重连")
		drop()
	}
}
