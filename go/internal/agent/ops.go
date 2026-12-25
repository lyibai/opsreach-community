package agent

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// nics 上报本机内网地址与 MAC，用于远程开机时找同网段的帮手
func nics() []map[string]string {
	r := []map[string]string{}
	is, _ := net.Interfaces()
	for _, i := range is {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) != 6 || strings.HasPrefix(i.Name, "docker") || strings.HasPrefix(i.Name, "veth") || strings.HasPrefix(i.Name, "br-") {
			continue
		}
		as, _ := i.Addrs()
		for _, a := range as {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast() && len(r) < 8 {
				r = append(r, map[string]string{"ip": n.IP.String(), "mac": i.HardwareAddr.String()})
			}
		}
	}
	return r
}

// wake 向本机所有网段广播唤醒包
func wake(macs []string) error {
	ok := false
	is, _ := net.InterfaceAddrs()
	for _, m := range macs {
		h, err := net.ParseMAC(m)
		if err != nil || len(h) != 6 {
			continue
		}
		p := []byte{255, 255, 255, 255, 255, 255}
		for i := 0; i < 16; i++ {
			p = append(p, h...)
		}
		dst := []net.IP{net.IPv4bcast}
		for _, a := range is {
			if n, k := a.(*net.IPNet); k && n.IP.To4() != nil && !n.IP.IsLoopback() {
				b := make(net.IP, 4)
				for i, v := range n.IP.To4() {
					b[i] = v | ^n.Mask[len(n.Mask)-4+i]
				}
				dst = append(dst, b)
			}
		}
		for _, d := range dst {
			if c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: d, Port: 9}); err == nil {
				for i := 0; i < 3; i++ {
					if _, err := c.Write(p); err == nil {
						ok = true
					}
				}
				c.Close()
			}
		}
	}
	if !ok {
		return errors.New("唤醒包发送失败")
	}
	return nil
}

func probe(host string, port int) (int, error) {
	t := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, itoa(port)), 8*time.Second)
	if err != nil {
		return 0, err
	}
	c.Close()
	return int(time.Since(t).Milliseconds()), nil
}

// rotatePassword 登录后改密，再用新密码登录验证
func rotatePassword(ctx context.Context, o SSHOpts, pw string) error {
	if len(pw) < 12 || strings.ContainsAny(pw, "\r\n:") {
		return errors.New("新密码格式不正确")
	}
	no := func(string, string) {}
	t, err := dialSSH(o, no, 80, 24)
	if err != nil {
		return err
	}
	defer t.Close()
	c := t.(*sshTTY).c
	run := func(cmd, in string) error {
		s, err := c.NewSession()
		if err != nil {
			return err
		}
		defer s.Close()
		s.Stdin = strings.NewReader(in)
		d := make(chan error, 1)
		go func() { _, err := s.CombinedOutput(cmd); d <- err }()
		select {
		case err = <-d:
			return err
		case <-time.After(20 * time.Second):
			return errors.New("修改密码超时")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if o.User == "root" {
		err = run("chpasswd", "root:"+pw+"\n")
	} else {
		err = run("LC_ALL=C passwd", o.Pass+"\n"+pw+"\n"+pw+"\n")
	}
	if _, ok := err.(*ssh.ExitError); ok {
		err = errors.New("目标主机拒绝修改密码")
	}
	o.Pass = pw
	t2, e2 := dialSSH(o, no, 80, 24) // 以能否登录为准
	if e2 == nil {
		t2.Close()
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("新密码无法登录，请人工检查目标主机")
}
