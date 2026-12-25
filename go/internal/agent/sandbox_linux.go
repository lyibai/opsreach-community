package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"syscall"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// 受限终端：以指定的低权限账号运行，不能提权（sudo、su、setuid 程序全部失效）；可选不给网络。
// 先由本程序以 root 起一个包装进程（可带新的网络命名空间），由它降权后再执行真正的命令。

// 这些组的成员等同于 root，不带过去
var rootLike = []string{"root", "sudo", "wheel", "docker", "lxd", "libvirt", "disk", "shadow", "kvm"}

func sandboxUser(name string) (*user.User, error) {
	if os.Getuid() != 0 {
		return nil, errors.New("受控端没有以 root 运行，不能切换终端账号")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil, errors.New("这台电脑上没有指定的终端账号")
	}
	if u.Uid == "0" {
		return nil, errors.New("终端账号不能是 root")
	}
	return u, nil
}

func sandboxCmd(o SessionOpts, args ...string) (*exec.Cmd, uintptr, error) {
	u, err := sandboxUser(o.User0)
	if err != nil {
		return nil, 0, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, 0, err
	}
	sh := "/bin/bash"
	if _, err := os.Stat(sh); err != nil {
		sh = "/bin/sh"
	}
	c := exec.Command(exe, append([]string{"sandbox", u.Username}, args...)...)
	c.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "SHELL=" + sh, "PATH=/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin", "LANG=" + env("LANG", "C.UTF-8")}
	var f uintptr
	if o.NoNet {
		f = syscall.CLONE_NEWNET
	}
	return c, f, nil
}

func sandboxAttr(fl uintptr) *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Cloneflags: fl}
}

func openSandbox(cols, rows int, o SessionOpts) (tty, error) {
	c, fl, err := sandboxCmd(o)
	if err != nil {
		return nil, err
	}
	c.Env = append(c.Env, "TERM=xterm-256color")
	f, err := pty.StartWithAttrs(c, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}, &syscall.SysProcAttr{Setsid: true, Setctty: true, Cloneflags: fl})
	if err != nil {
		return nil, err
	}
	return ptyTTY{f, c}, nil
}

func runAs(ctx context.Context, o SessionOpts, cmd, sh string, to time.Duration) (string, int, error) {
	if o.User0 == "" {
		return runCommand(ctx, cmd, sh, to)
	}
	c, fl, err := sandboxCmd(o, "/bin/sh", "-c", cmd)
	if err != nil {
		return "", -1, err
	}
	c.Env = append(c.Env, "LC_ALL=C.UTF-8", "TERM=dumb")
	c.SysProcAttr = sandboxAttr(fl)
	return waitCmd(ctx, c, to, func() { syscall.Kill(-c.Process.Pid, syscall.SIGKILL) })
}

// Sandbox 包装进程：降权后替换成真正的命令。不带命令时打开登录 shell
func Sandbox(a []string) error {
	if len(a) == 0 {
		return errors.New("usage")
	}
	u, err := sandboxUser(a[0])
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	gs := []int{gid}
	ids, _ := u.GroupIds()
	for _, x := range ids {
		if g, err := user.LookupGroupId(x); err == nil && !slices.Contains(rootLike, g.Name) {
			if n, err := strconv.Atoi(x); err == nil && n != 0 && n != gid {
				gs = append(gs, n)
			}
		}
	}
	args := a[1:]
	if len(args) == 0 {
		args = []string{env("SHELL", "/bin/sh"), "-l"}
		os.Stdin.Chown(uid, -1)
	}
	runtime.LockOSThread() // 下面的限制只对当前线程生效，exec 时由它继承
	if err := syscall.Setgroups(gs); err != nil {
		return err
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return err
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	if os.Chdir(u.HomeDir) != nil {
		os.Chdir("/")
	}
	bin, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	if len(a) == 1 { // 登录 shell 的惯例写法
		args = []string{"-" + filepath.Base(bin)}
	}
	return syscall.Exec(bin, args, os.Environ())
}
