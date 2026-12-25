package audio

import (
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
)

// 声音服务属于登录用户：以 root 服务运行时，找到该用户的 PulseAudio/PipeWire 套接字并以他的身份启动工具
func command(name string, args ...string) (*exec.Cmd, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return nil, errors.New("本机没有声音组件（需要 pulseaudio-utils）")
	}
	c := exec.Command(p, args...)
	c.Env = os.Environ()
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if os.Getuid() == 0 && os.Getenv("PULSE_SERVER") == "" {
		ss, _ := filepath.Glob("/run/user/*/pulse/native")
		for _, s := range ss {
			dir := filepath.Dir(filepath.Dir(s))
			uid, err := strconv.Atoi(filepath.Base(dir))
			var st syscall.Stat_t
			if err != nil || syscall.Stat(dir, &st) != nil {
				continue
			}
			c.Env = append(c.Env, "XDG_RUNTIME_DIR="+dir, "PULSE_SERVER=unix:"+s)
			if uid != 0 {
				c.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: st.Gid}
			}
			break
		}
	}
	return c, nil
}

var format = []string{"--raw", "--format=s16le", "--rate=48000", "--channels=2", "--latency-msec=30", "--client-name=OpsReach"}

type Source struct {
	c   *exec.Cmd
	r   io.ReadCloser
	raw []byte
}

func OpenSource() (*Source, error) {
	c, err := command("parec", append([]string{"--device=@DEFAULT_MONITOR@"}, format...)...)
	if err != nil {
		return nil, err
	}
	r, err := c.StdoutPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		return nil, err
	}
	return &Source{c, r, make([]byte, Frame*4)}, nil
}

// Read 填满一帧；出错表示需要重开
func (s *Source) Read(pcm []int16) error {
	if _, err := io.ReadFull(s.r, s.raw); err != nil {
		return errors.New("没有可用的声音输出设备")
	}
	for i := range pcm {
		pcm[i] = int16(binary.LittleEndian.Uint16(s.raw[i*2:]))
	}
	return nil
}
func (s *Source) Close() { s.c.Process.Kill(); s.c.Wait() }

type Sink struct {
	c *exec.Cmd
	w io.WriteCloser
}

func OpenSink() (*Sink, error) {
	c, err := command("pacat", append([]string{"--playback"}, format...)...)
	if err != nil {
		return nil, err
	}
	w, err := c.StdinPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		return nil, err
	}
	return &Sink{c, w}, nil
}
func (s *Sink) Write(pcm []int16) error {
	b := make([]byte, len(pcm)*2)
	for i, v := range pcm {
		binary.LittleEndian.PutUint16(b[i*2:], uint16(v))
	}
	_, err := s.w.Write(b)
	return err
}
func (s *Sink) Close() { s.w.Close(); s.c.Process.Kill(); s.c.Wait() }

// Mute 只有 Windows 能在静音后继续采集
func Mute(bool) bool { return false }
