package agent

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"opsreach/internal/wire"
)

const (
	fileChunk  = 48 << 10
	fileWindow = 768 << 10
)

// store 文件操作的落点：本机磁盘，或经网关连到的 SSH 主机（SFTP）
type vfile interface {
	io.ReadWriteCloser
	io.Seeker
	Stat() (os.FileInfo, error)
}
type vfs interface {
	ReadDir(p string) ([]os.FileInfo, error)
	Stat(p string) (os.FileInfo, error)
	Lstat(p string) (os.FileInfo, error)
	Open(p string) (vfile, error)
	Append(p string) (vfile, error) // 不存在则新建，位置在末尾
	Rename(a, b string) error
	RemoveAll(p string) error
	Mkdir(p string) error
	MkdirAll(p string) error
	Home() string
	Join(a ...string) string
	Sep() string
}

type localFS struct{}

func (localFS) ReadDir(p string) ([]os.FileInfo, error) {
	es, err := os.ReadDir(p)
	r := make([]os.FileInfo, 0, len(es))
	for _, e := range es {
		if i, err := e.Info(); err == nil {
			r = append(r, i)
		}
	}
	return r, err
}
func (localFS) Stat(p string) (os.FileInfo, error)  { return os.Stat(p) }
func (localFS) Lstat(p string) (os.FileInfo, error) { return os.Lstat(p) }
func (localFS) Open(p string) (vfile, error)        { return os.Open(p) }
func (localFS) Append(p string) (vfile, error) {
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o600)
	if err == nil {
		f.Seek(0, io.SeekEnd)
	}
	return f, err
}
func (localFS) Rename(a, b string) error {
	os.Chmod(a, 0o644)
	return os.Rename(a, b)
}
func (localFS) RemoveAll(p string) error { return os.RemoveAll(p) }
func (localFS) Mkdir(p string) error     { return os.Mkdir(p, 0o755) }
func (localFS) MkdirAll(p string) error  { return os.MkdirAll(p, 0o755) }
func (localFS) Home() string             { p := uploadDir(); os.MkdirAll(p, 0o755); return p }
func (localFS) Join(a ...string) string  { return filepath.Join(a...) }
func (localFS) Sep() string              { return string(filepath.Separator) }

type sshFS struct{ c *sftp.Client }

func (s sshFS) ReadDir(p string) ([]os.FileInfo, error) { return s.c.ReadDir(p) }
func (s sshFS) Stat(p string) (os.FileInfo, error)      { return s.c.Stat(p) }
func (s sshFS) Lstat(p string) (os.FileInfo, error)     { return s.c.Lstat(p) }
func (s sshFS) Open(p string) (vfile, error)            { return s.c.Open(p) }
func (s sshFS) Append(p string) (vfile, error) {
	f, err := s.c.OpenFile(p, os.O_CREATE|os.O_WRONLY)
	if err == nil {
		f.Seek(0, io.SeekEnd)
	}
	return f, err
}
func (s sshFS) Rename(a, b string) error { return s.c.Rename(a, b) }
func (s sshFS) RemoveAll(p string) error { return s.c.RemoveAll(p) }
func (s sshFS) Mkdir(p string) error     { return s.c.Mkdir(p) }
func (s sshFS) MkdirAll(p string) error  { return s.c.MkdirAll(p) }
func (s sshFS) Home() string             { w, _ := s.c.Getwd(); return w }
func (s sshFS) Join(a ...string) string  { return path.Join(a...) }
func (s sshFS) Sep() string              { return "/" }

type files struct {
	l    *link
	o    SessionOpts
	ev   func(string, string)
	fs   vfs
	mu   sync.Mutex
	put  map[uint32]*putJob
	get  map[uint32]*getJob
	sema chan struct{}
}
type putJob struct {
	f         vfile
	part, dst string
	size, off int64
}
type getJob struct {
	ack  chan int64
	stop chan struct{}
	once sync.Once
}

func newFiles(l *link, o SessionOpts, ev func(string, string)) *files {
	return &files{l: l, o: o, ev: ev, fs: localFS{}, put: map[uint32]*putJob{}, get: map[uint32]*getJob{}, sema: make(chan struct{}, 3)}
}

func uploadDir() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(env("PUBLIC", `C:\Users\Public`), "Downloads", "OpsReach")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "OpsReach")
}

func (f *files) fail(id uint32, m string) {
	f.l.JSON(map[string]any{"t": "ferr", "id": id, "m": T(f.o.Lang, m)})
}

func (f *files) handle(t string, m map[string]any) {
	id := uint32(num(m["id"]))
	if f.o.NoFiles {
		f.fail(id, "没有文件传输权限")
		return
	}
	if (f.o.NoDown && t == "fget") || (f.o.NoUp && (t == "fput" || t == "fmk" || t == "fren" || t == "fmv" || t == "fdel")) {
		f.fail(id, map[bool]string{true: "管理员不允许下载文件", false: "管理员不允许上传或修改文件"}[t == "fget"])
		return
	}
	p := str(m["path"])
	switch t {
	case "fls":
		go f.list(id, p)
	case "fget":
		go f.send(id, p, int64(num(m["off"])))
	case "fput":
		f.start(id, p, str(m["name"]), int64(num(m["size"])), int64(num(m["mt"])))
	case "fmk":
		n, ok := plainName(str(m["name"]))
		if !ok {
			f.fail(id, "文件名或大小不合法")
		} else if err := f.fs.Mkdir(f.fs.Join(p, n)); err != nil {
			f.fail(id, short(err))
		} else {
			f.own(f.fs.Join(p, n))
			f.ev("file_mkdir", f.fs.Join(p, n))
			go f.list(id, p)
		}
	case "fren":
		n, ok := plainName(str(m["name"]))
		dst := f.fs.Join(f.dir(p), n)
		if _, err := f.fs.Lstat(dst); !ok || p == "" {
			f.fail(id, "文件名或大小不合法")
		} else if err == nil {
			f.fail(id, "已存在同名项")
		} else if err := f.fs.Rename(p, dst); err != nil {
			f.fail(id, short(err))
		} else {
			f.ev("file_rename", p+" → "+n)
			go f.list(id, f.dir(p))
		}
	case "fmv": // 移到另一个目录
		dst := f.fs.Join(str(m["dir"]), f.base(p))
		if d := f.dir(p); p == "" || d == p || str(m["dir"]) == "" || strings.HasPrefix(dst+f.fs.Sep(), p+f.fs.Sep()) {
			f.fail(id, "不能移到这里")
		} else if _, err := f.fs.Lstat(dst); err == nil {
			f.fail(id, "已存在同名项")
		} else if err := f.fs.Rename(p, dst); err != nil {
			f.fail(id, short(err))
		} else {
			f.ev("file_rename", p+" → "+dst)
			f.l.JSON(map[string]any{"t": "fok", "id": id})
		}
	case "fdel":
		if d := f.dir(p); p == "" || d == p { // 不允许删根目录、盘符
			f.fail(id, "没有权限")
		} else if err := f.fs.RemoveAll(p); err != nil {
			f.fail(id, short(err))
		} else {
			f.ev("file_delete", p)
			go f.list(id, d)
		}
	case "fack":
		f.mu.Lock()
		if g := f.get[id]; g != nil {
			select {
			case g.ack <- int64(num(m["off"])):
			default:
			}
		}
		f.mu.Unlock()
	case "fclip":
		if _, ok := f.fs.(localFS); ok {
			var ps []string
			a, _ := m["paths"].([]any)
			for _, x := range a {
				if s := str(x); s != "" {
					if _, err := os.Stat(s); err == nil {
						ps = append(ps, s)
					}
				}
			}
			if len(ps) > 0 {
				setClipboardFiles(ps)
			}
		}
	case "fcancel":
		f.mu.Lock()
		if g := f.get[id]; g != nil {
			g.once.Do(func() { close(g.stop) })
		}
		if j := f.put[id]; j != nil {
			j.f.Close()
			f.fs.RemoveAll(j.part)
			delete(f.put, id)
		}
		f.mu.Unlock()
	}
}

func (f *files) dir(p string) string {
	if f.fs.Sep() == "/" {
		return path.Dir(path.Clean(p))
	}
	return filepath.Dir(filepath.Clean(p))
}

// own 以 root 写进用户目录的东西归目录主人所有，否则他自己改不了
func (f *files) own(p string) {
	if _, ok := f.fs.(localFS); ok {
		ownLike(p, filepath.Dir(p))
	}
}

func (f *files) base(p string) string {
	if f.fs.Sep() == "/" {
		return path.Base(path.Clean(p))
	}
	return filepath.Base(filepath.Clean(p))
}

type place struct {
	N string `json:"n"`
	P string `json:"p"`
}

// places 常用位置：桌面、下载等，是远程电脑上正在登录的那个人的，不是服务账号的
func (f *files) places() []place {
	r := []place{}
	if _, ok := f.fs.(localFS); ok {
		r = append(r, userPlaces()...)
	}
	return append(r, place{"home", f.fs.Home()})
}

func plainName(s string) (string, bool) {
	s = path.Base(strings.ReplaceAll(s, `\`, "/"))
	return s, s != "." && s != "/" && s != ".." && !strings.ContainsAny(s, "\x00:")
}

func short(err error) string {
	s := err.Error()
	if errors.Is(err, fs.ErrPermission) {
		return "没有权限"
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "路径不存在"
	}
	if errors.Is(err, fs.ErrExist) {
		return "已存在同名项"
	}
	return s
}

func (f *files) list(id uint32, p string) {
	type item struct {
		N string `json:"n"`
		D bool   `json:"d"`
		S int64  `json:"s"`
		M int64  `json:"m"`
	}
	if p == "" {
		p = f.fs.Home()
	}
	sep := f.fs.Sep()
	if p == "/" && sep == `\` {
		its := []item{}
		for c := 'A'; c <= 'Z'; c++ {
			if _, err := os.Stat(string(c) + `:\`); err == nil {
				its = append(its, item{N: string(c) + `:\`, D: true})
			}
		}
		f.l.JSON(map[string]any{"t": "fls", "id": id, "path": "/", "sep": sep, "items": its, "places": f.places()})
		return
	}
	p = f.fs.Join(p)
	es, err := f.fs.ReadDir(p)
	if err != nil {
		f.fail(id, short(err))
		return
	}
	its := []item{}
	for _, i := range es {
		if len(its) >= 3000 {
			break
		}
		if strings.HasPrefix(i.Name(), ".opsreach-") {
			continue
		}
		it := item{N: i.Name(), D: i.IsDir(), S: i.Size(), M: i.ModTime().Unix()}
		if i.Mode()&os.ModeSymlink != 0 {
			if t, err := f.fs.Stat(f.fs.Join(p, i.Name())); err == nil {
				it.D = t.IsDir()
			}
		}
		its = append(its, it)
	}
	sort.SliceStable(its, func(a, b int) bool {
		if its[a].D != its[b].D {
			return its[a].D
		}
		return strings.ToLower(its[a].N) < strings.ToLower(its[b].N)
	})
	f.l.JSON(map[string]any{"t": "fls", "id": id, "path": p, "sep": sep, "items": its, "places": f.places(), "more": len(its) >= 3000})
}

// send 下载。文件支持从 from 处续传；目录边打包边发（ZIP，大小事先不知道）
func (f *files) send(id uint32, p string, from int64) {
	st, err := f.fs.Stat(p)
	if err != nil {
		f.fail(id, short(err))
		return
	}
	g := &getJob{ack: make(chan int64, 64), stop: make(chan struct{})}
	f.mu.Lock()
	f.get[id] = g
	f.mu.Unlock()
	defer func() { f.mu.Lock(); delete(f.get, id); f.mu.Unlock() }()
	select {
	case f.sema <- struct{}{}:
	case <-f.l.ctx.Done():
		return
	}
	defer func() { <-f.sema }()
	name, size := st.Name(), st.Size()
	var rd io.Reader
	if st.IsDir() {
		name, size, from = strings.Trim(name, `:\/`)+".zip", -1, 0
		if name == ".zip" {
			name = "files.zip"
		}
		pr, pw := io.Pipe()
		defer pr.Close()
		go func() { pw.CloseWithError(f.zip(pw, p)) }()
		rd = pr
	} else if !st.Mode().IsRegular() {
		f.fail(id, "不是普通文件")
		return
	} else {
		fd, err := f.fs.Open(p)
		if err != nil {
			f.fail(id, short(err))
			return
		}
		defer fd.Close()
		if from < 0 || from > size {
			from = 0
		}
		if from > 0 {
			if _, err = fd.Seek(from, io.SeekStart); err != nil {
				f.fail(id, short(err))
				return
			}
		}
		rd = fd
	}
	if from == 0 {
		f.ev("file_download", p)
	}
	f.l.JSON(map[string]any{"t": "fmeta", "id": id, "size": size, "name": name, "off": from})
	off, acked := from, from
	buf := make([]byte, 13+fileChunk)
	buf[0] = wire.File
	binary.LittleEndian.PutUint32(buf[1:], id)
	skip := 0
	for {
		for off-acked > fileWindow {
			select {
			case acked = <-g.ack:
			case <-g.stop:
				return
			case <-f.l.ctx.Done():
				return
			}
		}
		select {
		case <-g.stop:
			return
		default:
		}
		n, err := io.ReadFull(rd, buf[13:])
		if n > 0 {
			binary.LittleEndian.PutUint64(buf[5:], uint64(off))
			b := append([]byte(nil), buf[:13+n]...)
			if skip > 0 { // 上一块压不动（图片、压缩包）：接下来 20 块不再白费 CPU
				skip--
			} else if z := f.l.pack(b); len(z) < len(b) {
				b = z
			} else {
				skip = 20
			}
			if f.l.Send(b) != nil {
				return
			}
			off += int64(n)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			f.fail(id, short(err))
			return
		}
	}
	f.l.JSON(map[string]any{"t": "fend", "id": id, "size": off})
}

func (f *files) zip(w io.Writer, root string) error {
	z := zip.NewWriter(w)
	n := 0
	var walk func(p, rel string) error
	walk = func(p, rel string) error {
		es, err := f.fs.ReadDir(p)
		if err != nil {
			return nil // 个别目录没权限：跳过，不让整个下载失败
		}
		for _, i := range es {
			if n++; n > 200000 {
				return errors.New("文件过多")
			}
			q, r := f.fs.Join(p, i.Name()), rel+i.Name()
			if i.IsDir() {
				if err := walk(q, r+"/"); err != nil {
					return err
				}
				continue
			}
			if !i.Mode().IsRegular() {
				continue
			}
			fd, err := f.fs.Open(q)
			if err != nil {
				continue
			}
			o, err := z.CreateHeader(&zip.FileHeader{Name: r, Method: zip.Deflate, Modified: i.ModTime()})
			if err == nil {
				_, err = io.Copy(o, fd)
			}
			fd.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return err
	}
	return z.Close()
}

// start 上传。name 可带子目录（上传文件夹）；同一文件中断后再传，从断点继续
func (f *files) start(id uint32, dir, name string, size, mtime int64) {
	parts := strings.Split(strings.ReplaceAll(name, `\`, "/"), "/")
	bad := size < 0 || size > 64<<30 || len(parts) > 40
	for _, s := range parts {
		if _, ok := plainName(s); !ok || s == "" {
			bad = true
		}
	}
	if bad {
		f.fail(id, "文件名或大小不合法")
		return
	}
	if dir == "" {
		dir = f.fs.Home()
	}
	name = parts[len(parts)-1]
	if err := f.fs.MkdirAll(dir); err != nil {
		f.fail(id, short(err))
		return
	}
	for _, s := range parts[:len(parts)-1] {
		dir = f.fs.Join(dir, s)
		if _, err := f.fs.Stat(dir); err == nil {
			continue
		}
		if err := f.fs.Mkdir(dir); err != nil {
			if _, e := f.fs.Stat(dir); e != nil { // 同一目录的几个文件同时传，可能刚被另一个建好
				f.fail(id, short(err))
				return
			}
			continue
		}
		f.own(dir)
	}
	h := fnv.New64a()
	fmt.Fprint(h, name, size, mtime, f.o.User)
	part := f.fs.Join(dir, fmt.Sprintf(".opsreach-%x.part", h.Sum64()))
	f.mu.Lock()
	for _, j := range f.put {
		if j.part == part {
			f.mu.Unlock()
			f.fail(id, "这个文件正在上传")
			return
		}
	}
	f.mu.Unlock()
	if es, err := f.fs.ReadDir(dir); err == nil { // 清掉一天前没传完的残留
		for _, i := range es {
			if strings.HasPrefix(i.Name(), ".opsreach-") && strings.HasSuffix(i.Name(), ".part") && time.Since(i.ModTime()) > 24*time.Hour {
				f.fs.RemoveAll(f.fs.Join(dir, i.Name()))
			}
		}
	}
	if i, err := f.fs.Lstat(part); err == nil && (!i.Mode().IsRegular() || i.Size() > size || mtime == 0) {
		f.fs.RemoveAll(part)
	}
	fd, err := f.fs.Append(part)
	if err != nil {
		f.fail(id, short(err))
		return
	}
	off, _ := fd.Seek(0, io.SeekCurrent)
	j := &putJob{f: fd, part: part, dst: f.fs.Join(dir, name), size: size, off: off}
	f.mu.Lock()
	f.put[id] = j
	f.mu.Unlock()
	if off == size {
		f.finish(id, j)
		return
	}
	f.l.JSON(map[string]any{"t": "fack", "id": id, "off": off})
}

func (f *files) chunk(b []byte) {
	if len(b) < 13 || f.o.NoFiles {
		return
	}
	id, off := binary.LittleEndian.Uint32(b[1:]), int64(binary.LittleEndian.Uint64(b[5:]))
	f.mu.Lock()
	j := f.put[id]
	f.mu.Unlock()
	if j == nil || off != j.off || off+int64(len(b)-13) > j.size {
		return
	}
	if _, err := j.f.Write(b[13:]); err != nil {
		f.fail(id, short(err))
		f.handle("fcancel", map[string]any{"id": float64(id)})
		return
	}
	j.off += int64(len(b) - 13)
	if j.off == j.size {
		f.finish(id, j)
		return
	}
	f.l.JSON(map[string]any{"t": "fack", "id": id, "off": j.off})
}

func (f *files) finish(id uint32, j *putJob) {
	f.mu.Lock()
	delete(f.put, id)
	f.mu.Unlock()
	j.f.Close()
	ext := path.Ext(j.dst)
	base := strings.TrimSuffix(j.dst, ext)
	for i := 1; i < 1000; i++ { // 不覆盖已有文件
		if _, err := f.fs.Lstat(j.dst); errors.Is(err, fs.ErrNotExist) {
			break
		}
		j.dst = base + " (" + itoa(i) + ")" + ext
	}
	if err := f.fs.Rename(j.part, j.dst); err != nil {
		f.fs.RemoveAll(j.part)
		f.fail(id, short(err))
		return
	}
	f.own(j.dst)
	f.ev("file_upload", j.dst)
	f.l.JSON(map[string]any{"t": "fend", "id": id, "path": j.dst})
}

// close 会话结束：没传完的保留残件，重连后可续传
func (f *files) close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, j := range f.put {
		j.f.Close()
		delete(f.put, id)
	}
}
