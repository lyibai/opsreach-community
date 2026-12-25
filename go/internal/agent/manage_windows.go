package agent

import (
	"errors"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var pProcMem = windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetProcessMemoryInfo")

func snapshot() (map[int]string, error) {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	m := map[int]string{}
	e := windows.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		m[int(e.ProcessID)] = windows.UTF16ToString(e.ExeFile[:])
	}
	return m, nil
}
func procName(pid int) string { m, _ := snapshot(); return m[pid] }

func procs() ([]procInfo, error) {
	cpu := func(h windows.Handle) uint64 {
		var a, b, k, u windows.Filetime
		if windows.GetProcessTimes(h, &a, &b, &k, &u) != nil {
			return 0
		}
		return uint64(k.HighDateTime)<<32 + uint64(k.LowDateTime) + uint64(u.HighDateTime)<<32 + uint64(u.LowDateTime)
	}
	names, err := snapshot()
	if err != nil {
		return nil, err
	}
	type open struct {
		h windows.Handle
		t uint64
	}
	hs := map[int]open{}
	for pid := range names {
		if h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid)); err == nil && pid != 0 {
			hs[pid] = open{h, cpu(h)}
		}
	}
	t := time.Now()
	time.Sleep(500 * time.Millisecond)
	el, r, who := float64(time.Since(t).Nanoseconds()/100), []procInfo{}, map[string]string{}
	for pid, n := range names {
		if pid == 0 {
			continue
		}
		p := procInfo{PID: pid, Name: n}
		if o, ok := hs[pid]; ok {
			if c := cpu(o.h); c >= o.t {
				p.CPU = float64(int(float64(c-o.t)/el/float64(runtime.NumCPU())*1000)) / 10
			}
			var mc struct { // PROCESS_MEMORY_COUNTERS
				cb, faults                                      uint32
				peakWS, ws, qpp, qp, qpnp, qnp, pagefile, peakP uintptr
			}
			mc.cb = uint32(unsafe.Sizeof(mc))
			if ok, _, _ := pProcMem.Call(uintptr(o.h), uintptr(unsafe.Pointer(&mc)), uintptr(mc.cb)); ok != 0 {
				p.Mem = uint64(mc.ws)
			}
			var b [1024]uint16
			l := uint32(len(b))
			if windows.QueryFullProcessImageName(o.h, 0, &b[0], &l) == nil {
				p.Path = windows.UTF16ToString(b[:l])
			}
			var tk windows.Token
			if windows.OpenProcessToken(o.h, windows.TOKEN_QUERY, &tk) == nil {
				if u, err := tk.GetTokenUser(); err == nil {
					k := u.User.Sid.String()
					if _, ok := who[k]; !ok {
						who[k], _, _, _ = u.User.Sid.LookupAccount("")
					}
					p.User = who[k]
				}
				tk.Close()
			}
			windows.CloseHandle(o.h)
		}
		r = append(r, p)
	}
	return byLoad(r), nil
}

// scm 只申请查询权限，普通身份运行时也能看
func scm() (*mgr.Mgr, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, err
	}
	return &mgr.Mgr{Handle: h}, nil
}
func openSvc(m *mgr.Mgr, name string, access uint32) (*mgr.Service, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.Handle, n, access)
	if err != nil {
		return nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, nil
}

func services() ([]svcInfo, error) {
	m, err := scm()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	ns, err := m.ListServices()
	if err != nil {
		return nil, err
	}
	r := []svcInfo{}
	for _, n := range ns {
		s, err := openSvc(m, n, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
		if err != nil {
			continue
		}
		x := svcInfo{Name: n, Title: n, State: "other"}
		if c, err := s.Config(); err == nil {
			x.Title, x.Auto = c.DisplayName, c.StartType == mgr.StartAutomatic
		}
		if q, err := s.Query(); err == nil {
			switch q.State {
			case svc.Running:
				x.State = "running"
			case svc.Stopped:
				x.State = "stopped"
			}
		}
		s.Close()
		r = append(r, x)
	}
	return r, nil
}

func setService(name, act string) error {
	if strings.EqualFold(name, svcName) {
		return errors.New("不能停止受控端自己的服务")
	}
	m, err := scm()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := openSvc(m, name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_START|windows.SERVICE_STOP)
	if err != nil {
		return err
	}
	defer s.Close()
	wait := func(want svc.State) error {
		for i := 0; i < 150; i++ {
			if q, err := s.Query(); err != nil || q.State == want {
				return err
			}
			time.Sleep(200 * time.Millisecond)
		}
		return errors.New("服务没有在 30 秒内完成操作")
	}
	if act == "stop" || act == "restart" {
		if q, err := s.Query(); err == nil && q.State != svc.Stopped {
			if _, err = s.Control(svc.Stop); err != nil {
				return err
			}
			if err = wait(svc.Stopped); err != nil {
				return err
			}
		}
	}
	if act == "start" || act == "restart" {
		if err = s.Start(); err != nil {
			return err
		}
		return wait(svc.Running)
	}
	if act != "stop" {
		return errors.New("服务名不正确")
	}
	return nil
}
