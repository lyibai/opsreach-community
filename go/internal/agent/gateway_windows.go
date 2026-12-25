package agent

import (
	"context"
	"errors"
	"os/exec"
)

func caps() []string { return []string{"db", "desk", "manage", "guard"} }
func (a *Agent) gatewaySession(_ context.Context, _ inMsg, ev func(string, string)) {
	ev("relay_failed", "unsupported")
}
func RunChild(context.Context) error { return errors.New("not supported") }

func power(act string) error {
	switch act {
	case "reboot":
		return exec.Command("shutdown.exe", "/r", "/t", "3", "/f").Run()
	case "shutdown":
		return exec.Command("shutdown.exe", "/s", "/t", "3", "/f").Run()
	case "logoff":
		if r, _, _ := wts.NewProc("WTSLogoffSession").Call(0, uintptr(activeSession()), 0); r == 0 {
			return errors.New("注销失败")
		}
		return nil
	}
	return errors.New("unknown")
}
