package agent

import (
	"context"
	"os/exec"
	"strings"
)

const hasUI = false

func uiCommand(context.Context, []string) *exec.Cmd { return nil }
func runUI(bool, func(string, string))              {}
func postUI(string, string)                         {}
func DropConsole()                                  {}

// askReply 用 zenity 弹出消息并收一句回复
func askReply(u, s string) string {
	p, err := exec.LookPath("zenity")
	if err != nil {
		messageUser(u, s)
		return ""
	}
	b, _ := exec.Command(p, "--entry", "--timeout=300", "--width=420", "--title="+L("来自运维人员的消息：")+u, "--text="+zesc.Replace(s)).Output()
	return strings.TrimSpace(string(b))
}

var zesc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `\`, `\\`)
