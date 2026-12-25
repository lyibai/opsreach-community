package agent

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// 命令管控。三类规则由控制台按「人 + 目标」算好下发：禁止、需审批、只允许。
// 交互终端按键入内容还原命令；用过方向键、补全、历史时改看屏幕上的内容。脚本、编辑器里再起的 shell 等无法完全识别，
// 真正的边界是给终端指定低权限账号（shell.go）和目标系统自身的权限。批量执行、接口和数据库语句按全文判断。

type verdict int

const (
	pass verdict = iota
	blocked
	notAllowed
	needReview
)

const (
	reviewWait    = 10 * time.Minute
	msgBlocked    = "\r\n\x1b[41;97m 已拦截 \x1b[0m\x1b[31m 该命令命中高危规则，未执行，已记入审计\x1b[0m"
	msgNotAllowed = "\r\n\x1b[41;97m 已拦截 \x1b[0m\x1b[31m 只能执行管理员允许的命令，这条未执行，已记入审计\x1b[0m"
	msgReview     = "\r\n\x1b[43;30m 等待审批 \x1b[0m\x1b[33m 已通知管理员，批准后自动执行。按 Ctrl+C 放弃\x1b[0m"
)

type guard struct {
	deny, ask, only []*regexp.Regexp
	strict          bool
	db              bool // 数据库语句：按分号拆，不按 shell 语法
	cmdexe          bool // cmd.exe：单引号不是引号
	line            []rune
	esc             int
	seq             []rune
	was             bool
	dirty           bool // 行内用过方向键、补全、历史等，键入内容不等于实际命令
	screen          func() string
}

func rxs(rs []string) (out []*regexp.Regexp) {
	for _, r := range rs {
		if x, err := regexp.Compile("(?i)" + r); err == nil {
			out = append(out, x)
		}
	}
	return
}

func newGuard(o SessionOpts, cmdexe bool) *guard {
	return &guard{deny: rxs(o.Deny), ask: rxs(o.Review), only: rxs(o.Only), strict: o.Strict, cmdexe: cmdexe}
}

func (g *guard) on() bool { return g.strict || len(g.deny)+len(g.ask) > 0 }
func (g *guard) reset()   { g.line, g.esc, g.dirty = nil, 0, false }

func hit(rs []*regexp.Regexp, s string) bool {
	for _, r := range rs {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

func (g *guard) check(s string) verdict {
	one := strings.Join(strings.Fields(s), " ")
	if one == "" {
		return pass
	}
	if hit(g.deny, one) {
		return blocked
	}
	if g.strict {
		segs, ok := g.split(s)
		if !ok {
			return notAllowed
		}
		for _, x := range segs {
			if x = strings.Join(strings.Fields(x), " "); x != "" && !hit(g.only, x) {
				return notAllowed
			}
		}
	}
	if hit(g.ask, one) {
		return needReview
	}
	return pass
}

// 丢弃输出、合并错误输出不算写文件
var harmless = regexp.MustCompile(`[012&]?>(&[12]|\s*(/dev/null|\$null|nul))(\s|$|[;|&])`)

// split 白名单模式下把一行拆成各条命令，逐条比对。命令替换、子 shell、写重定向、配不上对的引号一律视为不允许。
func (g *guard) split(s string) (out []string, ok bool) {
	if g.db {
		return sqlSplit(s)
	}
	if strings.ContainsAny(s, "`‘’‚‛“”„") { // 反引号是命令替换（PowerShell 里是转义）；PowerShell 把弯引号也当引号
		return nil, false
	}
	for harmless.MatchString(s) {
		s = harmless.ReplaceAllString(s, " $3")
	}
	var b strings.Builder
	q := rune(0)
	rs := []rune(s)
	for i, r := range rs {
		next := rune(0)
		if i+1 < len(rs) {
			next = rs[i+1]
		}
		switch {
		case r == '\\' && q != '\'' && (next == 0 || strings.ContainsRune(`"';&|()<>`, next)): // 各种 shell 对反斜杠的解释不同
			return nil, false
		case q == '\'':
			if r == q {
				q = 0
			}
		case r == '$' && (next == '(' || next == '{'):
			return nil, false
		case q == '"':
			if r == q {
				q = 0
			}
		case r == '"' || (r == '\'' && !g.cmdexe):
			q = r
		case r == ';' || r == '|' || r == '&' || r == '\n' || r == '\r':
			out = append(out, b.String())
			b.Reset()
			continue
		case strings.ContainsRune("(){}>", r) || (r == '<' && next == '<'):
			return nil, false
		}
		b.WriteRune(r)
	}
	return append(out, b.String()), q == 0
}

// sqlSplit 按引号外的分号拆；带可执行注释的不放行
func sqlSplit(s string) (out []string, ok bool) {
	if strings.Contains(s, "/*!") || strings.Contains(s, "/*M!") {
		return nil, false
	}
	for s = stripComments(s); s != ""; s = stripComments(s) {
		n := 0
		for n = 1; n <= len(s); n++ {
			if s[n-1] == ';' && sqlEnd(s[:n]) {
				break
			}
		}
		n = min(n, len(s))
		out = append(out, strings.TrimRight(s[:n], "; \t\r\n"))
		s = s[n:]
	}
	return out, true
}

// feed 逐键处理，放行的内容交给 send。回车前先判断整行：不放行时回车不会送出，这批里剩下的也丢弃。
func (g *guard) feed(b []byte, send func([]byte)) (verdict, string) {
	if !g.on() {
		send(b)
		return pass, ""
	}
	s, from := string(b), 0
	for i, r := range s {
		switch {
		case g.esc == 1:
			g.esc = 0
			if r == '[' || r == 'O' {
				g.esc, g.seq = 2, nil
			}
		case g.esc == 2:
			if r < 0x40 || r > 0x7e {
				g.seq = append(g.seq, r)
				break
			}
			g.esc = 0
			if s := string(g.seq); r == '~' && (s == "200" || s == "201") { // 粘贴的起止标记，不改变行内容
				g.dirty = g.was
			}
		case r == 0x1b:
			g.was, g.esc, g.dirty = g.dirty, 1, true
		case r == '\r' || r == '\n' || r == 15: // Ctrl+O 在 bash 里也会执行当前行
			if i > from {
				send([]byte(s[from:i]))
			}
			from = i
			cmd := string(g.line)
			v := pass
			if g.dirty {
				scr := ""
				if g.screen != nil {
					scr = g.screen()
				}
				switch v = g.check(scr); {
				case v != pass:
					cmd = scr
				case scr != "":
					if v = g.check(cmd); v == notAllowed { // 屏幕内容更可信，白名单以它为准
						v = pass
					}
				case g.strict: // 说不清要执行什么
					v = notAllowed
				default:
					v = g.check(cmd)
				}
			} else {
				v = g.check(cmd)
			}
			if v != pass {
				g.line, g.esc = nil, 0
				return v, strings.TrimSpace(cmd)
			}
			g.line, g.dirty = nil, false
		case r == 3 || r == 21:
			g.line = nil
			g.dirty = g.dirty && r == 21 // 光标在中间时 Ctrl+U 只删左边
		case r == 8 || r == 127:
			if n := len(g.line); n > 0 {
				g.line = g.line[:n-1]
			}
		case r == 23:
			x := strings.TrimRight(string(g.line), " ")
			g.line = []rune(x[:strings.LastIndex(x, " ")+1])
		case r == 24 && g.strict: // Ctrl+X Ctrl+E 会打开编辑器再执行
			send([]byte(s[from:i]))
			from = i + 1
		case r < 32:
			g.dirty = true
		case len(g.line) < 4096:
			g.line = append(g.line, r)
		}
	}
	send([]byte(s[from:]))
	return pass, ""
}

// killLine 清掉已经键入、还没执行的一行。PowerShell 默认不认 Ctrl+U，只发 Ctrl+C
func killLine(kind string) []byte {
	if kind == "terminal" && runtime.GOOS == "windows" {
		return []byte{3}
	}
	return []byte{5, 21, 3}
}

/* ---- 等待审批 ---- */

func (l *link) review(ev func(string, string), cmd string) (string, chan bool) {
	b := make([]byte, 8)
	rand.Read(b)
	id, ch := hex.EncodeToString(b), make(chan bool, 1)
	l.rmu.Lock()
	if l.reviews == nil {
		l.reviews = map[string]chan bool{}
	}
	l.reviews[id] = ch
	l.rmu.Unlock()
	ev("cmd_review", id+"\n"+cmd)
	return id, ch
}
func (l *link) forget(id string) {
	l.rmu.Lock()
	delete(l.reviews, id)
	l.rmu.Unlock()
}
func (l *link) decide(id string, ok bool) {
	l.rmu.Lock()
	ch := l.reviews[id]
	delete(l.reviews, id)
	l.rmu.Unlock()
	if ch != nil {
		ch <- ok
	}
}
