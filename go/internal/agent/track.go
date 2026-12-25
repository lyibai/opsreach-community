package agent

import (
	"strings"
	"unicode/utf8"
)

// lineTrack 从终端回显还原实际执行的命令：键入时记下提示符，回车换行时取当前行减去提示符。
// 这样能识别历史调用、Tab 补全和行内修改；不回显的内容（密码）取不到，也就不会被记录。全屏程序（vim 等）里不记。
type lineTrack struct {
	emit    func(string)
	cols    int
	line    []rune
	pos     int
	row     int // ConPTY 用绝对坐标重绘
	esc     int
	csi     []byte
	osc     bool
	alt     bool
	rest    []byte
	typing  bool
	prompt  string
	typed   []rune
	inEsc   int
	pending []typedLine
	seen    int
}
type typedLine struct {
	prompt, typed string
	known         bool // 键入时已看到提示符
	miss          int
}

func (t *lineTrack) in(b []byte) {
	if t.alt {
		t.typed, t.typing = nil, false
		return
	}
	for _, r := range string(b) {
		switch {
		case t.inEsc == 1:
			t.inEsc = 0
			if r == '[' || r == 'O' {
				t.inEsc = 2
			}
			continue
		case t.inEsc == 2:
			if r >= 0x40 && r <= 0x7e {
				t.inEsc = 0
			}
			continue
		}
		if !t.typing && r != '\r' && r != '\n' {
			t.typing, t.prompt = true, string(t.line)
		}
		switch {
		case r == 0x1b:
			t.inEsc = 1
		case r == '\r' || r == '\n':
			if !t.typing { // 直接按回车
				if t.prompt = string(t.line); strings.TrimSpace(t.prompt) == "" {
					continue
				}
				t.typing = true
			}
			if len(t.pending) < 200 {
				t.pending = append(t.pending, typedLine{prompt: t.prompt, typed: string(t.typed), known: t.typing})
			}
			t.typing, t.typed = false, nil
		case r == 3 || r == 4 || r == 21:
			t.typed = nil
			if r == 3 {
				t.typing, t.pending = false, nil
			}
		case r == 8 || r == 127:
			if n := len(t.typed); n > 0 {
				t.typed = t.typed[:n-1]
			}
		case r >= 32 && len(t.typed) < 4096:
			t.typed = append(t.typed, r)
		}
	}
}

// current 当前行里提示符之后的内容，即按下回车会执行的命令
func (t *lineTrack) current() string {
	s := strings.TrimRight(string(t.line), " ")
	p := strings.TrimRight(t.prompt, " ")
	if !t.typing || !strings.HasPrefix(s, p) {
		return ""
	}
	return strings.TrimSpace(s[len(p):])
}

func (t *lineTrack) out(b []byte) {
	t.seen += len(b)
	if len(t.rest) > 0 {
		b = append(t.rest, b...)
		t.rest = nil
	}
	for len(b) > 0 {
		if !utf8.FullRune(b) {
			t.rest = append([]byte(nil), b...)
			return
		}
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		t.put(r)
	}
}

func (t *lineTrack) put(r rune) {
	switch t.esc {
	case 1:
		t.esc = 0
		switch r {
		case '[':
			t.esc, t.csi = 2, t.csi[:0]
		case ']', 'P', '^', '_':
			t.esc = 3
		case '(', ')':
			t.esc = 4
		}
		return
	case 2:
		if r >= 0x40 && r <= 0x7e {
			t.esc = 0
			t.ctl(byte(r))
		} else if len(t.csi) < 40 {
			t.csi = append(t.csi, byte(r))
		}
		return
	case 3:
		if r == 7 {
			t.esc = 0
		} else if r == 0x1b {
			t.esc = 4
		}
		return
	case 4:
		t.esc = 0
		return
	}
	switch {
	case r == 0x1b:
		t.esc = 1
	case r == '\n':
		t.done()
		t.row++
	case r == '\r':
		if t.cols > 0 {
			t.pos = t.pos / t.cols * t.cols
		} else {
			t.pos = 0
		}
	case r == 8:
		t.pos = max(0, t.pos-1)
	case r == '\t':
		t.pos = (t.pos/8 + 1) * 8
	case r >= 32 && r != 127 && !t.alt && t.pos < 8192:
		for len(t.line) <= t.pos {
			t.line = append(t.line, ' ')
		}
		t.line[t.pos] = r
		t.pos++
	}
}

func (t *lineTrack) ctl(c byte) {
	s := string(t.csi)
	if strings.HasPrefix(s, "?") {
		if s == "?1049" || s == "?47" || s == "?1047" {
			t.alt = c == 'h'
			t.line, t.pos, t.pending, t.typing = nil, 0, nil, false
		}
		return
	}
	var a [2]int
	for i, p := range strings.SplitN(s, ";", 3) {
		if i < 2 {
			for _, d := range p {
				if d >= '0' && d <= '9' && a[i] < 10000 {
					a[i] = a[i]*10 + int(d-'0')
				}
			}
		}
	}
	n := max(1, a[0])
	end := len(t.line)
	switch c {
	case 'C':
		t.pos += min(n, 8192)
	case 'D':
		t.pos = max(0, t.pos-n)
	case 'A':
		if t.cols > 0 && t.pos >= t.cols {
			t.pos = max(0, t.pos-n*t.cols)
		}
	case 'G':
		t.pos = n - 1
	case 'H', 'f':
		if t.row != 0 && n != t.row {
			t.line = nil
		}
		t.row, t.pos = n, max(1, a[1])-1
	case 'K', 'J':
		if a[0] == 0 && t.pos < end {
			t.line = t.line[:t.pos]
		} else if a[0] >= 2 {
			t.line = nil
		}
	case 'P':
		if t.pos < end {
			t.line = append(t.line[:t.pos], t.line[min(end, t.pos+n):]...)
		}
	case '@':
		if t.pos < end {
			t.line = append(t.line[:t.pos], append([]rune(strings.Repeat(" ", min(n, 500))), t.line[t.pos:]...)...)
		}
	}
}

func (t *lineTrack) done() {
	line := strings.TrimRight(string(t.line), " ")
	t.line, t.pos = nil, 0
	if len(t.pending) == 0 || t.alt {
		return
	}
	n, cmd := -1, ""
	for i, p := range t.pending {
		typed, prompt := strings.TrimSpace(p.typed), strings.TrimRight(p.prompt, " ")
		if typed != "" && strings.HasSuffix(line, typed) {
			n, cmd = i, typed
			break
		}
		if p.known && prompt != "" && strings.HasPrefix(line, prompt) {
			n, cmd = i, strings.TrimSpace(line[len(prompt):])
			break
		}
		if !p.known || prompt != "" { // 只有没提示符、没回显的输入（多半是密码）才越过去看下一条
			break
		}
	}
	if n < 0 { // 粘贴多行时，前一条命令的输出会夹在中间
		if t.pending[0].miss++; t.pending[0].miss < 200 {
			return
		}
		n = 0
	}
	t.pending = t.pending[n+1:]
	if cmd != "" {
		if len(cmd) > 2000 {
			cmd = cmd[:2000]
		}
		t.emit(strings.ToValidUTF8(cmd, ""))
	}
}
