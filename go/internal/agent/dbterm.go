package agent

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	_ "github.com/go-mysql-org/go-mysql/driver"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
)

// 数据库控制台：客户端内置在受控端里，操作者拿不到网关的 shell，也看不到数据库密码。
// 语句逐条过高危规则并记入命令审计。

const maxRows = 1000

type dbConn interface {
	run(ctx context.Context, q string, w io.Writer) error
	complete(buf string) bool // 语句是否已写完，未写完继续读下一行
	Close() error
}

type sqlDB struct {
	kind string
	db   *sql.DB
	c    *sql.Conn
	lang string
}

func openDB(ctx context.Context, kind string, o SSHOpts, lang string) (dbConn, string, error) {
	addr, auth := net.JoinHostPort(o.Host, itoa(o.Port)), url.UserPassword(o.User, o.Pass)
	if kind == "redis" {
		return openRedis(ctx, addr, o, lang)
	}
	var drv, dsn, ver string
	switch kind {
	case "postgres":
		drv, ver = "pgx", "SELECT split_part(version(),' on ',1)"
		dsn = (&url.URL{Scheme: "postgres", User: auth, Host: addr, Path: "/" + pickStr(o.DB, "postgres"), RawQuery: "sslmode=prefer&connect_timeout=12&default_query_exec_mode=simple_protocol"}).String()
	case "sqlserver":
		drv, ver = "sqlserver", "SELECT LEFT(Asia/SeoulVERSION,60)"
		dsn = (&url.URL{Scheme: "sqlserver", User: auth, Host: addr, RawQuery: url.Values{"database": {pickStr(o.DB, "master")}, "encrypt": {"false"}, "TrustServerCertificate": {"true"}, "dial timeout": {"12"}}.Encode()}).String()
	default:
		drv, ver = "mysql", "SELECT CONCAT('MySQL ',VERSION())"
		dsn = o.User + ":" + o.Pass + "@" + addr + "/" + o.DB
		dsn = "mysql://" + url.QueryEscape(o.User) + ":" + url.QueryEscape(o.Pass) + "@" + addr + "/" + url.PathEscape(o.DB) // go-mysql 按 URL 解析
	}
	db, err := sql.Open(drv, dsn)
	if err != nil {
		return nil, "", err
	}
	cc, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c, err := db.Conn(cc)
	if err == nil {
		err = c.PingContext(cc)
	}
	if err != nil {
		db.Close()
		return nil, "", scrub(err, o.Pass)
	}
	v := ""
	c.QueryRowContext(cc, ver).Scan(&v)
	return &sqlDB{kind, db, c, lang}, v, nil
}

func pickStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// scrub 有的驱动把连接串写进错误信息
func scrub(err error, pass string) error {
	s := err.Error()
	if pass != "" {
		s = strings.NewReplacer(pass, "***", url.QueryEscape(pass), "***").Replace(s)
	}
	return errors.New(s)
}

func (d *sqlDB) Close() error { d.c.Close(); return d.db.Close() }

// complete 语句以引号和注释之外的分号结尾；反斜杠命令、USE 和 SQL Server 的 GO 单独一行即可
func (d *sqlDB) complete(b string) bool {
	s := strings.TrimSpace(b)
	if s == "" || s[0] == '\\' {
		return true
	}
	if d.kind == "sqlserver" && strings.EqualFold(s[strings.LastIndexByte(s, '\n')+1:], "go") {
		return true
	}
	return sqlEnd(s)
}

func sqlEnd(s string) bool {
	last := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' && c != '`' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return false
			}
			i = j
			last = c
		case c == '-' && i+1 < len(s) && s[i+1] == '-':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(s) && s[i+1] == '*':
			j := strings.Index(s[i+2:], "*/")
			if j < 0 {
				return false
			}
			i += j + 3
		case c != ' ' && c != '\t' && c != '\n' && c != '\r':
			last = c
		}
	}
	return last == ';'
}

var meta = map[string]map[string]string{
	"postgres": {`\l`: "SELECT datname AS name, pg_size_pretty(pg_database_size(oid)) AS size FROM pg_database WHERE has_database_privilege(oid,'CONNECT') ORDER BY 1", `\dt`: "SELECT schemaname AS schema, tablename AS name, tableowner AS owner FROM pg_tables WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY 1,2",
		`\d`: "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns WHERE table_name='%s' ORDER BY ordinal_position", `\du`: "SELECT rolname, rolsuper, rolcanlogin FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%%' ORDER BY 1"},
	"mysql": {`\l`: "SHOW DATABASES", `\dt`: "SHOW TABLES", `\d`: "DESCRIBE `%s`", `\du`: "SELECT user, host FROM mysql.user ORDER BY 1,2"},
	"sqlserver": {`\l`: "SELECT name, state_desc FROM sys.databases ORDER BY 1", `\dt`: "SELECT s.name AS [schema], t.name FROM sys.tables t JOIN sys.schemas s ON s.schema_id=t.schema_id ORDER BY 1,2",
		`\d`: "SELECT COLUMN_NAME, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH AS LEN, IS_NULLABLE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME='%s' ORDER BY ORDINAL_POSITION", `\du`: "SELECT name, type_desc FROM sys.server_principals WHERE type IN ('S','U') ORDER BY 1"},
}

func (d *sqlDB) run(ctx context.Context, q string, w io.Writer) error {
	q = strings.TrimSpace(q)
	if q[0] == '\\' {
		f := strings.Fields(strings.TrimRight(q, "; "))
		m, ok := meta[d.kind][f[0]]
		if f[0] == `\d` && len(f) == 1 {
			m = meta[d.kind][`\dt`]
		} else if f[0] == `\d` {
			m = fmt.Sprintf(m, strings.NewReplacer("'", "", "`", "", `\`, "").Replace(f[1]))
		} else {
			m = strings.ReplaceAll(m, "%%", "%")
		}
		if !ok {
			fmt.Fprint(w, T(d.lang, "可用命令：\\l 数据库　\\dt 表　\\d 表名 看结构　\\du 用户　\\q 退出。语句以分号结束，Ctrl+C 取消。")+"\n")
			return nil
		}
		q = m
	}
	if d.kind == "sqlserver" {
		if i := strings.LastIndexByte(q, '\n') + 1; strings.EqualFold(strings.TrimSpace(q[i:]), "go") {
			q = q[:i]
		}
	}
	q = strings.TrimRight(q, "; \t\r\n")
	if q == "" {
		return nil
	}
	t := time.Now()
	h := strings.ToLower(strings.TrimLeft(stripComments(q), "( \t\r\n"))
	isq := strings.Contains(h, "returning") || (d.kind == "sqlserver" && strings.Contains(h, " output "))
	for _, k := range []string{"select", "show", "with", "explain", "desc", "values", "table", "call", "exec", "check", "analyze", "sp_", "fetch"} {
		isq = isq || strings.HasPrefix(h, k)
	}
	if !isq {
		r, err := d.c.ExecContext(ctx, q)
		if err != nil {
			return err
		}
		n, err := r.RowsAffected()
		if err != nil || n < 0 {
			n = 0
		}
		fmt.Fprintf(w, T(d.lang, "完成，影响 %d 行（%.3f 秒）")+"\n", n, time.Since(t).Seconds())
		return nil
	}
	rs, err := d.c.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rs.Close()
	for {
		cols, _ := rs.Columns()
		if len(cols) > 0 {
			var out [][]string
			more := false
			for rs.Next() {
				if len(out) >= maxRows {
					more = true
					break
				}
				v, p := make([]any, len(cols)), make([]any, len(cols))
				for i := range v {
					p[i] = &v[i]
				}
				if err := rs.Scan(p...); err != nil {
					return err
				}
				r := make([]string, len(cols))
				for i := range v {
					r[i] = cell(v[i])
				}
				out = append(out, r)
			}
			if err := rs.Err(); err != nil {
				return err
			}
			table(w, cols, out)
			if more {
				fmt.Fprintf(w, T(d.lang, "只显示前 %d 行，请加条件缩小范围")+"\n", maxRows)
				return nil
			}
			fmt.Fprintf(w, T(d.lang, "%d 行（%.3f 秒）")+"\n", len(out), time.Since(t).Seconds())
		}
		if !rs.NextResultSet() {
			return rs.Err()
		}
	}
}

func stripComments(s string) string {
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "--") {
			i := strings.IndexByte(s, '\n')
			if i < 0 {
				return ""
			}
			s = s[i:]
		} else if strings.HasPrefix(s, "/*") {
			i := strings.Index(s, "*/")
			if i < 0 {
				return ""
			}
			s = s[i+2:]
		} else {
			return s
		}
	}
}

func cell(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return "0x" + hex.EncodeToString(x[:min(len(x), 64)])
	case time.Time:
		return x.Format("2006-01-02 15:04:05.999999")
	}
	return fmt.Sprint(v)
}

func runeW(r rune) int {
	if r >= 0x1100 && (r <= 0x115f || (r >= 0x2e80 && r <= 0xa4cf) || (r >= 0xac00 && r <= 0xd7a3) || (r >= 0xf900 && r <= 0xfaff) || (r >= 0xfe30 && r <= 0xfe6f) || (r >= 0xff00 && r <= 0xff60) || (r >= 0xffe0 && r <= 0xffe6) || (r >= 0x1f300 && r <= 0x1faff) || r >= 0x20000) {
		return 2
	}
	return 1
}
func strW(s string) (n int) {
	for _, r := range s {
		n += runeW(r)
	}
	return
}

// clean 数据里的控制字符不能原样进终端，否则可以伪造屏幕内容
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 32 || (r >= 0x7f && r < 0xa0) {
			return '·'
		}
		return r
	}, strings.ToValidUTF8(s, "·"))
	if strW(s) > 80 {
		n := 0
		for i, r := range s {
			if n += runeW(r); n > 79 {
				return s[:i] + "…"
			}
		}
	}
	return s
}

func table(w io.Writer, cols []string, rows [][]string) {
	ws := make([]int, len(cols))
	for i := range cols {
		cols[i] = clean(cols[i])
		ws[i] = strW(cols[i])
	}
	for _, r := range rows {
		for i := range r {
			r[i] = clean(r[i])
			ws[i] = max(ws[i], strW(r[i]))
		}
	}
	b := bufio.NewWriter(w)
	defer b.Flush()
	line := func(r []string, a, z string) {
		for i, c := range r {
			fmt.Fprint(b, " ", a, c, z, strings.Repeat(" ", ws[i]-strW(c)), " ")
			if i < len(r)-1 {
				b.WriteString("\x1b[90m│\x1b[0m")
			}
		}
		b.WriteString("\n")
	}
	line(cols, "\x1b[1m", "\x1b[0m")
	b.WriteString("\x1b[90m")
	for i, n := range ws {
		b.WriteString(strings.Repeat("─", n+2))
		if i < len(ws)-1 {
			b.WriteString("┼")
		}
	}
	b.WriteString("\x1b[0m\n")
	for _, r := range rows {
		line(r, "", "")
	}
}

/* ---- Redis ---- */
type redisConn struct {
	c net.Conn
	r *bufio.Reader
}

func openRedis(ctx context.Context, addr string, o SSHOpts, lang string) (dbConn, string, error) {
	c, err := (&net.Dialer{Timeout: 12 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	d := &redisConn{c, bufio.NewReader(c)}
	do := func(a ...string) error {
		var sb strings.Builder
		if err := d.do(ctx, a, &sb); err != nil {
			return err
		}
		if s := sb.String(); strings.HasPrefix(s, "(error)") {
			return errors.New(strings.TrimSpace(s))
		}
		return nil
	}
	if o.Pass != "" {
		a := []string{"AUTH", o.Pass}
		if o.User != "" {
			a = []string{"AUTH", o.User, o.Pass}
		}
		if err = do(a...); err != nil {
			c.Close()
			return nil, "", err
		}
	}
	if err = do("PING"); err == nil && o.DB != "" {
		err = do("SELECT", o.DB)
	}
	if err != nil {
		c.Close()
		return nil, "", err
	}
	return d, "Redis", nil
}
func (d *redisConn) Close() error { return d.c.Close() }
func (d *redisConn) complete(s string) bool {
	_, err := shellWords(s)
	return err == nil
}
func (d *redisConn) run(ctx context.Context, q string, w io.Writer) error {
	a, err := shellWords(q)
	if err != nil || len(a) == 0 {
		return err
	}
	switch strings.ToLower(a[0]) {
	case "subscribe", "psubscribe", "monitor", "ssubscribe":
		return errors.New("不支持持续输出的命令")
	}
	return d.do(ctx, a, w)
}
func (d *redisConn) do(ctx context.Context, a []string, w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(a))
	for _, s := range a {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(s), s)
	}
	d.c.SetDeadline(time.Now().Add(60 * time.Second))
	stop := context.AfterFunc(ctx, func() { d.c.SetDeadline(time.Now()) })
	defer stop()
	if _, err := io.WriteString(d.c, b.String()); err != nil {
		return err
	}
	n := 0
	return d.reply(w, "", &n)
}
func (d *redisConn) reply(w io.Writer, in string, n *int) error {
	s, err := d.r.ReadString('\n')
	if err != nil {
		return err
	}
	s = strings.TrimRight(s, "\r\n")
	if s == "" {
		return errors.New("bad reply")
	}
	pr := func(f string, a ...any) {
		if *n++; *n <= maxRows {
			fmt.Fprintf(w, f+"\n", a...)
		} else if *n == maxRows+1 {
			fmt.Fprintln(w, "…")
		}
	}
	switch s[0] {
	case '+':
		pr("%s", clean(s[1:]))
	case '-':
		pr("(error) %s", clean(s[1:]))
	case ':':
		pr("(integer) %s", clean(s[1:]))
	case '$':
		k, err := strconv.Atoi(s[1:])
		if err != nil || k > 64<<20 {
			return errors.New("bad reply")
		}
		if k < 0 {
			pr("(nil)")
			return nil
		}
		b := make([]byte, k+2)
		if _, err := io.ReadFull(d.r, b); err != nil {
			return err
		}
		v := string(b[:min(k, 4096)])
		if strings.Contains(v, "\n") && utf8.ValidString(v) { // INFO 之类的多行文本
			for _, l := range strings.Split(strings.TrimRight(v, "\r\n"), "\n") {
				pr("%s", clean(strings.TrimRight(l, "\r")))
			}
		} else {
			pr("%q", strings.ToValidUTF8(v, "·"))
		}
	case '*':
		k, err := strconv.Atoi(s[1:])
		if err != nil {
			return errors.New("bad reply")
		}
		if k <= 0 {
			pr("(empty)")
		}
		for i := 1; i <= k; i++ {
			fmt.Fprint(prefixIf(w, *n < maxRows), in, i, ") ")
			if err := d.reply(w, in+"   ", n); err != nil {
				return err
			}
		}
	default:
		return errors.New("bad reply")
	}
	return nil
}
func prefixIf(w io.Writer, ok bool) io.Writer {
	if ok {
		return w
	}
	return io.Discard
}

func shellWords(s string) (out []string, err error) {
	var cur []rune
	q, has := rune(0), false
	rs := []rune(strings.TrimSpace(s))
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case q != 0 && c == q:
			q = 0
		case q == '"' && c == '\\' && i+1 < len(rs):
			i++
			switch rs[i] {
			case 'n':
				cur = append(cur, '\n')
			case 't':
				cur = append(cur, '\t')
			default:
				cur = append(cur, rs[i])
			}
		case q != 0:
			cur = append(cur, c)
		case c == '"' || c == '\'':
			q, has = c, true
		case c == ' ' || c == '\t' || c == '\n':
			if has || len(cur) > 0 {
				out = append(out, string(cur))
			}
			cur, has = nil, false
		default:
			cur = append(cur, c)
		}
	}
	if q != 0 {
		return nil, errors.New("引号没有配对")
	}
	if has || len(cur) > 0 {
		out = append(out, string(cur))
	}
	return
}

/* ---- 行编辑 ---- */

// dbTTY 对外表现为终端：读到的是输出，写入的是按键
type dbTTY struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	keys   chan rune
	cancel context.CancelFunc
	ctx    context.Context
	brk    chan struct{}
}

func (t *dbTTY) Read(b []byte) (int, error) { return t.r.Read(b) }
func (t *dbTTY) Write(b []byte) (int, error) {
	for _, r := range string(b) {
		if r == 3 {
			select {
			case t.brk <- struct{}{}:
			default:
			}
		}
		select {
		case t.keys <- r:
		case <-t.ctx.Done():
			return 0, io.ErrClosedPipe
		}
	}
	return len(b), nil
}
func (t *dbTTY) Close() error    { t.cancel(); t.w.Close(); return t.r.Close() }
func (t *dbTTY) Resize(int, int) {}

type crlf struct{ w io.Writer }

func (c crlf) Write(b []byte) (int, error) {
	_, err := io.WriteString(c.w, strings.ReplaceAll(string(b), "\n", "\r\n"))
	return len(b), err
}

func dialDB(l *link, kind string, o SSHOpts, lang string, g *guard, ev func(string, string)) (tty, error) {
	ctx, cancel := context.WithCancel(l.ctx)
	d, ver, err := openDB(ctx, kind, o, lang)
	if err != nil {
		cancel()
		return nil, err
	}
	pr, pw := io.Pipe()
	t := &dbTTY{r: pr, w: pw, keys: make(chan rune, 65536), cancel: cancel, ctx: ctx, brk: make(chan struct{}, 1)}
	go func() {
		defer pw.Close()
		defer d.Close()
		w := crlf{pw}
		fmt.Fprintf(w, "%s\n", clean(ver))
		if kind != "redis" {
			fmt.Fprint(w, "\x1b[90m"+T(lang, "可用命令：\\l 数据库　\\dt 表　\\d 表名 看结构　\\du 用户　\\q 退出。语句以分号结束，Ctrl+C 取消。")+"\x1b[0m\n")
		}
		var hist []string
		buf := ""
		for ctx.Err() == nil {
			p := kind + "> "
			if buf != "" {
				p = strings.Repeat(" ", max(0, len(kind)-2)) + " -> "
			}
			s, ok, end := t.edit(p, hist)
			if end {
				return
			}
			if !ok {
				buf = ""
				continue
			}
			if buf += s; strings.TrimSpace(buf) == "" {
				buf = ""
				continue
			}
			switch strings.ToLower(strings.TrimRight(strings.TrimSpace(buf), ";")) {
			case "exit", "quit", `\q`:
				return
			}
			if !d.complete(buf) {
				buf += "\n"
				continue
			}
			q := strings.TrimSpace(buf)
			buf = ""
			if one := strings.Join(strings.Fields(q), " "); len(hist) == 0 || hist[len(hist)-1] != one {
				hist = append(hist, one)
			}
			switch g.check(q) {
			case blocked:
				ev("command_blocked", q)
				fmt.Fprint(w, strings.TrimLeft(T(lang, msgBlocked+"\r\n"), "\r\n"))
				continue
			case notAllowed:
				ev("command_blocked", q)
				fmt.Fprint(w, strings.TrimLeft(T(lang, msgNotAllowed+"\r\n"), "\r\n"))
				continue
			case needReview:
				for len(t.brk) > 0 {
					<-t.brk
				}
				id, ch := l.review(ev, q)
				fmt.Fprint(w, strings.TrimLeft(T(lang, msgReview+"\r\n"), "\r\n"))
				yes, gone := false, false
				select {
				case yes = <-ch:
				case <-t.brk:
					gone = true
				case <-time.After(reviewWait):
					gone = true
				case <-ctx.Done():
					return
				}
				if gone {
					l.forget(id)
					ev("cmd_cancel", id)
				}
				if !yes {
					fmt.Fprint(w, strings.TrimLeft(T(lang, "\r\n\x1b[41;97m 已驳回 \x1b[0m\x1b[31m 命令未执行\x1b[0m\r\n"), "\r\n"))
					continue
				}
			}
			ev("cmd", q)
			for len(t.brk) > 0 {
				<-t.brk
			}
			qc, stop := context.WithCancel(ctx)
			go func() {
				select {
				case <-t.brk:
					stop()
				case <-qc.Done():
				}
			}()
			err := d.run(qc, q, w)
			stop()
			if err != nil {
				fmt.Fprintf(w, "\x1b[31m%s\x1b[0m\n", clean(T(lang, scrub(err, o.Pass).Error())))
				if _, r := d.(*redisConn); r || errors.Is(err, sql.ErrConnDone) || strings.Contains(err.Error(), "bad connection") || strings.Contains(err.Error(), "conn closed") { // 取消或断线后重连，保证后面还能用
					d.Close()
					n, _, e := openDB(ctx, kind, o, lang)
					if e != nil {
						fmt.Fprintf(w, "\x1b[31m%s\x1b[0m\n", clean(e.Error()))
						return
					}
					d = n
				}
			}
		}
	}()
	return t, nil
}

// edit 读一行：支持左右移动、Home/End、历史、Ctrl+U/W/A/E/K。end 表示会话结束
func (t *dbTTY) edit(prompt string, hist []string) (s string, ok, end bool) {
	var l []rune
	pos, h, esc := 0, len(hist), ""
	draw := func() {
		tail := 0
		for _, r := range l[pos:] {
			tail += runeW(r)
		}
		out := "\r\x1b[K\x1b[36m" + prompt + "\x1b[0m" + string(l)
		if tail > 0 {
			out += fmt.Sprintf("\x1b[%dD", tail)
		}
		io.WriteString(t.w, out)
	}
	set := func(x string) { l = []rune(x); pos = len(l); draw() }
	draw()
	for {
		var r rune
		select {
		case r = <-t.keys:
		case <-t.ctx.Done():
			return "", false, true
		}
		if esc != "" {
			if esc += string(r); len(esc) == 2 && (r == '[' || r == 'O') {
				continue
			}
			if len(esc) > 2 && (r < 0x40 || r > 0x7e) && len(esc) < 12 {
				continue
			}
			switch esc[1:] {
			case "[A", "OA":
				if h > 0 {
					h--
					set(hist[h])
				}
			case "[B", "OB":
				if h < len(hist)-1 {
					h++
					set(hist[h])
				} else {
					h = len(hist)
					set("")
				}
			case "[C", "OC":
				pos = min(len(l), pos+1)
			case "[D", "OD":
				pos = max(0, pos-1)
			case "[H", "OH", "[1~":
				pos = 0
			case "[F", "OF", "[4~":
				pos = len(l)
			case "[3~":
				if pos < len(l) {
					l = append(l[:pos], l[pos+1:]...)
				}
			}
			esc = ""
			draw()
			continue
		}
		switch {
		case r == 0x1b:
			esc = "\x1b"
		case r == '\r' || r == '\n':
			io.WriteString(t.w, "\r\n")
			return string(l), true, false
		case r == 3:
			io.WriteString(t.w, "^C\r\n")
			return "", false, false
		case r == 4 && len(l) == 0:
			return "", false, true
		case r == 1:
			pos = 0
			draw()
		case r == 5:
			pos = len(l)
			draw()
		case r == 11:
			l = l[:pos]
			draw()
		case r == 21:
			l, pos = append([]rune(nil), l[pos:]...), 0
			draw()
		case r == 23:
			i := pos
			for i > 0 && l[i-1] == ' ' {
				i--
			}
			for i > 0 && l[i-1] != ' ' {
				i--
			}
			l, pos = append(l[:i], l[pos:]...), i
			draw()
		case r == 8 || r == 127:
			if pos > 0 {
				l = append(l[:pos-1], l[pos:]...)
				pos--
				draw()
			}
		case r == '\t':
			r = ' '
			fallthrough
		case r >= 32 && len(l) < 100000:
			l = append(l[:pos], append([]rune{r}, l[pos:]...)...)
			pos++
			if pos == len(l) {
				io.WriteString(t.w, string(r))
			} else {
				draw()
			}
		}
	}
}
