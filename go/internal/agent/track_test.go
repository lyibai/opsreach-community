package agent

import (
	"reflect"
	"testing"
)

func TestLineTrack(t *testing.T) {
	var got []string
	k := &lineTrack{cols: 40, emit: func(s string) { got = append(got, s) }}
	k.out([]byte("\x1b]0;title\x07\x1b[32mroot@h\x1b[0m:~# "))
	for _, c := range "ls -la" { // 逐字回显
		k.in([]byte(string(c)))
		k.out([]byte(string(c)))
	}
	k.in([]byte("\r"))
	k.out([]byte("\r\ntotal 0\r\nroot@h:~# "))
	k.in([]byte("\x1b[A")) // 上翻历史
	k.out([]byte("systemctl restart nginx"))
	k.in([]byte("\r"))
	k.out([]byte("\r\nroot@h:~# "))
	k.in([]byte("su\r"))
	k.out([]byte("su\r\nPassword: "))
	k.in([]byte("S3cret!\r")) // 不回显，不能记
	k.out([]byte("\r\nroot@h:~# "))
	k.in([]byte("cat /etc/ho\t"))
	k.out([]byte("cat /etc/hosts "))
	k.in([]byte("\r"))
	k.out([]byte("\r\nroot@h:~# "))
	k.in([]byte("echo a\recho b\r")) // 粘贴多行
	k.out([]byte("echo a\r\na\r\nroot@h:~# echo b\r\nb\r\nroot@h:~# "))
	k.in([]byte("vi x\r"))
	k.out([]byte("vi x\r\n\x1b[?1049hfile"))
	k.in([]byte(":q\r"))
	k.out([]byte("\r\n\x1b[?1049lroot@h:~# "))
	long := "printf 0123456789012345678901234567890123456789"
	k.in([]byte(long))
	k.out([]byte(long[:30] + " \r" + long[30:]))
	k.in([]byte("\r"))
	k.out([]byte("\r\n"))
	k.out([]byte("root@h:~# "))
	k.in([]byte("\r")) // 空回车
	k.out([]byte("\r\nroot@h:~# "))
	k.in([]byte("read -s P\r"))
	k.out([]byte("read -s P\r\n"))
	k.in([]byte("Hidden\r")) // 不回显，连换行都没有
	k.out([]byte("root@h:~# "))
	k.in([]byte("id\r"))
	k.out([]byte("id\r\n"))
	want := []string{"ls -la", "systemctl restart nginx", "su", "cat /etc/hosts", "echo a", "echo b", "vi x", long, "read -s P", "id"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
}
