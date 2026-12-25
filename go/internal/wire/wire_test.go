package wire

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestPack(t *testing.T) {
	a := append([]byte{Term}, bytes.Repeat([]byte("drwxr-xr-x root root 4096 Dec 23 file\r\n"), 100)...)
	z := Pack(a)
	if z[0] != Zip || len(z) > len(a)/5 {
		t.Fatalf("%d -> %d", len(a), len(z))
	}
	if o, err := Unpack(z); err != nil || !bytes.Equal(o, a) {
		t.Fatal(err)
	}
	r := make([]byte, 5000)
	rand.Read(r)
	r[0] = File
	if !bytes.Equal(Pack(r), r) {
		t.Fatal("随机数据不应压缩")
	}
	big := Pack(append([]byte{JSON}, make([]byte, 17<<20)...)) // 压缩炸弹
	if _, err := Unpack(big); err == nil {
		t.Fatal("应拒绝过大的内容")
	}
	if _, err := Unpack(append([]byte{Zip}, z...)); err == nil {
		t.Fatal("应拒绝坏数据")
	}
}
