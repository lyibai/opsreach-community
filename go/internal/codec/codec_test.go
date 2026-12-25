package codec

import (
	"math/rand"
	"testing"
	"unsafe"
)

// 切回看过的画面：引用历史槽应当几乎不花流量
func TestSceneReuse(t *testing.T) {
	const w, h = 1280, 720
	n := (w + 63) / 64 * ((h + 63) / 64)
	scene := func(seed int64) []byte {
		r := rand.New(rand.NewSource(seed))
		b := make([]byte, w*h*4)
		for i := range b {
			b[i] = 250
		}
		for k := 0; k < 9000; k++ { // 模拟文字：密集的小黑块
			x, y := r.Intn(w-6), r.Intn(h/12)*12
			for yy := y; yy < min(y+1+r.Intn(9), h); yy++ {
				for xx := x; xx < x+2; xx++ {
					o := (yy*w + xx) * 4
					b[o], b[o+1], b[o+2] = 30, byte(k%90), 20
				}
			}
		}
		return b
	}
	a, b := scene(1), scene(2)
	e, err := Open("av1-444", w, h, 4, 9)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	enc := func(p []byte, mask []byte, q int, key bool, ref, dst int) int {
		d, _, err := e.Encode(unsafe.Pointer(&p[0]), w*4, nil, mask, q, key, ref, dst)
		if err != nil {
			t.Fatal(err)
		}
		return len(d)
	}
	k := enc(a, nil, 20, true, 0, 0)
	sw := enc(b, nil, 20, false, 0, 1)
	back := enc(a, make([]byte, n), 20, false, 0, 0)
	t.Logf("关键帧 %d，切到新画面 %d，切回旧画面 %d 字节", k, sw, back)
	if back > 400 || sw < 20*back {
		t.Fatalf("没有复用历史画面: %d / %d", back, sw)
	}
	h1, h2 := make([]uint64, n), make([]uint64, n)
	Hash(a, w, h, nil, h1)
	a[(300*w+700)*4]++
	Hash(a, w, h, nil, h2)
	d := 0
	for i := range h1 {
		if h1[i] != h2[i] {
			d++
		}
	}
	if d != 1 {
		t.Fatalf("改一个像素应只影响一块，实际 %d", d)
	}
}
