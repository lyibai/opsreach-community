// Package codec 屏幕编码：AV1（libaom）与 VP9（libvpx），均为 BSD 许可、免版税。
package codec

/*
#cgo CFLAGS: -O3 -march=x86-64-v2
#cgo linux CFLAGS: -I${SRCDIR}/../../../deps/linux/include
#cgo windows CFLAGS: -I${SRCDIR}/../../../deps/windows/include
#cgo linux LDFLAGS: -L${SRCDIR}/../../../deps/linux/lib -laom -lvpx -lm -lpthread
#cgo windows LDFLAGS: -L${SRCDIR}/../../../deps/windows/lib -laom -lvpx -static -lwinpthread
#include "codec.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

type Encoder struct {
	e *C.or_enc
}

// Open name: av1-444 av1-420 vp9-444 vp9-420
func Open(name string, w, h, threads, speed int) (*Encoder, error) {
	c, f := C.int(C.OR_AV1), C.int(0)
	if name[:3] == "vp9" {
		c = C.OR_VP9
	}
	if name[4:] == "444" {
		f = 1
	}
	e := C.or_open(c, C.int(w), C.int(h), f, C.int(threads), C.int(speed))
	if e == nil {
		return nil, errors.New("编码器初始化失败")
	}
	return &Encoder{e}, nil
}

// Slots 编码器里能同时保留的完整画面数（AV1 参考槽）
const Slots = 8

// Encode bgra 为 nil 时沿用上一帧画面（用于清晰化补发）；chg=源画面变化的块，mask=要编码的块，都为 nil 表示整帧；ref/dst 为参考槽与写入槽
func (e *Encoder) Encode(bgra unsafe.Pointer, stride int, chg, mask []byte, q int, key bool, ref, dst int) (data []byte, isKey bool, err error) {
	k, ik := C.int(0), C.int(0)
	if key {
		k = 1
	}
	var out *C.uint8_t
	n := C.or_encode(e.e, (*C.uint8_t)(bgra), C.int(stride), u8(chg), u8(mask), C.int(q), k, C.int(ref), C.int(dst), &out, &ik)
	if n < 0 {
		return nil, false, errors.New("编码失败")
	}
	if n == 0 {
		return nil, false, nil
	}
	return C.GoBytes(unsafe.Pointer(out), n), ik != 0, nil
}
func u8(b []byte) *C.uint8_t {
	if b == nil {
		return nil
	}
	return (*C.uint8_t)(&b[0])
}

// Hash 计算 mask 标出的块的内容指纹（mask 为 nil 表示全部）
func Hash(p []byte, w, h int, mask []byte, out []uint64) {
	C.or_hash(u8(p), C.int(w*4), C.int(w), C.int(h), u8(mask), (*C.uint64_t)(&out[0]))
}
func (e *Encoder) SetSpeed(s int) { C.or_set_speed(e.e, C.int(s)) }
func (e *Encoder) Close()         { C.or_close(e.e); e.e = nil }

// Diff 比较并同步到 prev，返回变化的 64x64 块数
func Diff(cur unsafe.Pointer, stride int, prev []byte, w, h int, dirty []byte) int {
	return int(C.or_diff((*C.uint8_t)(cur), C.int(stride), (*C.uint8_t)(&prev[0]), C.int(w*4), C.int(w), C.int(h), (*C.uint8_t)(&dirty[0])))
}
