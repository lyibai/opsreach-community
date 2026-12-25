// Package platform 屏幕采集与输入注入（C 实现见 plat_linux.c / plat_windows.c）
package platform

/*
#cgo linux LDFLAGS: -lX11 -lXext -lXtst -lXfixes -lXdamage -lXrandr
#cgo windows LDFLAGS: -ld3d11 -ldxgi -lgdi32 -luser32 -lole32
#include "plat.h"
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

type Display struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}

func Displays() []Display {
	var b [64]C.int
	n := int(C.or_displays(&b[0], 16))
	r := make([]Display, 0, n)
	for i := 0; i < n; i++ {
		r = append(r, Display{int(b[i*4]), int(b[i*4+1]), int(b[i*4+2]), int(b[i*4+3])})
	}
	return r
}

type Capture struct {
	c          *C.or_cap
	X, Y, W, H int
	Kind       string
}

func OpenCapture(i int) (*Capture, error) {
	c := C.or_cap_open(C.int(i))
	if c == nil {
		return nil, errors.New("无法采集屏幕（没有图形桌面或权限不足）")
	}
	var x, y, w, h C.int
	C.or_cap_size(c, &x, &y, &w, &h)
	return &Capture{c, int(x), int(y), int(w), int(h), C.GoString(C.or_cap_kind(c))}, nil
}

// Next 返回 1=新画面 0=超时 -1=需重开
func (c *Capture) Next(ms int) (int, unsafe.Pointer, int) {
	var p *C.uint8_t
	var st C.int
	r := C.or_cap_next(c.c, C.int(ms), &p, &st)
	return int(r), unsafe.Pointer(p), int(st)
}

type Cursor struct {
	X, Y, HX, HY, W, H int
	Visible            bool
	ID                 uint64
	RGBA               []byte // 仅形状变化时非空
}

func (c *Capture) Cursor() Cursor {
	var o C.or_cursor
	ch := C.or_cap_cursor(c.c, &o)
	r := Cursor{X: int(o.x), Y: int(o.y), HX: int(o.hx), HY: int(o.hy), W: int(o.w), H: int(o.h), Visible: o.visible != 0, ID: uint64(o.id)}
	if ch != 0 && o.rgba != nil {
		r.RGBA = C.GoBytes(unsafe.Pointer(o.rgba), o.w*o.h*4)
	}
	return r
}
func (c *Capture) Close() { C.or_cap_close(c.c); c.c = nil }

// Modes 可选分辨率
func Modes(disp int) [][2]int {
	var b [128]C.int
	n := int(C.or_modes(C.int(disp), &b[0], 64))
	r := make([][2]int, 0, n)
	for i := 0; i < n; i++ {
		r = append(r, [2]int{int(b[i*2]), int(b[i*2+1])})
	}
	return r
}
func SetMode(disp, w, h int) bool { return C.or_set_mode(C.int(disp), C.int(w), C.int(h)) != 0 }
func Privacy(on bool) bool        { return C.or_privacy(cb(on)) != 0 }
func BlockInput(on bool) bool     { return C.or_block_input(cb(on)) != 0 }

// Pen 在屏幕最上层画一段标注线，不影响鼠标点击
func Pen(x0, y0, x1, y1, rgb, w int) {
	penMu.Lock()
	defer penMu.Unlock()
	C.or_pen(C.int(x0), C.int(y0), C.int(x1), C.int(y1), C.uint32_t(rgb), C.int(w))
}
func PenClear() {
	penMu.Lock()
	defer penMu.Unlock()
	C.or_pen_clear()
}

var penMu sync.Mutex

func InputSync()         { C.or_input_sync() }
func MouseMove(x, y int) { C.or_mouse_move(C.int(x), C.int(y)) }
func MouseButton(b int, down bool) {
	C.or_mouse_button(C.int(b), cb(down))
}
func Wheel(dx, dy int) { C.or_wheel(C.int(dx), C.int(dy)) }
func Text(s string) {
	for _, r := range s {
		C.or_text(C.uint32_t(r))
	}
}
func Key(code string, down bool) bool {
	k := keycode(code)
	if k == 0 {
		return false
	}
	C.or_key(C.int(k), cb(down))
	return true
}
func cb(b bool) C.int {
	if b {
		return 1
	}
	return 0
}
