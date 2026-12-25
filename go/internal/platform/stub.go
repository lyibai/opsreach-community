//go:build !cgo

// 轻量版（无图形依赖）：终端、文件、网关、诊断可用，没有远程桌面
package platform

import (
	"errors"
	"unsafe"
)

type Display struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
	H int `json:"h"`
}
type Capture struct {
	X, Y, W, H int
	Kind       string
}
type Cursor struct {
	X, Y, HX, HY, W, H int
	Visible            bool
	ID                 uint64
	RGBA               []byte
}

func Displays() []Display { return nil }
func OpenCapture(int) (*Capture, error) {
	return nil, errors.New("这台设备装的是轻量版，不含远程桌面")
}
func (c *Capture) Next(int) (int, unsafe.Pointer, int) { return -1, nil, 0 }
func (c *Capture) Cursor() Cursor                      { return Cursor{} }
func (c *Capture) Close()                              {}
func Modes(int) [][2]int                               { return nil }
func SetMode(int, int, int) bool                       { return false }
func Privacy(bool) bool                                { return false }
func BlockInput(bool) bool                             { return false }
func Pen(int, int, int, int, int, int)                 {}
func PenClear()                                        {}
func InputSync()                                       {}
func MouseMove(int, int)                               {}
func MouseButton(int, bool)                            {}
func Wheel(int, int)                                   {}
func Text(string)                                      {}
func Key(string, bool) bool                            { return false }

func Focus() {}
