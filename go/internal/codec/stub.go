//go:build !cgo

package codec

import (
	"errors"
	"unsafe"
)

const Slots = 8

type Encoder struct{}

func Open(string, int, int, int, int) (*Encoder, error) { return nil, errors.New("unsupported") }
func (e *Encoder) Encode(unsafe.Pointer, int, []byte, []byte, int, bool, int, int) ([]byte, bool, error) {
	return nil, false, errors.New("unsupported")
}
func Hash([]byte, int, int, []byte, []uint64)                {}
func (e *Encoder) SetSpeed(int)                              {}
func (e *Encoder) Close()                                    {}
func Diff(unsafe.Pointer, int, []byte, int, int, []byte) int { return 0 }
