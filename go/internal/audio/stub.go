//go:build !cgo

package audio

import "errors"

const (
	Rate  = 48000
	Frame = 960
)

type Encoder struct{}
type Decoder struct{}

func NewEncoder(int) (*Encoder, error)   { return nil, errors.New("unsupported") }
func (e *Encoder) Bitrate(int)           {}
func (e *Encoder) Encode([]int16) []byte { return nil }
func (e *Encoder) Close()                {}
func NewDecoder() (*Decoder, error)      { return nil, errors.New("unsupported") }
func (d *Decoder) Decode([]byte) []int16 { return nil }
func (d *Decoder) Close()                {}
func Silent([]int16) bool                { return true }
