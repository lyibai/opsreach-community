// Package audio 声音：采集本机正在播放的声音（Windows 用 WASAPI 环回，Linux 用 PulseAudio/PipeWire 监听源），Opus 编解码（BSD 许可）
package audio

/*
#cgo CFLAGS: -O2
#cgo linux CFLAGS: -I${SRCDIR}/../../../deps/linux/include/opus
#cgo windows CFLAGS: -I${SRCDIR}/../../../deps/windows/include/opus
#cgo linux LDFLAGS: -L${SRCDIR}/../../../deps/linux/lib -lopus -lm
#cgo windows LDFLAGS: -L${SRCDIR}/../../../deps/windows/lib -lopus -lole32
#include <opus.h>
static int or_oset(OpusEncoder *e, int bitrate, int cx) {
  opus_encoder_ctl(e, OPUS_SET_COMPLEXITY(cx)); opus_encoder_ctl(e, OPUS_SET_VBR(1)); return opus_encoder_ctl(e, OPUS_SET_BITRATE(bitrate));
}
*/
import "C"

import (
	"errors"
	"unsafe"
)

const (
	Rate  = 48000
	Frame = 960 // 每帧 20 毫秒，双声道交错
)

type Encoder struct {
	e   *C.OpusEncoder
	buf [1500]byte
}

func NewEncoder(bitrate int) (*Encoder, error) {
	var er C.int
	e := C.opus_encoder_create(Rate, 2, C.OPUS_APPLICATION_AUDIO, &er)
	if e == nil || er != 0 {
		return nil, errors.New("声音编码器初始化失败")
	}
	C.or_oset(e, C.int(bitrate), 6)
	return &Encoder{e: e}, nil
}
func (e *Encoder) Bitrate(n int) { C.or_oset(e.e, C.int(n), 6) }
func (e *Encoder) Encode(pcm []int16) []byte {
	n := C.opus_encode(e.e, (*C.opus_int16)(unsafe.Pointer(&pcm[0])), Frame, (*C.uchar)(&e.buf[0]), C.opus_int32(len(e.buf)))
	if n <= 0 {
		return nil
	}
	return append([]byte(nil), e.buf[:n]...)
}
func (e *Encoder) Close() { C.opus_encoder_destroy(e.e) }

// Decoder 解操作者的麦克风（单声道送来也按双声道解）
type Decoder struct{ d *C.OpusDecoder }

func NewDecoder() (*Decoder, error) {
	var er C.int
	d := C.opus_decoder_create(Rate, 2, &er)
	if d == nil || er != 0 {
		return nil, errors.New("声音解码器初始化失败")
	}
	return &Decoder{d}, nil
}
func (d *Decoder) Decode(b []byte) []int16 {
	pcm := make([]int16, 5760*2)
	if len(b) == 0 {
		return nil
	}
	n := C.opus_decode(d.d, (*C.uchar)(&b[0]), C.opus_int32(len(b)), (*C.opus_int16)(unsafe.Pointer(&pcm[0])), 5760, 0)
	if n <= 0 {
		return nil
	}
	return pcm[:int(n)*2]
}
func (d *Decoder) Close() { C.opus_decoder_destroy(d.d) }

// Silent 整帧接近零：不必编码也不必发送
func Silent(pcm []int16) bool {
	for _, v := range pcm {
		if v > 3 || v < -3 {
			return false
		}
	}
	return true
}
