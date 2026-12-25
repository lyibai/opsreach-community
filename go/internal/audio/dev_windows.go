package audio

/*
#include "wasapi_windows.h"
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"
)

type Source struct{ d *C.or_aud }

// OpenSource 之后的 Read 必须在同一个系统线程里调用
func OpenSource() (*Source, error) {
	runtime.LockOSThread()
	d := C.or_aud_open(1)
	if d == nil {
		return nil, errors.New("没有可用的声音输出设备")
	}
	return &Source{d}, nil
}
func (s *Source) Read(pcm []int16) error {
	if C.or_aud_read(s.d, (*C.int16_t)(unsafe.Pointer(&pcm[0])), Frame) != 0 {
		return errors.New("没有可用的声音输出设备")
	}
	return nil
}
func (s *Source) Close() { C.or_aud_close(s.d) }

type Sink struct{ d *C.or_aud }

func OpenSink() (*Sink, error) {
	runtime.LockOSThread()
	d := C.or_aud_open(0)
	if d == nil {
		return nil, errors.New("没有可用的声音输出设备")
	}
	return &Sink{d}, nil
}
func (s *Sink) Write(pcm []int16) error {
	if len(pcm) > 0 && C.or_aud_write(s.d, (*C.int16_t)(unsafe.Pointer(&pcm[0])), C.int(len(pcm)/2)) != 0 {
		return errors.New("没有可用的声音输出设备")
	}
	return nil
}
func (s *Sink) Close() { C.or_aud_close(s.d) }

// Mute 本机扬声器静音，恢复时还原成原来的状态
func Mute(on bool) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	v := C.int(0)
	if on {
		v = 1
	}
	return C.or_aud_mute(v) == 0
}
