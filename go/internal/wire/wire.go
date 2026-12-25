// Package wire 会话数据通道的消息类型（每条消息首字节）
package wire

import (
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"sync"
)

const (
	Video = 1 // [1][flags][seq u32][ts u32][q u8] + 码流；flags bit0=关键帧 bit1=清晰化
	JSON  = 2 // [2] + JSON 文本
	Audio = 3 // [3][编码 u8：1=Opus 2=PCM s16le 24k 单声道] + 一帧声音；受控端→操作者为远程声音，操作者→受控端为喊话
	Term  = 4 // [4] + 终端字节
	File  = 5 // [5][id u32][offset u64] + 数据
	Zip   = 6 // [6] + deflate(一条完整的 JSON/Term/File 消息)；对端声明支持后才用，压不小就原样发
)

const VideoHead = 11

var zw = sync.Pool{New: func() any { w, _ := flate.NewWriter(nil, 5); return w }}

// Pack 能明显压小才压，否则返回原消息
func Pack(b []byte) []byte {
	if len(b) < 256 {
		return b
	}
	o := bytes.NewBuffer(make([]byte, 0, len(b)))
	o.WriteByte(Zip)
	w := zw.Get().(*flate.Writer)
	defer zw.Put(w)
	w.Reset(o)
	w.Write(b)
	w.Close()
	if o.Len() > len(b)*9/10 {
		return b
	}
	return o.Bytes()
}

const maxPlain = 16 << 20

// Unpack 解开 Zip 消息；其他类型原样返回
func Unpack(b []byte) ([]byte, error) {
	if len(b) == 0 || b[0] != Zip {
		return b, nil
	}
	r := flate.NewReader(bytes.NewReader(b[1:]))
	o, err := io.ReadAll(io.LimitReader(r, maxPlain+1))
	if err != nil {
		return nil, err
	}
	if len(o) == 0 || len(o) > maxPlain || o[0] == Zip || o[0] == Video {
		return nil, errors.New("bad zip")
	}
	return o, nil
}
