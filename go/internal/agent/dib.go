package agent

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/png"
)

// Windows 剪贴板位图（CF_DIB）与 PNG 互转。独立成文件以便在任何系统上测试

func dibToPNG(d []byte) []byte {
	if len(d) < 40 {
		return nil
	}
	le := binary.LittleEndian
	hs, w, h := int(le.Uint32(d)), int(int32(le.Uint32(d[4:]))), int(int32(le.Uint32(d[8:])))
	bpp, comp, used := int(le.Uint16(d[14:])), le.Uint32(d[16:]), int(le.Uint32(d[32:]))
	up := h > 0
	if !up {
		h = -h
	}
	if hs < 40 || hs > 200 || w <= 0 || h <= 0 || w > 16384 || h > 16384 || (bpp != 24 && bpp != 32) || (comp != 0 && comp != 3) || used > 256 {
		return nil
	}
	off := hs + used*4
	if comp == 3 && hs == 40 {
		off += 12
	}
	st := (w*bpp/8 + 3) &^ 3
	if len(d) < off+st*h {
		return nil
	}
	im := image.NewNRGBA(image.Rect(0, 0, w, h))
	alpha := false
	for y := 0; y < h; y++ {
		s := y
		if up {
			s = h - 1 - y
		}
		p, o := d[off+s*st:], im.Pix[y*im.Stride:]
		for x := 0; x < w; x++ {
			i := x * bpp / 8
			o[x*4], o[x*4+1], o[x*4+2], o[x*4+3] = p[i+2], p[i+1], p[i], 255
			if bpp == 32 && p[i+3] != 0 {
				alpha = true
			}
		}
	}
	if alpha {
		for y := 0; y < h; y++ {
			s := y
			if up {
				s = h - 1 - y
			}
			for x := 0; x < w; x++ {
				im.Pix[y*im.Stride+x*4+3] = d[off+s*st+x*4+3]
			}
		}
	}
	var b bytes.Buffer
	if (&png.Encoder{CompressionLevel: png.BestSpeed}).Encode(&b, im) != nil {
		return nil
	}
	return b.Bytes()
}

func pngToDIB(b []byte) []byte {
	c, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || c.Width > 16384 || c.Height > 16384 || c.Width*c.Height > 100<<20 {
		return nil
	}
	im, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	w, h := c.Width, c.Height
	d := make([]byte, 40+w*h*4)
	le := binary.LittleEndian
	le.PutUint32(d, 40)
	le.PutUint32(d[4:], uint32(w))
	le.PutUint32(d[8:], uint32(h))
	le.PutUint16(d[12:], 1)
	le.PutUint16(d[14:], 32)
	le.PutUint32(d[20:], uint32(w*h*4))
	r := im.Bounds()
	for y := 0; y < h; y++ {
		o := d[40+(h-1-y)*w*4:]
		for x := 0; x < w; x++ {
			R, G, B, A := im.At(r.Min.X+x, r.Min.Y+y).RGBA()
			// 透明处垫白，多数程序不认 DIB 的透明通道
			f := func(v uint32) byte { return byte((v + 0xffff - A) >> 8) }
			o[x*4], o[x*4+1], o[x*4+2], o[x*4+3] = f(B), f(G), f(R), 255
		}
	}
	return d
}
