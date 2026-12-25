package agent

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"
)

func TestDIB(t *testing.T) {
	im := image.NewNRGBA(image.Rect(0, 0, 7, 5))
	for i := range im.Pix {
		im.Pix[i] = byte(i * 7)
		if i%4 == 3 {
			im.Pix[i] = 255
		}
	}
	var b bytes.Buffer
	png.Encode(&b, im)
	o, err := png.Decode(bytes.NewReader(dibToPNG(pngToDIB(b.Bytes()))))
	if err != nil {
		t.Fatal(err)
	}
	for y := 0; y < 5; y++ {
		for x := 0; x < 7; x++ {
			if color.NRGBAModel.Convert(o.At(x, y)) != im.At(x, y) {
				t.Fatalf("%d,%d %v %v", x, y, o.At(x, y), im.At(x, y))
			}
		}
	}
	if dibToPNG(make([]byte, 60)) != nil || dibToPNG(nil) != nil || pngToDIB([]byte("x")) != nil {
		t.Fatal("坏数据应返回空")
	}
}
