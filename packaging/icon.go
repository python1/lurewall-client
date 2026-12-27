// SPDX-License-Identifier: AGPL-3.0-only

//go:build ignore

// Draws the app icon and writes icon.icns (Mac), icon.ico and icon.png (Windows).
// Run it in this folder: go run icon.go
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

// draw renders the hook on a rounded square. margin is the empty edge Macs expect.
func draw(size int, margin float64) []byte {
	im := image.NewNRGBA(image.Rect(0, 0, size, size))
	cover := func(d, px float64) float64 { return math.Max(0, math.Min(1, 0.5-d/px)) }
	px := 32 / (float64(size) * (1 - 2*margin)) // one pixel, in units of a 32 by 32 drawing
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			u := (float64(x) + 0.5 - margin*float64(size)) * px
			v := (float64(y) + 0.5 - margin*float64(size)) * px
			qx, qy := math.Abs(u-16)-9, math.Abs(v-16)-9
			box := math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - 7
			hook := math.Hypot(u-20, v-math.Max(6, math.Min(18, v))) // the shank
			if v >= 18 {
				hook = math.Min(hook, math.Abs(math.Hypot(u-15, v-18)-5))
			}
			hook = math.Min(hook, math.Hypot(u-10, v-18)) - 1.5
			h := cover(hook, px)
			mix := func(a, b float64) uint8 { return uint8(a + (b-a)*h + 0.5) }
			im.Set(x, y, color.NRGBA{mix(0x14, 0xff), mix(0x23, 0x7a), mix(0x2c, 0x45), uint8(255*cover(box, px) + 0.5)})
		}
	}
	var b bytes.Buffer
	if err := png.Encode(&b, im); err != nil {
		panic(err)
	}
	return b.Bytes()
}

func save(name string, b []byte) {
	if err := os.WriteFile(name, b, 0o644); err != nil {
		panic(err)
	}
}

func main() {
	var body bytes.Buffer
	for _, p := range []struct {
		kind string
		size int
	}{{"ic11", 32}, {"ic12", 64}, {"ic07", 128}, {"ic13", 256}, {"ic08", 256}, {"ic14", 512}, {"ic09", 512}, {"ic10", 1024}} {
		b := draw(p.size, 0.098)
		body.WriteString(p.kind)
		_ = binary.Write(&body, binary.BigEndian, uint32(len(b)+8))
		body.Write(b)
	}
	save("icon.icns", append(binary.BigEndian.AppendUint32([]byte("icns"), uint32(body.Len()+8)), body.Bytes()...))

	sizes := []int{16, 24, 32, 48, 64, 128, 256}
	var head, pics bytes.Buffer
	_ = binary.Write(&head, binary.LittleEndian, []uint16{0, 1, uint16(len(sizes))})
	for _, n := range sizes {
		b := draw(n, 0)
		head.Write([]byte{byte(n), byte(n), 0, 0}) // 256 is written as 0
		_ = binary.Write(&head, binary.LittleEndian, []uint16{1, 32})
		_ = binary.Write(&head, binary.LittleEndian, []uint32{uint32(len(b)), uint32(6 + 16*len(sizes) + pics.Len())})
		pics.Write(b)
	}
	save("icon.ico", append(head.Bytes(), pics.Bytes()...))
	save("icon.png", draw(256, 0))
}
