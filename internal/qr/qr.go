// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dap <mail@davidalvarezp.com> - https://github.com/davidalvarezp/fr0ntier
// Additional terms (AGPL-3.0 section 7): keep the "fr0ntier | By dap" attribution - see NOTICE.

// Package qr is a compact QR Code generator (byte mode, ECC level M/L),
// used for WireGuard client configurations and TOTP enrolment.
// Algorithm after Project Nayuki's reference implementation (MIT).
package qr

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"
)

var eccPerBlock = [2][41]int{
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28},
}

var numBlocks = [2][41]int{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},
}

const (
	eclL = 0
	eclM = 1
)

var formatBitsOf = [2]int{1, 0} // L, M

type Code struct {
	Size int
	mod  [][]bool
	fn   [][]bool
	ver  int
}

func rawModules(ver int) int {
	r := (16*ver+128)*ver + 64
	if ver >= 2 {
		na := ver/7 + 2
		r -= (25*na-10)*na - 55
		if ver >= 7 {
			r -= 36
		}
	}
	return r
}

func dataCodewords(ver, ecl int) int {
	return rawModules(ver)/8 - eccPerBlock[ecl][ver]*numBlocks[ecl][ver]
}

// Encode builds a QR code for text, preferring ECC M and falling back to L.
func Encode(text string) (*Code, error) {
	data := []byte(text)
	for _, ecl := range []int{eclM, eclL} {
		for ver := 1; ver <= 40; ver++ {
			ccBits := 8
			if ver >= 10 {
				ccBits = 16
			}
			need := 4 + ccBits + len(data)*8
			if need <= dataCodewords(ver, ecl)*8 && len(data) < 1<<ccBits {
				return build(data, ver, ecl, ccBits), nil
			}
		}
	}
	return nil, errors.New("qr: data too long")
}

type bitBuf []bool

func (b *bitBuf) put(v, n int) {
	for i := n - 1; i >= 0; i-- {
		*b = append(*b, (v>>i)&1 == 1)
	}
}

func build(data []byte, ver, ecl, ccBits int) *Code {
	var bb bitBuf
	bb.put(4, 4)
	bb.put(len(data), ccBits)
	for _, c := range data {
		bb.put(int(c), 8)
	}
	capBits := dataCodewords(ver, ecl) * 8
	t := capBits - len(bb)
	if t > 4 {
		t = 4
	}
	bb.put(0, t)
	bb.put(0, (8-len(bb)%8)%8)
	for pad := 0xEC; len(bb) < capBits; pad ^= 0xEC ^ 0x11 {
		bb.put(pad, 8)
	}
	cw := make([]byte, len(bb)/8)
	for i, v := range bb {
		if v {
			cw[i>>3] |= 1 << (7 - uint(i&7))
		}
	}
	c := &Code{ver: ver, Size: ver*4 + 17}
	c.mod = make([][]bool, c.Size)
	c.fn = make([][]bool, c.Size)
	for i := range c.mod {
		c.mod[i] = make([]bool, c.Size)
		c.fn[i] = make([]bool, c.Size)
	}
	c.drawFunction()
	all := addECC(cw, ver, ecl)
	c.drawCodewords(all)
	best, bestP := 0, -1
	for m := 0; m < 8; m++ {
		c.applyMask(m)
		c.drawFormat(ecl, m)
		p := c.penalty()
		if bestP < 0 || p < bestP {
			best, bestP = m, p
		}
		c.applyMask(m)
	}
	c.applyMask(best)
	c.drawFormat(ecl, best)
	return c
}

func (c *Code) set(x, y int, dark bool) {
	c.mod[y][x] = dark
	c.fn[y][x] = true
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func (c *Code) alignPositions() []int {
	if c.ver == 1 {
		return nil
	}
	na := c.ver/7 + 2
	step := (c.ver*8 + na*3 + 5) / (na*4 - 4) * 2
	res := make([]int, na)
	res[0] = 6
	for i := 0; i < na-1; i++ {
		res[na-1-i] = c.Size - 7 - i*step
	}
	return res
}

func (c *Code) drawFunction() {
	for i := 0; i < c.Size; i++ {
		c.set(6, i, i%2 == 0)
		c.set(i, 6, i%2 == 0)
	}
	for _, p := range [][2]int{{3, 3}, {c.Size - 4, 3}, {3, c.Size - 4}} {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := p[0]+dx, p[1]+dy
				if x >= 0 && x < c.Size && y >= 0 && y < c.Size {
					d := abs(dx)
					if abs(dy) > d {
						d = abs(dy)
					}
					c.set(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	ap := c.alignPositions()
	n := len(ap)
	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if (i == 0 && j == 0) || (i == 0 && j == n-1) || (i == n-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					d := abs(dx)
					if abs(dy) > d {
						d = abs(dy)
					}
					c.set(ap[i]+dx, ap[j]+dy, d != 1)
				}
			}
		}
	}
	c.drawFormat(0, 0) // reserve
	if c.ver >= 7 {
		rem := c.ver
		for i := 0; i < 12; i++ {
			rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
		}
		bits := c.ver<<12 | rem
		for i := 0; i < 18; i++ {
			bit := (bits>>i)&1 == 1
			a, b := c.Size-11+i%3, i/3
			c.set(a, b, bit)
			c.set(b, a, bit)
		}
	}
}

func (c *Code) drawFormat(ecl, mask int) {
	data := formatBitsOf[ecl]<<3 | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	bits := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return (bits>>i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		c.set(8, i, bit(i))
	}
	c.set(8, 7, bit(6))
	c.set(8, 8, bit(7))
	c.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		c.set(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		c.set(c.Size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		c.set(8, c.Size-15+i, bit(i))
	}
	c.set(8, c.Size-8, true)
}

// ---------------------------------------------------------------- Reed-Solomon

func gfMul(x, y byte) byte {
	var z int
	for i := 7; i >= 0; i-- {
		z = (z << 1) ^ ((z >> 7) * 0x11D)
		z ^= int((y>>uint(i))&1) * int(x)
	}
	return byte(z)
}

func rsDivisor(degree int) []byte {
	r := make([]byte, degree)
	r[degree-1] = 1
	root := byte(1)
	for i := 0; i < degree; i++ {
		for j := range r {
			r[j] = gfMul(r[j], root)
			if j+1 < len(r) {
				r[j] ^= r[j+1]
			}
		}
		root = gfMul(root, 0x02)
	}
	return r
}

func rsRemainder(data, div []byte) []byte {
	r := make([]byte, len(div))
	for _, b := range data {
		f := b ^ r[0]
		copy(r, r[1:])
		r[len(r)-1] = 0
		for i := range r {
			r[i] ^= gfMul(div[i], f)
		}
	}
	return r
}

func addECC(data []byte, ver, ecl int) []byte {
	nb := numBlocks[ecl][ver]
	el := eccPerBlock[ecl][ver]
	raw := rawModules(ver) / 8
	nShort := nb - raw%nb
	shortLen := raw / nb
	div := rsDivisor(el)
	var blocks [][]byte
	k := 0
	for i := 0; i < nb; i++ {
		n := shortLen - el
		if i >= nShort {
			n++
		}
		dat := append([]byte{}, data[k:k+n]...)
		k += n
		ecc := rsRemainder(dat, div)
		if i < nShort {
			dat = append(dat, 0)
		}
		blocks = append(blocks, append(dat, ecc...))
	}
	var out []byte
	for i := range blocks[0] {
		for j, b := range blocks {
			if i != shortLen-el || j >= nShort {
				out = append(out, b[i])
			}
		}
	}
	return out
}

func (c *Code) drawCodewords(data []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := 0; vert < c.Size; vert++ {
			for j := 0; j < 2; j++ {
				x := right - j
				upward := (right+1)&2 == 0
				y := vert
				if upward {
					y = c.Size - 1 - vert
				}
				if !c.fn[y][x] && i < len(data)*8 {
					c.mod[y][x] = (data[i>>3]>>(7-uint(i&7)))&1 == 1
					i++
				}
			}
		}
	}
}

func (c *Code) applyMask(m int) {
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			var inv bool
			switch m {
			case 0:
				inv = (x+y)%2 == 0
			case 1:
				inv = y%2 == 0
			case 2:
				inv = x%3 == 0
			case 3:
				inv = (x+y)%3 == 0
			case 4:
				inv = (x/3+y/2)%2 == 0
			case 5:
				inv = x*y%2+x*y%3 == 0
			case 6:
				inv = (x*y%2+x*y%3)%2 == 0
			case 7:
				inv = ((x+y)%2+x*y%3)%2 == 0
			}
			if inv && !c.fn[y][x] {
				c.mod[y][x] = !c.mod[y][x]
			}
		}
	}
}

// penalty is a simplified version of the standard mask evaluation.
func (c *Code) penalty() int {
	p := 0
	n := c.Size
	for y := 0; y < n; y++ {
		run := 1
		for x := 1; x < n; x++ {
			if c.mod[y][x] == c.mod[y][x-1] {
				run++
				if run == 5 {
					p += 3
				} else if run > 5 {
					p++
				}
			} else {
				run = 1
			}
		}
	}
	for x := 0; x < n; x++ {
		run := 1
		for y := 1; y < n; y++ {
			if c.mod[y][x] == c.mod[y-1][x] {
				run++
				if run == 5 {
					p += 3
				} else if run > 5 {
					p++
				}
			} else {
				run = 1
			}
		}
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if c.mod[y][x] {
				dark++
			}
			if x < n-1 && y < n-1 && c.mod[y][x] == c.mod[y][x+1] && c.mod[y][x] == c.mod[y+1][x] && c.mod[y][x] == c.mod[y+1][x+1] {
				p += 3
			}
		}
	}
	total := n * n
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return p + k*10
}

func (c *Code) Dark(x, y int) bool { return c.mod[y][x] }

// SVG renders the code with a quiet zone of 4 modules.
func (c *Code) SVG() string {
	n := c.Size + 8
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if c.mod[y][x] {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", x+4, y+4)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String()
}

// PNG renders the code as a black-on-white PNG with a 4-module quiet zone;
// scale is the size of a module in pixels.
func (c *Code) PNG(scale int) []byte {
	if scale < 1 {
		scale = 1
	}
	n := (c.Size + 8) * scale
	img := image.NewPaletted(image.Rect(0, 0, n, n), color.Palette{color.White, color.Black})
	for y := 0; y < c.Size; y++ {
		for x := 0; x < c.Size; x++ {
			if !c.mod[y][x] {
				continue
			}
			for dy := 0; dy < scale; dy++ {
				for dx := 0; dx < scale; dx++ {
					img.SetColorIndex((x+4)*scale+dx, (y+4)*scale+dy, 1)
				}
			}
		}
	}
	var b bytes.Buffer
	_ = png.Encode(&b, img)
	return b.Bytes()
}

// SVG is a convenience wrapper.
func SVG(text string) (string, error) {
	c, err := Encode(text)
	if err != nil {
		return "", err
	}
	return c.SVG(), nil
}
