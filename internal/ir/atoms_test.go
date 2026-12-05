package ir

import "testing"

func TestAtoms(t *testing.T) {
	b := func(v byte) HexToken { return HexToken{T: TByte, V: v} }
	m := func(v, mask byte) HexToken { return HexToken{T: TMasked, V: v, Mask: mask} }
	alt := func(opts ...[]HexToken) HexToken { return HexToken{T: TAlt, Options: opts} }
	cases := []struct {
		name string
		p    Pattern
		want int
	}{
		{"plain text", Pattern{Kind: Text, Value: []byte("kernel32")}, 1},
		{"xor, every key", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Xor, Min: 0, Max: 255}}}, 256},
		{"xor range", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Xor, Min: 1, Max: 8}}}, 8},
		{"ascii wide", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Ascii}, {Kind: Wide}}}, 2},
		{"base64", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Base64}}}, 3},
		{"nocase, four letters", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Nocase}}}, 16},
		{"nocase, two letters", Pattern{Kind: Text, Value: []byte("a1b2cdef"), Mods: []Modifier{{Kind: Nocase}}}, 4},
		{"hex, plain run", Pattern{Kind: Hex, Tokens: []HexToken{m(0, 0), b(1), b(2), b(3), b(4)}}, 1},
		{"hex, nibble in every window", Pattern{Kind: Hex, Tokens: []HexToken{b(1), m(0x20, 0xf0), b(3), b(4), m(0x50, 0xf0), b(6)}}, 16},
		{"hex, alternation", Pattern{Kind: Hex, Tokens: []HexToken{alt([]HexToken{b(1)}, []HexToken{b(2)}), b(3), alt([]HexToken{b(4)}, []HexToken{b(5)}, []HexToken{b(6)}), b(7)}}, 6},
		{"hex, jump ends a literal", Pattern{Kind: Hex, Tokens: []HexToken{b(1), b(2), {T: TJump, Min: 0, Max: 4}, b(3), m(0, 0x0f), b(5), b(6)}}, 16},
		// The engine prefers four bytes with masks, expanded, to a shorter exact piece: this
		// SPARC store is 256 x 2 x 32 atoms (measured; see testdata/yarax/README.md).
		{"hex, masked window expanded", Pattern{Kind: Hex, Tokens: []HexToken{b(0x10), alt([]HexToken{m(0x20, 0xf0)}, []HexToken{m(0x30, 0xf0)}), b(0x6a), m(0, 0),
			alt([]HexToken{b(0x2b)}, []HexToken{b(0x2f)}), alt([]HexToken{m(0xa0, 0xf0)}, []HexToken{m(0xb0, 0xf0)}), m(0, 0), m(0, 0)}}, 16384},
		{"hex, masks only: the window with most fixed bits", Pattern{Kind: Hex, Tokens: []HexToken{b(0xaa), m(0, 0), m(0x10, 0xf0), b(0xcc), b(0x01), b(0x02), b(0x03)}}, 1},
		{"hex, masks only, expanded", Pattern{Kind: Hex, Tokens: []HexToken{b(0x0a), m(0, 0), m(0x10, 0xf0), b(0x37)}}, 4096},
		{"hex, cut at a long jump", Pattern{Kind: Hex, Tokens: []HexToken{b(1), b(2), b(3), b(4), {T: TJump, Min: 0, Max: 300}, b(5), m(0x60, 0xf0), b(7), b(8)}}, 17},
	}
	for _, c := range cases {
		if got := c.p.Atoms(); got != c.want {
			t.Errorf("%s: Atoms() = %d, want %d", c.name, got, c.want)
		}
	}
}
