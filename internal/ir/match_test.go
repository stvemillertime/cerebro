package ir

import "testing"

func TestFindHex(t *testing.T) {
	b := func(v byte) HexToken { return HexToken{T: TByte, V: v} }
	m := func(v, mask byte) HexToken { return HexToken{T: TMasked, V: v, Mask: mask} }
	alt := func(opts ...[]HexToken) HexToken { return HexToken{T: TAlt, Options: opts} }
	for _, c := range []struct {
		name   string
		tokens []HexToken
		data   string
		want   int
	}{
		{"bytes", []HexToken{b('b'), b('c')}, "abcd", 1},
		{"absent", []HexToken{b('b'), b('d')}, "abcd", -1},
		{"high nibble", []HexToken{m(0x60, 0xf0), b('c')}, "abcd", 1},
		{"low nibble", []HexToken{m(0x03, 0x0f), b('d')}, "abcd", 2},
		{"wildcard", []HexToken{b('a'), m(0, 0), b('c')}, "abcd", 0},
		{"jump", []HexToken{b('a'), {T: TJump, Min: 1, Max: 2}, b('d')}, "abcd", 0},
		{"jump too short", []HexToken{b('a'), {T: TJump, Min: 0, Max: 1}, b('d')}, "abcd", -1},
		{"open jump", []HexToken{b('a'), {T: TJump, Min: 1, Max: -1}, b('d')}, "abcd", 0},
		{"alternation of different lengths", []HexToken{b('a'), alt([]HexToken{b('x')}, []HexToken{b('b'), b('c')}), b('d')}, "abcd", 0},
		{"nested alternation", []HexToken{alt([]HexToken{b('x')}, []HexToken{alt([]HexToken{b('y')}, []HexToken{b('c')}), b('d')})}, "abcd", 2},
		{"runs past the end", []HexToken{b('d'), m(0, 0)}, "abcd", -1},
	} {
		if got := FindHex(c.tokens, []byte(c.data)); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
		if got := findByReach(c.tokens, []byte(c.data)); got != c.want { // the way FindHex takes when jumps make the first too slow
			t.Errorf("%s: by reach got %d, want %d", c.name, got, c.want)
		}
	}
	// Forty jumps, each followed by a byte that is everywhere, and an ending that is nowhere:
	// 2^40 ways to place them if each is tried in turn.
	var many []HexToken
	for i := 0; i < 40; i++ {
		many = append(many, HexToken{T: TJump, Min: 0, Max: 1}, b('a'))
	}
	data := make([]byte, 100)
	for i := range data {
		data[i] = 'a'
	}
	if got := FindHex(append(many, b('z')), data); got != -1 {
		t.Errorf("many jumps, no match: got %d", got)
	}
	if got := FindHex(append(append([]HexToken{b('a'), b('b')}, many...), b('z')), append([]byte("xab"), append(data[:50], 'z')...)); got != 1 {
		t.Errorf("many jumps: got %d, want 1", got)
	}
}
