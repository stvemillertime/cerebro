package ir

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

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
		{"nocase, letters of the best window (el32)", Pattern{Kind: Text, Value: []byte("kernel32"), Mods: []Modifier{{Kind: Nocase}}}, 4},
		{"nocase, best window past the spaces", Pattern{Kind: Text, Value: []byte("1  abcd"), Mods: []Modifier{{Kind: Nocase}}}, 16},
		{"nocase, phrase", Pattern{Kind: Text, Value: []byte("cmd /c start"), Mods: []Modifier{{Kind: Nocase}}}, 16},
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

// parseHex reads the hex pattern syntax the tests need: bytes, ?? and nibble masks,
// [n] and [a-b] jumps, and ( | ) alternations.
func parseHex(t *testing.T, src string) []HexToken {
	t.Helper()
	fields := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ", "|", " | ").Replace(src))
	var parse func() [][]HexToken
	pos := 0
	parse = func() [][]HexToken {
		opts := [][]HexToken{nil}
		for pos < len(fields) {
			f := fields[pos]
			pos++
			cur := &opts[len(opts)-1]
			switch {
			case f == "(":
				*cur = append(*cur, HexToken{T: TAlt, Options: parse()})
			case f == ")":
				return opts
			case f == "|":
				opts = append(opts, nil)
			case f[0] == '[':
				var lo, hi int
				if n, _ := fmt.Sscanf(f, "[%d-%d]", &lo, &hi); n < 2 {
					if _, err := fmt.Sscanf(f, "[%d]", &lo); err != nil {
						t.Fatal(err)
					}
					hi = lo
				}
				*cur = append(*cur, HexToken{T: TJump, Min: lo, Max: hi})
			default:
				var tok HexToken
				for i, c := range f {
					shift := uint(4 * (1 - i))
					if c == '?' {
						tok.T = TMasked
						continue
					}
					v, err := strconv.ParseUint(string(c), 16, 8)
					if err != nil {
						t.Fatalf("bad hex token %q", f)
					}
					tok.V |= byte(v) << shift
					tok.Mask |= 0xf << shift
				}
				if tok.T == TByte {
					tok.Mask = 0
				}
				*cur = append(*cur, tok)
			}
		}
		return opts
	}
	return parse()[0]
}

// Counts measured on YARA-X 1.25.0 with the method of testdata/yarax/README.md, exact.
func TestAtomsMeasuredOnYaraX(t *testing.T) {
	for _, c := range []struct {
		src  string
		want int
	}{
		{"01 02 03 04 05", 1},
		{"0a ?? 1? 37", 4096},
		{"41 ?? 1? 2? 20", 256},
		{"2? 41", 1},
		{"41 ?? 1? 2? 20 [0-300] 01 02 03 04", 257},
		{"01 02 [0-4] 03 ?0 05 06", 16},
		{"11 22 ?3 ?4 [2-6] 00 00 00 00", 256},
		{"( 41 42 43 44 | 45 46 47 48 )", 2},
		{"01 ( 02 | 03 ) 03 ( 04 | 05 | 06 ) 07", 6},
		{"10 ( 2? | 3? ) 6a ?? ( 2b | 2f ) ( a? | b? ) ?? ??", 16384},
		{"10 ( 2? | 3? ) 6a ?? ( 2b | 2f )", 16384},
		{"10 2? 6a ?? ( 9c | 9d ) a? ?? ??", 16},
		{"ff ?? ?0 3? ( ?? ?? ?1 9? | ?? ?? ?f 9? )", 256},
		{"6a ?? ?0 3? ( ?? ?? ?1 9? | ?? ?? ?f 9? ) 64 ?? ?0 3?", 512},
		{"1f ?? ?0 3? ( ?? ?? ?1 9? | ?? ?? ?f 9? ) 19 ?? ?0 3?", 512},
	} {
		if got := (Pattern{Kind: Hex, Tokens: parseHex(t, c.src)}).Atoms(); got != c.want {
			t.Errorf("{ %s }: Atoms() = %d, YARA-X extracts %d", c.src, got, c.want)
		}
	}
}
