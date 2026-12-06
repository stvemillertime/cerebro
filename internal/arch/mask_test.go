package arch

import (
	"fmt"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// Every byte a bit mask allows, and no other, must match the nibble-mask form YARA-X gets.
func TestByteTokenExhaustive(t *testing.T) {
	for hi := 0; hi < 256; hi += 16 { // sixteen masks to a subtest, side by side
		t.Run(fmt.Sprintf("mask_%02x", hi), func(t *testing.T) {
			t.Parallel()
			for mask := hi; mask < hi+16; mask++ {
				for v := 0; v < 256; v++ {
					tok := ByteToken(byte(v), byte(mask))
					if _, err := (ir.Pattern{Kind: ir.Hex, Tokens: []ir.HexToken{tok}}).Render(); err != nil {
						t.Fatalf("v=%#02x mask=%#02x does not render: %v", v, mask, err)
					}
					for x := 0; x < 256; x++ {
						want := x&mask == v&mask
						if got := ir.FindHex([]ir.HexToken{tok}, []byte{byte(x)}) == 0; got != want {
							t.Fatalf("v=%#02x mask=%#02x byte=%#02x: matched=%v, want %v", v, mask, x, got, want)
						}
					}
				}
			}
		})
	}
}

func TestByteTokenIsSmallest(t *testing.T) {
	for _, c := range []struct {
		v, mask byte
		want    string
	}{
		{0x6b, 0xff, "{ 6b }"},
		{0x6b, 0x00, "{ ?? }"},
		{0x6b, 0xf0, "{ 6? }"},
		{0x6b, 0x0f, "{ ?b }"},
		{0xe8, 0xe0, "{ (e? | f?) }"}, // ARM64: three immediate bits above a 5-bit register
		{0x38, 0xfe, "{ (38 | 39) }"}, // one free bit in the low nibble
		{0x45, 0x07, "{ (?5 | ?d) }"}, // x86 ModRM with a free register field
		{0x40, 0xc0, "{ (4? | 5? | 6? | 7?) }"},
	} {
		got, err := (ir.Pattern{Kind: ir.Hex, Tokens: []ir.HexToken{ByteToken(c.v, c.mask)}}).Render()
		if err != nil || got != c.want {
			t.Errorf("v=%#02x mask=%#02x: got %s (%v), want %s", c.v, c.mask, got, err, c.want)
		}
	}
}

// The loose form trades a few opcode bits for patterns YARA-X compiles quickly. It must
// never reject a byte the mask allows, never drop an immediate bit, and never need more
// than two options for a nibble that holds no immediate bits.
func TestLooseTokenExhaustive(t *testing.T) {
	for mask := 0; mask < 256; mask++ {
		for _, imm := range []byte{0x00, 0x0f, 0xf0, 0xe0, 0x07, 0xff} {
			imm &= byte(mask) // immediate bits are always fixed bits
			for _, v := range []byte{0x00, 0x5a, 0xa5, 0xff, 0x38, 0xe8} {
				for _, ascii := range []bool{false, true} {
					tok := LooseToken(v, byte(mask), imm, false, ascii)
					options := 1
					if tok.T == ir.TAlt {
						options = len(tok.Options)
					}
					if imm == 0 && options > 2 {
						t.Fatalf("v=%#02x mask=%#02x: %d options without immediate bits", v, mask, options)
					}
					for x := 0; x < 256; x++ {
						matched := ir.FindHex([]ir.HexToken{tok}, []byte{byte(x)}) == 0
						if allowed := x&mask == int(v)&mask; allowed && !matched {
							t.Fatalf("v=%#02x mask=%#02x imm=%#02x: allowed byte %#02x is rejected", v, mask, imm, x)
						}
						if matched && byte(x)&imm != v&imm {
							t.Fatalf("v=%#02x mask=%#02x imm=%#02x: byte %#02x matches with a wrong immediate bit", v, mask, imm, x)
						}
					}
				}
			}
		}
	}
}

// YARA-X folds a choice between two bytes into one masked byte only when one of them is
// 0x80 or more. A choice between two ASCII bytes stays a choice, and a pattern that holds
// one costs thousands of atoms in place of a few (see testdata/yarax). So a nibble with one
// free bit is spelled out only where YARA-X folds it.
func TestLooseTokenLeavesNoChoiceBetweenASCIIBytes(t *testing.T) {
	for _, c := range []struct {
		v, mask, imm byte
		want         string
	}{
		{0x23, 0xfb, 0x00, "{ 2? }"},        // SPARC st through %sp or %fp: was (23 | 27)
		{0x2b, 0xfb, 0x00, "{ 2? }"},        // sth: was (2b | 2f)
		{0x20, 0xef, 0x00, "{ ?0 }"},        // the free bit in the high nibble: was (20 | 30)
		{0xa0, 0xe0, 0x00, "{ (a? | b?) }"}, // 0x80 and up: YARA-X folds it
		{0x9c, 0xfe, 0x00, "{ (9c | 9d) }"}, // the same
		{0x23, 0xfb, 0x0f, "{ (23 | 27) }"}, // the nibble holds bits of the string: kept
		{0x38, 0x7f, 0x00, "{ (38 | b8) }"}, // the top bit is the free one: one of the two is 0x80 or more
		{0x6b, 0xff, 0x00, "{ 6b }"},
	} {
		got, err := (ir.Pattern{Kind: ir.Hex, Tokens: []ir.HexToken{LooseToken(c.v, c.mask, c.imm, false, true)}}).Render()
		if err != nil || got != c.want {
			t.Errorf("v=%#02x mask=%#02x imm=%#02x: got %s (%v), want %s", c.v, c.mask, c.imm, got, err, c.want)
		}
	}
	// What it buys: a SPARC stack string of 4-byte stores was 16,384 atoms, the most
	// YARA-X takes from one pattern.
	for _, o := range []Options{{Form: "load", Size: 4}, {Form: "load", Size: 1}, {Form: "mixed"}} {
		r, err := must(t, "sparc").Emit([]byte("VirtualAlloc"), o)
		if err != nil {
			t.Fatal(err)
		}
		if n := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Atoms(); n > 1000 {
			t.Errorf("sparc %+v: %d atoms, want under 1000", o, n)
		}
	}
}
