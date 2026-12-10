package arch

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// dwordsX86 is what clang -O2 emits for i386 to build a 12-byte string and its terminator
// (obj/x86/chars.O2.o is this for kernel32.dll): three dword stores and a zero byte.
func dwordsX86(s string) []byte {
	out := []byte{0x83, 0xec, 0x1c}
	for i := 0; i+4 <= len(s); i += 4 {
		out = append(append(out, 0xc7, 0x44, 0x24, byte(0x0f+i)), s[i:i+4]...)
	}
	return append(out, 0xc6, 0x44, 0x24, byte(0x0f+len(s)), 0x00, 0x8d, 0x44, 0x24, 0x0f, 0xc3)
}

// S5: ".dll" and the zero byte after it are in the code for every DLL name. The NUL store
// alone is no window of the string.
func TestWindowedDoesNotCountTheTerminatorAlone(t *testing.T) {
	a := must(t, "x86")
	for _, o := range []Options{{Form: "windowed", Nul: 1}, {Form: "windowed"}} {
		r, err := a.Emit([]byte("kernel32.dll"), o)
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{"advapi32.dll", "shell32x.dll", "wininet1.dll"} {
			if ir.FindHex(r.Tokens, dwordsX86(other)) >= 0 {
				t.Errorf("%+v for kernel32.dll matches code that builds %s", o, other)
			}
		}
		// Its own string, in the same layout and in the compiled fixtures: two dword windows.
		if ir.FindHex(r.Tokens, dwordsX86("kernel32.dll")) < 0 {
			t.Errorf("%+v for kernel32.dll misses the code that builds it", o)
		}
		for _, dir := range []string{"x86", "x86-gcc"} {
			data, err := os.ReadFile(filepath.Join(fixtures, "obj", dir, "chars.O2.o"))
			if err != nil {
				t.Fatal(err)
			}
			if ir.FindHex(r.Tokens, data) < 0 {
				t.Errorf("%+v for kernel32.dll misses %s/chars.O2.o", o, dir)
			}
		}
	}
	// Four bytes and a terminator are one window: nothing to pair it with.
	if _, err := a.Emit([]byte("calc"), Options{Form: "windowed", Nul: 1}); !errors.As(err, new(SkipError)) {
		t.Errorf("windowed,nul=1 on a 4-byte string: %v, want a skip", err)
	}
}

// S4: a fixed-size form says what it left out.
func TestFixedChunksReportWhatTheyLeaveOut(t *testing.T) {
	a := must(t, "x64")
	for _, c := range []struct {
		in      string
		o       Options
		left    int
		nulLeft bool
	}{
		{"VirtualAlloc", Options{Form: "load", Size: 8}, 4, false},
		{"VirtualAlloc", Options{Form: "load", Size: 8, Nul: 1}, 4, true},
		{"VirtualA", Options{Form: "load", Size: 8, Nul: 1}, 0, true},
		{"VirtualA", Options{Form: "load", Size: 8}, 0, false},
		{"VirtualAlloc", Options{Form: "store", Size: 4}, 0, false},
		{"VirtualAlloc", Options{Form: "store", Size: 1, Nul: 1}, 0, false},
		{"VirtualAlloc", Options{Form: "store", Size: 4, Rev: true, Nul: 2}, 0, true},
		{"cmd", Options{Form: "store", Size: 4}, 0, false}, // completed with its terminator
		{"VirtualAlloc", Options{Form: "mixed", Nul: 1}, 0, false},
	} {
		r, err := a.Emit([]byte(c.in), c.o)
		if err != nil {
			t.Errorf("%q %+v: %v", c.in, c.o, err)
			continue
		}
		if r.Left != c.left || r.NulLeft != c.nulLeft {
			t.Errorf("%q %+v: %d bytes left out, terminator left out %v; want %d, %v", c.in, c.o, r.Left, r.NulLeft, c.left, c.nulLeft)
		}
	}
}

// The parts form on MIPS loads no value into $zero: a word table such as 24 00 00 41,
// 24 00 00 42, … reads as li $zero, 'A'; li $zero, 'B', and the 1-byte parts of a string
// found it in Office documents. A load into another register still matches.
func TestMIPSPartsSkipZeroRegister(t *testing.T) {
	for _, id := range []string{"mips", "mipsel", "mips64", "mips64el"} {
		a := must(t, id)
		g, err := a.Parts([]byte("VirtualAlloc"), Options{Form: "parts", Size: 1})
		if err != nil {
			t.Fatal(err)
		}
		word := func(rt, c byte) []byte {
			w := []byte{0x24, rt, 0x00, c} // li rt, c
			if !a.CodeBE {
				w = []byte{c, 0x00, rt, 0x24}
			}
			return w
		}
		var table []byte
		for c := 0x20; c < 0x80; c++ {
			table = append(table, word(0, byte(c))...)
		}
		chars := []byte("VirtualAoc") // the string's different bytes, in the order of its parts
		if len(g.Parts) != len(chars) {
			t.Fatalf("%s: %d parts, want %d", id, len(g.Parts), len(chars))
		}
		for i, p := range g.Parts {
			if ir.FindHex(p.Tokens, table) >= 0 {
				t.Errorf("%s: part %d matches a table of li $zero words", id, i)
			}
			if ir.FindHex(p.Tokens, word(8, chars[i])) < 0 { // $t0
				t.Errorf("%s: part %d misses li $t0, %q", id, i, chars[i])
			}
		}
	}
}
