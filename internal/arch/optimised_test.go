package arch

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// The code review of 2026-12-07, group 5: stack strings on optimised code.

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func optObject(t *testing.T, id, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtures, "opt", id, name+".o"))
	if err != nil {
		t.Fatalf("%v (run testdata/stackstrings/opt/build.sh)", err)
	}
	return b
}

func mustMatch(t *testing.T, a *Arch, in string, o Options, code []byte, what string) {
	t.Helper()
	r, err := a.Emit([]byte(in), o)
	if err != nil {
		t.Errorf("%s %+v: %v", a.ID, o, err)
	} else if ir.FindHex(r.Tokens, code) < 0 {
		t.Errorf("%s %+v on %q does not match %s", a.ID, o, in, what)
	}
}

// S3: a 32-bit value whose low half fits eight bits is loaded with the short instruction
// and then movt: clang for Thumb emits movs r0,#101; movt r0,#120 for "e\0x\0".
func TestSmallLowHalfLoads(t *testing.T) {
	thumb := must(t, "thumb")
	data, err := os.ReadFile(filepath.Join(fixtures, "obj", "thumb", "wide.O2.o"))
	if err != nil {
		t.Fatal(err)
	}
	mustMatch(t, thumb, utf16("cmd.exe", false), Options{Form: "load", Size: 4, Rev: true}, data, "thumb/wide.O2.o")

	// ARM: mov r0,#101 (e3a00065) for a value that fits eight bits, where the table had only movw.
	arm := must(t, "arm")
	code := unhex(t, "6500a0e3 0c008de5") // mov r0, #101; str r0, [sp, #12]
	mustMatch(t, arm, "e\x00\x00\x00", Options{Form: "load", Size: 4}, code, "mov r0,#101; str")

	// MIPS: addiu $1,$zero,101 for a value that fits fifteen bits, where the table had only ori.
	mips := must(t, "mipsel")
	code = unhex(t, "65000124 1400a1af") // addiu $1, $zero, 101; sw $1, 20($sp)
	mustMatch(t, mips, "e\x00\x00\x00", Options{Form: "load", Size: 4}, code, "addiu $1,$zero,101; sw")
	// and not for a value addiu would sign-extend
	if r, err := mips.Emit([]byte("\x00\x80\x00\x00"), Options{Form: "load", Size: 4}); err == nil {
		if ir.FindHex(r.Tokens, unhex(t, "00800124 1400a1af")) >= 0 {
			t.Error("mipsel: addiu $1,$zero,-32768 taken as a load of 0x8000")
		}
	}
}

// S8: the short constant opcodes. javac emits iconst_1 for 1, not bipush 1; the C#
// compiler ldc.i4.1; d8 const/4.
func TestBytecodeShortConstants(t *testing.T) {
	in := "\x01\x05A\x02\xff"
	// aload_0, index, value, bastore
	mustMatch(t, must(t, "jvm"), in, Options{Form: "load", Size: 1},
		unhex(t, "2a 03 04 54  2a 04 08 54  2a 05 10 41 54  2a 06 05 54  2a 07 02 54"), "iconst_1, iconst_5, bipush 65, iconst_2, iconst_m1")
	// ldloc.0, index, value, stelem.i1
	mustMatch(t, must(t, "dotnet"), in+"\x08", Options{Form: "load", Size: 1},
		unhex(t, "06 16 17 9c  06 17 1b 9c  06 18 1f 41 9c  06 19 18 9c  06 1a 15 9c  06 1b 1e 9c"), "ldc.i4.1, ldc.i4.5, ldc.i4.s 65, ldc.i4.2, ldc.i4.m1, ldc.i4.8")
	// const/4 v1,#index; const v0,#value; aput-byte v0, v3, v1
	mustMatch(t, must(t, "dalvik"), "\x01\x07A\xf8\xff", Options{Form: "load", Size: 1},
		unhex(t, "1201 1210 4f000301  1211 1270 4f000301  1221 13004100 4f000301  1231 1280 4f000301  1241 12f0 4f000301"), "const/4 #1, #7, const/16 #65, const/4 #-8, #-1")
	// The short forms are for their values only: iconst_1 is no load of 'A'.
	r, err := must(t, "jvm").Emit([]byte("AB"), Options{Form: "load", Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	if ir.FindHex(r.Tokens, unhex(t, "2a 03 04 54 2a 04 05 54")) >= 0 {
		t.Error("jvm: iconst_1, iconst_2 taken as a load of \"AB\"")
	}
}

// S2: clang -Os for x64 addresses the buffer through the register it passes on (lea rdi,
// [rsp+11]; mov byte [rdi+1], 'i'), and keeps a character used three times in al.
func TestX64SizeOptimised(t *testing.T) {
	x64 := must(t, "x64")
	mustMatch(t, x64, "VirtualAlloc", Options{Form: "store", Size: 1, Base: "reg"}, optObject(t, "x64", "volatile.Os"), "x64/volatile.Os.o")
	mustMatch(t, x64, "VirtualAlloc", Options{Form: "store", Size: 1, Nul: 1, Base: "reg"}, optObject(t, "x64", "volatile.Os"), "x64/volatile.Os.o")
	// movabs, the lea, then the stores through rdi
	mustMatch(t, x64, "VirtualAlloc", Options{Form: "mixed", Nul: 1, GapMax: 8, Base: "reg"}, optObject(t, "x64", "plain.Os"), "x64/plain.Os.o")
	// Another register is asked for by name: any is ebp or esp, as it was.
	for _, base := range []string{"bp", "sp", "any"} {
		if r, err := x64.Emit([]byte("VirtualAlloc"), Options{Form: "store", Size: 1, Base: base}); err != nil {
			t.Error(err)
		} else if ir.FindHex(r.Tokens, optObject(t, "x64", "volatile.Os")) >= 0 {
			t.Errorf("base=%s matches stores through rdi", base)
		}
	}
	// The register route is for a character that comes back, and for no other: "Virtua" has none.
	r, err := x64.Emit([]byte("Virtua"), Options{Form: "store", Size: 1, Base: "reg"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(renderTokens(t, r.Tokens), "88") {
		t.Errorf("a string with no repeated character has a register store: %s", renderTokens(t, r.Tokens))
	}
}

func renderTokens(t *testing.T, tokens []ir.HexToken) string {
	t.Helper()
	s, err := ir.Pattern{Kind: ir.Hex, Tokens: tokens}.Render()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// S1: a gap also goes between the instructions of one split load: clang -O1 for AArch64
// puts other loads between movz and its movk.
func TestGapInsideSplitLoad(t *testing.T) {
	arm64 := must(t, "arm64")
	data := optObject(t, "arm64", "plain.O1")
	mustMatch(t, arm64, "VirtualA", Options{Form: "load", Size: 8, GapMax: 8}, data, "arm64/plain.O1.o")
	if r, err := arm64.Emit([]byte("VirtualA"), Options{Form: "load", Size: 8}); err != nil || ir.FindHex(r.Tokens, data) >= 0 {
		t.Errorf("without a gap the interleaved load must not match (err %v)", err)
	}
}

// S1: the parts form gives one pattern per load, to be found near each other in any order.
func TestPartsFindScheduledLoads(t *testing.T) {
	arm64 := must(t, "arm64")
	for _, c := range []struct {
		size    int
		object  string
		parts   int
		matches bool
	}{
		{1, "volatile.O1", 10, true}, {1, "volatile.O2", 10, true}, {1, "volatile.Os", 10, true}, // ten different characters
		{8, "plain.O1", 2, true},  // "VirtualA" and "lloc"
		{8, "plain.O2", 2, false}, // loaded from a literal pool: no immediates
		{1, "plain.O1", 10, false},
	} {
		g, err := arm64.Parts([]byte("VirtualAlloc"), Options{Form: "parts", Size: c.size})
		if err != nil {
			t.Fatalf("size %d: %v", c.size, err)
		}
		if len(g.Parts) != c.parts {
			t.Errorf("size %d: %d parts, want %d", c.size, len(g.Parts), c.parts)
		}
		data := optObject(t, "arm64", c.object)
		at, all := []int{}, true
		for _, p := range g.Parts {
			i := ir.FindHex(p.Tokens, data)
			all = all && i >= 0
			at = append(at, i)
		}
		if all != c.matches {
			t.Errorf("size %d on %s: all parts found = %v, want %v (at %v)", c.size, c.object, all, c.matches, at)
		}
		if all {
			lo, hi := at[0], at[0]
			for _, i := range at {
				lo, hi = min(lo, i), max(hi, i)
			}
			if hi-lo > g.Span {
				t.Errorf("size %d on %s: parts lie %d bytes apart, over the span %d", c.size, c.object, hi-lo, g.Span)
			}
		}
		for i, p := range g.Parts {
			for _, s := range p.Samples {
				if ir.FindHex(p.Tokens, s) < 0 {
					t.Errorf("size %d part %d does not match its own sample", c.size, i)
				}
			}
		}
	}
	// Too little to go by: three characters are three instructions found in any code.
	if _, err := arm64.Parts([]byte("cmd"), Options{Form: "parts", Size: 1}); err == nil {
		t.Error("parts for a 3-byte string")
	}
	// A two-byte load has too few fixed bits to search for.
	if _, err := must(t, "thumb").Parts([]byte("VirtualAlloc"), Options{Form: "parts", Size: 1}); err == nil {
		t.Error("thumb parts of one movs each")
	}
	// Architectures that store immediates have no use for it.
	if _, err := must(t, "x64").Parts([]byte("VirtualAlloc"), Options{Form: "parts", Size: 1}); err == nil {
		t.Error("x64 has a parts form")
	}
}

// GCC at -O1, -O2 and -Os on ARM and PowerPC loads the characters of a string into
// registers ahead of the stores, and stores a character that is used again from the
// register it is already in. The byte-wise load form, which wants each store after its
// load, does not find the string there. The one-byte parts do: each different character's
// load, all within the span. See testdata/stackstrings/opt/arm-gcc and ppc-gcc.
func TestOneBytePartsFindHoistedLoads(t *testing.T) {
	for _, c := range []struct{ id, dir string }{{"arm", "arm-gcc"}, {"ppc", "ppc-gcc"}} {
		a := must(t, c.id)
		g, err := a.Parts([]byte("VirtualAlloc"), Options{Form: "parts", Size: 1})
		if err != nil {
			t.Fatalf("%s: %v", c.id, err)
		}
		if len(g.Parts) != 10 { // ten different characters
			t.Errorf("%s: %d parts, want 10", c.id, len(g.Parts))
		}
		for i, p := range g.Parts {
			if n := fixedCount(p.Tokens); n < minFixed {
				t.Errorf("%s part %d has %d fixed bytes, under %d", c.id, i, n, minFixed)
			}
			for _, s := range p.Samples {
				if ir.FindHex(p.Tokens, s) < 0 {
					t.Errorf("%s part %d does not match its own sample", c.id, i)
				}
			}
		}
		for _, O := range []string{"O1", "O2", "Os"} {
			data := optObject(t, c.dir, "volatile."+O)
			lo, hi := len(data), -1
			for i, p := range g.Parts {
				at := ir.FindHex(p.Tokens, data)
				if at < 0 {
					t.Errorf("%s -%s: part %d is not in the object; see %s/volatile.%s.dis", c.id, O, i, c.dir, O)
					continue
				}
				lo, hi = min(lo, at), max(hi, at)
			}
			if hi-lo > g.Span {
				t.Errorf("%s -%s: the parts lie %d bytes apart, over the span %d", c.id, O, hi-lo, g.Span)
			}
			if O == "O1" {
				continue // at -O1 some of these keep the string's order
			}
			if r, err := a.Emit([]byte("VirtualAlloc"), Options{Form: "load", Size: 1}); err != nil || ir.FindHex(r.Tokens, data) >= 0 {
				t.Errorf("%s -%s: the byte-wise load form finds the string (%v): the fixture no longer shows what the parts are for", c.id, O, err)
			}
		}
	}
}

// A two-byte load has one fixed byte, which is no part: Thumb's movs with its immediate is
// a character followed by a byte from 0x20 to 0x27, which any text holds, and SuperH's mov
// is a character followed by a byte from 0xe0 to 0xef.
func TestNoOneBytePartsOfTwoByteLoads(t *testing.T) {
	for _, id := range []string{"thumb", "thumbeb", "sh4", "sh4eb"} {
		if slices.Contains(must(t, id).Sizes("parts"), 1) {
			t.Errorf("%s offers one-byte parts", id)
		}
	}
	for _, id := range []string{"arm", "armeb", "ppc", "ppcle", "ppc64", "ppc64le"} {
		if !slices.Contains(must(t, id).Sizes("parts"), 1) {
			t.Errorf("%s offers no one-byte parts", id)
		}
	}
}

// goObject reads an object the Go compiler wrote: see testdata/stackstrings/go.
func goObject(t *testing.T, id, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtures, "go", id, name+".o"))
	if err != nil {
		t.Fatalf("%v (run testdata/stackstrings/go/build.sh)", err)
	}
	return b
}

// partsWithin reports whether every part of the group is in data, all within the span.
func partsWithin(g *Group, data []byte) bool {
	lo, hi := len(data), -1
	for _, p := range g.Parts {
		at := ir.FindHex(p.Tokens, data)
		if at < 0 {
			return false
		}
		lo, hi = min(lo, at), max(hi, at)
	}
	return hi-lo <= g.Span
}

// The Go compiler on MIPS64 loads every immediate with daddiu, which MIPS32 does not have,
// and keeps a character that is used again in its register. MIPS64 has a table of its own
// for it; MIPS32's, which it used to share, does not find the string.
func TestMIPS64FindsGoCode(t *testing.T) {
	for id, id32 := range map[string]string{"mips64": "mips", "mips64el": "mipsel"} {
		dir := map[string]string{"mips64": "mips64", "mips64el": "mips64le"}[id] // Go's name for it
		a := must(t, id)
		if a.Twin != "" {
			t.Errorf("%s is a twin of %s", id, a.Twin)
		}
		g, err := a.Parts([]byte("kernel32.dll"), Options{Form: "parts", Size: 1})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		g32, err := must(t, id32).Parts([]byte("kernel32.dll"), Options{Form: "parts", Size: 1})
		if err != nil {
			t.Fatalf("%s: %v", id32, err)
		}
		for _, opt := range []string{"opt", "O0"} {
			data := goObject(t, dir, "chars."+opt)
			if !partsWithin(g, data) {
				t.Errorf("%s: the parts do not find the string in go/%s/chars.%s.o; see chars.%s.s", id, dir, opt, opt)
			}
			if partsWithin(g32, data) {
				t.Errorf("%s: the parts of %s find the string in go/%s/chars.%s.o: the fixture no longer shows what daddiu is for", id, id32, dir, opt)
			}
		}
		// What GCC and clang write for MIPS64 is still found: addiu and ori are in the table.
		for _, p := range g.Parts {
			for _, s := range p.Samples {
				if ir.FindHex(p.Tokens, s) < 0 {
					t.Errorf("%s: a part does not match its own sample", id)
				}
			}
		}
	}
}

// The Go compiler on AArch64 loads every immediate into the 64-bit register: movz x for a
// character, where GCC and clang write movz w, and movk x for the upper half of a 32-bit
// chunk. A character that is a run of one bits it loads with orr from the zero register.
func TestARM64FindsGoCode(t *testing.T) {
	a := must(t, "arm64")
	g, err := a.Parts([]byte("kernel32.dll"), Options{Form: "parts", Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, opt := range []string{"O0"} { // optimised, Go merges the byte stores into wider ones
		if data := goObject(t, "arm64", "chars."+opt); !partsWithin(g, data) {
			t.Errorf("the parts do not find the string in go/arm64/chars.%s.o; see chars.%s.s", opt, opt)
		}
	}
	// Known answers, from the Go assembler (go tool objdump of a linked program) and from
	// clang: the load of one character, little-endian as in the file.
	for _, c := range []struct {
		char byte
		code string
		what string
	}{
		{'/', "e1058052", "movz w1, #47 (clang)"},
		{'/', "e10580d2", "MOVD $47, R1: movz x1, #47 (Go)"},
		{'x', "e10f7db2", "ORR $120, ZR, R1 (Go)"},
		{'p', "e20b7cb2", "ORR $112, ZR, R2 (Go)"},
	} {
		code, _ := hex.DecodeString(c.code)
		g, err := a.Parts([]byte{c.char, 'a', 'b', 'c', 'd', 'e', 'f'}, Options{Form: "parts", Size: 1})
		if err != nil {
			t.Fatal(err)
		}
		if ir.FindHex(g.Parts[0].Tokens, code) != 0 {
			t.Errorf("the load of %q does not match %s, %s", c.char, c.code, c.what)
		}
	}
	// orr is for a run of one bits only, and for that value only: the load of 'k' takes
	// neither the orr of 'x' nor a movz of another character.
	for _, other := range []string{"e10f7db2", "e10580d2"} {
		if code, _ := hex.DecodeString(other); ir.FindHex(g.Parts[0].Tokens, code) == 0 {
			t.Errorf("the load of 'k' matches %s", other)
		}
	}
	// Beside a gap with a wide range the orr is left out and the pattern still stands.
	if _, err := a.Emit([]byte("x/bin/sh"), Options{Form: "load", Size: 1, GapMin: 2, GapMax: 40}); err != nil {
		t.Errorf("a wide gap is refused for a string with a character Go loads by orr: %v", err)
	}
	// The upper half of a 32-bit chunk by movk x: MOVD $25135, R1; MOVK $(28265<<16), R1 is
	// "/bin" (Go), and the store that follows is MOVW R1, 24(RSP).
	code, _ := hex.DecodeString("e1458cd2" + "21cdadf2" + "e11b00b9")
	r, err := a.Emit([]byte("/bin"), Options{Form: "load", Size: 4})
	if err != nil || ir.FindHex(r.Tokens, code) != 0 {
		t.Errorf("load of /bin by movz x and movk x is not matched (%v)", err)
	}
}

// The Go compiler merges byte stores that follow each other into wider ones, the odd bytes
// first: 13 bytes ("kernel32.dll" and its terminator) are stores of 1, 4 and 8 bytes, and
// 31 bytes are stores of 1, 2, 4, 8, 8 and 8, of which arm64 writes the first two of eight
// as one stp through x27. The merged form follows that plan; the mixed form, which puts
// the largest chunks first, does not find this code.
func TestMergedFindsGoCode(t *testing.T) {
	for _, c := range []struct {
		arch, dir, object, text string
		nul                     int
	}{
		{"x64", "amd64", "chars.opt", "kernel32.dll", 1},
		{"arm64", "arm64", "chars.opt", "kernel32.dll", 1},
		{"x64", "amd64", "long.opt", "/usr/local/share/example/config", 0},
		{"arm64", "arm64", "long.opt", "/usr/local/share/example/config", 0},
	} {
		a, data := must(t, c.arch), goObject(t, c.dir, c.object)
		r, err := a.Emit([]byte(c.text), Options{Form: "merged", Nul: c.nul})
		if err != nil {
			t.Errorf("%s %s: %v", c.arch, c.object, err)
			continue
		}
		if ir.FindHex(r.Tokens, data) < 0 {
			t.Errorf("%s: merged does not find %q in go/%s/%s.o; see %s.s", c.arch, c.text, c.dir, c.object, c.object)
		}
		if m, err := a.Emit([]byte(c.text), Options{Form: "mixed", Nul: c.nul}); err != nil || ir.FindHex(m.Tokens, data) >= 0 {
			t.Errorf("%s: mixed finds %q in go/%s/%s.o, or failed (%v): the fixture does not tell the two forms apart", c.arch, c.text, c.dir, c.object, err)
		}
		// A gap between the instructions does not undo it. (x86 has several addressing
		// forms, so a gap with a wide range is refused there: see safe.)
		gaps := [][2]int{{0, 8}}
		if c.arch == "arm64" {
			gaps = append(gaps, [2]int{0, 40})
		}
		for _, gap := range gaps {
			g, err := a.Emit([]byte(c.text), Options{Form: "merged", Nul: c.nul, GapMin: gap[0], GapMax: gap[1]})
			if err != nil || ir.FindHex(g.Tokens, data) < 0 {
				t.Errorf("%s: merged with gap %d-%d does not find %q in go/%s/%s.o (%v)", c.arch, gap[0], gap[1], c.text, c.dir, c.object, err)
			}
		}
	}
	// Without optimisation nothing is merged: that code is the load or store form's.
	a := must(t, "x64")
	if r, err := a.Emit([]byte("kernel32.dll"), Options{Form: "merged", Nul: 1}); err != nil || ir.FindHex(r.Tokens, goObject(t, "amd64", "chars.O0")) >= 0 {
		t.Errorf("merged finds the unoptimised object, or failed (%v)", err)
	}
	// The form is offered only where this was measured.
	for _, a := range All() {
		if has := slices.Contains(a.Forms(), "merged"); has != (a.ID == "x64" || a.ID == "arm64") {
			t.Errorf("%s: merged form offered = %v", a.ID, has)
		}
	}
}

// The plan, against what the Go compiler (1.27) writes for byte-wise stores of each
// length on amd64: read from its disassembly, not from the code under test.
func TestMergedPlan(t *testing.T) {
	for n, want := range map[int][]int{
		1: {1}, 2: {2}, 3: {1, 2}, 4: {4}, 5: {1, 4}, 6: {2, 4}, 7: {1, 2, 4}, 8: {8}, 9: {1, 8}, 10: {2, 8},
		11: {1, 2, 8}, 12: {4, 8}, 13: {1, 4, 8}, 14: {2, 4, 8}, 15: {1, 2, 4, 8}, 16: {8, 8}, 17: {1, 8, 8},
		23: {1, 2, 4, 8, 8}, 24: {8, 8, 8}, 31: {1, 2, 4, 8, 8, 8}, 32: {8, 8, 8, 8}, 39: {1, 2, 4, 8, 8, 8, 8},
	} {
		if got := mergedPlan(n, []int{8, 4, 2, 1}); !slices.Equal(got, want) {
			t.Errorf("%d bytes: %v, want %v", n, got, want)
		}
	}
	// A string that is one chunk is the store or load form's, and is skipped.
	for _, s := range []string{"wget", "abcdefgh"} {
		if _, err := must(t, "x64").Emit([]byte(s), Options{Form: "merged"}); !errors.As(err, new(SkipError)) {
			t.Errorf("%q: %v, want a skip", s, err)
		}
	}
}
