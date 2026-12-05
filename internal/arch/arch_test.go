package arch

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

func must(t *testing.T, id string) *Arch {
	t.Helper()
	a, ok := Get(id)
	if !ok {
		t.Fatalf("no architecture %q", id)
	}
	return a
}

// The assembler must produce the bytes a real compiler produced. Every vector here is
// copied from a listing under testdata/stackstrings/obj.
func TestAssemblerKnownAnswers(t *testing.T) {
	for _, c := range []struct {
		arch string
		seq  func(a *Arch) Seq
		val  uint64
		base string
		off  uint64
		want string
	}{
		{"x86", func(a *Arch) Seq { return a.Store[4] }, 0x6c6c642e, "sp", 0x10, "c74424102e646c6c"}, // movl $0x6c6c642e, 0x10(%esp)
		{"x86", func(a *Arch) Seq { return a.Store[2] }, 0x63, "bp", 0xf0, "66c745f06300"},           // movw $0x63, -0x10(%ebp)
		{"x64", func(a *Arch) Seq { return a.Store[1] }, 0x6b, "bp", 0xf3, "c645f36b"},               // movb $0x6b, -0xd(%rbp)
		{"x64", func(a *Arch) Seq { return a.Load[8] }, 0x32336c656e72656b, "", 0, "48b86b65726e656c3332"},
		{"x64", func(a *Arch) Seq { return a.Save[8] }, 0, "sp", 8, "4889442408"},              // movq %rax, 0x8(%rsp)
		{"arm64", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "680d8052"},             // mov w8, #0x6b
		{"arm64", func(a *Arch) Seq { return a.Save[1] }, 0, "", 3, "e80f0039"},                // strb w8, [sp, #0x3]
		{"arm64", func(a *Arch) Seq { return a.Save[2] }, 0, "", 1, "e8070079"},                // strh w8, [sp, #0x2]
		{"arm", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "6b0000e3"},               // movw r0, #0x6b
		{"arm", func(a *Arch) Seq { return a.Save[1] }, 0, "", 3, "0300cde5"},                  // strb r0, [sp, #0x3]
		{"arm", func(a *Arch) Seq { return a.Load[4] }, 0x6c6c642e, "", 0, "2e0406e36c0c46e3"}, // movw r0, #0x642e; movt r0, #0x6c6c
		{"arm", func(a *Arch) Seq { return a.Save[4] }, 0, "", 0xb, "0b008de5"},                // str r0, [sp, #0xb]
		{"armeb", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "e300006b"},
		{"thumb", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "6b20"},                   // movs r0, #0x6b
		{"thumb", func(a *Arch) Seq { return a.Load[4] }, 0x6c6c642e, "", 0, "46f22e40c6f66c40"}, // movw r0, #0x642e; movt r0, #0x6c6c
		{"thumb", func(a *Arch) Seq { return a.Save[4] }, 0, "", 0xb, "cdf80b00"},                // str.w r0, [sp, #0xb]
		{"thumbeb", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "206b"},
		{"mips", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "2401006b"},               // addiu $1, $zero, 107
		{"mips", func(a *Arch) Seq { return a.Save[1] }, 0, "", 0x10, "a3c10010"},               // sb $1, 16($fp)
		{"mips", func(a *Arch) Seq { return a.Load[4] }, 0x2e646c6c, "", 0, "3c012e6434216c6c"}, // lui $1, 0x2e64; ori $1, $1, 0x6c6c
		{"mipsel", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "6b000124"},
		{"mipsel", func(a *Arch) Seq { return a.Save[2] }, 0, "", 0x12, "1200c1a7"}, // sh $1, 18($fp)
	} {
		a := must(t, c.arch)
		p, err := a.seq(c.seq(a), c.val, ^uint64(0), c.base, c.off)
		if err != nil {
			t.Errorf("%s: %v", c.arch, err)
			continue
		}
		if got := hex.EncodeToString(p.asm[0]); got != c.want {
			t.Errorf("%s: assembled %s, want %s", c.arch, got, c.want)
		}
		if ir.FindHex(p.tokens, p.asm[0]) != 0 {
			t.Errorf("%s: pattern does not match its own bytes %s", c.arch, c.want)
		}
	}
}

var awkward = []string{"A", "ab", "abc", "cmd.exe", "kernel32.dll", "VirtualAllocEx", "aaaaaaaa", "na\xc3\xafve caf\xc3\xa9",
	"k\x00e\x00r\x00n\x00e\x00l\x003\x002\x00", strings.Repeat("The quick brown fox jumps over the lazy dog 0123456789 ", 2)}

// Self-consistency: bytes assembled from the instruction tables match their own pattern,
// for every architecture, form, size and option, and the pattern is one YARA-X accepts.
func TestSamplesMatchOwnPatterns(t *testing.T) {
	emitted := 0
	for _, a := range All() {
		for _, form := range a.Forms() {
			sizes := a.Sizes(form)
			if len(sizes) == 0 {
				sizes = []int{0}
			}
			for _, size := range sizes {
				for _, o := range []Options{{}, {Nul: 1}, {Nul: 2, Rev: true}, {GapMin: 0, GapMax: 8}, {GapMin: 4, GapMax: 4, Rev: true, Nul: 1}} {
					o.Form, o.Size = form, size
					for _, in := range awkward {
						r, err := a.Emit([]byte(in), o)
						var skip SkipError
						if errors.As(err, &skip) {
							continue
						}
						what := a.ID + " " + form + " " + in
						if err != nil {
							t.Fatalf("%s %+v: %v", what, o, err)
						}
						emitted++
						if _, err := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Render(); err != nil {
							t.Fatalf("%s %+v: %v", what, o, err)
						}
						if len(r.Samples) == 0 {
							t.Fatalf("%s: no samples", what)
						}
						for i, s := range r.Samples {
							if ir.FindHex(r.Tokens, s) < 0 {
								p, _ := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Render()
								t.Fatalf("%s %+v: sample %d %x is not matched by %s", what, o, i, s, p)
							}
						}
					}
				}
			}
		}
	}
	if emitted < 1000 {
		t.Errorf("only %d patterns exercised", emitted)
	}
}

func render(t *testing.T, arch string, in string, o Options) string {
	t.Helper()
	r, err := must(t, arch).Emit([]byte(in), o)
	if err != nil {
		t.Fatalf("%s %+v: %v", arch, o, err)
	}
	s, err := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Render()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The x86 forms carry over what the archived cerebro.html and legacy script produced.
func TestX86Forms(t *testing.T) {
	for _, c := range []struct {
		in   string
		o    Options
		want string
	}{
		// push imm32 chain, last chunk first; 0x68 reads as "h".
		{"kernel32.dll", Options{Form: "push"}, "{ 68 2e 64 6c 6c 68 65 6c 33 32 68 6b 65 72 6e }"},
		{"ntdll", Options{Form: "push"}, "{ 68 6e 74 64 6c }"},                                                    // unaligned tail has unknown padding, dropped
		{"cmd", Options{Form: "push"}, "{ 68 63 6d 64 }"},                                                         // a lone short chunk keeps its known bytes
		{"ntdll", Options{Form: "push", Nul: 1}, "{ (68 6c 00 00 00 | 6a 6c) 68 6e 74 64 6c }"},                   // NULs fold into the tail
		{"kernel32.dll", Options{Form: "push", Nul: 1}, "{ 6a 00 68 2e 64 6c 6c 68 65 6c 33 32 68 6b 65 72 6e }"}, // separate push 0
		{"abcdefg", Options{Form: "push", Nul: 2}, "{ 6a 00 68 65 66 67 00 68 61 62 63 64 }"},                     // one NUL folds, one is pushed
		{"ab", Options{Form: "store", Size: 1, Base: "bp"}, "{ c6 (45 ?? | 85 ?? ?? ?? ??) 61 c6 (45 ?? | 85 ?? ?? ?? ??) 62 }"},
		{"abcd", Options{Form: "store", Size: 4, Base: "sp"}, "{ c7 (44 24 ?? | 84 24 ?? ?? ?? ?? | 04 24) 61 62 63 64 }"},
		{"cmd", Options{Form: "store", Size: 4, Base: "bp"}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 63 6d 64 00 }"}, // shorter than a chunk: NUL completes it
		{"ntdll", Options{Form: "mixed", Base: "bp", Nul: 1}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 6e 74 64 6c 66 c7 (45 ?? | 85 ?? ?? ?? ??) 6c 00 }"},
		{"abcdefg", Options{Form: "mixed", Base: "bp"}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 61 62 63 64 66 c7 (45 ?? | 85 ?? ?? ?? ??) 65 66 c6 (45 ?? | 85 ?? ?? ?? ??) 67 }"},
		{"cmd", Options{Form: "callover"}, "{ e8 03 00 00 00 63 6d 64 5? }"},
		{"cmd", Options{Form: "callover", Nul: 1}, "{ e8 04 00 00 00 63 6d 64 00 5? }"},
	} {
		if got := render(t, "x86", c.in, c.o); got != c.want {
			t.Errorf("%q %+v:\n got %s\nwant %s", c.in, c.o, got, c.want)
		}
	}
	// windowed (bobstack): any 4-byte window stored, directly followed by a 1- or 2-byte store.
	got := render(t, "x86", "abcde", Options{Form: "windowed", Base: "sp"})
	for _, piece := range []string{"61 62 63 64 | ", "62 63 64 65", "66 c7 ", " 64 65", "c6 "} {
		if !strings.Contains(got, piece) {
			t.Errorf("windowed lacks %q: %s", piece, got)
		}
	}
	if _, err := must(t, "x86").Emit([]byte("abcd"), Options{Form: "windowed"}); !errors.As(err, new(SkipError)) {
		t.Errorf("windowed on 4 bytes should be skipped, got %v", err)
	}
}

func TestForeignForms(t *testing.T) {
	// x64: movabs chunks then a store, as in obj/x64/chars.O2.
	if got, want := render(t, "x64", "kernel32", Options{Form: "load", Size: 8}), "{ (48 | 49) b? 6b 65 72 6e 65 6c 33 32 "; !strings.HasPrefix(got, want) {
		t.Errorf("x64 load 8: %s", got)
	}
	// A repeated chunk may reuse the register that already holds it: the load is optional.
	r, err := must(t, "arm64").Emit([]byte("aa"), Options{Form: "load", Size: 1})
	if err != nil || len(r.Tokens) == 0 || r.Tokens[len(r.Tokens)-1].T != ir.TAlt {
		t.Fatalf("arm64 reuse: %v", err)
	}
	reused, _ := hex.DecodeString("280c8052" + "e8230039" + "e8270039") // mov w8,#0x61; strb w8,[sp,#8]; strb w8,[sp,#9]
	if ir.FindHex(r.Tokens, reused) != 0 {
		t.Error("arm64: a reused register is not matched")
	}
	// Big-endian data: the chunk's first byte is the most significant byte of the immediate.
	a, b := must(t, "mips"), must(t, "mipsel")
	ra, _ := a.Emit([]byte("abcd"), Options{Form: "load", Size: 4})
	rb, _ := b.Emit([]byte("abcd"), Options{Form: "load", Size: 4})
	if !bytes.HasPrefix(ra.Samples[0], []byte{0x3c, 0x01, 'a', 'b', 0x34, 0x21, 'c', 'd'}) || !bytes.HasPrefix(rb.Samples[0], []byte{'c', 'd', 0x01, 0x3c, 'a', 'b', 0x21, 0x34}) {
		t.Errorf("mips %x / mipsel %x", ra.Samples[0], rb.Samples[0])
	}
	// Forms an architecture lacks are refused up front.
	if _, err := must(t, "arm64").Emit([]byte("abcd"), Options{Form: "push"}); err == nil || errors.As(err, new(SkipError)) {
		t.Errorf("arm64 push should be an error, got %v", err)
	}
}

func TestGates(t *testing.T) {
	if g := must(t, "x64").Gate(true, true, true); !strings.Contains(g, "uint16(18) == 62") || !strings.Contains(g, "0x8664") || !strings.Contains(g, "0x01000007") {
		t.Errorf("x64 gate: %s", g)
	}
	if g := must(t, "mips").Gate(true, true, true); !strings.Contains(g, "uint8(5) == 2") || !strings.Contains(g, "uint16be(18) == 8") || strings.Contains(g, "0x5a4d") {
		t.Errorf("mips gate: %s", g)
	}
	if g := must(t, "mips").Gate(true, false, true); g != "" {
		t.Errorf("mips has no PE or Mach-O form, got %s", g)
	}
}

// Compilers leave out an instruction that would load a zero half of a value, so a pattern
// that demands it can never match. (Found in review: samples from the same table hid it.)
func TestZeroHalvesAreNotLoaded(t *testing.T) {
	for _, c := range []struct {
		arch, in string
		size     int
		want     string // the assembled sample: one load, one store
	}{
		{"arm64", "ab", 4, "284c8c52" + "e82300b9"},                                // mov w8, #0x6261; str w8, [sp, #8]: no movk #0
		{"arm64", "abcdef", 8, "284c8cd2" + "688cac f2" + "a8ccccf2" + "e82300f9"}, // movz, two movk, no movk #0 lsl 48
		{"arm", "ab", 4, "610206e3" + "08008de5"},                                  // movw r0, #0x6261; str: no movt #0
		{"mips", "ab", 4, "3c016162" + "afc10008"},                                 // lui $1, 0x6162; sw: no ori 0
		{"mipsel", "ab", 4, "61622134" + "0800c1af"},                               // ori $1, $1, 0x6261; sw: no lui 0
	} {
		r, err := must(t, c.arch).Emit([]byte(c.in), Options{Form: "load", Size: c.size})
		if err != nil {
			t.Errorf("%s %q: %v", c.arch, c.in, err)
			continue
		}
		if got, want := hex.EncodeToString(r.Samples[0]), strings.ReplaceAll(c.want, " ", ""); got != want {
			t.Errorf("%s %q: assembled %s, want %s", c.arch, c.in, got, want)
		}
	}
}

// A short push tail is assembled with the short push encodings, and GCC loads a small
// 16-bit value on ARM with mov, not movw.
func TestShortImmediateEncodings(t *testing.T) {
	if got, want := render(t, "x86", "abcde", Options{Form: "push", Nul: 1}), "{ (68 65 00 00 00 | 6a 65) 68 61 62 63 64 }"; got != want {
		t.Errorf("x86 push tail:\n got %s\nwant %s", got, want)
	}
	got := render(t, "x64", "abcdefghij", Options{Form: "push", Nul: 1})
	for _, piece := range []string{"68 69 6a 00 00", "b? 69 6a 00 00 00 00 00 00 5?", "b? 61 62 63 64 65 66 67 68 5?"} {
		if !strings.Contains(got, piece) {
			t.Errorf("x64 push lacks %q: %s", piece, got)
		}
	}
	r, err := must(t, "arm").Emit([]byte("c\x00"), Options{Form: "load", Size: 2})
	gcc, _ := hex.DecodeString("6300a0e3" + "b800cde1") // mov r0, #0x63; strh r0, [sp, #8]
	if err != nil || ir.FindHex(r.Tokens, gcc) != 0 {
		t.Errorf("arm: mov r0, #imm8 before strh is not matched (%v)", err)
	}
}
