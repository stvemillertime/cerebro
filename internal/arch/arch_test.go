package arch

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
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
		{"mipsel", func(a *Arch) Seq { return a.Save[2] }, 0, "", 0x12, "1200c1a7"},                   // sh $1, 18($fp)
		{"ppc", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "3860006b"},                      // li 3, 107
		{"ppc", func(a *Arch) Seq { return a.Save[1] }, 0, "", 0x1f, "9861001f"},                      // stb 3, 31(1)
		{"ppc", func(a *Arch) Seq { return a.Load[4] }, 0x6b65726e, "", 0, "3c606b656063726e"},        // lis 3, 0x6b65; ori 3, 3, 0x726e
		{"ppc", func(a *Arch) Seq { return a.Save[4] }, 0, "", 0x13, "90610013"},                      // stw 3, 19(1)
		{"ppcle", func(a *Arch) Seq { return a.Load[4] }, 0x6e72656b, "", 0, "726e603c6b656360"},      // the same, each word least significant byte first
		{"ppc64le", func(a *Arch) Seq { return a.Load[2] }, 0x63, "", 0, "63006038"},                  // li 3, 99
		{"riscv32", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "1305b006"},                  // li a0, 107
		{"riscv32", func(a *Arch) Seq { return a.Save[1] }, 0, "", 15, "a307a100"},                    // sb a0, 15(sp)
		{"riscv32", func(a *Arch) Seq { return a.Load[4] }, 0x636f6c6c, "", 0, "37756f631305c5c6"},    // lui a0, 0x636f7; addi a0, a0, -916: the carry
		{"riscv64", func(a *Arch) Seq { return a.Load[4] }, 0x636f6c6c, "", 0, "37756f631b05c5c6"},    // lui; addiw
		{"riscv64", func(a *Arch) Seq { return a.Load[2] }, 0x7845, "", 0, "378500001b055584"},        // lui a0, 8; addiw a0, a0, -1979
		{"sparc", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "b010206b"},                    // mov 107, %i0
		{"sparc", func(a *Arch) Seq { return a.Save[1] }, 0, "", 0x1ff3, "f02fbff3"},                  // stb %i0, [%fp-13]
		{"sparc64", func(a *Arch) Seq { return a.Save[2] }, 0, "", 0x1ff0, "f037bff0"},                // sth %i0, [%fp-16]
		{"m68k", func(a *Arch) Seq { return a.Store[1] }, 0x6b, "", 0xfff3, "1d7c006bfff3"},           // move.b #107, -13(%fp)
		{"m68k", func(a *Arch) Seq { return a.Store[4] }, 0x6b65726e, "", 0xfff3, "2d7c6b65726efff3"}, // move.l #0x6b65726e, -13(%fp)
		{"m68k", func(a *Arch) Seq { return a.Store[2] }, 0x4578, "", 0xfffd, "3d7c4578fffd"},         // move.w #0x4578, -3(%fp)
		{"sh4", func(a *Arch) Seq { return a.Load[1] }, 0x65, "", 0, "65e2"},                          // mov #101, r2
		{"sh4eb", func(a *Arch) Seq { return a.Load[1] }, 0x65, "", 0, "e265"},                        //
		{"wasm", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "41eb00"},                       // i32.const 107
		{"wasm", func(a *Arch) Seq { return a.Load[4] }, 0x6c6c642e, "", 0, "41aec8b1e306"},           // i32.const 1819042862
		{"wasm", func(a *Arch) Seq { return a.Load[8] }, 0x32336c656e72656b, "", 0, "42ebcac9f3d68cdb9932"},
		{"wasm", func(a *Arch) Seq { return a.Load[8] }, 0x6500780065, "", 0, "42e580e083d00c"}, // i64.const 433799561317: a shorter number
		{"wasm", func(a *Arch) Seq { return a.Save[4] }, 0, "", 0, "3600"},                      // i32.store, alignment 0
		{"jvm", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "106b"},                    // bipush 107
		{"jvm", func(a *Arch) Seq { return a.Save[1] }, 0, "", 0, "54"},                         // bastore
		{"dotnet", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "1f6b"},                 // ldc.i4.s 0x6b
		{"dalvik", func(a *Arch) Seq { return a.Load[1] }, 0x6b, "", 0, "13016b00"},             // const/16 v1, #107
		{"dalvik", func(a *Arch) Seq { return a.Save[1] }, 0, "", 0, "4f010300"},                // aput-byte v1, v3, v0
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
	var mu sync.Mutex // the architectures run side by side
	emitted, refused := 0, map[string]int{}
	t.Run("arch", func(t *testing.T) {
		for _, a := range All() {
			t.Run(a.ID, func(t *testing.T) {
				t.Parallel()
				n, r := samplesMatchOwnPatterns(t, a)
				mu.Lock()
				defer mu.Unlock()
				emitted += n
				for k, v := range r {
					refused[k] += v
				}
			})
		}
	})
	if emitted < 1000 {
		t.Errorf("only %d patterns exercised", emitted)
	}
	// Where every instruction has one encoding (the nibble alternations aside), a wide
	// gap is fine; x86 has several addressing forms and is refused. (MIPS, like PowerPC,
	// has two encodings for a byte with its top bit set, the GCC and the clang one, so
	// a non-ASCII input is refused there.)
	if refused["arm64 load"] != 0 || refused["dotnet load"] != 0 || refused["x86 store"] == 0 || refused["arm64 windowed"] == 0 {
		t.Errorf("wide gaps refused: %v", refused)
	}
}

// partsMatchOwnSamples is the same check for the parts form, which gives several patterns
// and takes neither order nor terminator.
func partsMatchOwnSamples(t *testing.T, a *Arch, in string, o Options) int {
	if o.Rev || o.Nul != 0 || o.GapMax > 30 {
		return 0
	}
	g, err := a.Parts([]byte(in), o)
	var skip SkipError
	if errors.As(err, &skip) {
		return 0
	}
	if err != nil {
		t.Fatalf("%s parts %q %+v: %v", a.ID, in, o, err)
	}
	for _, p := range g.Parts {
		if _, err := (ir.Pattern{Kind: ir.Hex, Tokens: p.Tokens}).Render(); err != nil {
			t.Fatalf("%s parts %q %+v: %v", a.ID, in, o, err)
		}
		if unsafeForYaraX(p.Tokens) {
			t.Errorf("%s parts %q %+v: a shape YARA-X does not match reliably", a.ID, in, o)
		}
		for _, s := range p.Samples {
			if ir.FindHex(p.Tokens, s) < 0 {
				t.Errorf("%s parts %q %+v: a part does not match its own bytes %x", a.ID, in, o, s)
			}
		}
	}
	return len(g.Parts)
}

func samplesMatchOwnPatterns(t *testing.T, a *Arch) (emitted int, refused map[string]int) {
	refused = map[string]int{}
	for _, form := range a.Forms() {
		sizes := a.Sizes(form)
		if len(sizes) == 0 {
			sizes = []int{0}
		}
		for _, size := range sizes {
			for _, o := range []Options{{}, {Nul: 1}, {Nul: 2, Rev: true}, {GapMin: 0, GapMax: 8}, {GapMin: 4, GapMax: 4, Rev: true, Nul: 1}, {GapMin: 2, GapMax: 40}, {GapMin: 14, GapMax: 20, Nul: 1}} {
				o.Form, o.Size = form, size
				for _, in := range awkward {
					if form == "parts" {
						emitted += partsMatchOwnSamples(t, a, in, o)
						continue
					}
					r, err := a.Emit([]byte(in), o)
					var skip SkipError
					if errors.As(err, &skip) {
						continue
					}
					what := a.ID + " " + form + " " + in
					if o.GapMax > 30 && len(in) > 20 && err == nil {
						continue // this test's own matcher is slow on many wide jumps
					}
					if err != nil && strings.Contains(err.Error(), "too wide") && o.GapMax-o.GapMin > a.MaxGapRange() {
						refused[a.ID+" "+form]++
						continue // alternative encodings next to a wide gap: see safe
					}
					if err != nil {
						t.Fatalf("%s %+v: %v", what, o, err)
					}
					emitted++
					if _, err := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Render(); err != nil {
						t.Fatalf("%s %+v: %v", what, o, err)
					}
					if unsafeForYaraX(r.Tokens) {
						p, _ := (ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}).Render()
						t.Fatalf("%s %+v: an alternation and a long jump in one pattern: %s", what, o, p)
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
	return emitted, refused
}

// YARA-X 1.25 misses valid matches of a pattern that has both an alternation and a jump
// longer than ten bytes (see safe.go). No pattern may have that shape.
func unsafeForYaraX(tokens []ir.HexToken) bool { return hasAlt(tokens) && longJump(tokens) }

// fillerWidth is the widest range of the code an architecture always has between pieces.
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
		{"ntdll", Options{Form: "push"}, "{ 68 6e 74 64 6c }"},                                                           // unaligned tail has unknown padding, dropped
		{"cmd", Options{Form: "push"}, "{ 68 63 6d 64 }"},                                                                // a lone short chunk keeps its known bytes
		{"ntdll", Options{Form: "push", Nul: 1}, "{ (68 6c 00 00 00 | 6a 6c) 68 6e 74 64 6c }"},                          // NULs fold into the tail
		{"kernel32.dll", Options{Form: "push", Nul: 1}, "{ (6a 00 | 5?) 68 2e 64 6c 6c 68 65 6c 33 32 68 6b 65 72 6e }"}, // separate push 0, or of a zeroed register
		{"abcdefg", Options{Form: "push", Nul: 2}, "{ (6a 00 | 5?) 68 65 66 67 00 68 61 62 63 64 }"},                     // one NUL folds, one is pushed
		{"ab", Options{Form: "store", Size: 1, Base: "bp"}, "{ c6 (45 ?? | 85 ?? ?? ?? ??) 61 c6 (45 ?? | 85 ?? ?? ?? ??) 62 }"},
		{"abcd", Options{Form: "store", Size: 4, Base: "sp"}, "{ c7 (44 24 ?? | 84 24 ?? ?? ?? ?? | 04 24) 61 62 63 64 }"},
		{"cmd", Options{Form: "store", Size: 4, Base: "bp"}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 63 6d 64 00 }"}, // shorter than a chunk: NUL completes it
		{"ntdll", Options{Form: "mixed", Base: "bp", Nul: 1}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 6e 74 64 6c 66 c7 (45 ?? | 85 ?? ?? ?? ??) 6c 00 }"},
		{"abcdefg", Options{Form: "mixed", Base: "bp"}, "{ c7 (45 ?? | 85 ?? ?? ?? ??) 61 62 63 64 66 c7 (45 ?? | 85 ?? ?? ?? ??) 65 66 c6 (45 ?? | 85 ?? ?? ?? ??) 67 }"},
		{"cmd", Options{Form: "callover"}, "{ e8 03 00 00 00 63 6d 64 }"},
		{"cmd", Options{Form: "callover", Nul: 1}, "{ e8 04 00 00 00 63 6d 64 00 }"},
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
	if g := must(t, "mips").Gate(true, true, true); !strings.Contains(g, "uint8(5) == 2") || !strings.Contains(g, "uint16be(18) == 8") || strings.Contains(g, "0x4d5a") {
		t.Errorf("mips gate: %s", g)
	}
	if g := must(t, "mips").Gate(true, false, true); g != "" {
		t.Errorf("mips has no PE or Mach-O form, got %s", g)
	}
	// Big-endian ARM has no PE or Mach-O form; PowerPC's Mach-O header is big-endian.
	if g := must(t, "arm64be").Gate(true, false, true); g != "" {
		t.Errorf("arm64be: %s", g)
	}
	if g := must(t, "ppc").Gate(false, false, true); !strings.HasPrefix(g, "(uint32be(0) == 0xfeedface and uint32be(4) == 0x00000012 or ") {
		t.Errorf("ppc Mach-O: %s", g)
	}
	// The magic is read big-endian in a little-endian header too, the cputype in the header's order.
	if g := must(t, "x64").Gate(false, false, true); !strings.HasPrefix(g, "(uint32be(0) == 0xcffaedfe and uint32(4) == 0x01000007 or ") {
		t.Errorf("x64 Mach-O: %s", g)
	}
	if g := must(t, "x86").Gate(true, false, true); !strings.HasPrefix(g, "(uint16be(0) == 0x4d5a and uint32(uint32(0x3c)) == 0x00004550 and ") || !strings.Contains(g, "uint32be(0) == 0xcefaedfe and uint32(4) == 0x00000007") {
		t.Errorf("x86 PE and Mach-O: %s", g)
	}
	// A universal Mach-O file shares its magic with Java class files; the next field tells them apart.
	if g := must(t, "x64").Gate(false, false, true); !strings.HasSuffix(g, "uint32be(0) == 0xcafebabe and uint32be(4) < 45)") {
		t.Errorf("x64 Mach-O: %s", g)
	}
	if g := must(t, "jvm").Gate(true, true, true); g != "uint32be(0) == 0xcafebabe and uint32be(4) >= 45" {
		t.Errorf("jvm: %s", g)
	}
	if g := must(t, "jvm").Gate(false, true, false); g != "" {
		t.Errorf("jvm --elf: %s", g)
	}
	if g := must(t, "dotnet").Gate(true, false, false); !strings.Contains(g, "uint32(uint32(0x3c) + 232) != 0") {
		t.Errorf("dotnet: %s", g)
	}
	if g := must(t, "sparc").Gate(false, true, false); !strings.HasSuffix(g, "uint8(5) == 2 and (uint16be(18) == 2 or uint16be(18) == 18)") {
		t.Errorf("sparc: %s", g)
	}
	if g := must(t, "riscv64").Gate(false, true, false); g != "uint32be(0) == 0x7f454c46 and uint8(4) == 2 and uint8(5) == 1 and uint16(18) == 243" {
		t.Errorf("riscv64: %s", g)
	}
}

// WebAssembly constants are signed LEB128, whose length depends on the value. Every range
// boundary, and a spread of other values, must assemble to what a reference encoder gives
// and match its own pattern.
func TestWasmConstantsAreLEB128(t *testing.T) {
	leb := func(op byte, v int64) []byte {
		out := []byte{op}
		for {
			b := byte(v & 0x7f)
			v >>= 7
			if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
				return append(out, b)
			}
			out = append(out, b|0x80)
		}
	}
	a := must(t, "wasm")
	for _, size := range []int{1, 2, 4, 8} {
		var vals []uint64
		top := ^uint64(0) >> (64 - 8*size)
		for sh := 0; sh < 8*size; sh++ {
			for _, d := range []uint64{0, 1, ^uint64(0)} {
				vals = append(vals, (uint64(1)<<sh+d)&top, (top-uint64(1)<<sh+d+1)&top)
			}
		}
		for i := uint64(1); i < 400; i++ {
			vals = append(vals, i*0x9e3779b97f4a7c15&top)
		}
		for _, v := range vals {
			want := leb(0x41, int64(int32(uint32(v))))
			switch size {
			case 8:
				want = leb(0x42, int64(v))
			case 1, 2:
				want = leb(0x41, int64(v))
			}
			p, err := a.seq(a.Load[size], v, ^uint64(0), "", 0)
			if err != nil {
				t.Fatalf("size %d value %#x: %v", size, v, err)
			}
			if !bytes.Equal(p.asm[0], want) || !bytes.Equal(p.asm[1], want) {
				t.Fatalf("size %d value %#x: assembled %x / %x, want %x", size, v, p.asm[0], p.asm[1], want)
			}
			if ir.FindHex(p.tokens, want) != 0 {
				t.Fatalf("size %d value %#x: pattern does not match %x", size, v, want)
			}
		}
	}
}

// RISC-V's addi sign-extends, so lui holds the upper bits plus one when bit 11 is set;
// SPARC and PowerPC load a small value with one instruction.
func TestSplitImmediates(t *testing.T) {
	for _, c := range []struct {
		arch string
		val  uint64
		want string
	}{
		{"riscv32", 0x12345678, "37553412" + "13058567"}, // lui a0, 0x12345; addi a0, a0, 0x678
		{"riscv32", 0x12345fff, "37653412" + "1305f5ff"}, // lui a0, 0x12346; addi a0, a0, -1
		{"riscv32", 0x12345000, "37553412"},              // lui alone
		{"riscv32", 0x7ff, "1305f07f"},                   // li a0, 2047
		{"riscv32", 0x800, "37150000" + "13050580"},      // lui a0, 1; addi a0, a0, -2048
		{"sparc", 0x6b65726e, "311ad95c" + "b016226e"},   // sethi %hi(0x6b65726e), %i0; or %i0, 0x26e, %i0
		{"sparc", 0xfff, "b0102fff"},                     // mov 4095, %i0
		{"sparc", 0x1000, "31000004"},                    // sethi 4, %i0
		{"ppc", 0x7fff, "38607fff"},                      // li 3, 32767
		{"ppc", 0x10000, "3c600001"},                     // lis 3, 1
	} {
		a := must(t, c.arch)
		p, err := a.seq(a.Load[4], c.val, ^uint64(0), "", 0)
		if err != nil {
			t.Errorf("%s %#x: %v", c.arch, c.val, err)
			continue
		}
		if got := hex.EncodeToString(p.asm[0]); got != c.want {
			t.Errorf("%s %#x: assembled %s, want %s", c.arch, c.val, got, c.want)
		}
		for _, s := range p.asm {
			if ir.FindHex(p.tokens, s) != 0 {
				t.Errorf("%s %#x: pattern does not match %x", c.arch, c.val, s)
			}
		}
	}
}

// What an architecture can't do is not offered: SuperH only has byte immediates, and the
// bytecode machines store one element at a time.
func TestFormsFollowTheTables(t *testing.T) {
	for id, want := range map[string]string{
		"sh4": "load rebase callover", "jvm": "load", "dotnet": "load", "dalvik": "load",
		"m68k": "store push mixed windowed callover", "wasm": "load mixed windowed", "riscv64": "load mixed windowed callover parts", "arm64": "load mixed windowed merged callover parts", "arm64be": "load mixed windowed callover parts", "x64": "store load push mixed windowed merged callover", "x86": "store load push mixed windowed callover",
	} {
		if got := strings.Join(must(t, id).Forms(), " "); got != want {
			t.Errorf("%s forms: %s, want %s", id, got, want)
		}
	}
	if a := must(t, "sh4"); a.General(2) || !a.General(1) {
		t.Error("sh4: a 16-bit immediate is not general, a byte is")
	}
	// A value no instruction of the form can carry is skipped, not an error.
	if _, err := must(t, "sh4").Emit([]byte("ke"), Options{Form: "load", Size: 2}); !errors.As(err, new(SkipError)) {
		t.Errorf("sh4 load 2 of text: %v", err)
	}
	// A zero is stored the way compilers store it.
	if got := render(t, "m68k", "ab", Options{Form: "store", Size: 1, Nul: 1}); !strings.Contains(got, "| 42 2? ?? ?? | 42 1?)") {
		t.Errorf("m68k: no clr.b for the terminator: %s", got)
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
	// x64: a value loaded into r8-r15 is stored with a REX prefix in front of the opcode.
	rex, err := must(t, "x64").Emit([]byte("kk"), Options{Form: "load", Size: 1})
	r8, _ := hex.DecodeString("41b06b" + "448845f0" + "448845f1") // mov r8b, 0x6b; mov [rbp-0x10], r8b; mov [rbp-0xf], r8b
	if err != nil || ir.FindHex(rex.Tokens, r8) < 0 {
		t.Errorf("x64: a store from r8b is not matched (%v)", err)
	}
	r, err := must(t, "arm").Emit([]byte("c\x00"), Options{Form: "load", Size: 2})
	gcc, _ := hex.DecodeString("6300a0e3" + "b800cde1") // mov r0, #0x63; strh r0, [sp, #8]
	if err != nil || ir.FindHex(r.Tokens, gcc) != 0 {
		t.Errorf("arm: mov r0, #imm8 before strh is not matched (%v)", err)
	}
}

// SuperH: the load form is the optimised shape and the rebase form the unoptimised one,
// and neither has the jumps over every character's filler that made the rule slow to scan
// with. The code is GCC 12's (sh4-linux-gnu-gcc -ml, Debian bookworm) for a volatile
// char[13] and for a char[24] next to another local.
func TestSuperHShapes(t *testing.T) {
	a := must(t, "sh4")
	find := func(in string, o Options, code string) bool {
		t.Helper()
		r, err := a.Emit([]byte(in), o)
		if err != nil {
			t.Fatalf("%q %+v: %v", in, o, err)
		}
		b, err := hex.DecodeString(code)
		if err != nil {
			t.Fatal(err)
		}
		return ir.FindHex(r.Tokens, b) >= 0
	}
	load, rebase := Options{Form: "load", Size: 1}, Options{Form: "rebase", Size: 1}
	r, err := a.Emit([]byte("kernel32.dll"), load)
	if err != nil {
		t.Fatal(err)
	}
	for _, tok := range r.Tokens {
		if tok.T == ir.TJump {
			t.Errorf("sh4 load has a jump: %+v", r.Tokens)
		}
	}
	// -O1: mov #107,r1; mov.b r1,@r4; then 'e' and 'l' kept in r1 and copied to r0 for each
	// store (mov r1,r0), the rest loaded straight into r0, and the second 'l' only stored.
	const o1 = "6be11024" + "65e113604180" + "72e04280" + "6ee04380" + "13604480" + "6ce113604580" + "33e04680" + "32e04780" + "2ee04880" + "64e04980" + "13604a80" + "4b80" + "00e04c80"
	if !find("kernel32.dll", load, o1) || !find("kernel32.dll", Options{Form: "load", Size: 1, Nul: 1}, o1) {
		t.Error("sh4 load does not match GCC -O1")
	}
	if find("kernel32.dll", rebase, o1) || find("kernel32.exe", load, o1) {
		t.Error("sh4: a pattern matches -O1 code it should not")
	}
	for code, want := range map[string]bool{
		"41e0" + "4080" + "42e1" + "1024" + "41e0" + "4280": false, // a store without a displacement after the first character
		"41e0" + "4080" + "0900" + "42e0" + "4180" + "4280": false, // other code in between needs a gap
	} {
		if got := find("ABA", load, code); got != want {
			t.Errorf("sh4 load on %s: matched %v, want %v", code, got, want)
		}
	}
	if !find("ABA", Options{Form: "load", Size: 1, GapMax: 2}, "41e0"+"4080"+"0900"+"42e0"+"4180"+"4280") {
		t.Error("sh4 load with a gap does not match code with a nop in it")
	}
	// -O1 past displacement 15, all of "VirtualAllocExNumaABC": after the store at 15 comes
	// mov r15,r1; add #16,r1; mov #109,r7; mov.b r7,@r1. Only a gap follows the string
	// across the new base register.
	const long = "56e1102469e0418072e0428074e0438075e77360448061e3336045806ce11360468041e2236047801360488049806fe04a8063e04b8045e04c8078e04d804ee04e8073604f80f36110716de77021336011802360128042e0138043e0148000e01580"
	if find("VirtualAllocExNumaABC", load, long) || !find("VirtualAllocExNumaABC", Options{Form: "load", Size: 1, GapMax: 4}, long) || !find("VirtualAllocExNu", load, long) {
		t.Error("sh4 load across displacement 15: wanted the whole string with gap=0-4 only, and its first 16 characters without")
	}

	// -O0, displacements 14 to 18 of "VirtualAllocExNumaABC": mov r14,r1 before every
	// character, add #16,r1 after it from the sixteenth on, and that one stored without r0.
	const o0 = "e361" + "4ee2" + "2360" + "1e80" + "e361" + "75e2" + "2360" + "1f80" + "e361" + "1071" + "6de2" + "2021" + "e361" + "1071" + "61e2" + "2360" + "1180" + "e361" + "1071" + "41e2" + "2360" + "1280"
	if !find("NumaA", rebase, o0) || find("NumaA", load, o0) || find("NumaB", rebase, o0) {
		t.Error("sh4 rebase does not match GCC -O0 across displacement 15, or load does")
	}
	for code, want := range map[string]bool{
		"e361" + "41e2" + "2021" + "e361" + "42e2" + "2360" + "1180": true,  // displacements 0 and 1
		"41e2" + "2021" + "e361" + "42e2" + "2360" + "1180":          false, // no copy before the first character
		"e361" + "41e2" + "2021" + "42e2" + "2360" + "1180":          false, // none before the second
	} {
		if got := find("AB", rebase, code); got != want {
			t.Errorf("sh4 rebase on %s: matched %v, want %v", code, got, want)
		}
	}
	if got := a.Sizes("rebase"); len(got) != 2 || must(t, "x64").Sizes("rebase") != nil {
		t.Errorf("rebase sizes: sh4 %v, x64 %v", got, must(t, "x64").Sizes("rebase"))
	}
}

// Big-endian Thumb writes a byte's load and store as one choice between whole runs. That
// is a rewriting and nothing else: it matches what the two choices in a row match.
func TestRunsMatchWhatLoadThenStoreMatches(t *testing.T) {
	a := must(t, "thumbeb")
	apart := *a
	apart.Runs = nil
	instances := func(tokens []ir.HexToken) [][]byte {
		var out [][]byte
		for _, seq := range flat(tokens, 1<<16) {
			for _, fill := range []byte{0x00, 0xff} { // the free bits all clear, then all set
				b := make([]byte, len(seq), len(seq)+4) // and room for the wildcards one writing ends with
				for i, tok := range seq {
					b[i] = tok.V
					if tok.T == ir.TMasked {
						b[i] = tok.V&tok.Mask | fill&^tok.Mask
					}
				}
				out = append(out, append(b, 0, 0, 0, 0))
			}
		}
		return out
	}
	for _, in := range []string{"ke", "ll", "\x00A"} {
		for _, o := range []Options{{Form: "load", Size: 1}, {Form: "load", Size: 1, Rev: true, Nul: 1}} {
			runs, err1 := a.Emit([]byte(in), o)
			two, err2 := apart.Emit([]byte(in), o)
			if err1 != nil || err2 != nil {
				t.Fatalf("%q %+v: %v, %v", in, o, err1, err2)
			}
			if !hasAlt(runs.Tokens) || fmt.Sprint(runs.Tokens) == fmt.Sprint(two.Tokens) {
				t.Errorf("%q: thumbeb does not use its runs", in)
			}
			n := 0
			for _, pair := range [][2][]ir.HexToken{{runs.Tokens, two.Tokens}, {two.Tokens, runs.Tokens}} {
				for _, b := range instances(pair[0]) {
					n++
					if ir.FindHex(pair[1], b) < 0 {
						t.Errorf("%q %+v: %x matches one writing and not the other", in, o, b)
					}
				}
			}
			if n < 16 {
				t.Errorf("%q: only %d instances compared", in, n)
			}
		}
	}
	if must(t, "thumb").Runs != nil {
		t.Error("little-endian Thumb gains nothing from runs and should not pay their atoms")
	}
}
