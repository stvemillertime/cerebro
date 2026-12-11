package arch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// partsIn reports where each part of a group is found in data, and whether all are.
func partsIn(g *Group, data []byte) (at []int, all bool) {
	all = true
	for _, p := range g.Parts {
		i := ir.FindHex(p.Tokens, data)
		all = all && i >= 0
		at = append(at, i)
	}
	return at, all
}

func within(at []int, span int) bool {
	lo, hi := at[0], at[0]
	for _, i := range at {
		lo, hi = min(lo, i), max(hi, i)
	}
	return hi-lo <= span
}

// GCC for MIPS, from -O1, loads a word with lui and addiu where clang uses lui and ori,
// and merges plain byte assignments into such words at -O2. The fixtures are GCC 12's
// output (testdata/stackstrings/obj/mips-gcc and mipsel-gcc, chars.c: "kernel32.dll"):
//
//	lui v0,0x6b65; addiu sp,sp,-48; addiu v0,v0,29294; ...; sw v0,24(sp)
//
// The loads are scheduled apart from their stores, so it is the parts form that finds
// them: one part for each word, near each other.
func TestMipsGCCWordLoads(t *testing.T) {
	for _, id := range []string{"mips", "mipsel"} {
		a := must(t, id)
		g, err := a.Parts([]byte("kernel32.dll"), Options{Form: "parts", Size: 4})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if len(g.Parts) != 3 {
			t.Errorf("%s: %d parts, want 3 (kern, el32, .dll)", id, len(g.Parts))
		}
		for _, object := range []string{"chars.O2.o"} {
			data, err := os.ReadFile(filepath.Join(fixtures, "obj", id+"-gcc", object))
			if err != nil {
				t.Fatalf("%v (run testdata/stackstrings/build.sh --docker)", err)
			}
			if at, all := partsIn(g, data); !all {
				t.Errorf("%s-gcc/%s: not every word load found (at %v); see chars.O2.dis", id, object, at)
			} else if !within(at, g.Span) {
				t.Errorf("%s-gcc/%s: parts at %v lie over the span %d apart", id, object, at, g.Span)
			}
		}
		// clang's lui and ori is found as before.
		clang, err := os.ReadFile(filepath.Join(fixtures, "obj", id, "chars.O2.o"))
		if err != nil {
			t.Fatal(err)
		}
		if at, all := partsIn(g, clang); !all {
			t.Errorf("%s/chars.O2.o (clang): not every word load found (at %v)", id, at)
		}
		for i, p := range g.Parts {
			for _, s := range p.Samples {
				if ir.FindHex(p.Tokens, s) < 0 {
					t.Errorf("%s: part %d does not match its own sample", id, i)
				}
			}
		}
	}
}

// Big-endian, "/bin" and "/bus" have the same upper half, and GCC loads it once and adds
// each low half to it into a register of its own (testdata/stackstrings/opt/mips-gcc,
// shared.c at -O2):
//
//	lui v0,0x2f62; lw t9,0(gp); addiu sp,sp,-48; addiu v1,v0,26990; addiu v0,v0,30067
//
// The second addiu is three instructions from the lui, further than a part lets the
// halves of one load stand. So the two words are one part: the lui with either low half
// near it. Little-endian the upper halves are "in" and "us", and each word has its lui.
func TestMipsGCCSharedUpperHalf(t *testing.T) {
	mips := must(t, "mips")
	g, err := mips.Parts([]byte("/bin/busybox"), Options{Form: "parts", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Parts) != 2 {
		t.Fatalf("mips: %d parts, want 2 (/bin or /bus on one lui, and ybox)", len(g.Parts))
	}
	// At -O1 GCC keeps a store for each character, which the byte-wise parts find.
	o1, err := os.ReadFile(filepath.Join(fixtures, "opt", "mips-gcc", "shared.O1.o"))
	if err != nil {
		t.Fatalf("%v (run testdata/stackstrings/opt/build.sh)", err)
	}
	bytewise, err := mips.Parts([]byte("/bin/busybox"), Options{Form: "parts", Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	if at, all := partsIn(bytewise, o1); !all {
		t.Errorf("mips-gcc/shared.O1.o: not every character load found (at %v)", at)
	}
	if _, all := partsIn(g, o1); all {
		t.Error("mips-gcc/shared.O1.o holds no word loads, and the word parts match it")
	}
	for _, O := range []string{"O2", "Os"} {
		data, err := os.ReadFile(filepath.Join(fixtures, "opt", "mips-gcc", "shared."+O+".o"))
		if err != nil {
			t.Fatalf("%v (run testdata/stackstrings/opt/build.sh)", err)
		}
		if at, all := partsIn(g, data); !all {
			t.Errorf("mips-gcc/shared.%s.o: not every part found (at %v); see shared.%s.dis", O, at, O)
		} else if !within(at, g.Span) {
			t.Errorf("mips-gcc/shared.%s.o: parts at %v lie over the span %d apart", O, at, g.Span)
		}
	}
	// The instructions as GCC wrote them, and each low half alone next to the lui.
	lui, sp, bin, bus := "3c022f62", "27bdffd0", "2443696e", "24427573"
	for _, code := range []string{lui + sp + bin + bus, lui + bin, lui + sp + sp + bus, lui + bus} {
		if ir.FindHex(g.Parts[0].Tokens, unhex(t, code)) < 0 {
			t.Errorf("the shared part does not match %s", code)
		}
	}
	// Not the lui alone, a low half alone, or a low half further off than the gap.
	for _, code := range []string{lui + sp + sp, bin + bus, lui + sp + sp + sp + bus} {
		if ir.FindHex(g.Parts[0].Tokens, unhex(t, code)) >= 0 {
			t.Errorf("the shared part matches %s", code)
		}
	}
	for i, p := range g.Parts {
		for _, s := range p.Samples {
			if ir.FindHex(p.Tokens, s) < 0 {
				t.Errorf("part %d does not match its own sample", i)
			}
		}
	}
	// Little-endian: three words, three luis, all found in GCC's output.
	mipsel := must(t, "mipsel")
	g, err = mipsel.Parts([]byte("/bin/busybox"), Options{Form: "parts", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Parts) != 3 {
		t.Errorf("mipsel: %d parts, want 3", len(g.Parts))
	}
	data, err := os.ReadFile(filepath.Join(fixtures, "opt", "mipsel-gcc", "shared.O2.o"))
	if err != nil {
		t.Fatal(err)
	}
	if at, all := partsIn(g, data); !all {
		t.Errorf("mipsel-gcc/shared.O2.o: not every part found (at %v)", at)
	}
	// An architecture that does not share its first instruction keeps a part for each value.
	arm, err := must(t, "arm").Parts([]byte("/bin/busybox"), Options{Form: "parts", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(arm.Parts) != 3 {
		t.Errorf("arm: %d parts, want 3", len(arm.Parts))
	}
}

// The low half after a lui is ori or addiu with any source register, in a part and in a
// pattern of loads and stores in a row. (The opcode's byte also holds two bits of the
// source register, so the pattern has its high nibble: 2? for addiu, 3? for ori.) A value
// with no upper half is ori, or addiu from $zero.
func TestMipsLowHalfEncodings(t *testing.T) {
	mips := must(t, "mips")
	g, err := mips.Parts([]byte("kernel32"), Options{Form: "parts", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[string]bool{
		"3c026b65" + "2442726e": true,  // lui v0,0x6b65; addiu v0,v0,0x726e (GCC)
		"3c026b65" + "2443726e": true,  // lui v0; addiu v1,v0,0x726e
		"3c026b65" + "3442726e": true,  // lui v0; ori v0,v0,0x726e (clang)
		"3c026b65" + "8c42726e": false, // lw is no load of a constant
		"3c026b65" + "ac42726e": false, // nor is sw
		"3c026b65" + "2442f26e": false, // another low half
		"3c006b65" + "2442726e": false, // lui into $zero
	} {
		if got := ir.FindHex(g.Parts[0].Tokens, unhex(t, code)) >= 0; got != want {
			t.Errorf("part: lui; %s: matched = %v, want %v", code[8:], got, want)
		}
	}
	sw := "afa20018"
	r, err := mips.Emit([]byte("kern"), Options{Form: "load", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[string]bool{
		"3c026b65" + "3442726e" + sw: true,  // lui; ori; sw
		"3c026b65" + "2442726e" + sw: true,  // lui; addiu; sw
		"3c026b65" + "8c42726e" + sw: false, // lui; lw; sw
	} {
		if got := ir.FindHex(r.Tokens, unhex(t, code)) >= 0; got != want {
			t.Errorf("load: lui; %s; sw: matched = %v, want %v", code[8:16], got, want)
		}
	}
	// "\0\0AB": no lui. addiu from another register adds to that register, and is no load.
	r, err = mips.Emit([]byte("\x00\x00AB"), Options{Form: "load", Size: 4})
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[string]bool{
		"24024142" + sw: true,  // addiu v0,zero,0x4142
		"34024142" + sw: true,  // ori v0,zero,0x4142
		"24424142" + sw: false, // addiu v0,v0,0x4142
	} {
		if got := ir.FindHex(r.Tokens, unhex(t, code)) >= 0; got != want {
			t.Errorf("%s; sw: matched = %v, want %v", code[:8], got, want)
		}
	}
}
