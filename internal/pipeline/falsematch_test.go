package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
)

func hasCode(ds []diag.Diagnostic, code string) bool {
	for _, d := range ds {
		if d.Code == code {
			return true
		}
	}
	return false
}

// P2: add(96) on lowercase text is XOR with 0xa0, which the xor modifier undoes. With
// ascii next to wide YARA-X still matches the ASCII form, so wide does not protect.
func TestXorOfInputWithAsciiAndWide(t *testing.T) {
	_, outs, ds := runOne(t, "add(96) | ascii | wide | xor", "virtualalloc")
	if len(outs) != 0 || !hasCode(ds, "pipeline/unchanged") {
		t.Errorf("add(96) | ascii | wide | xor gave %d pattern(s), diagnostics %v: it matches the plain string under key 0xa0", len(outs), ds)
	}
	// Wide alone: the zero bytes are XORed too, so no key gives back plain text.
	if _, outs, _ := runOne(t, "add(96) | wide | xor", "virtualalloc"); len(outs) != 2 {
		t.Errorf("add(96) | wide | xor gave %d patterns, want 2 (keys 1-31 and 33-255)", len(outs))
	}
}

// P6: a step that leaves the input as it is gives no pattern, whatever modifier follows:
// the pattern would be the plain string under the label of the step.
func TestUnchangedInputIsDroppedBeforeAnyModifier(t *testing.T) {
	for _, c := range []struct{ pipeline, in string }{
		{"rot5 | wide", "virtualalloc"},
		{"rot5 | ascii | wide", "virtualalloc"},
		{"reverse | wide", "level"},
		{"reverse | base64", "level"},
		{"reverse | xor", "level"},
		{"rot5 | wide | base64", "virtualalloc"},
	} {
		_, outs, ds := runOne(t, c.pipeline, c.in)
		if len(outs) != 0 || !hasCode(ds, "pipeline/unchanged") {
			t.Errorf("%s on %q gave %d pattern(s), diagnostics %v", c.pipeline, c.in, len(outs), ds)
		}
	}
	// The modifiers on their own still give the pattern.
	if _, outs, _ := runOne(t, "wide", "level"); len(outs) != 1 {
		t.Errorf("wide on level gave %d patterns, want 1", len(outs))
	}
	// And a step that does change the input keeps its pattern.
	if _, outs, _ := runOne(t, "reverse | wide", "kernel32.dll"); len(outs) != 1 {
		t.Errorf("reverse | wide on kernel32.dll gave %d patterns, want 1", len(outs))
	}
}

// B4: nocase after a substitution that does not treat the two cases alike matches the
// substitution of other strings, not of this one in another case.
func TestNocaseAfterCaseSensitiveSubstitution(t *testing.T) {
	for _, text := range []string{
		"rot47 | nocase", "fallchill | nocase",
		"rot13(case=lower) | nocase", "rot13(case=upper) | nocase",
		"caesar(n=3,case=lower) | nocase", "caesar(n=3,case=upper) | nocase",
		"kbshift | nocase",
	} {
		if _, err := Resolve(text); err == nil || !strings.Contains(err.Error(), "case-sensitive") {
			t.Errorf("%s: error %v, want it refused as case-sensitive", text, err)
		}
	}
	// These treat both cases alike: the substitution of the upper-cased string is the
	// upper-cased substitution.
	for _, text := range []string{"rot13 | nocase", "caesar(3) | nocase", "atbash | nocase", "rot47 | hex | nocase"} {
		if _, err := Resolve(text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// Q2: XOR with 0x20 turns letters of one case into the other, so "calc" xor(1-255)
// matches plain CALC, and VirtualAlloc becomes vIRTUALaLLOC, which nothing has encoded.
// The range leaves that key out of every single-byte XOR. A range from 0 is a second
// layer over the step before it, where 0x20 is one more key of that step.
func TestXorRangeLeavesOutTheCaseBit(t *testing.T) {
	ranges := func(outs []Output) string {
		var s []string
		for _, o := range outs {
			m, _ := o.Pattern.Mod(ir.Xor)
			s = append(s, m.String())
		}
		return strings.Join(s, " ")
	}
	for _, c := range []struct {
		pipeline, in, want string
		note               bool
	}{
		{"xor(1-255)", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(1-255)", "CALC", "xor(1-31) xor(33-255)", true},
		{"ascii | wide | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(32-64)", "calc", "xor(33-64)", true},
		{"xor(16-32)", "calc", "xor(16-31)", true},
		{"xor(32)", "calc", "", true},
		{"reverse | xor", "calc", "xor(1-31) xor(33-255)", true},
		// Both cases, other characters, wide text, encoded text: the key is left out too.
		{"xor(1-255)", "VirtualAlloc", "xor(1-31) xor(33-255)", true},
		{"xor(1-255)", "cmd.exe", "xor(1-31) xor(33-255)", true},
		{"wide | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"hex | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(1-31)", "calc", "xor(1-31)", false},
		// A second layer keeps every key, 0 and 0x20 included.
		{"add(1) | xor(0-255)", "VirtualAlloc", "xor", false},
		{"xorinc(5) | xor(0-255)", "VirtualAlloc", "xor", false},
	} {
		_, outs, ds := runOne(t, c.pipeline, c.in)
		if got := ranges(outs); got != c.want {
			t.Errorf("%s on %q: %s, want %s", c.pipeline, c.in, got, c.want)
		}
		if got := hasCode(ds, "pipeline/xor-case"); got != c.note {
			t.Errorf("%s on %q: pipeline/xor-case note present = %v, want %v", c.pipeline, c.in, got, c.note)
		}
	}
	// xorb as the first step XORs the text itself: a range leaves out 0x20 there too. A
	// key named on its own is kept, and so is 0x20 in a later layer, where the bytes
	// are no text.
	keys := func(outs []Output) (n int, k20 bool) {
		for _, o := range outs {
			n++
			k20 = k20 || strings.Contains(o.Variant, "k20")
		}
		return
	}
	for _, c := range []struct {
		pipeline string
		n        int
		k20      bool
	}{
		{"xorb(1-255) | add(1)", 254, false},
		{"xorb(16-48) | add(1)", 32, false},
		{"add(1) | xorb(1-255) | sub(1)", 255, true},
	} {
		_, outs, ds := runOne(t, c.pipeline, "VirtualAlloc")
		if n, k20 := keys(outs); n != c.n || k20 != c.k20 {
			t.Errorf("%s: %d patterns, key 0x20 %v; want %d, %v", c.pipeline, n, k20, c.n, c.k20)
		}
		if got := hasCode(ds, "pipeline/xor-case"); got == c.k20 {
			t.Errorf("%s: pipeline/xor-case note present = %v", c.pipeline, got)
		}
	}
	if _, outs, ds := runOne(t, "xorb(0x20) | add(1)", "VirtualAlloc"); len(outs) != 1 || hasCode(ds, "pipeline/xor-case") {
		t.Errorf("xorb(0x20) | add(1), a key named on its own: %d patterns, %v", len(outs), ds)
	}
	// The two halves need identifiers of their own.
	_, outs, _ := runOne(t, "xor(1-255)", "calc")
	if len(outs) == 2 && (outs[0].Variant == outs[1].Variant || outs[0].Variant == "" || outs[1].Variant == "") {
		t.Errorf("variants %q and %q", outs[0].Variant, outs[1].Variant)
	}
}
