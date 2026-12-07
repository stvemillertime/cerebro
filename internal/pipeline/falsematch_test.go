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
	if _, outs, _ := runOne(t, "add(96) | wide | xor", "virtualalloc"); len(outs) != 1 {
		t.Errorf("add(96) | wide | xor gave %d patterns, want 1", len(outs))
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

// A1: a padded ECB pattern for a string that does not start its block holds only the
// string's last bytes. Under four of them it is the ciphertext of nearly anything.
func TestPaddedTailNeedsFourBytesOfTheString(t *testing.T) {
	const step = "aes(bits=128,offset=5,pad=pkcs7)"
	_, a, ds := runOne(t, step, "kernel32.dll")
	if len(a) != 0 {
		t.Errorf("%s on kernel32.dll gave %d pattern(s) that hold one byte of it; diagnostics %v", step, len(a), ds)
	}
	for _, d := range ds {
		if d.Severity != diag.Info {
			t.Errorf("%s on kernel32.dll: %s, want a note", step, d)
		}
	}
	// Four bytes in the padded block are kept.
	if _, outs, _ := runOne(t, step, "kernel32.dll!!!"); len(outs) != 1 {
		t.Errorf("%s on a 15-byte string gave %d patterns, want 1", step, len(outs))
	}
	// Over a range: offset 0 (the whole string) and 8-15 (4 to 11 bytes of it).
	_, outs, _ := runOne(t, "aes(bits=128,offset=0-15,pad=pkcs7)", "kernel32.dll")
	if len(outs) != 9 {
		t.Errorf("offset=0-15 gave %d patterns, want 9", len(outs))
	}
	// At the start of a block the string is all there, however short.
	if _, outs, _ := runOne(t, "aes(bits=128,pad=pkcs7)", "abc"); len(outs) != 1 {
		t.Errorf("pad=pkcs7 on abc at offset 0 gave %d patterns, want 1", len(outs))
	}
}

// Q2: XOR with 0x20 turns letters of one case into the other, so "calc" xor(1-255)
// matches plain CALC. The range leaves that key out for text that is all letters of one case.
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
		// Not all letters, or both cases: key 0x20 gives no ordinary text.
		{"xor(1-255)", "VirtualAlloc", "xor(1-255)", false},
		{"xor(1-255)", "cmd.exe", "xor(1-255)", false},
		// Wide alone: the zero bytes become 0x20, which is not wide text.
		{"wide | xor", "calc", "xor(1-255)", false},
		{"xor(1-31)", "calc", "xor(1-31)", false},
	} {
		_, outs, ds := runOne(t, c.pipeline, c.in)
		if got := ranges(outs); got != c.want {
			t.Errorf("%s on %q: %s, want %s", c.pipeline, c.in, got, c.want)
		}
		if got := hasCode(ds, "pipeline/xor-case"); got != c.note {
			t.Errorf("%s on %q: pipeline/xor-case note present = %v, want %v", c.pipeline, c.in, got, c.note)
		}
	}
	// The two halves need identifiers of their own.
	_, outs, _ := runOne(t, "xor(1-255)", "calc")
	if len(outs) == 2 && (outs[0].Variant == outs[1].Variant || outs[0].Variant == "" || outs[1].Variant == "") {
		t.Errorf("variants %q and %q", outs[0].Variant, outs[1].Variant)
	}
}
