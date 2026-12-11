package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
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
		t.Errorf("add(96) | wide | xor gave %d patterns, want 1 (keys 1-255)", len(outs))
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
