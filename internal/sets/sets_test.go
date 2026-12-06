package sets

import "testing"

// utf16be on its own matches ordinary UTF-16LE text, and halves matches adjacent names
// that share an ending: neither belongs in the default set.
func TestNoisyRearrangements(t *testing.T) {
	in := func(set, pipeline string) bool {
		ps, err := Expand(set)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p == pipeline {
				return true
			}
		}
		return false
	}
	for _, s := range all {
		if in(s.Name, "utf16be") {
			t.Errorf("set %s holds utf16be on its own", s.Name)
		}
	}
	if in("default", "halves") || !in("rearrange", "halves") {
		t.Error("halves belongs in rearrange and not in default")
	}
	if !in("decoded", "xor(1-255)") {
		t.Error("decoded lacks plain single-byte XOR")
	}
}
