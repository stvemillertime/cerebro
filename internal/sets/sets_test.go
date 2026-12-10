package sets

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/pipeline"
)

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
	// halves, utf16be and utf16be | base64 match text that is not the rearranged string
	// (Go's string literals laid end to end; UTF-16LE one byte along), so no set holds
	// them. utf16be before a big-endian processor's stack string is that processor's
	// wide text, and stays.
	for _, s := range all {
		ps, err := Expand(s.Name)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p == "halves" || p == "utf16be" || strings.HasPrefix(p, "utf16be | base64") {
				t.Errorf("set %s holds %q", s.Name, p)
			}
		}
	}
	if !in("decoded", "xor(1-255)") {
		t.Error("decoded lacks plain single-byte XOR")
	}
}

// The set all holds every pipeline of every other set, and each only once.
func TestAllSet(t *testing.T) {
	ps, err := Expand("all")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	canonical := map[string]string{}
	for _, p := range ps {
		if have[p] {
			t.Errorf("all holds %s twice", p)
		}
		have[p] = true
		// Two spellings of one pipeline are one pipeline: stack_x64(store) is stack_x64(store,size=1).
		pl, err := pipeline.Resolve(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if q, dup := canonical[pl.Text]; dup {
			t.Errorf("all holds %s twice, as %s and %s", pl.Text, q, p)
		}
		canonical[pl.Text] = p
	}
	for _, s := range all {
		for _, p := range s.Pipelines {
			if !have[p] {
				t.Errorf("all lacks %s of set %s", p, s.Name)
			}
		}
	}
}

// No set XORs a string with a single byte of 0x20 in a step, which only swaps the case of
// its letters, or of 0, which leaves it as it is. The xor modifier leaves the key out of
// its range when the patterns are written. A XOR over keys 0-255 after another step is a
// second layer, where key 0 is that step alone, and stays whole.
func TestNoSetFlipsCase(t *testing.T) {
	step := regexp.MustCompile(`\b(xorb|xorskip)\((\d+)-(\d+)\)`)
	for _, set := range all {
		ps, err := Expand(set.Name)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if strings.Contains(p, "xor(0-255)") {
				continue // a second layer
			}
			for _, m := range step.FindAllStringSubmatch(p, -1) {
				lo, _ := strconv.Atoi(m[2])
				hi, _ := strconv.Atoi(m[3])
				if lo <= 0x20 && 0x20 <= hi || lo == 0 {
					t.Errorf("set %s: %q XORs with 0x20 or 0", set.Name, p)
				}
			}
		}
	}
}
