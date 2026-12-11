package sets

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/arch"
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

// A set takes every single-byte XOR key but 0, which leaves the string as it is: key 0x20
// is in the range of each of its XOR steps. NoCaseFlip, for a run that asks to leave that
// key out (--no-xor-case), writes each of those steps without it. A XOR over keys 0-255
// after another step is a second layer, where key 0 is that step alone, and stays whole.
func TestSetsKeepTheCaseBitAndNoCaseFlipDropsIt(t *testing.T) {
	step := regexp.MustCompile(`\b(xorb|xorskip)\((\d+)-(\d+)\)`)
	holds := func(p string) (k20, k0 bool) {
		for _, m := range step.FindAllStringSubmatch(p, -1) {
			lo, _ := strconv.Atoi(m[2])
			hi, _ := strconv.Atoi(m[3])
			k20, k0 = k20 || (lo <= 0x20 && 0x20 <= hi), k0 || lo == 0
		}
		return
	}
	for _, set := range all {
		ps, err := Expand(set.Name)
		if err != nil {
			t.Fatal(err)
		}
		steps, with := 0, 0
		for _, p := range ps {
			if strings.Contains(p, "xor(0-255)") || !step.MatchString(p) {
				continue // a second layer, or no XOR step
			}
			k20, k0 := holds(p)
			if k0 {
				t.Errorf("set %s: %q XORs with 0", set.Name, p)
			}
			steps++
			if k20 {
				with++
			}
		}
		if steps != with {
			t.Errorf("set %s: %d of its %d single-byte XOR steps hold key 0x20, want all", set.Name, with, steps)
		}
		without := NoCaseFlip(ps)
		for _, p := range without {
			if strings.Contains(p, "xor(0-255)") {
				continue
			}
			if k20, k0 := holds(p); k20 || k0 {
				t.Errorf("set %s under NoCaseFlip: %q XORs with 0x20 or 0", set.Name, p)
			}
		}
		if len(without) < len(ps) {
			t.Errorf("set %s under NoCaseFlip: %d pipelines from %d", set.Name, len(without), len(ps))
		}
	}
}

// The short list for an architecture --arch names: a part of its stack set, spelled the
// same way, and nothing for the four the default set already has forms for.
func TestStackShort(t *testing.T) {
	for _, a := range arch.All() {
		short := StackShort([]string{a.ID})
		if slices.Contains(mainArchs, a.ID) {
			if len(short) != 0 {
				t.Errorf("%s is in stackMain and has a short list: %v", a.ID, short)
			}
			continue
		}
		if len(short) == 0 {
			t.Errorf("%s has no short list", a.ID)
		}
		full := stackForms(a)
		if len(full) > 2 && len(short)*2 > len(full) {
			t.Errorf("%s: the short list is %d of the %d forms", a.ID, len(short), len(full))
		}
		seen := map[string]bool{}
		for _, p := range short {
			if !slices.Contains(full, p) {
				t.Errorf("%s is not a pipeline of the stack set as it spells them", p)
			}
			if seen[p] {
				t.Errorf("%s is listed twice", p)
			}
			seen[p] = true
			if _, err := pipeline.Resolve(p); err != nil {
				t.Errorf("%s: %v", p, err)
			}
		}
	}
	for _, id := range mainArchs {
		if !slices.ContainsFunc(stackMain, func(p string) bool { return strings.HasPrefix(p, "stack_"+id+"(") }) {
			t.Errorf("stackMain has nothing for %s", id)
		}
	}
	if got := StackShort([]string{"mips", "x64", "nosuch", "sh4"}); len(got) == 0 || !strings.HasPrefix(got[0], "stack_mips(") || !strings.HasPrefix(got[len(got)-1], "stack_sh4(") {
		t.Errorf("mips, x64, an unknown name and sh4 give %v", got)
	}
	want := []string{"stack_mips(load,size=1)", "stack_mips(load,size=2)", "stack_mips(load,size=4)", "stack_mips(load,size=4,order=rev)", "stack_mips(load,size=4,gap=0-8)",
		"stack_mips(mixed)", "stack_mips(mixed,nul=1,gap=0-8)", "stack_mips(windowed)", "stack_mips(parts,size=1)", "stack_mips(parts,size=2)", "stack_mips(parts,size=4)"}
	if got := StackShort([]string{"mips"}); !slices.Equal(got, want) {
		t.Errorf("mips: %v, want %v", got, want)
	}
}
