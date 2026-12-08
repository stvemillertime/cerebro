package gen

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/sets"
)

func hashSet(t *testing.T) []string {
	t.Helper()
	for _, s := range sets.All() {
		if s.Name == "hash" {
			return s.Pipelines
		}
	}
	t.Fatal("no hash set")
	return nil
}

// chanceCount counts the bare 4-byte hash values a run wrote, and the rules that hold them.
func chanceCount(res *Result) (patterns int, conditions []string) {
	for _, r := range res.Rules {
		held := false
		for _, p := range r.Patterns {
			if p.chance {
				patterns++
				held = true
			}
		}
		if held {
			conditions = append(conditions, r.Condition)
		}
	}
	return patterns, conditions
}

func codes(res *Result, code string) []diag.Diagnostic {
	var out []diag.Diagnostic
	for _, d := range res.Diagnostics {
		if d.Code == code {
			out = append(out, d)
		}
	}
	return out
}

// No rule is written that one 4-byte hash value sets off: such values go only into a rule
// that needs two patterns or more.
func TestChanceHashNeedsTwo(t *testing.T) {
	set := hashSet(t)
	cases := []struct {
		name      string
		o         Options
		kept      bool
		condition string // of every rule that holds 4-byte values, when they are kept
	}{
		{"one name", Options{Inputs: inputs("VirtualAlloc"), Pipelines: set, SetCount: len(set)}, false, ""},
		{"several names", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set)}, true, "2 of them"},
		{"several names by pipeline", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Grouping: PerPipeline}, true, "2 of them"},
		{"one name twice", Options{Inputs: []Input{{Value: []byte("VirtualAlloc"), Name: "a"}, {Value: []byte("VirtualAlloc"), Name: "b"}}, Pipelines: set, SetCount: len(set)}, false, ""},
		{"several names, combined", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Grouping: Combined}, false, ""},
		{"several names, per input", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Grouping: PerInput}, false, ""},
		{"several names, condition 1", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Condition: "1"}, false, ""},
		{"one name, condition 2", Options{Inputs: inputs("VirtualAlloc"), Pipelines: set, SetCount: len(set), Condition: "2"}, true, "2 of them"},
		{"one name, condition all", Options{Inputs: inputs("VirtualAlloc"), Pipelines: set, SetCount: len(set), Condition: "all"}, true, "all of them"},
		{"combined, condition 3", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Grouping: Combined, Condition: "3"}, true, "3 of them"},
	}
	for _, c := range cases {
		res := Generate(c.o)
		n, conds := chanceCount(res)
		if c.kept != (n > 0) {
			t.Errorf("%s: %d 4-byte hash value(s) written, want kept=%v", c.name, n, c.kept)
		}
		for _, cond := range conds {
			if cond != c.condition {
				t.Errorf("%s: a rule with 4-byte hash values has condition %q, want %q", c.name, cond, c.condition)
			}
		}
		if notes := codes(res, "hash/chance"); c.kept == (len(notes) > 0) {
			t.Errorf("%s: %d hash/chance note(s)", c.name, len(notes))
		}
		// The 8-byte values are kept whatever the condition.
		fnv64 := 0
		for _, p := range res.Patterns {
			if strings.HasPrefix(p.Pipeline, "hash(alg=fnv64") {
				fnv64++
			}
		}
		if fnv64 == 0 {
			t.Errorf("%s: no fnv64 pattern", c.name)
		}
	}
}

// One name through the set: a note for each input, not a warning, and only 8-byte values.
func TestChanceHashFromSetIsANote(t *testing.T) {
	set := hashSet(t)
	res := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: set, SetCount: len(set)})
	notes := codes(res, "hash/chance")
	if len(notes) != 1 || notes[0].Severity != diag.Info || notes[0].Input != "VirtualAlloc" {
		t.Fatalf("notes: %+v", notes)
	}
	for _, p := range res.Patterns {
		if p.Noise.FixedBits <= 32 {
			t.Errorf("%s: %s is %d bits", p.ID, p.Rendered, p.Noise.FixedBits)
		}
	}
	if len(res.Rules) != 1 || res.Rules[0].Condition != "any of them" {
		t.Errorf("rules: %+v", res.Rules)
	}
}

// A hash asked for by name (-t) that is left out is a warning, as the run then makes less
// than it was asked for; followed by imm_x86 it is an instruction and is kept.
func TestChanceHashAskedByName(t *testing.T) {
	res := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"hash(ror13)"}})
	notes := codes(res, "hash/chance")
	if len(notes) != 1 || notes[0].Severity != diag.Warning || notes[0].Pipeline != "hash(alg=ror13)" {
		t.Fatalf("notes: %+v", notes)
	}
	if len(res.Patterns) != 0 {
		t.Errorf("patterns: %d", len(res.Patterns))
	}
	res = Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"hash(ror13) | imm_x86"}})
	if len(res.Patterns) != 1 || len(codes(res, "hash/chance")) != 0 {
		t.Errorf("imm_x86: %d pattern(s), notes %+v", len(res.Patterns), res.Diagnostics)
	}
}

// The rule that needs 2 of its patterns says so, and a rule without 4-byte values keeps
// the condition it was given.
func TestChanceHashConditionNote(t *testing.T) {
	set := hashSet(t)
	res := Generate(Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: append([]string{"base64"}, set...), SetCount: len(set) + 1})
	notes := codes(res, "hash/condition")
	if len(notes) != 1 {
		t.Fatalf("hash/condition notes: %+v", notes)
	}
	for _, r := range res.Rules {
		want := "any of them"
		if strings.HasSuffix(r.Name, "_hash") {
			want = "2 of them"
			if notes[0].Rule != r.Name {
				t.Errorf("note names %s, not %s", notes[0].Rule, r.Name)
			}
		}
		if r.Condition != want {
			t.Errorf("%s: condition %q, want %q", r.Name, r.Condition, want)
		}
	}
}
