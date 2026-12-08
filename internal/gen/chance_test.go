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

// sameAlg stands for the condition of a hash rule for several names by family: any 8-byte
// value, or two names' values under one algorithm.
const sameAlg = "same algorithm"

// onePipeline stands for the condition of a hash rule by pipeline: two of its values.
const onePipeline = "one pipeline"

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
		{"several names", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set)}, true, sameAlg},
		{"several names by pipeline", Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: set, SetCount: len(set), Grouping: PerPipeline}, true, onePipeline},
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
			if c.condition == sameAlg && strings.Contains(cond, "2 of ($VirtualAlloc_hash_ror13, $LoadLibraryA_hash_ror13)") && strings.Contains(cond, "any of ($VirtualAlloc_hash_fnv64") {
				continue
			}
			// A rule by pipeline is one algorithm, but blockapi(module=common) is one for each library.
			if c.condition == onePipeline && (cond == "2 of them" || strings.HasPrefix(cond, "(\n      2 of ($VirtualAlloc_hash_blockapi_common_kernel32, $LoadLibraryA_hash_blockapi_common_kernel32) or")) {
				continue
			}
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
		if strings.HasSuffix(r.Name, "_hash") {
			if notes[0].Rule != r.Name {
				t.Errorf("note names %s, not %s", notes[0].Rule, r.Name)
			}
			if !strings.Contains(r.Condition, "2 of ($VirtualAlloc_hash_ror13, $LoadLibraryA_hash_ror13)") {
				t.Errorf("%s: condition %q", r.Name, r.Condition)
			}
		} else if r.Condition != "any of them" {
			t.Errorf("%s: condition %q, want any of them", r.Name, r.Condition)
		}
	}
}

// The condition takes two values from one algorithm, a value two pipelines share in both,
// and a library of blockapi as an algorithm of its own; a 4-byte value that no other
// name's shares an algorithm with is handed back to be left out.
func TestSameAlgClause(t *testing.T) {
	pat := func(id, variant string, chance bool, pipelines ...string) *Pattern {
		p := &Pattern{ID: id, Variant: variant, chance: chance}
		for _, pl := range pipelines {
			p.Sources = append(p.Sources, Source{Pipeline: pl})
		}
		return p
	}
	a1 := pat("$a_ror13", "", true, "hash(alg=ror13)", "hash(alg=ror13,case=lower)")
	b1 := pat("$b_ror13", "", true, "hash(alg=ror13)")
	b2 := pat("$b_ror13_lower", "", true, "hash(alg=ror13,case=lower)")
	ak := pat("$a_k32", "kernel32", true, "hash(alg=blockapi,module=common)")
	an := pat("$a_ntdll", "ntdll", true, "hash(alg=blockapi,module=common)")
	bk := pat("$b_k32", "kernel32", true, "hash(alg=blockapi,module=common)")
	lone := pat("$a_djb2", "", true, "hash(alg=djb2)")
	strong := pat("$a_fnv64", "", false, "hash(alg=fnv64)")
	clause, lonely := sameAlgClause([]*Pattern{a1, b1, b2, ak, an, bk, lone, strong})
	for _, want := range []string{"any of ($a_fnv64)", "2 of ($a_ror13, $b_ror13)", "2 of ($a_ror13, $b_ror13_lower)", "2 of ($a_k32, $b_k32)"} {
		if !strings.Contains(clause, want) {
			t.Errorf("no %q in %q", want, clause)
		}
	}
	if strings.Contains(clause, "$a_ntdll") || strings.Contains(clause, "$a_djb2") {
		t.Errorf("a lone value is in %q", clause)
	}
	if len(lonely) != 2 || lonely[0] != an || lonely[1] != lone {
		t.Errorf("lonely: %v", lonely)
	}
	if c, l := sameAlgClause([]*Pattern{a1, b1}); c != "2 of them" || len(l) != 0 {
		t.Errorf("one algorithm: %q %v", c, l)
	}
}
