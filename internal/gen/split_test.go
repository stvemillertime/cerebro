package gen

import (
	"strings"
	"testing"
)

func TestSplitByAtoms(t *testing.T) {
	// Each xor pattern (keys 33-255) is 223 atoms; reverse is 1. 600 atoms hold two inputs.
	o := Options{Inputs: inputs("kernel32.dll", "VirtualAlloc", "CreateProcessA", "LoadLibraryA", "WinExec1"),
		Pipelines: []string{"xor(33-255)", "reverse"}, Grouping: Combined, Name: "big", Date: "2026-01-01", MaxAtoms: 600}
	res := Generate(o)
	var names []string
	for _, r := range res.Rules {
		names = append(names, r.Name)
		if r.Atoms > o.MaxAtoms {
			t.Errorf("rule %s holds %d atoms, over the limit of %d", r.Name, r.Atoms, o.MaxAtoms)
		}
		for _, p := range r.Patterns {
			if p.Rule != r.Name {
				t.Errorf("pattern %s says rule %s, is in %s", p.ID, p.Rule, r.Name)
			}
		}
		if len(r.IDs) != len(r.Patterns) || r.Condition != "any of them" || len(r.Meta) == 0 {
			t.Errorf("rule %s is incomplete: %d ids, %d patterns, condition %q, %d meta", r.Name, len(r.IDs), len(r.Patterns), r.Condition, len(r.Meta))
		}
	}
	if got := strings.Join(names, " "); got != "big_001 big_002 big_003" {
		t.Errorf("rules = %s, want big_001 big_002 big_003", got)
	}
	if len(res.Patterns) != 10 {
		t.Errorf("%d patterns, want 10: splitting must not drop or repeat any", len(res.Patterns))
	}
	if len(res.Files) != 3 {
		t.Fatalf("%d files, want 3", len(res.Files))
	}
	for i, f := range res.Files {
		if len(f.Rules) != 1 || f.Atoms != f.Rules[0].Atoms || f.Atoms > o.MaxAtoms {
			t.Errorf("file %d: %d rules, %d atoms", i+1, len(f.Rules), f.Atoms)
		}
	}
	warned := false
	for _, d := range res.Diagnostics {
		warned = warned || d.Code == "rule/split"
		if d.Rule == "big" {
			t.Errorf("diagnostic %s still names the undivided rule", d.Code)
		}
	}
	if !warned {
		t.Error("no rule/split warning")
	}

	// Whole rules are packed into files in order; nothing is divided when each rule fits.
	o.Grouping, o.MaxAtoms = PerFamily, 1117
	res = Generate(o)
	if len(res.Rules) != 2 || len(res.Files) != 2 || res.Files[0].Rules[0] != res.Rules[0] {
		t.Errorf("per-family: %d rules in %d files, want 2 in 2", len(res.Rules), len(res.Files))
	}

	// No limit: one file, the rule as it was.
	o.Grouping, o.MaxAtoms = Combined, 0
	res = Generate(o)
	if len(res.Rules) != 1 || res.Rules[0].Name != "big" || len(res.Files) != 1 || res.Rules[0].Atoms != 5*223+5 {
		t.Errorf("no limit: %d rules, %d files, %d atoms", len(res.Rules), len(res.Files), res.Rules[0].Atoms)
	}
}
