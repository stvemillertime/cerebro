package gen

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

// manyNames gives n different names of one length.
func manyNames(n int) []Input {
	var out []string
	for i := range n {
		out = append(out, fmt.Sprintf("CreateRemoteThread%03d", i))
	}
	return inputs(out...)
}

// YARA-X takes time that grows with the square of the patterns in one rule to compile it,
// so a rule that fires on any of its patterns is written as parts of RulePatterns: the
// parts fire on what the one rule would. add(1-250) is 250 patterns for a name.
func TestRuleOfManyPatternsIsWrittenInParts(t *testing.T) {
	o := Options{Inputs: manyNames(9), Pipelines: []string{"add(1-250)"}, Grouping: PerFamily, Date: "2026-01-01"}
	res := Generate(o)
	if len(res.Patterns) != 2250 {
		t.Fatalf("%d patterns, want 2250", len(res.Patterns))
	}
	if len(res.Rules) != 2 || len(res.Rules[0].Patterns) != RulePatterns || len(res.Rules[1].Patterns) != 250 {
		t.Fatalf("%d rules, want one of %d patterns and one of 250", len(res.Rules), RulePatterns)
	}
	base := strings.TrimSuffix(res.Rules[0].Name, "_001")
	seen := map[string]bool{}
	for i, r := range res.Rules {
		if want := fmt.Sprintf("%s_%03d", base, i+1); r.Name != want {
			t.Errorf("part %d is named %s, want %s", i+1, r.Name, want)
		}
		if r.Condition != "any of them" || len(r.IDs) != len(r.Patterns) || len(r.Meta) == 0 {
			t.Errorf("%s is incomplete: condition %q, %d ids for %d patterns", r.Name, r.Condition, len(r.IDs), len(r.Patterns))
		}
		for _, p := range r.Patterns {
			if p.Rule != r.Name {
				t.Errorf("pattern %s says rule %s, is in %s", p.ID, p.Rule, r.Name)
			}
			if seen[p.ID] {
				t.Errorf("pattern %s is in two parts", p.ID)
			}
			seen[p.ID] = true
		}
	}
	if len(seen) != 2250 {
		t.Errorf("the parts hold %d patterns, want every one of 2250", len(seen))
	}
	// A note, not the warning of a rule too large for YARA-X: nothing is wrong, and
	// --strict passes.
	if n := len(codes(res, "rule/parts")); n != 1 {
		t.Errorf("%d rule/parts notes, want 1", n)
	}
	for _, d := range res.Diagnostics {
		if d.Severity != "info" {
			t.Errorf("%s[%s]: %s", d.Severity, d.Code, d.Message)
		}
		if d.Rule == base {
			t.Errorf("diagnostic %s names the undivided rule", d.Code)
		}
	}
	if len(res.Files) != 1 || len(res.Files[0].Rules) != 2 {
		t.Errorf("%d files, want the two parts in one", len(res.Files))
	}

	// Exactly RulePatterns is one rule, under its own name.
	o.Inputs = manyNames(8)
	res = Generate(o)
	if len(res.Rules) != 1 || len(res.Rules[0].Patterns) != RulePatterns || strings.HasSuffix(res.Rules[0].Name, "_001") || len(codes(res, "rule/parts")) != 0 {
		t.Errorf("%d patterns: %d rules, first %s, %d notes", len(res.Patterns), len(res.Rules), res.Rules[0].Name, len(codes(res, "rule/parts")))
	}

	// A rule under a name of its own is written in parts as well, as one over --max-atoms is.
	o.Inputs, o.Grouping, o.Name = manyNames(9), Combined, "big"
	res = Generate(o)
	if len(res.Rules) != 2 || res.Rules[0].Name != "big_001" || res.Rules[1].Name != "big_002" {
		t.Errorf("--group combined: %d rules, first %s", len(res.Rules), res.Rules[0].Name)
	}

	// Counting takes the same parts, so estimate says the rules gen writes.
	o.CountOnly = true
	if res = Generate(o); len(res.Rules) != 2 {
		t.Errorf("a counting run: %d rules, want 2", len(res.Rules))
	}
}

// A condition that counts patterns across the rule holds only in the whole rule.
func TestRuleThatCountsItsPatternsIsNotWrittenInParts(t *testing.T) {
	for _, cond := range []string{"all", "2", "2100"} {
		o := Options{Inputs: manyNames(9), Pipelines: []string{"add(1-250)"}, Grouping: PerFamily, Date: "2026-01-01", Condition: cond}
		res := Generate(o)
		if len(res.Rules) != 1 || len(res.Rules[0].Patterns) != 2250 || len(codes(res, "rule/parts")) != 0 {
			t.Errorf("--condition %s: %d rules, %d notes; want one rule of 2250 patterns", cond, len(res.Rules), len(codes(res, "rule/parts")))
		}
	}
	// 4-byte hash values count two at a time, from two names under one algorithm: the
	// names of a rule have to stay in it.
	var apis []string
	for i := range 40 {
		apis = append(apis, fmt.Sprintf("NtQueryInformationProcess%02d", i))
	}
	o := Options{Inputs: inputs(apis...), Pipelines: mustSet(t, "hash"), Grouping: PerFamily, Date: "2026-01-01"}
	res := Generate(o)
	if len(res.Patterns) <= RulePatterns {
		t.Fatalf("the hash set over 40 names is %d patterns: not over %d, so nothing is tested", len(res.Patterns), RulePatterns)
	}
	if len(res.Rules) != 1 || len(codes(res, "rule/parts")) != 0 {
		t.Errorf("the hash rule: %d rules, %d notes; want one rule", len(res.Rules), len(codes(res, "rule/parts")))
	}
}

// A rule that also goes over --max-atoms keeps the warning it had: a file had to be divided.
func TestRuleOverTheAtomLimitStillWarns(t *testing.T) {
	o := Options{Inputs: manyNames(9), Pipelines: []string{"add(1-250)"}, Grouping: PerFamily, Date: "2026-01-01", MaxAtoms: 1500}
	res := Generate(o)
	if len(codes(res, "rule/split")) != 1 || len(codes(res, "rule/parts")) != 0 {
		t.Errorf("%d rule/split, %d rule/parts; want the warning alone", len(codes(res, "rule/split")), len(codes(res, "rule/parts")))
	}
	for _, r := range res.Rules {
		if len(r.Patterns) > RulePatterns || r.Atoms > o.MaxAtoms {
			t.Errorf("%s holds %d patterns and %d atoms", r.Name, len(r.Patterns), r.Atoms)
		}
	}
}

func mustSet(t *testing.T, name string) []string {
	t.Helper()
	pls, err := sets.Expand(name)
	if err != nil {
		t.Fatal(err)
	}
	return pls
}
