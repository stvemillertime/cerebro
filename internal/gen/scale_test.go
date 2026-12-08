package gen

import (
	"runtime"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

// A run that goes over the budget stops there. It does not run the inputs and pipelines
// that are left to learn a number, and it keeps no pattern: the count is what estimate is for.
func TestOverTheBudgetStopsTheRun(t *testing.T) {
	// "ab" is too short for the second pipeline and would say so, if the run got to it.
	res := Generate(Options{Inputs: inputs("VirtualAlloc", "kernel32.dll", "ab"), Pipelines: []string{"add(1-255)", "xorkey(key=k1) | base64"}, MaxPatterns: 300})
	if !res.Over || len(res.Patterns) != 0 || len(res.Rules) != 0 || len(res.Files) != 0 {
		t.Fatalf("over the budget: over %v, %d patterns, %d rules, %d files", res.Over, len(res.Patterns), len(res.Rules), len(res.Files))
	}
	last := res.Diagnostics[len(res.Diagnostics)-1]
	if last.Code != "budget/exceeded" || !strings.Contains(last.Message, "budget of 300") || !strings.Contains(last.Message, "input 2 of 3") ||
		!strings.Contains(last.Message, "kernel32.dll") || !strings.Contains(last.Message, "pipeline 1 of 2") || !strings.Contains(last.Message, "(add(k=1-255))") ||
		!strings.Contains(last.Message, "cerebro estimate") {
		t.Errorf("the error does not say where the run stopped and how to get the count: %s", last.Message)
	}
	for _, d := range res.Diagnostics {
		if d.Input == "ab" {
			t.Errorf("the run went on to the last input after it was over the budget: %s", d)
		}
	}
	// On the budget is a run like any other.
	if res := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"add(1-255)"}, MaxPatterns: 255}); res.Over || len(res.Patterns) != 255 {
		t.Errorf("a run on the budget: over %v, %d patterns", res.Over, len(res.Patterns))
	}
}

// What estimate asks for is counts. A counting run gives the counts of a full run, and
// holds next to nothing for each pattern: no bytes, no text, no samples.
func TestCountOnlyCountsWhatAFullRunMakes(t *testing.T) {
	pls, err := sets.Expand("default,tight")
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Inputs: inputs("VirtualAlloc", "kernel32.dll", "cmd.exe"), Pipelines: pls, Archs: []string{"x64", "arm64"}, MaxAtoms: 2000, Prefix: "cerebro"}
	full := Generate(o)
	tally := func(r *Result) (map[string]int, int) {
		m, atoms := map[string]int{}, 0
		for _, p := range r.Patterns {
			m["family "+p.Family]++
			m["pipeline "+p.Pipeline]++
		}
		for _, rule := range r.Rules {
			atoms += rule.Atoms
		}
		return m, atoms
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	o.CountOnly = true
	counted := Generate(o)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if len(full.Patterns) < 3000 || len(counted.Patterns) != len(full.Patterns) || len(counted.Rules) != len(full.Rules) || len(counted.Files) != len(full.Files) || len(full.Files) < 2 {
		t.Fatalf("counted %d patterns, %d rules, %d files; a full run makes %d, %d, %d", len(counted.Patterns), len(counted.Rules), len(counted.Files), len(full.Patterns), len(full.Rules), len(full.Files))
	}
	fm, fa := tally(full)
	cm, ca := tally(counted)
	if fa != ca || len(fm) != len(cm) {
		t.Errorf("counted %d atoms in %d families and pipelines; a full run makes %d in %d", ca, len(cm), fa, len(fm))
	}
	for k, n := range fm {
		if cm[k] != n {
			t.Errorf("%s: counted %d, a full run makes %d", k, cm[k], n)
		}
	}
	for _, p := range counted.Patterns {
		if p.Rendered != "" || p.IR.Tokens != nil || p.IR.Value != nil || p.Samples != nil {
			t.Fatalf("a counting run kept a pattern: %+v", p)
		}
	}
	held := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if per := held / int64(len(counted.Patterns)); per > 256 {
		t.Errorf("a counting run holds %d bytes for each of its %d patterns", per, len(counted.Patterns))
	}
	runtime.KeepAlive(counted)
	runtime.KeepAlive(full)
}
