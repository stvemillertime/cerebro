package cli

import (
	"strings"
	"testing"
)

// Naming the all set is asking for everything, which is always over the default budget:
// the default does not apply to it, and a budget that is given still does.
func TestSetAllLiftsTheDefaultBudget(t *testing.T) {
	base := []string{"gen", "-s", "cmd.exe", "--arch", "x64", "--validate", "none", "--format", "json", "-q"}
	for _, set := range []string{"all", "encodings, all"} {
		code, out, _ := run("", append(base, "--set", set)...)
		if r := parse(t, out); code != ExitOK || strings.Contains(out, "budget/exceeded") || len(r.Patterns) <= 2000 {
			t.Errorf("--set %q without --max-patterns: exit %d, %d patterns", set, code, len(r.Patterns))
		}
	}
	if code, out, _ := run("", append(base, "--set", "all", "--max-patterns", "2000")...); code != ExitInvalid || !strings.Contains(out, "budget/exceeded") {
		t.Errorf("--set all over a budget that was given: exit %d", code)
	}
	if code, out, _ := run("", "estimate", "-s", "cmd.exe", "--arch", "x64", "--set", "all"); code != ExitOK || !strings.Contains(out, "no budget (--set all)") || strings.Contains(out, "EXCEEDED") {
		t.Errorf("estimate --set all: exit %d: %s", code, strings.SplitN(out, "\n", 2)[0])
	}
	if code, out, _ := run("", "estimate", "-s", "cmd.exe", "--arch", "x64", "--set", "all", "--max-patterns", "2000"); code != ExitOK || !strings.Contains(out, "budget 2000: EXCEEDED") {
		t.Errorf("estimate --set all --max-patterns 2000: exit %d: %s", code, strings.SplitN(out, "\n", 2)[0])
	}
}
