package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A run that has no rules to write leaves the -o path alone: no empty file, and the
// rules of an earlier run are not emptied.
func TestNoRulesNoFile(t *testing.T) {
	over := []string{"gen", "-s", "VirtualAlloc", "-t", "add(1-255)", "--max-patterns", "50", "--validate", "none", "-q"}
	path := filepath.Join(t.TempDir(), "rules.yar")
	if code, _, _ := run("", append(over, "-o", path)...); code != ExitInvalid {
		t.Fatalf("over the budget: exit %d", code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a run over the budget left a file at the -o path")
	}
	if err := os.WriteFile(path, []byte("rule earlier { condition: true }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("", append(over, "-o", path)...)
	if b, _ := os.ReadFile(path); !strings.HasPrefix(string(b), "rule earlier") {
		t.Errorf("a run over the budget overwrote the earlier rules with %q", b)
	}
	// A JSON report is something to write, errors included.
	if run("", append(over, "-o", path, "--format", "json")...); true {
		if b, _ := os.ReadFile(path); !strings.Contains(string(b), "budget/exceeded") {
			t.Error("the JSON report of a failed run was not written to -o")
		}
	}
}
