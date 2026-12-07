//go:build unix

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

// A yr that never finishes fails the run after the time allowed: an error that names the
// variable, exit 2, no rules written, and no samples left.
func TestAHungYRFailsTheRun(t *testing.T) {
	dir, tmp := t.TempDir(), t.TempDir()
	yr := filepath.Join(dir, "yr")
	if err := os.WriteFile(yr, []byte("#!/bin/sh\ncase \"$1\" in --version) echo 'yara-x-cli 1.25.0'; exit 0;; esac\nexec sleep 20\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	t.Setenv(validate.EnvTimeout, "300ms")
	out := filepath.Join(dir, "rules.yar")
	code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "--yara-x", yr, "-o", out)
	if code != ExitInvalid || !strings.Contains(errOut, "error[validate/failed]: YARA-X did not finish within 300ms") || !strings.Contains(errOut, validate.EnvTimeout) {
		t.Errorf("gen: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("rules were written though YARA-X never checked them")
	}
	if es, _ := os.ReadDir(tmp); len(es) != 0 {
		t.Errorf("%d entries left in the temporary directory, the first %s", len(es), es[0].Name())
	}
	rules := filepath.Join(dir, "in.yar")
	if err := os.WriteFile(rules, []byte("rule r { condition: true }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, errOut := run("", "check", "--yara-x", yr, rules); code == ExitOK || !strings.Contains(errOut, "did not finish within 300ms") || strings.Contains(stdout, "PASS") {
		t.Errorf("check: exit %d, out %q, stderr %q", code, stdout, errOut)
	}
	t.Setenv(validate.EnvTimeout, "soon")
	for _, args := range [][]string{{"--yara-x", yr}, nil} { // with no tool named as well: the rules are not written unchecked
		if code, stdout, errOut := run("", append([]string{"gen", "-s", "VirtualAlloc"}, args...)...); code != ExitInvalid || stdout != "" || !strings.Contains(errOut, "error[validate/skipped]") || !strings.Contains(errOut, validate.EnvTimeout) {
			t.Errorf("a time that is none, %v: exit %d, out %q, stderr %q", args, code, stdout, errOut)
		}
	}
}
