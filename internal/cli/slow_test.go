package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/gen"
)

// names gives n different 12-character inputs as -s arguments.
func names(n int) []string {
	var args []string
	for i := range n {
		args = append(args, "-s", fmt.Sprintf("Example%05d", i))
	}
	return args
}

// The decoded set is for the strings of one sample. Over a word list it is tens of
// thousands of patterns under the full xor modifier, which YARA-X scans slowly and which
// divide the rules over several files: estimate and gen say so (scan/slow).
func TestManyXorPatternsWarn(t *testing.T) {
	t.Parallel()
	// Three names stay under the limit, and say nothing.
	code, out, stderr := run("", append([]string{"estimate", "--set", "decoded"}, names(3)...)...)
	if code != ExitOK || strings.Contains(stderr, "scan/slow") {
		t.Fatalf("3 names: exit %d\n%s\n%s", code, out, stderr)
	}
	// Eight are over it: estimate warns, and still exits 0 with its count.
	args := append([]string{"--set", "decoded"}, names(8)...)
	code, out, stderr = run("", append([]string{"estimate"}, args...)...)
	if code != ExitOK || !strings.Contains(stderr, "warning[scan/slow]") || !strings.Contains(stderr, "8 input(s)") || !strings.Contains(out, "8 input(s)") {
		t.Errorf("8 names: exit %d\n%s\n%s", code, out, stderr)
	}
	// In JSON the warning is in diagnostics.
	code, out, _ = run("", append([]string{"estimate", "--json"}, args...)...)
	var est struct {
		Patterns    int
		Diagnostics []struct{ Code, Severity string }
	}
	if err := json.Unmarshal([]byte(out), &est); err != nil || code != ExitOK {
		t.Fatalf("estimate --json: exit %d, %v", code, err)
	}
	if len(est.Diagnostics) != 1 || est.Diagnostics[0].Code != "scan/slow" || est.Diagnostics[0].Severity != "warning" {
		t.Errorf("estimate --json diagnostics: %+v", est.Diagnostics)
	}
	if est.Patterns <= gen.SlowXorPatterns {
		t.Errorf("the test run is %d patterns: not over the limit of %d", est.Patterns, gen.SlowXorPatterns)
	}
	// gen warns once for the run, and the rules are written all the same.
	dir := t.TempDir()
	code, _, stderr = run("", append([]string{"gen", "--max-patterns", "0", "--validate", "none", "-o", dir + "/r.yar"}, args...)...)
	if code != ExitOK || strings.Count(stderr, "warning[scan/slow]") != 1 {
		t.Errorf("gen: exit %d, %d scan/slow warning(s)\n%s", code, strings.Count(stderr, "warning[scan/slow]"), stderr)
	}
	// A set with few xor patterns says nothing, however many names it runs over.
	code, _, stderr = run("", append([]string{"estimate", "--set", "default"}, names(300)...)...)
	if code != ExitOK || strings.Contains(stderr, "scan/slow") {
		t.Errorf("default over 300 names: exit %d\n%s", code, stderr)
	}
}
