package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The last review items: commands that used to succeed quietly where they should not.

// F8: estimate of a pipeline that does not resolve is a failed run, as gen's would be.
func TestEstimateReportsErrors(t *testing.T) {
	code, out, errOut := run("", "estimate", "-s", "kernel32.dll", "-t", "nope")
	if code != ExitInvalid || !strings.Contains(errOut, "unknown transform") || strings.Contains(out, "within") {
		t.Errorf("estimate -t nope: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, _ = run("", "estimate", "-s", "kernel32.dll", "-t", "nope", "--json")
	if code != ExitInvalid || !strings.Contains(out, "pipeline/invalid") {
		t.Errorf("estimate --json -t nope: exit %d, %s", code, out)
	}
}

// F15, F14: an input given twice is one input; two hex inputs that begin alike get their
// own names.
func TestInputsAreUniqueAndNamedApart(t *testing.T) {
	_, out, _ := run("", "gen", "-s", "VirtualAlloc", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "-q")
	if !strings.Contains(out, "rule cerebro_str_VirtualAlloc_") {
		t.Errorf("-s X -s X is not named as one input:\n%s", out)
	}
	_, out, _ = run("", "gen", "--hex", "4142434445464748aa", "--hex", "4142434445464748bb", "-t", "reverse", "--group", "per-input", "--validate", "none", "-q")
	if n := strings.Count(out, "\nrule "); n != 2 {
		t.Errorf("two hex inputs that begin alike gave %d rules, want 2:\n%s", n, out)
	}
}

// F16: check takes flags after the files, and refuses a directory.
func TestCheckFlagsAndDirectories(t *testing.T) {
	needEngine(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "r.yar")
	if err := os.WriteFile(path, []byte("rule r { condition: true }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("", "check", path, "--json")
	if code != ExitOK || !strings.Contains(out, `"exitCode": 0`) || strings.Contains(out, "--json") {
		t.Errorf("check FILE --json: exit %d, %s", code, out)
	}
	if code, out, _ := run("", "check", dir); code == ExitOK || strings.Contains(out, "PASS") {
		t.Errorf("check DIR: exit %d, %s", code, out)
	}
}

// F18: flags that were taken silently and made odd rules.
func TestFlagsRefusedOrQuoted(t *testing.T) {
	_, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--description", "true", "--validate", "none", "-q")
	if !strings.Contains(out, `description = "true"`) {
		t.Errorf("--description true is not text:\n%s", out)
	}
	for _, args := range [][]string{
		{"--meta", "date=x"},
		{"--meta", "cerebro_version=x"},
		{"--max-patterns", "-5"},
		{"--max-atoms", "-1"},
		{"--name", "foo"},
	} {
		if code, _, _ := run("", append([]string{"gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "-q"}, args...)...); code != ExitInvalid {
			t.Errorf("%v: exit %d, want %d", args, code, ExitInvalid)
		}
	}
	if code, _, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--group", "combined", "--name", "foo", "--validate", "none", "-q"); code != ExitOK {
		t.Errorf("--name with --group combined: exit %d", code)
	}
}

// S10: what --arch leaves out, and an --arch-gate with nothing to gate, are said.
func TestArchFilterIsSaid(t *testing.T) {
	_, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "stack_x64(store)", "--arch", "arm64", "--validate", "none")
	if !strings.Contains(errOut, "arch/filtered") || !strings.Contains(errOut, "stack_x64") {
		t.Errorf("--arch dropping an explicit pipeline is not said:\n%s", errOut)
	}
	_, _, errOut = run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--arch-gate", "--validate", "none")
	if !strings.Contains(errOut, "gate/unused") {
		t.Errorf("--arch-gate with no stack pipelines is not said:\n%s", errOut)
	}
}
