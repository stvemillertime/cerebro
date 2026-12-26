package cli

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// A command asked for JSON prints a JSON report on standard output when it fails too,
// wherever on the command line JSON was asked for: exitCode is the exit code, and an error
// in diagnostics says what was wrong.
func TestJSONReportOnEveryFailure(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir", "r.json")
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"gen", "-s", "wget", "--nosuch", "--json"}, "nosuch"},
		{[]string{"gen", "--json", "-s", "wget", "--nosuch"}, "nosuch"},
		{[]string{"gen", "-s", "wget", "--nosuch", "--format", "json"}, "nosuch"},
		{[]string{"gen", "-s", "wget", "--nosuch", "--format=json"}, "nosuch"},
		{[]string{"gen", "--max-atoms", "many", "-s", "wget", "--json"}, "max-atoms"},
		{[]string{"gen", "-s", "wget", "extra", "--json"}, "extra"},
		{[]string{"gen", "--json", "-s", "wget", "extra"}, "extra"},
		{[]string{"gen", "-s", "wget", "--preset", "router", "--json"}, "--preset must be one of"},
		{[]string{"gen", "-s", "wget", "--json", "--format", "xml"}, "--format must be one of"},
		{[]string{"gen", "-s", "wget", "-t", "reverse", "--validate", "none", "--json", "-o", missing}, "no-such-dir"},
		{[]string{"estimate", "-s", "wget", "--nosuch", "--json"}, "nosuch"},
		{[]string{"estimate", "-s", "wget", "extra", "--json"}, "extra"},
		{[]string{"estimate", "-s", "wget", "--preset", "router", "--json"}, "--preset must be one of"},
		{[]string{"describe", "nosuch", "--json"}, "nosuch"},
		{[]string{"describe", "--json", "--nosuch", "xorb"}, "--nosuch"},
		{[]string{"describe", "xorb", "extra", "--json"}, "extra"},
		{[]string{"describe", "--json"}, "ID"},
		{[]string{"check", "--nosuch", "--json", "r.yar"}, "nosuch"},
		{[]string{"check", "r.yar", "--nosuch", "--json"}, "nosuch"},
		{[]string{"check", "--json"}, "FILE"},
	} {
		code, out, _ := run("", c.args...)
		if code != ExitInvalid {
			t.Errorf("%v: exit %d, want %d", c.args, code, ExitInvalid)
		}
		var rep struct {
			Version     string
			ExitCode    int
			Diagnostics []struct{ Severity, Code, Message string }
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Errorf("%v: standard output is not a JSON report (%v): %q", c.args, err, out)
			continue
		}
		if rep.ExitCode != code || rep.Version == "" {
			t.Errorf("%v: exitCode %d, version %q; the run exited %d", c.args, rep.ExitCode, rep.Version, code)
		}
		if len(rep.Diagnostics) != 1 || rep.Diagnostics[0].Severity != "error" || !strings.Contains(rep.Diagnostics[0].Message, c.says) {
			t.Errorf("%v: want one error that says %q, got %+v", c.args, c.says, rep.Diagnostics)
		}
	}
}

// --format jsonl keeps its own form in a failure: a diagnostic, then the summary.
func TestJSONLReportOnUsageError(t *testing.T) {
	_, out, _ := run("", "gen", "-s", "wget", "--nosuch", "--format", "jsonl")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"type":"diagnostic"`) || !strings.Contains(lines[1], `"type":"summary"`) {
		t.Errorf("want a diagnostic line and a summary line:\n%s", out)
	}
}

// Rules whose report could not be written to -o were not written: the report on standard
// output says so, and holds them as rejected.
func TestUnwritableOutputReport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "r.json")
	_, out, _ := run("", "gen", "-s", "wget", "-t", "reverse", "--validate", "none", "--json", "-o", path)
	rep := parse(t, out)
	if rep.Written || rep.Yar != "" || len(rep.Files) != 0 || len(rep.Rejected) != 1 {
		t.Errorf("written %v, yar %q, %d files, %d rejected", rep.Written, rep.Yar, len(rep.Files), len(rep.Rejected))
	}
	if len(rep.Diagnostics) != 1 || rep.Diagnostics[0].Code != "output/unwritable" {
		t.Errorf("want output/unwritable: %+v", rep.Diagnostics)
	}
}

// Without JSON asked for, a failure prints nothing on standard output, as before; a value
// that looks like the flag does not ask for it.
func TestFailureWithoutJSONKeepsStdoutEmpty(t *testing.T) {
	for _, args := range [][]string{
		{"gen", "-s", "wget", "--nosuch"}, {"gen", "-s", "--json", "--nosuch"}, {"estimate", "extra"},
		{"describe", "nosuch"}, {"describe", "xorb", "extra"}, {"check"}, {"check", "--nosuch"},
	} {
		code, out, errOut := run("", args...)
		if code != ExitInvalid || out != "" || errOut == "" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}
