package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/gen"
)

const earlier = "rule good { condition: true }\n"

// standIn writes a shell script that takes the place of the YARA-X tool: body runs first,
// and what it does not answer goes to the real tool.
func standIn(t *testing.T, body string) string {
	t.Helper()
	needEngine(t)
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	real, err := exec.LookPath("yr")
	if err != nil {
		t.Skip("yr is not on PATH")
	}
	fake := filepath.Join(t.TempDir(), "yr")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+body+"\nexec '"+real+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return fake
}

// R1: a run that fails writes no rules: the -o path keeps what an earlier run left there,
// and nothing else is left next to it.
func TestFailedRunWritesNoRules(t *testing.T) {
	base := []string{"gen", "-s", "VirtualAlloc", "-t", "reverse", "-q"}
	cases := []struct {
		name string
		args func(t *testing.T) []string
		code int
	}{
		{"bad condition", func(*testing.T) []string { return append(base, "--condition", "wat", "--validate", "none") }, ExitInvalid},
		{"warning under --strict", func(*testing.T) []string { return append(base, "--condition", "5", "--strict", "--validate", "none") }, ExitInvalid},
		{"partly invalid -t", func(*testing.T) []string {
			return []string{"gen", "-s", "VirtualAlloc", "-t", "reverse,nope", "-q", "--validate", "none"}
		}, ExitInvalid},
		{"compile error", func(t *testing.T) []string {
			return append(base, "--yara-x", standIn(t, `case "$1" in check|scan) echo 'error[E999]: refused' >&2; exit 1 ;; esac`))
		}, ExitCompile},
		{"self-test miss", func(t *testing.T) []string {
			return append(base, "--yara-x", standIn(t, `case "$1" in scan) exit 0 ;; esac`))
		}, ExitInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			args := c.args(t)
			dir := t.TempDir()
			path := filepath.Join(dir, "keep.yar")
			if err := os.WriteFile(path, []byte(earlier), 0o644); err != nil {
				t.Fatal(err)
			}
			code, _, errOut := run("", append(args, "-o", path)...)
			if code != c.code {
				t.Fatalf("exit %d, want %d:\n%s", code, c.code, errOut)
			}
			if b, _ := os.ReadFile(path); string(b) != earlier {
				t.Errorf("the failed run overwrote the earlier rules with:\n%s", b)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 1 {
				t.Errorf("the failed run left %d files next to the -o path", len(entries))
			}
			// To standard output it is the same: rules that failed are not printed.
			if code, out, _ := run("", args...); code != c.code || out != "" {
				t.Errorf("standard output of the failed run (exit %d):\n%s", code, out)
			}
			// The JSON report is what says why, so it is written. It says that no rules
			// were, and holds none where the rules of a good run are: what was made is
			// under rejected, for reading with the diagnostics.
			code, out, _ := run("", append(args, "--format", "json")...)
			rep := parse(t, out)
			if code != c.code || rep.ExitCode != c.code || len(rep.Diagnostics) == 0 {
				t.Errorf("json: exit %d, report exit %d, %d diagnostics", code, rep.ExitCode, len(rep.Diagnostics))
			}
			if rep.Written || rep.Yar != "" || len(rep.Files) != 0 {
				t.Errorf("json: written %v, yar %q, %d files", rep.Written, rep.Yar, len(rep.Files))
			}
			if len(rep.Rules) > 0 && (len(rep.Rejected) != 1 || !strings.Contains(rep.Rejected[0].Yar, "rule "+rep.Rules[0].Name)) {
				t.Errorf("json: %d rules were made and rejected is %+v", len(rep.Rules), rep.Rejected)
			}
			// With -o the report still goes to standard output, and the file stays.
			code, out, _ = run("", append(args, "--format", "json", "-o", path)...)
			if again := parse(t, out); code != c.code || again.Written || len(again.Diagnostics) == 0 {
				t.Errorf("json with -o: exit %d, report on standard output:\n%s", code, out)
			}
			if b, _ := os.ReadFile(path); string(b) != earlier {
				t.Errorf("the failed run overwrote the earlier rules with its report:\n%s", b)
			}
			// One object a line says the same in its summary, and has no file lines.
			_, out, _ = run("", append(args, "--format", "jsonl", "-o", path)...)
			if strings.Contains(out, `"type":"file"`) || !strings.Contains(out, `"written":false`) || !strings.Contains(out, `"yar":""`) {
				t.Errorf("jsonl: the summary of a failed run:\n%s", out)
			}
			if b, _ := os.ReadFile(path); string(b) != earlier {
				t.Errorf("the failed run overwrote the earlier rules with its lines:\n%s", b)
			}
		})
	}
}

// R1: rules divided into numbered files are held back the same way.
func TestFailedRunWritesNoParts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yar")
	code, _, errOut := run("", append(splitArgs, "--validate", "none", "--strict", "-o", path)...)
	if code != ExitInvalid {
		t.Fatalf("exit %d:\n%s", code, errOut)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the failed run wrote %d files", len(entries))
	}
	if strings.Contains(errOut, "wrote ") {
		t.Errorf("the failed run says it wrote files:\n%s", errOut)
	}
}

// R1: a run that succeeds replaces the file and leaves nothing temporary behind.
func TestGoodRunReplacesTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keep.yar")
	if err := os.WriteFile(path, []byte(earlier), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "-q", "--validate", "none", "-o", path); code != ExitOK {
		t.Fatalf("exit %d:\n%s", code, errOut)
	}
	if b, _ := os.ReadFile(path); !strings.Contains(string(b), "$VirtualAlloc_reverse") {
		t.Errorf("the rules were not written:\n%s", b)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("%d files in the directory, want only the rules", len(entries))
	}
	if fi, err := os.Stat(path); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o600) { // Windows has no such modes
		t.Errorf("the file an earlier run left had mode 0600; now %v (%v)", fi.Mode().Perm(), err)
	}
	// The JSON report of a good run goes where -o says, and says the rules are in it.
	report := filepath.Join(dir, "report.json")
	code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "-q", "--validate", "none", "--format", "json", "-o", report)
	b, _ := os.ReadFile(report)
	if rep := parse(t, string(b)); code != ExitOK || out != "" || !rep.Written || !strings.Contains(rep.Yar, "$VirtualAlloc_reverse") || len(rep.Files) != 1 || len(rep.Rejected) != 0 {
		t.Errorf("json to -o: exit %d, standard output %q, standard error %q, report:\n%s", code, out, errOut, b)
	}
	// A path that is not a regular file is written to, not replaced.
	if code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "-q", "--validate", "none", "-o", os.DevNull); code != ExitOK {
		t.Errorf("-o %s: exit %d:\n%s", os.DevNull, code, errOut)
	}
	if fi, err := os.Stat(os.DevNull); err != nil || fi.Mode().IsRegular() {
		t.Errorf("%s was replaced by a file", os.DevNull)
	}
}

// V2: without the YARA-X tool the run says so, -q or not, and --strict fails.
func TestMissingEngineIsNotSilent(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CEREBRO_YARA_X", "")
	path := filepath.Join(t.TempDir(), "x.yar")
	args := []string{"gen", "-s", "VirtualAlloc", "-t", "reverse", "-q", "-o", path}

	code, _, errOut := run("", args...)
	if code != ExitOK || !strings.Contains(errOut, "warning[validate/skipped]") {
		t.Errorf("no yr: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("no yr, not strict: the rules are still written: %v", err)
	}
	_ = os.Remove(path)

	code, _, errOut = run("", append(args, "--strict")...)
	if code != ExitInvalid || !strings.Contains(errOut, "validate/skipped") {
		t.Errorf("no yr, --strict: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("no yr, --strict: rules were written")
	}

	// Asking for no validation is not a warning.
	if code, _, errOut = run("", append(args, "--strict", "--validate", "none")...); code != ExitOK || errOut != "" {
		t.Errorf("--validate none: exit %d, stderr %q", code, errOut)
	}
	_ = os.Remove(path)

	// A tool that was named and cannot be used is an error, however it was named.
	t.Setenv("CEREBRO_YARA_X", "/nonexistent")
	code, _, errOut = run("", args...)
	if code != ExitInvalid || !strings.Contains(errOut, "error[validate/skipped]") || !strings.Contains(errOut, "/nonexistent") {
		t.Errorf("CEREBRO_YARA_X=/nonexistent: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("CEREBRO_YARA_X=/nonexistent: rules were written")
	}
}

// F9: a condition that is not any, all or a count is a usage error; no rule is built with
// another condition in its place.
func TestBadConditionIsAUsageError(t *testing.T) {
	for _, c := range []string{"wat", "0", "-1", "1x", "any of them"} {
		code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "--condition", c)
		if code != ExitInvalid || out != "" || !strings.Contains(errOut, "--condition") || strings.Contains(errOut, "1 rule(s)") {
			t.Errorf("--condition %q: exit %d, out %q, stderr %q", c, code, out, errOut)
		}
		code, out, _ = run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "--condition", c, "--format", "json")
		if rep := parse(t, out); code != ExitInvalid || len(rep.Rules) != 0 || rep.Yar != "" || len(rep.Diagnostics) != 1 || rep.Diagnostics[0].Code != "usage/invalid" {
			t.Errorf("--condition %q, json: exit %d, %+v", c, code, rep)
		}
	}
	for _, c := range []string{"any", "all", "1", " all "} {
		if code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "-q", "--condition", c); code != ExitOK {
			t.Errorf("--condition %q: exit %d, stderr %q", c, code, errOut)
		}
	}
}

// F3: a byte order mark is not part of the first string, and text that is not one string
// a line is refused.
func TestLineInputEncodings(t *testing.T) {
	args := []string{"gen", "-t", "reverse", "--validate", "none", "--format", "json"}
	file := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(file, []byte("\xef\xbb\xbfVirtualAlloc\r\nWinExec\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, more := range map[string][]string{"stdin": nil, "-f": {"-f", file}, "--list": {"--list", file}} {
		stdin := ""
		if more == nil {
			stdin = "\xef\xbb\xbfVirtualAlloc\nWinExec\n"
		}
		code, out, _ := run(stdin, append(args, more...)...)
		rep := parse(t, out)
		if code != ExitOK || len(rep.Patterns) != 2 || rep.Patterns[0].Input != "VirtualAlloc" || rep.Patterns[0].Rendered != `"collAlautriV"` {
			t.Errorf("%s with a UTF-8 BOM: exit %d, patterns %+v", name, code, rep.Patterns)
		}
	}
	// Only a mark at the start of the input is one.
	_, out, _ := run("WinExec\n\xef\xbb\xbfVirtualAlloc\n", args...)
	if rep := parse(t, out); len(rep.Patterns) != 2 || rep.Patterns[1].Input != "\ufeffVirtualAlloc" {
		t.Errorf("a mark on the second line was removed: %+v", rep.Patterns)
	}
	for name, stdin := range map[string]string{
		"UTF-16LE with a BOM": "\xff\xfeV\x00i\x00r\x00t\x00\n\x00",
		"UTF-16BE with a BOM": "\xfe\xff\x00V\x00i\x00r\x00t\x00\n",
		"UTF-16 without one":  "V\x00i\x00r\x00t\x00\n\x00",
		"a NUL on a line":     "VirtualAlloc\nWin\x00Exec\n",
	} {
		code, out, errOut := run(stdin, "gen", "-t", "reverse", "--validate", "none")
		if code != ExitInvalid || out != "" || !strings.Contains(errOut, "--hex") {
			t.Errorf("%s: exit %d, out %q, stderr %q", name, code, out, errOut)
		}
		if strings.Contains(name, "UTF-16") && !strings.Contains(errOut, "UTF-16") {
			t.Errorf("%s: stderr %q", name, errOut)
		}
	}
}

// P3: `base64 | base64wide | wide` is refused when it is resolved, not by YARA-X afterwards.
func TestBase64WideTwiceIsRefused(t *testing.T) {
	for _, p := range []string{"base64 | base64wide | wide", "base64wide | base64 | wide"} {
		code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", p, "--validate", "none")
		if code != ExitInvalid || out != "" || !strings.Contains(errOut, "pipeline/invalid") || !strings.Contains(errOut, "base64wide") {
			t.Errorf("%s: exit %d, out %q, stderr %q", p, code, out, errOut)
		}
	}
}

// V3: `base64 | base64wide` is one pattern that matches either encoding, and its samples
// are one or the other.
func TestSelfTestOfBase64WithBase64Wide(t *testing.T) {
	t.Parallel()
	needEngine(t)
	for _, p := range []string{"base64 | base64wide", "wide | base64 | base64wide", "ascii | wide | base64wide | base64"} {
		code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", p)
		if code != ExitOK || strings.Contains(errOut, "selftest/miss") || !strings.Contains(errOut, "self-test") || strings.Contains(errOut, "self-test 0/") {
			t.Errorf("%s: exit %d:\n%s", p, code, errOut)
		}
	}
}

// T2: the end-to-end step of the CI workflow is run here as it is written there, so that
// it cannot go on failing unseen: the gen that must divide its output does divide it.
func TestWorkflowSplitStep(t *testing.T) {
	needEngine(t)
	b, err := os.ReadFile("../../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var cmd string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "./cerebro gen ") && strings.Contains(line, "-o big.yar") {
			cmd = line
		}
	}
	if cmd == "" {
		t.Fatal("no `./cerebro gen … -o big.yar` line in the workflow")
	}
	if !strings.Contains(string(b), "test ! -e big.yar") || !strings.Contains(string(b), "test -e big_002.yar") {
		t.Fatal("the workflow no longer checks for big.yar and big_002.yar; change this test with it")
	}
	cmd, check, piped := strings.Cut(cmd, " 2>&1 | ")
	if strings.ContainsAny(cmd, `'"|>&;$`) {
		t.Fatalf("the line is more than a plain command; run it another way: %s", cmd)
	}
	dir := t.TempDir()
	var args []string
	for _, a := range strings.Fields(cmd)[1:] {
		if a == "big.yar" {
			a = filepath.Join(dir, a)
		}
		args = append(args, a)
	}
	code, _, errOut := run("", args...)
	if code != ExitOK {
		t.Fatalf("exit %d:\n%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "big.yar")); err == nil {
		t.Error("big.yar was written: the rules were not divided")
	}
	if _, err := os.Stat(filepath.Join(dir, "big_002.yar")); err != nil {
		t.Errorf("big_002.yar was not written: the rules were not divided\n%s", errOut)
	}
	// The workflow also reads the summary line: what it greps for must be there.
	if want, ok := strings.CutPrefix(check, "grep -q "); !piped || !ok || !strings.Contains(errOut, strings.Trim(want, "'")) {
		t.Errorf("the workflow checks the summary with %q; the run said:\n%s", check, errOut)
	}
}

// Q5: YARA-X takes at most 100,000 patterns in a rule; a larger rule is divided. A rule
// that fires on any of its patterns never gets there: it is written in parts of 2,000,
// which YARA-X compiles much faster, and that is a note. A rule whose condition counts
// its patterns is divided at the limit, with the warning, and cannot be written.
func TestRuleOverThePatternLimitIsDivided(t *testing.T) {
	t.Parallel()
	var list strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&list, "inputstring%d\n", i)
	}
	args := []string{"gen", "-t", "seedadd(k=0-255)", "--max-patterns", "0"}
	code, out, _ := run(list.String(), append(args, "--validate", "none", "--format", "jsonl")...)
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	perRule := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, `"type":"pattern"`) {
			_, rest, _ := strings.Cut(line, `"rule":"`)
			name, _, _ := strings.Cut(rest, `"`)
			perRule[name]++
		}
	}
	total := 0
	for name, n := range perRule {
		total += n
		if n > gen.RulePatterns {
			t.Errorf("rule %s holds %d patterns", name, n)
		}
	}
	if total != 102400 || len(perRule) != 52 {
		t.Errorf("%d patterns in %d rules, want 102400 in 52", total, len(perRule))
	}
	if !strings.Contains(out, `"code":"rule/parts"`) || strings.Contains(out, "rule/split") || strings.Contains(out, `"severity":"warning"`) {
		t.Error("want the note rule/parts and no warning")
	}
	if code, _, errOut := run(list.String(), append(args, "--validate", "none", "--strict", "-o", filepath.Join(t.TempDir(), "strict.yar"))...); code != ExitOK {
		t.Errorf("--strict: exit %d\n%s", code, errOut)
	}
	// --condition 2 counts across the rule: one rule up to the limit, then the warning,
	// and the error that no part can count for the whole.
	code, _, errOut := run(list.String(), append(args, "--validate", "none", "--condition", "2", "-o", filepath.Join(t.TempDir(), "two.yar"))...)
	if code != ExitInvalid || !strings.Contains(errOut, "warning[rule/split]") || !strings.Contains(errOut, "error[rule/split-count]") || strings.Contains(errOut, "rule/parts") {
		t.Errorf("--condition 2: exit %d\n%s", code, errOut)
	}
	if !fullTests(t) {
		return
	}
	needEngine(t)
	path := filepath.Join(t.TempDir(), "many.yar")
	code, _, errOut = run(list.String(), append(args, "-o", path)...)
	if code != ExitOK || strings.Contains(errOut, "E035") {
		t.Errorf("exit %d:\n%s", code, errOut)
	}
}

// Q7: flag values that made rules YARA-X refuses.
func TestFlagValuesYaraXRefuses(t *testing.T) {
	base := []string{"gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "-q"}

	// A tag given twice is one tag.
	code, out, errOut := run("", append(base, "--tag", "a", "--tag", "b", "--tag", "a")...)
	if code != ExitOK || !strings.Contains(out, "rule cerebro_str_VirtualAlloc_rearrange : a b {") {
		t.Errorf("duplicate tags: exit %d, stderr %q\n%s", code, errOut, out)
	}

	// The names of YARA-X's built-in functions are not rule names.
	for _, name := range []string{"float32", "float32be", "float64", "float64be", "int64", "int64be", "uint64", "uint64be", "uint8", "rule"} {
		code, out, _ := run("", append(base, "--group", "combined", "--name", name)...)
		if code != ExitOK || !strings.Contains(out, "rule "+name+"_ {") {
			t.Errorf("--name %s: exit %d\n%s", name, code, out)
		}
	}

	// A size YARA-X cannot read as an integer.
	for _, size := range []string{"99999999999999999999", "9223372036854775808", "9007199254740992KB", "8796093022208MB", "9007199254740992MB"} {
		code, out, errOut := run("", append(base, "--max-filesize", size)...)
		if code != ExitInvalid || out != "" || !strings.Contains(errOut, "--max-filesize") {
			t.Errorf("--max-filesize %s: exit %d, stderr %q", size, code, errOut)
		}
	}
	for _, size := range []string{"1", "10MB", "500KB", "9223372036854775807", "8796093022207MB"} {
		if code, _, errOut := run("", append(base, "--max-filesize", size)...); code != ExitOK {
			t.Errorf("--max-filesize %s: exit %d, stderr %q", size, code, errOut)
		}
	}
}

// Q7: what the flags above now give compiles.
func TestFlagValuesCompile(t *testing.T) {
	t.Parallel()
	needEngine(t)
	for _, more := range [][]string{
		{"--tag", "a", "--tag", "a"},
		{"--group", "combined", "--name", "float32"},
		{"--group", "combined", "--name", "uint64be"},
		{"--max-filesize", "9223372036854775807"},
	} {
		code, _, errOut := run("", append([]string{"gen", "-s", "VirtualAlloc", "-t", "reverse", "--strict"}, more...)...)
		if code != ExitOK {
			t.Errorf("%v: exit %d:\n%s", more, code, errOut)
		}
	}
}
