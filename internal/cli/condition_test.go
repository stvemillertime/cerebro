package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

// conditionOf runs gen for one combined rule and gives its condition and the report.
func conditionOf(t *testing.T, args ...string) (string, report) {
	t.Helper()
	_, out, errOut := run("", append([]string{"gen", "--group", "combined", "--name", "r", "--format", "json"}, args...)...)
	r := parse(t, out)
	if len(r.Rules) != 1 {
		t.Fatalf("%v: %d rules: %s", args, len(r.Rules), errOut)
	}
	return r.Rules[0].Condition, r
}

func codesOf(r report, code string) (n int) {
	for _, d := range r.Diagnostics {
		if d.Code == code {
			n++
		}
	}
	return n
}

// An xor range without key 0x20, as --no-xor-case asks for, is written as two patterns,
// xor(1-31) and xor(33-255). A string is under one key, so a file that holds it matches one of the two and never both:
// `all of them` over them could not be met, and `2 of them` was met by nothing one string
// gives. A condition that counts patterns counts the two as one.
func TestCountingConditionCountsOneXorPatternOnce(t *testing.T) {
	t.Parallel()
	const pair = "($VirtualAlloc_xor_k01_1f or $VirtualAlloc_xor_k21_ff)"
	for _, c := range []struct {
		args        []string
		want        string
		unreachable int
	}{
		{[]string{"--no-xor-case", "-t", "xor,reverse", "--condition", "all"}, "all of (" + pair + ", $VirtualAlloc_reverse)", 0},
		{[]string{"--no-xor-case", "-t", "xor,reverse", "--condition", "2"}, "2 of (" + pair + ", $VirtualAlloc_reverse)", 0},
		{[]string{"--no-xor-case", "-t", "xor,reverse", "--condition", "1"}, "1 of (" + pair + ", $VirtualAlloc_reverse)", 0},
		// Three patterns, and two things to find.
		{[]string{"--no-xor-case", "-t", "xor,reverse", "--condition", "3"}, "3 of (" + pair + ", $VirtualAlloc_reverse)", 1},
		{[]string{"--no-xor-case", "-t", "xor", "--condition", "all"}, "all of (" + pair + ")", 0},
		{[]string{"--no-xor-case", "-t", "xor", "--condition", "2"}, "2 of (" + pair + ")", 1},
		// What the file must be comes first, as before.
		{[]string{"--no-xor-case", "-t", "xor,reverse", "--condition", "all", "--pe"}, "uint16be(0) == 0x4d5a and all of (" + pair + ", $VirtualAlloc_reverse)", 0},
		// With no pattern written as two, the condition is as it was.
		{[]string{"-t", "rot13,reverse", "--condition", "all"}, "all of them", 0},
		{[]string{"-t", "rot13,reverse", "--condition", "2"}, "2 of them", 0},
		{[]string{"-t", "rot13,reverse", "--condition", "3"}, "3 of them", 1},
		{[]string{"-t", "xor(1-31),reverse", "--condition", "2"}, "2 of them", 0},
		{[]string{"-t", "xor,reverse"}, "any of them", 0},
		{[]string{"--no-xor-case", "-t", "xor,reverse"}, "any of them", 0},
		// Without --no-xor-case the range is one pattern, and nothing is paired.
		{[]string{"-t", "xor,reverse", "--condition", "all"}, "all of them", 0},
		{[]string{"-t", "xor,reverse", "--condition", "3"}, "3 of them", 1},
		{[]string{"-t", "xor", "--condition", "2"}, "2 of them", 1},
	} {
		cond, r := conditionOf(t, append([]string{"-s", "VirtualAlloc", "--validate", "none"}, c.args...)...)
		if cond != c.want || codesOf(r, "condition/unreachable") != c.unreachable {
			t.Errorf("%v: condition %q with %d condition/unreachable, want %q with %d", c.args, cond, codesOf(r, "condition/unreachable"), c.want, c.unreachable)
		}
	}
	// Each input's pattern is its own: two inputs under xor are two things to find.
	cond, r := conditionOf(t, "-s", "VirtualAlloc", "-s", "kernel32.dll", "--no-xor-case", "-t", "xor", "--condition", "2", "--validate", "none")
	if want := "2 of (" + pair + ", ($kernel32_dll_xor_k01_1f or $kernel32_dll_xor_k21_ff))"; cond != want || codesOf(r, "condition/unreachable") != 0 {
		t.Errorf("two inputs: %q, want %q", cond, want)
	}
}

func xored(s string, key byte) []byte {
	out := []byte(s)
	for i := range out {
		out[i] ^= key
	}
	return out
}

// YARA-X reads the conditions as they are meant: a file with the string under one key and
// the other pattern sets the rule off, under a key of either range, and a file with the
// string under two keys and nothing else does not.
func TestCountingConditionAgainstYaraX(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	const pad = "\x90\x90\x90\x90"
	low, high, rev := string(xored("VirtualAlloc", 0x05)), string(xored("VirtualAlloc", 0x41)), "collAlautriV"
	files := map[string]string{
		"low key and reversed":  pad + low + pad + rev + pad,
		"high key and reversed": pad + high + pad + rev + pad,
		"low key only":          pad + low + pad,
		"reversed only":         pad + rev + pad,
		"two keys, no reversed": pad + low + pad + high + pad,
	}
	for _, c := range []struct {
		condition string
		match     map[string]bool
	}{
		{"all", map[string]bool{"low key and reversed": true, "high key and reversed": true}},
		{"2", map[string]bool{"low key and reversed": true, "high key and reversed": true}},
		{"1", map[string]bool{"low key and reversed": true, "high key and reversed": true, "low key only": true, "reversed only": true, "two keys, no reversed": true}},
	} {
		dir := t.TempDir()
		_, r := conditionOf(t, "-s", "VirtualAlloc", "--no-xor-case", "-t", "xor,reverse", "--condition", c.condition)
		st := r.Validation.SelfTest
		if r.ExitCode != ExitOK || st == nil || st.Conditions != 1 || st.Passed != st.Samples || len(st.Failed) != 0 {
			t.Fatalf("--condition %s: exit %d, self-test %+v", c.condition, r.ExitCode, st)
		}
		rules := filepath.Join(dir, "r.yar")
		if err := os.WriteFile(rules, []byte(r.Yar), 0o600); err != nil {
			t.Fatal(err)
		}
		i := 0
		for name, data := range files {
			i++
			sample := filepath.Join(dir, "s"+string(rune('a'+i)))
			if err := os.WriteFile(sample, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			hit, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, sample).Output()
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if got := len(strings.TrimSpace(string(hit))) > 0; got != c.match[name] {
				t.Errorf("--condition %s, a file with %s: matched %v, want %v\n%s", c.condition, name, got, c.match[name], r.Rules[0].Condition)
			}
		}
	}
}

// The self-test scans a counting condition as it is written, on one file that holds a
// sample of what it needs, where the scan of patterns alone (`any of them`) says nothing
// of whether the rule can fire.
func TestConditionIsSelfTested(t *testing.T) {
	needEngine(t)
	// One more sample than the patterns have, and it passes.
	_, plain := conditionOf(t, "-s", "VirtualAlloc", "-s", "kernel32.dll", "-t", "reverse,rot13")
	_, counted := conditionOf(t, "-s", "VirtualAlloc", "-s", "kernel32.dll", "-t", "reverse,rot13", "--condition", "3", "--pe", "--max-filesize", "1KB")
	a, b := plain.Validation.SelfTest, counted.Validation.SelfTest
	if a == nil || b == nil || a.Conditions != 0 || b.Conditions != 1 || b.Samples != a.Samples+1 || b.Passed != b.Samples || counted.ExitCode != ExitOK {
		t.Fatalf("any: %+v; --condition 3 behind --pe and a size: %+v, exit %d", a, b, counted.ExitCode)
	}
	// A count the rule cannot reach was warned of, and is not scanned.
	_, over := conditionOf(t, "-s", "VirtualAlloc", "-t", "reverse,rot13", "--condition", "5")
	if st := over.Validation.SelfTest; st == nil || st.Conditions != 0 || codesOf(over, "condition/unreachable") != 1 || codesOf(over, "selftest/condition") != 0 {
		t.Errorf("--condition 5 over two patterns: %+v, %+v", st, over.Diagnostics)
	}
	// A pattern under xor and fullword is not planted beside others, and the run says the
	// condition went untested.
	_, untested := conditionOf(t, "-s", "VirtualAlloc", "-t", "fullword|xor", "--condition", "all")
	if st := untested.Validation.SelfTest; st == nil || st.Conditions != 0 || codesOf(untested, "selftest/untested") != 1 {
		t.Errorf("xor with fullword: %+v, %+v", st, untested.Diagnostics)
	}
	// A rule that does not fire on its file is an error: here a tool that finds nothing in
	// the files of the condition test stands in for a condition that cannot be met.
	fake := standIn(t, `case "$*" in *cerebro-condition-*) case "$1" in scan) exit 0 ;; esac ;; esac`)
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse,rot13", "--group", "combined", "--name", "r", "--condition", "all", "--format", "json", "--yara-x", fake)
	r := parse(t, out)
	if code != ExitInvalid || r.Validation.Status != "failed" || codesOf(r, "selftest/condition") != 1 {
		t.Fatalf("exit %d, validation %+v, diagnostics %+v", code, r.Validation, r.Diagnostics)
	}
	if st := r.Validation.SelfTest; st.Conditions != 1 || st.Passed != st.Samples-1 || len(st.Failed) != 1 || st.Failed[0].Rule != "r" || st.Failed[0].Form != "condition" {
		t.Errorf("self-test %+v", st)
	}
}
