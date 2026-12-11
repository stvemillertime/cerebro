package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

// The commands of the code review of 2026-12-07, group 2a: the quality rating.

type ratedPattern struct {
	ID, Pipeline, Rendered string
	Atoms                  int
	Noise                  struct {
		Quality  string
		Evidence int
		Reasons  []string
	}
}

type ratedReport struct {
	Rules    []struct{ Name string }
	Patterns []ratedPattern
}

// rated runs gen with JSON output and returns the exit code and what was generated.
func rated(t *testing.T, args ...string) (int, ratedReport) {
	t.Helper()
	code, out, e := run("", append(args, "--format", "json", "--validate", "none")...)
	var r ratedReport
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v: exit %d, not JSON: %v\n%s\n%s", args, code, err, out, e)
	}
	return code, r
}

func (r ratedReport) byID(t *testing.T, id string) ratedPattern {
	t.Helper()
	for _, p := range r.Patterns {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no pattern %s", id)
	return ratedPattern{}
}

// Q1. In the default set for calc, scanned over 2,150 system files, these patterns matched
// 112, 5, 5, 2 and 1 files. All were rated ok.
func TestShortPatternsAreRatedWeak(t *testing.T) {
	code, r := rated(t, "gen", "-s", "calc", "--set", "default")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, id := range []string{"$calc_xor", "$calc_base64x_xor_o1", "$calc_caesar1_25_n0f", "$calc_rol1_7_n05", "$calc_rot13", "$calc_reverse"} {
		if p := r.byID(t, id); p.Noise.Quality != "weak" || len(p.Noise.Reasons) == 0 {
			t.Errorf("%s = %s is rated %s %v, want weak with a reason", id, p.Rendered, p.Noise.Quality, p.Noise.Reasons)
		}
	}
	// The long forms of the same input matched nothing and stay.
	if p := r.byID(t, "$calc_hex_0xs_nocase"); p.Noise.Quality == "weak" {
		t.Errorf("%s is rated weak: %v", p.Rendered, p.Noise.Reasons)
	}
	_, kept := rated(t, "gen", "-s", "calc", "--set", "default", "--min-quality", "ok")
	for _, p := range kept.Patterns {
		if strings.HasPrefix(p.Rendered, `"calc"`) || strings.Contains(p.ID, "caesar") {
			t.Errorf("--min-quality ok kept %s = %s", p.ID, p.Rendered)
		}
	}
	if len(kept.Patterns) == 0 {
		t.Error("--min-quality ok kept nothing")
	}
}

// A run of hex digits is in a great many files, and so is a run of digits: the hex of
// 12345 was rated good and hit 92 of 1,087 benign programs. --min-quality good keeps no
// pattern that is nothing but hex digits for a short input, and still keeps the long
// forms; the hex of a longer string stays good.
func TestHexDigitTextIsNotRatedGood(t *testing.T) {
	hexOnly := regexp.MustCompile(`^"[0-9a-fA-F]+"( |$)`)
	code, kept := rated(t, "gen", "-s", "12345", "--set", "default", "--min-quality", "good")
	if code != ExitOK || len(kept.Patterns) == 0 {
		t.Fatalf("exit %d, %d patterns", code, len(kept.Patterns))
	}
	for _, p := range kept.Patterns {
		if hexOnly.MatchString(p.Rendered) {
			t.Errorf("--min-quality good kept %s = %s (%d bits)", p.ID, p.Rendered, p.Noise.Evidence)
		}
	}
	_, all := rated(t, "gen", "-s", "12345", "--set", "default")
	if p := all.byID(t, "$12345_hex_nocase"); p.Noise.Quality != "ok" || p.Noise.Evidence != 40 {
		t.Errorf("%s is rated %s on %d bits, want ok on 40", p.Rendered, p.Noise.Quality, p.Noise.Evidence)
	}
	if p := all.byID(t, "$12345_hex_0xs_nocase"); p.Noise.Quality != "good" {
		t.Errorf("%s is rated %s", p.Rendered, p.Noise.Quality)
	}
	_, long := rated(t, "gen", "-s", "/bin/busybox", "-t", "hex | nocase")
	if p := long.Patterns[0]; p.Noise.Quality != "good" || p.Noise.Evidence != 96 {
		t.Errorf("%s is rated %s on %d bits, want good on 96", p.Rendered, p.Noise.Quality, p.Noise.Evidence)
	}
	// A repeated unit is counted once, under a modifier too.
	_, rep := rated(t, "gen", "-s", "xyzxyzxyzxyz", "-t", "xor(1-255)")
	for _, p := range rep.Patterns {
		if p.Noise.Quality != "weak" || !strings.Contains(strings.Join(p.Noise.Reasons, " "), "repeated") {
			t.Errorf("%s is rated %s %v, want weak for the repetition", p.Rendered, p.Noise.Quality, p.Noise.Reasons)
		}
	}
}

// Q4. http is a common token, and that made all of its patterns weak, the 35-byte
// String.fromCharCode forms included: --min-quality ok dropped everything and exited 2.
func TestCommonTokenDoesNotCondemnLongPatterns(t *testing.T) {
	code, r := rated(t, "gen", "-s", "http", "--min-quality", "ok")
	if code != ExitOK || len(r.Patterns) == 0 {
		t.Fatalf("gen -s http --min-quality ok: exit %d, %d patterns", code, len(r.Patterns))
	}
	_, all := rated(t, "gen", "-s", "http")
	long := 0
	for _, p := range all.Patterns {
		if strings.Contains(p.Rendered, "String.fromCharCode") {
			long++
			if p.Noise.Quality == "weak" {
				t.Errorf("%s = %s is rated weak: %v", p.ID, p.Rendered, p.Noise.Reasons)
			}
		}
	}
	if long == 0 {
		t.Fatal("the default set has no String.fromCharCode form to check")
	}
	// The token itself is still weak, and says why.
	_, plain := rated(t, "gen", "-s", "windows", "-t", "wide")
	if p := plain.Patterns[0]; p.Noise.Quality != "weak" || !strings.Contains(strings.Join(p.Noise.Reasons, ";"), "common token") {
		t.Errorf("%s is rated %s %v, want weak as a common token", p.Rendered, p.Noise.Quality, p.Noise.Reasons)
	}
	// Seven letters is enough when they are not a word.
	_, rev := rated(t, "gen", "-s", "windows", "-t", "reverse")
	if p := rev.Patterns[0]; p.Noise.Quality == "weak" {
		t.Errorf("%s is rated weak: %v", p.Rendered, p.Noise.Reasons)
	}
}

// Q3. Full-range xor patterns cost the scan 256 atoms each and nothing said so.
func TestScanCostIsReported(t *testing.T) {
	code, out, e := run("", "gen", "-s", "VirtualAlloc", "-t", "xoralt(d=1-255) | xor(0-255), reverse", "--validate", "none")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, e)
	}
	costly, cheap := 0, 0
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(line, "$VirtualAlloc_xoralt"):
			costly++
			if !strings.Contains(line, "[cost: 256 atoms]") {
				t.Errorf("no cost note: %s", line)
			}
		case strings.Contains(line, "$VirtualAlloc_reverse"):
			cheap++
			if strings.Contains(line, "cost:") {
				t.Errorf("a one-atom pattern has a cost note: %s", line)
			}
		}
	}
	if costly != 255 || cheap != 1 {
		t.Fatalf("%d xoralt and %d reverse patterns", costly, cheap)
	}
	_, r := rated(t, "gen", "-s", "virtualalloc", "-t", "xor, reverse, base64, stack_arm64(load)")
	for id, want := range map[string]int{"$virtualalloc_xor": 255, "$virtualalloc_reverse": 1, "$virtualalloc_base64": 3} {
		if p := r.byID(t, id); p.Atoms != want {
			t.Errorf("%s: atoms %d in the JSON, want %d", id, p.Atoms, want)
		}
	}
	for _, p := range r.Patterns {
		if p.Atoms < 1 {
			t.Errorf("%s: atoms %d", p.ID, p.Atoms)
		}
	}
}

// Q8. Two runs gave the same rule name, and the two files did not compile together.
func TestRuleNamesDifferAcrossRuns(t *testing.T) {
	names := func(args ...string) string {
		_, r := rated(t, args...)
		var n []string
		for _, rule := range r.Rules {
			n = append(n, rule.Name)
		}
		return strings.Join(n, " ")
	}
	upper, lower := names("gen", "-s", "VirtualAlloc", "-t", "base64"), names("gen", "-s", "virtualalloc", "-t", "base64")
	if upper != "cerebro_str_VirtualAlloc_modifier" || lower != "cerebro_str_virtualalloc_modifier" {
		t.Errorf("rule names %q and %q", upper, lower)
	}
	ab := names("gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "-t", "base64, reverse")
	cd := names("gen", "-s", "LoadLibraryA", "-s", "ntdll.dll", "-t", "base64, reverse")
	if ab == cd {
		t.Errorf("two input sets both give %q", ab)
	}
	if ba := names("gen", "-s", "kernel32.dll", "-s", "VirtualAlloc", "-t", "base64, reverse"); ba != ab {
		t.Errorf("the same inputs in another order give %q, not %q", ba, ab)
	}
	if again := names("gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "-t", "base64, reverse"); again != ab {
		t.Errorf("the same run twice gives %q and %q", ab, again)
	}
	for _, n := range strings.Fields(ab) {
		if !strings.HasPrefix(n, "cerebro_set_") {
			t.Errorf("rule name %q does not name the input set", n)
		}
	}
	// A name the user gave is used as given.
	if n := names("gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "-t", "base64", "--group", "combined", "--name", "mine"); n != "mine" {
		t.Errorf("--name mine gives %q", n)
	}

	needEngine(t)
	eng, _ := validate.Find("")
	dir := t.TempDir()
	var files []string
	for i, args := range [][]string{
		{"-s", "VirtualAlloc"}, {"-s", "virtualalloc"},
		{"-s", "VirtualAlloc", "-s", "kernel32.dll"}, {"-s", "LoadLibraryA", "-s", "ntdll.dll"},
	} {
		f := filepath.Join(dir, string(rune('a'+i))+".yar")
		if code, _, e := run("", append([]string{"gen", "-t", "base64", "--validate", "none", "-q", "-o", f}, args...)...); code != ExitOK {
			t.Fatalf("%v: exit %d\n%s", args, code, e)
		}
		files = append(files, f)
	}
	var all []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b...)
	}
	together := filepath.Join(dir, "all.yar")
	if err := os.WriteFile(together, all, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(eng.Path, "check", together).CombinedOutput(); err != nil {
		t.Errorf("the four files do not compile together: %v\n%s", err, out)
	}
}
