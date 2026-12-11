package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
	"github.com/stvemillertime/cerebro/internal/validate"
)

// The commands of the code review of 2026-12-07, group 7: what the self-test says it did.

// V1: `gen -s VirtualAlloc -t 'reverse|private'` said "self-test 0/0" and exit 0: the one
// pattern was never scanned, and nothing said so.
func TestPrivatePatternsAreSelfTested(t *testing.T) {
	t.Parallel()
	needEngine(t)
	code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse|private")
	if code != ExitOK || strings.Contains(errOut, "self-test 0/0") || !strings.Contains(errOut, "self-test 1/1 samples of 1 pattern(s)") {
		t.Errorf("exit %d, summary %q", code, errOut)
	}
	if !strings.Contains(out, `= "collAlautriV" private`) {
		t.Errorf("the rules written must keep the modifier:\n%s", out)
	}
	_, out, _ = run("", "gen", "-s", "VirtualAlloc", "-t", "reverse|private,flipflop", "--condition", "all", "--format", "json")
	r := parse(t, out)
	// One sample for each pattern, and one more that holds them all, for `all of them`.
	if st := r.Validation.SelfTest; st == nil || st.Samples != 4 || st.Passed != 4 || st.Patterns != 3 || st.Conditions != 1 {
		t.Errorf("self-test %+v, want 4 samples of 3 patterns (reverse, and flipflop at its two positions), one of them for the condition", st)
	}
	if !strings.Contains(r.Yar, " private") || !strings.Contains(r.Yar, "all of them") {
		t.Errorf("the rules in the report must be the rules as asked for:\n%s", r.Yar)
	}
}

// V1: "N/N" counted samples, and read as a count of patterns. A pattern with the xor
// modifier has three samples; the summary and the report now give both numbers.
func TestSelfTestCountsSamplesAndPatterns(t *testing.T) {
	t.Parallel()
	needEngine(t)
	code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse|xor(33-255)", "--format", "json")
	r := parse(t, out)
	if st := r.Validation.SelfTest; code != ExitOK || st == nil || st.Samples != 3 || st.Passed != 3 || st.Patterns != 1 {
		t.Errorf("exit %d, self-test %+v, want 3 samples of 1 pattern\n%s", code, r.Validation.SelfTest, errOut)
	}
	// The README shows an empty list where nothing failed, and the tool wrote null.
	if !strings.Contains(out, `"failed": []`) {
		t.Errorf("no empty list of failures in the report:\n%s", out[:min(len(out), 400)])
	}
	_, _, errOut = run("", "gen", "-s", "VirtualAlloc", "-t", "reverse|xor(33-255)", "-o", filepath.Join(t.TempDir(), "r.yar"))
	if !strings.Contains(errOut, "self-test 3/3 samples of 1 pattern(s)") {
		t.Errorf("summary %q", errOut)
	}
}

// V1: the self-test plants a pattern's own bytes, so it cannot tell a wrong mutation from a
// right one. This test can: for every known answer a transform carries, written out by hand
// or taken from a reference and not computed here, the rules for the example's input must
// find a file that holds the answer among other bytes.
func TestRulesFindKnownAnswers(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	type known struct{ step, input, output string }
	var all []known
	for _, tr := range transform.All() {
		for _, ex := range tr.Examples {
			all = append(all, known{ex.Step, ex.Input, ex.Output})
		}
	}
	if len(all) < 100 {
		t.Fatalf("only %d known answers", len(all))
	}
	dir := t.TempDir()
	slots := make(chan struct{}, 8)
	for i, k := range all {
		t.Run(k.step+" on "+k.input, func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
			sub := filepath.Join(dir, fmt.Sprintf("%04d", i))
			if err := os.Mkdir(sub, 0o700); err != nil {
				t.Fatal(err)
			}
			rules := filepath.Join(sub, "r.yar")
			// The input is given as hex: some examples hold bytes that are not text.
			args := []string{"gen", "--hex", hex.EncodeToString([]byte(k.input)), "-t", k.step, "--min-quality", "weak", "--validate", "none", "-q", "-o", rules}
			if strings.HasPrefix(k.step, "hash(") {
				args = append(args, "--condition", "all") // a 4-byte hash value alone is left out where one pattern would do
			}
			code, _, errOut := run("", args...)
			if code != ExitOK {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			// The answer between bytes that depend on it alone, so that a run can be repeated.
			pad := sha256.Sum256([]byte(k.output))
			sample := filepath.Join(sub, "sample.bin")
			if err := os.WriteFile(sample, append(append(pad[:7:7], k.output...), pad[7:20]...), 0o600); err != nil {
				t.Fatal(err)
			}
			hit, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, sample).Output()
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if len(bytes.TrimSpace(hit)) == 0 {
				b, _ := os.ReadFile(rules)
				t.Errorf("the rules for %q do not find its known answer %q:\n%s", k.input, k.output, b)
			}
		})
	}
}

// Tier 4: "push and callover have no compiler evidence". No compiler writes them; shellcode
// does. The objects in testdata/stackstrings/asm are such code written by hand and
// assembled by clang or GNU as, which know nothing of Cerebro's instruction tables. Each must be
// found by YARA-X with the rules of a pipeline that --set stack ships for its
// architecture, and a form that asks for a terminator must not find code without one.
func TestStackSetFindsHandWrittenForms(t *testing.T) {
	t.Parallel()
	needEngine(t)
	stack, err := sets.Expand("stack")
	if err != nil {
		t.Fatal(err)
	}
	shipped := map[string]bool{}
	for _, text := range stack {
		shipped[text] = true
	}
	type fixture struct{ object, input, form string }
	x86 := []fixture{
		{"push", "kernel32.dll", "push"}, {"push_nul", "kernel32.dll", "push,nul=1"}, {"push_tail", "cmd.exe", "push,nul=1"},
		{"callover", "kernel32.dll", "callover"}, {"callover_nul", "kernel32.dll", "callover,nul=1"},
		// The terminator pushed from a zeroed register; a call over the string whose
		// return address is not popped.
		{"push_xor", "kernel32", "push,nul=1"}, {"callover_arg", "kernel32.dll", "callover,nul=1"},
	}
	call := []fixture{{"callover", "kernel32.dll", "callover"}, {"callover_nul", "kernel32.dll", "callover,nul=1"}}
	m68k := append([]fixture{{"push", "kernel32.dll", "push"}, {"push_nul", "kernel32.dll", "push,nul=1"}, {"push_tail", "cmd.exe", "push,nul=1"}}, call...)
	byID := map[string][]fixture{"x86": x86, "x64": x86, "m68k": m68k}
	for _, id := range []string{"arm64", "arm64be", "arm", "armeb", "mips", "mipsel", "mips64", "mips64el", "ppc", "ppcle", "ppc64", "ppc64le",
		"riscv32", "riscv64", "sparc", "sparc64", "sh4", "sh4eb"} {
		byID[id] = call
	}
	// Every architecture whose stack pipelines have one of these forms has a fixture for it.
	for text := range shipped {
		id, form, _ := strings.Cut(strings.TrimPrefix(text, "stack_"), "(")
		form, _, _ = strings.Cut(strings.TrimSuffix(form, ")"), ",")
		if form != "push" && form != "callover" {
			continue
		}
		if !slices.ContainsFunc(byID[id], func(f fixture) bool { return f.object == form }) {
			t.Errorf("stack_%s(%s) is in --set stack and has no fixture in testdata/stackstrings/asm", id, form)
		}
	}
	objects := 0
	for id, fixtures := range byID {
		for _, f := range fixtures {
			objects++
			step := "stack_" + id + "(" + f.form + ")"
			if !shipped[step] {
				t.Errorf("%s is not a pipeline of --set stack", step)
			}
			path := filepath.Join("..", "..", "testdata", "stackstrings", "asm", "obj", id, f.object+".o")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("%v (run testdata/stackstrings/asm/build.sh --docker)", err)
				continue
			}
			if scanHits(t, writeRules(t, "gen", "-s", f.input, "-t", step), data) == "" {
				t.Errorf("%s on %q does not find %s/%s.o; see its .dis", step, f.input, id, f.object)
			}
			// The same string with no terminator after it is not what nul=1 asks for.
			if !strings.Contains(f.form, "nul") {
				if hit := scanHits(t, writeRules(t, "gen", "-s", f.input, "-t", "stack_"+id+"("+f.form+",nul=1)"), data); hit != "" {
					t.Errorf("stack_%s(%s,nul=1) finds %s/%s.o, which has no terminator", id, f.form, id, f.object)
				}
			}
		}
	}
	if all, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "stackstrings", "asm", "obj", "*", "*.o")); len(all) != objects {
		t.Errorf("%d objects in testdata/stackstrings/asm/obj and %d of them tested", len(all), objects)
	}
}

// Found by the fixture x64/push_tail: the push after a movabs into r8 to r15 was written
// without its REX prefix, so the pattern found `movabs r8, "kernel32"; push rax`, which
// pushes something else, and missed the real `push r8`.
func TestX64PushOfHighRegister(t *testing.T) {
	t.Parallel()
	needEngine(t)
	rules := writeRules(t, "gen", "-s", "kernel32", "-t", "stack_x64(push)")
	movabs := append([]byte{0x90, 0x49, 0xb8}, "kernel32"...)
	if scanHits(t, rules, append(movabs[:len(movabs):len(movabs)], 0x41, 0x50, 0xc3)) == "" {
		t.Error("movabs r8; push r8 (49 b8 .. 41 50) is not found")
	}
	if scanHits(t, rules, append(movabs[:len(movabs):len(movabs)], 0x50, 0xc3)) != "" {
		t.Error("movabs r8; push rax (49 b8 .. 50) is found: rax does not hold the string")
	}
}
