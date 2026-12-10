package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

// The commands of the code review of 2026-12-07, group 2: rules that match what they are
// not named for.

// scanHits compiles the rules with YARA-X and scans data; it returns the scan output.
func scanHits(t *testing.T, rules string, data []byte) string {
	t.Helper()
	needEngine(t)
	eng, _ := validate.Find("")
	sample := filepath.Join(t.TempDir(), "sample.bin")
	if err := os.WriteFile(sample, data, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, sample).Output()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func writeRules(t *testing.T, args ...string) string {
	t.Helper()
	rules := filepath.Join(t.TempDir(), "r.yar")
	if code, _, e := run("", append(args, "--validate", "none", "-q", "-o", rules)...); code != ExitOK {
		t.Fatalf("%v: exit %d\n%s", args, code, e)
	}
	return rules
}

// noRules runs a command that must end with no rule written, and returns standard error.
func noRules(t *testing.T, args ...string) string {
	t.Helper()
	rules := filepath.Join(t.TempDir(), "r.yar")
	code, _, e := run("", append(args, "--validate", "none", "-o", rules)...)
	if code == ExitOK {
		b, _ := os.ReadFile(rules)
		t.Errorf("%v: exit 0, rules:\n%s", args, b)
	}
	if _, err := os.Stat(rules); err == nil {
		t.Errorf("%v: a rule file was written", args)
	}
	return e
}

// P2
func TestAsciiWideXorDoesNotMatchThePlainString(t *testing.T) {
	e := noRules(t, "gen", "-s", "virtualalloc", "-t", "add(96) | ascii | wide | xor")
	if !strings.Contains(e, "pipeline/unchanged") {
		t.Errorf("no pipeline/unchanged note:\n%s", e)
	}
}

// P6
func TestUnchangedStepEmitsNothingBeforeAModifier(t *testing.T) {
	if e := noRules(t, "gen", "-s", "virtualalloc", "-t", "rot5 | wide"); !strings.Contains(e, "pipeline/unchanged") {
		t.Errorf("no pipeline/unchanged note:\n%s", e)
	}
	// The default set on a palindrome: no rearrange rule that is the plain string.
	code, out, e := run("", "gen", "-s", "level", "--set", "default", "--validate", "none", "--format", "json")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, e)
	}
	for _, p := range parse(t, out).Patterns {
		if strings.HasPrefix(p.Pipeline, "reverse") && strings.HasPrefix(p.Rendered, `"level"`) {
			t.Errorf("%s = %s comes from %s and matches the string as it is", p.ID, p.Rendered, p.Pipeline)
		}
	}
}

// B4
func TestNocaseAfterCaseSensitiveSubstitutionIsRefused(t *testing.T) {
	for _, pl := range []string{"kbshift | nocase", "rot47 | nocase", "fallchill | nocase", "rot13(case=lower) | nocase"} {
		if e := noRules(t, "gen", "-s", "VirtualAlloc", "-t", pl); !strings.Contains(e, "case-sensitive") {
			t.Errorf("%s: not refused as case-sensitive:\n%s", pl, e)
		}
	}
}

// Q2. A run that asks to leave key 0x20 out: the xor rule for a name does not match the
// name in the other case, and still matches under the keys around it.
func TestXorRuleDoesNotMatchTheOtherCaseWhenAsked(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "calc", "-t", "xor(1-255)", "--no-xor-case")
	if hits := scanHits(t, rules, []byte("xx CALC yy")); hits != "" {
		t.Errorf("the xor rule for calc matches plain CALC: %s", hits)
	}
	for _, key := range []byte{0x01, 0x1f, 0x21, 0xff} {
		data := []byte("xx calc yy")
		for i := range data {
			data[i] ^= key
		}
		if hits := scanHits(t, rules, data); hits == "" {
			t.Errorf("the xor rule for calc misses key %#02x", key)
		}
	}
}

// Without that, key 0x20 is a key like any other: a path and an address XORed with it are
// found by a range, by the default set, by xor alone and by the key named on its own. The
// samples are 2f 62 69 6e 2f 62 75 73 79 62 6f 78 and 31 39 32 2e 31 36 38 2e 31 2e 31,
// each byte XORed with 20 by hand.
func TestXorRuleFindsKey20(t *testing.T) {
	samples := map[string][]byte{
		"/bin/busybox": {0x0f, 0x42, 0x49, 0x4e, 0x0f, 0x42, 0x55, 0x53, 0x59, 0x42, 0x4f, 0x58},
		"192.168.1.1":  {0x11, 0x19, 0x12, 0x0e, 0x11, 0x16, 0x18, 0x0e, 0x11, 0x0e, 0x11},
	}
	for in, enc := range samples {
		data := append(append([]byte{0, 0, 0, 0}, enc...), 0, 0, 0, 0)
		for _, args := range [][]string{{"-t", "xor(1-255)"}, {"--set", "default"}, {"-t", "xor(0x20)"}, {"-t", "xor"}} {
			rules := writeRules(t, append([]string{"gen", "-s", in}, args...)...)
			if hits := scanHits(t, rules, data); hits == "" {
				t.Errorf("%s %v misses the string XORed with 0x20", in, args)
			}
		}
		// The run that leaves the key out does not find it: that is what was asked for.
		rules := writeRules(t, "gen", "-s", in, "-t", "xor(1-255)", "--no-xor-case")
		if hits := scanHits(t, rules, data); hits != "" {
			t.Errorf("%s under --no-xor-case matches the string XORed with 0x20: %s", in, hits)
		}
	}
}

// xor(0) is a range with no key in it: an error that says so, and no panic where the
// self-test picks a key for its sample.
func TestXorZeroAloneIsNoPattern(t *testing.T) {
	for _, args := range [][]string{{}, {"--validate", "none"}} {
		if e := noRules(t, append([]string{"gen", "-s", "busybox", "-t", "xor(0)"}, args...)...); !strings.Contains(e, "pipeline/unchanged") {
			t.Errorf("no pipeline/unchanged note:\n%s", e)
		}
	}
}

// Q6
func TestSplitUnderACountingConditionIsAnError(t *testing.T) {
	for _, cond := range []string{"all", "2"} {
		dir := t.TempDir()
		code, _, e := run("", "gen", "-s", "VirtualAlloc", "--max-atoms", "300", "--condition", cond, "--group", "combined", "--validate", "none", "-o", filepath.Join(dir, "b.yar"))
		if code != ExitInvalid || !strings.Contains(e, "error[rule/split-count]") {
			t.Errorf("--condition %s: exit %d, want %d and rule/split-count:\n%s", cond, code, ExitInvalid, e)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("--condition %s: %d files written for a rule that could not keep its condition", cond, len(entries))
		}
	}
	// `any of them` holds in every part, so the rule is divided as before, and each part
	// names in its meta the pipelines of its own patterns, not of the whole rule.
	code, out, e := run("", "gen", "-s", "VirtualAlloc", "--max-atoms", "300", "--group", "combined", "--validate", "none", "--format", "json")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, e)
	}
	rep := parse(t, out)
	if len(rep.Rules) < 2 {
		t.Fatalf("%d rules, want the rule divided", len(rep.Rules))
	}
	own := map[string]map[string]bool{}
	for _, p := range rep.Patterns {
		if own[p.Rule] == nil {
			own[p.Rule] = map[string]bool{}
		}
		own[p.Rule][p.Pipeline] = true
	}
	for _, r := range rep.Rules {
		listed, _ := r.Meta["cerebro_pipeline"].(string)
		for _, pl := range strings.Split(listed, "; ") {
			if !own[r.Name][pl] && !strings.HasPrefix(pl, "and ") {
				t.Errorf("rule %s lists pipeline %q in its meta and holds no pattern of it", r.Name, pl)
			}
		}
	}
}

// S4
func TestFixedChunksThatDropTheTailWarn(t *testing.T) {
	code, out, e := run("", "gen", "-s", "VirtualAlloc", "-t", "stack_x64(load,size=8)", "--validate", "none", "--format", "json")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, e)
	}
	rep := parse(t, out)
	warned := false
	for _, d := range rep.Diagnostics {
		if d.Code == "stack/partial" {
			warned = d.Severity == "warning" && strings.Contains(d.Message, `"VirtualA"`) && strings.Contains(d.Message, "8 of 12")
		}
	}
	if !warned {
		t.Errorf("no stack/partial warning that names the 8 of 12 bytes covered: %+v", rep.Diagnostics)
	}
	if !strings.Contains(rep.Yar, `only its first 8 bytes ("VirtualA")`) {
		t.Errorf("the rule comment does not say what is covered:\n%s", rep.Yar)
	}
	// A terminator that does not fill a chunk is dropped the same way.
	_, out, _ = run("", "gen", "-s", "VirtualA", "-t", "stack_x64(load,size=8,nul=1)", "--validate", "none", "--format", "json")
	warned = false
	for _, d := range parse(t, out).Diagnostics {
		warned = warned || (d.Code == "stack/partial" && strings.Contains(d.Message, "terminator"))
	}
	if !warned {
		t.Error("no stack/partial warning for a terminator left out of the pattern")
	}
	// Whole chunks: nothing to say.
	_, out, _ = run("", "gen", "-s", "VirtualAllocExNum", "-t", "stack_x64(load,size=8),stack_x64(store,size=1)", "--validate", "none", "--format", "json")
	for _, d := range parse(t, out).Diagnostics {
		if d.Code == "stack/partial" && !strings.Contains(d.Message, "16 of 17") {
			t.Errorf("unexpected: %s", d.Message)
		}
	}
	_, out, _ = run("", "gen", "-s", "VirtualAllocExNu", "-t", "stack_x64(load,size=8),stack_x64(store,size=1,nul=1)", "--validate", "none", "--format", "json")
	for _, d := range parse(t, out).Diagnostics {
		if d.Code == "stack/partial" {
			t.Errorf("a string of whole chunks warned: %s", d.Message)
		}
	}
}

// A set's partial variants are kept and said in one note, not a warning each: they find
// overlapping stores (x64/init.O2.o). The same pipeline asked for with -t warns.
func TestSetPartialChunksOneNote(t *testing.T) {
	code, out, e := run("", "gen", "-s", "VirtualAlloc", "--set", "stack", "--arch", "x64", "--validate", "none", "--format", "json", "--strict")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, e)
	}
	rep := parse(t, out)
	notes := 0
	for _, d := range rep.Diagnostics {
		switch d.Code {
		case "stack/partial":
			t.Errorf("a set warned of a partial variant: %s", d.Message)
		case "stack/partial-set":
			notes++
			if d.Severity != "info" || !strings.Contains(d.Message, "12 bytes") || !strings.Contains(d.Message, "4 stack-string pattern(s)") {
				t.Errorf("unexpected note: %+v", d)
			}
		}
	}
	if notes != 1 {
		t.Errorf("%d stack/partial-set notes, want 1", notes)
	}
	kept := false
	for _, p := range rep.Patterns {
		kept = kept || p.Pipeline == "stack_x64(form=load,size=8)"
	}
	if !kept {
		t.Error("the set's partial variant stack_x64(load,size=8) was left out")
	}
	_, out, _ = run("", "gen", "-s", "VirtualAlloc", "--set", "stack", "--arch", "x64", "-t", "stack_x64(load,size=8)", "--validate", "none", "--format", "json")
	warned := 0
	for _, d := range parse(t, out).Diagnostics {
		if d.Code == "stack/partial" {
			warned++
		}
	}
	if warned != 1 {
		t.Errorf("%d stack/partial warnings for the one pipeline asked for with -t, want 1", warned)
	}
}

// S5: clang -O2 for i386 building "advapi32.dll" (the layout of obj/x86/chars.O2.o with
// the other name): three dword stores and the terminator.
var advapiX86 = []byte("\x83\xec\x1c" +
	"\xc7\x44\x24\x0fadva" + "\xc7\x44\x24\x13pi32" + "\xc7\x44\x24\x17.dll" + "\xc6\x44\x24\x1b\x00" +
	"\x8d\x44\x24\x0f\x89\x04\x24\xe8\xfc\xff\xff\xff\x83\xc4\x1c\xc3")

func TestWindowedWithTerminatorDoesNotMatchAnotherDLL(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "kernel32.dll", "-t", "stack_x86(windowed,nul=1)")
	if hits := scanHits(t, rules, advapiX86); hits != "" {
		t.Errorf("the kernel32.dll rule matches code that builds advapi32.dll: %s", hits)
	}
	// The same compiler's code for kernel32.dll itself is still found.
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "stackstrings", "obj", "x86", "chars.O2.o"))
	if err != nil {
		t.Fatal(err)
	}
	if hits := scanHits(t, rules, data); hits == "" {
		t.Error("the kernel32.dll rule misses obj/x86/chars.O2.o")
	}
}
