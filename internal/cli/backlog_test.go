package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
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

// P8: two pipelines that give one identifier get their own rules.
func TestPipelinesWithOneIdentifierStayApart(t *testing.T) {
	_, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "rc4(keys=ascii)", "-t", "rc4(key=ascii)", "--group", "per-pipeline", "--validate", "none", "-q")
	if n := strings.Count(out, "\nrule "); n != 2 {
		t.Errorf("rc4(keys=ascii) and rc4(key=ascii) gave %d rules, want 2:\n%s", n, out)
	}
}

// P10: a modifier after a code-pattern step is refused once, at resolve.
func TestModifierAfterCodeStepRefusedOnce(t *testing.T) {
	code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "xorb(1-255) | stack_x86(store) | nocase", "--validate", "none")
	if code != ExitInvalid || strings.Count(errOut, "error[") != 1 || !strings.Contains(errOut, "pipeline/invalid") {
		t.Errorf("exit %d, want one pipeline/invalid error:\n%s", code, errOut)
	}
}

// P11: xor | fullword passes its self-test, and the warning about its delimiters is shown.
func TestXorFullword(t *testing.T) {
	needEngine(t)
	code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "xor | fullword")
	if code != ExitOK || !strings.Contains(errOut, "compat/xor-fullword") {
		t.Errorf("exit %d:\n%s", code, errOut)
	}
}

// P15: a literal key that happens to be a derivation's name cites nothing for it.
func TestLiteralKeyCitesNoDerivation(t *testing.T) {
	_, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "rc4(key=capi)", "--validate", "none", "-q")
	if strings.Contains(out, "cryptderivekey") {
		t.Errorf("rc4(key=capi) cites CryptDeriveKey:\n%s", out)
	}
	_, out, _ = run("", "gen", "-s", "VirtualAlloc", "-t", "rc4(key=hunter2,kdf=capi)", "--validate", "none", "-q")
	if !strings.Contains(out, "cryptderivekey") {
		t.Errorf("rc4(kdf=capi) no longer cites CryptDeriveKey:\n%s", out)
	}
}

// S11: --macho matches a fat binary but not a Java class file, which shares its magic.
func TestMachOGateLeavesOutClassFiles(t *testing.T) {
	needEngine(t)
	dir := t.TempDir()
	rules := filepath.Join(dir, "m.yar")
	if code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--macho", "-q", "-o", rules); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for name, head := range map[string]string{"fat": "\xca\xfe\xba\xbe\x00\x00\x00\x02", "class": "\xca\xfe\xba\xbe\x00\x00\x00\x34"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(head+"collAlautriV"), 0o644); err != nil {
			t.Fatal(err)
		}
		hit := yrMatches(t, rules, path)
		if hit != (name == "fat") {
			t.Errorf("%s: matched %v", name, hit)
		}
	}
}

// yrMatches reports whether YARA-X matches any rule of rules in the file at path.
func yrMatches(t *testing.T, rules, path string) bool {
	t.Helper()
	eng, _ := validate.Find("")
	out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, path).Output()
	if err != nil {
		t.Fatalf("yr scan: %v", err)
	}
	return strings.TrimSpace(string(out)) != ""
}

// S7: a stack string whose longest code is past what YARA-X can match is skipped with its
// reason, not written as a pattern that misses the long encodings.
func TestLongStackStringIsSkipped(t *testing.T) {
	needEngine(t)
	long := strings.Repeat("A", 699) + "B"
	code, _, errOut := run("", "gen", "-s", long, "-t", "stack_x64(store)")
	if code != ExitInvalid || strings.Contains(errOut, "selftest/miss") || !strings.Contains(errOut, "longest match YARA-X finds") {
		t.Errorf("700 characters: exit %d\n%s", code, errOut)
	}
	if code, _, errOut := run("", "gen", "-s", strings.Repeat("A", 299)+"B", "-t", "stack_x64(store)"); code != ExitOK {
		t.Errorf("300 characters: exit %d\n%s", code, errOut)
	}
}
