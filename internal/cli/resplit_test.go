package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestRefusedFileIsDividedAgain puts a stand-in for the YARA-X tool in front of the real
// one: it refuses any rule file with more than two patterns as YARA-X refuses one with
// too many atoms, and passes everything else through. gen must halve the limit until the
// files are accepted, and say that it did.
func TestRefusedFileIsDividedAgain(t *testing.T) {
	t.Parallel()
	needEngine(t)
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in is a shell script")
	}
	real, err := exec.LookPath("yr")
	if err != nil {
		t.Skip("yr is not on PATH")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "yr")
	script := "#!/bin/sh\n" + // the rules are the argument that ends in .yar, to check and to scan alike
		"for a in \"$@\"; do case \"$a\" in *.yar) rules=\"$a\" ;; esac; done\n" +
		"if [ -n \"$rules\" ] && [ \"$(grep -c '^    \\$' \"$rules\")\" -gt 2 ]; then\n" +
		"  printf 'error[E049]: too many atoms\\n --> %s:3:6\\n  |\\n3 | rule x {\\n  |      ^ the patterns in this rule raise the total number of atoms above 16777215\\n' \"$rules\" >&2\n" +
		"  exit 1\nfi\n" +
		"exec '" + real + "' \"$@\"\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "rules.yar")
	// Six patterns of 256 atoms: one file at the first limit, refused; two files of
	// three at half of it, refused; three files of two at a quarter, accepted.
	args := []string{"gen", "-s", "kernel32.dll", "-s", "VirtualAlloc", "-s", "LoadLibraryA", "-s", "CreateThread", "-s", "WinExecCmd", "-s", "ntdll.dll",
		"-t", "rot13 | xor(0-255)", "--group", "combined", "--name", "big", "--max-atoms", "2400", "--yara-x", fake, "-o", out}
	code, _, errOut := run("", args...)
	if code != ExitOK || !strings.Contains(errOut, "output/resplit") || !strings.Contains(errOut, "divided again at 600") ||
		!strings.Contains(errOut, "in 3 files") || !strings.Contains(errOut, "self-test 18/18") || strings.Contains(errOut, "E049") {
		t.Errorf("exit %d:\n%s", code, errOut)
	}
	for i := 0; i < 3; i++ {
		if b, err := os.ReadFile(partPath(out, i)); err != nil || strings.Count(string(b), "\n    $") != 2 {
			t.Errorf("part %d: %v, %d patterns", i+1, err, strings.Count(string(b), "\n    $"))
		}
	}
	// With dividing turned off there is nothing to retry: the refusal is the result.
	code, _, errOut = run("", append(args[:len(args)-2], "--max-atoms", "0", "-o", out+".one")...)
	if code != ExitCompile || !strings.Contains(errOut, "output/atoms") {
		t.Errorf("--max-atoms 0: exit %d:\n%s", code, errOut)
	}
}
