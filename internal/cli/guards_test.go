package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// -o on a file the strings are read from would replace the list with the rules made of it.
func TestOutputOverAnInputIsRefused(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	list := filepath.Join(dir, "names.txt")
	const text = "VirtualAlloc\nkernel32.dll\n"
	if err := os.WriteFile(list, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	outs := []string{list, dir + "/./names.txt"}
	if os.Symlink(list, link) == nil {
		outs = append(outs, link)
	}
	for _, in := range [][]string{{"-f", list}, {"--list", list}, {"--list", strings.TrimSuffix(list, ".txt")}} {
		for _, o := range outs {
			code, _, errOut := run("", append([]string{"gen", "-t", "reverse", "--validate", "none", "-o", o}, in...)...)
			if code != ExitInvalid || !strings.Contains(errOut, "-o") || !strings.Contains(errOut, "input") {
				t.Errorf("%v -o %s: exit %d\n%s", in, o, code, errOut)
			}
			if b, _ := os.ReadFile(list); string(b) != text {
				t.Fatalf("%v -o %s: the input is now:\n%s", in, o, b)
			}
		}
	}
	// Another file, there from an earlier run, is still replaced.
	other := filepath.Join(dir, "r.yar")
	for range 2 {
		if code, _, errOut := run("", "gen", "-f", list, "-t", "reverse", "--validate", "none", "-o", other); code != ExitOK {
			t.Errorf("another file: exit %d\n%s", code, errOut)
		}
	}
}

// A file check could not read is not one YARA-X refused: exit 2. Beside one that does not
// compile, the exit is that one's.
func TestCheckUnreadableFileExits2(t *testing.T) {
	t.Parallel()
	needEngine(t)
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yar")
	if err := os.WriteFile(bad, []byte("rule b { condition: nosuch }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.yar")
	unreadable := []string{missing, dir}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		locked := filepath.Join(dir, "locked.yar")
		if err := os.WriteFile(locked, []byte("rule a { condition: true }\n"), 0o000); err != nil {
			t.Fatal(err)
		}
		unreadable = append(unreadable, locked)
	}
	for _, f := range unreadable {
		code, out, errOut := run("", "check", f)
		if code != ExitInvalid || !strings.Contains(out, "[ FAIL ] "+f) || strings.Contains(errOut, "panicked") {
			t.Errorf("%s: exit %d\n%s%s", f, code, out, errOut)
		}
	}
	for _, files := range [][]string{{bad, missing}, {missing, bad}} {
		if code, out, _ := run("", append([]string{"check"}, files...)...); code != ExitCompile {
			t.Errorf("%v: exit %d, want %d\n%s", files, code, ExitCompile, out)
		}
	}
}

// Rules that need several files, checked and thrown away: there is no /dev/null_001.
func TestSplitOutputToTheNullDevice(t *testing.T) {
	t.Parallel()
	code, _, errOut := run("", append(splitArgs, "--validate", "none", "-o", os.DevNull)...)
	if code != ExitOK || strings.Contains(errOut, os.DevNull+"_001") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

// A line past what is read as one string says which line and what the limit is.
func TestLineOverTheLimitSaysSo(t *testing.T) {
	t.Parallel()
	long := "wget\n" + strings.Repeat("a", 1<<24+1) + "\n"
	code, _, errOut := run(long, "gen", "-t", "reverse", "--validate", "none")
	if code != ExitInvalid || !strings.Contains(errOut, "line 2") || !strings.Contains(errOut, "16 MB") || strings.Contains(errOut, "bufio") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

// The agent contract names every field of the report and every type of a JSON line.
func TestAgentsHelpNamesRejected(t *testing.T) {
	t.Parallel()
	_, out, _ := run("", "help", "agents")
	_, rest, _ := strings.Cut(out, "cerebro gen ... --format json")
	fields, rest, _ := strings.Cut(rest, "--format jsonl")
	types, _, _ := strings.Cut(rest, "The JSON report")
	for _, name := range []string{"written", "rejected"} {
		if !strings.Contains(fields, name) {
			t.Errorf("the fields of --format json lack %s:%s", name, fields)
		}
	}
	if !strings.Contains(types, "rejected") {
		t.Errorf("the types of --format jsonl lack rejected:%s", types)
	}
}

// --set with nothing in it, as an unset shell variable leaves it, is not the default set.
func TestEmptySetIsRefused(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"--set", ""}, {"--set="}, {"--set", " , "}, {"--set", "", "-t", "reverse"}} {
		for _, cmd := range []string{"gen", "estimate"} {
			code, out, errOut := run("", append([]string{cmd, "-s", "wget"}, args...)...)
			if code != ExitInvalid || out != "" || !strings.Contains(errOut, "--set") {
				t.Errorf("%s %q: exit %d\n%s", cmd, args, code, errOut)
			}
		}
	}
}
