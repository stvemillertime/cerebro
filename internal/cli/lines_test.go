package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
)

// inputsOf gives the inputs a run read, in order, and its diagnostics of the given code.
func inputsOf(t *testing.T, stdin string, args ...string) (inputs []string, r report) {
	t.Helper()
	_, out, errOut := run(stdin, append([]string{"gen", "-t", "reverse", "--format", "json", "--validate", "none"}, args...)...)
	r = parse(t, out)
	for _, p := range r.Patterns {
		if !slices.Contains(inputs, p.Input) {
			inputs = append(inputs, p.Input)
		}
	}
	if r.ExitCode != ExitOK {
		t.Fatalf("%v: exit %d: %s", args, r.ExitCode, errOut)
	}
	return inputs, r
}

func messagesOf(r report, code string) (out []string) {
	for _, d := range r.Diagnostics {
		if d.Code == code {
			if d.Severity != diag.Info {
				out = append(out, "not a note: "+d.Message)
			}
			out = append(out, d.Message)
		}
	}
	return out
}

// A line that starts with # is a string in a file and on standard input, as it is with
// -s: a wordlist of shell and C strings holds #!/bin/sh and #include, and they went
// missing with nothing said. The run says how many such lines it read.
func TestHashLinesAreStrings(t *testing.T) {
	t.Parallel()
	const text = "#!/bin/sh\n/bin/busybox\n# not a comment\n#include <stdio.h>\n"
	want := []string{"#!/bin/sh", "/bin/busybox", "# not a comment", "#include <stdio.h>"}
	file := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, stdin, source string
		args                []string
	}{
		{"standard input", text, "standard input", nil},
		{"-f -", text, "standard input", []string{"-f", "-"}},
		{"-f FILE", "", file, []string{"-f", file}},
		{"--list FILE", "", file, []string{"--list", file}},
	} {
		got, r := inputsOf(t, c.stdin, c.args...)
		if !slices.Equal(got, want) {
			t.Errorf("%s: read %q, want %q", c.name, got, want)
		}
		notes := messagesOf(r, "input/hash-line")
		if len(notes) != 1 || !strings.HasPrefix(notes[0], "3 line(s) of "+c.source+" start with #") || !strings.Contains(notes[0], `"#!/bin/sh"`) {
			t.Errorf("%s: input/hash-line %q", c.name, notes)
		}
		if n := messagesOf(r, "input/trimmed"); len(n) != 0 {
			t.Errorf("%s: input/trimmed %q for lines with no white space at an end", c.name, n)
		}
	}
	// The same string by -s, which was always kept.
	if got, r := inputsOf(t, "", "-s", "#!/bin/sh"); !slices.Equal(got, []string{"#!/bin/sh"}) || len(messagesOf(r, "input/hash-line")) != 0 {
		t.Errorf("-s: %q", got)
	}
}

// White space at the ends of a line is not part of the string, a blank line is none, and
// the end of a line of a Windows file is no white space of the user's. The run says how
// many lines lost white space.
func TestTrimmedLinesAreCounted(t *testing.T) {
	t.Parallel()
	got, r := inputsOf(t, "\r\nVirtualAlloc\r\n  kernel32.dll\t\r\n\r\n   \r\ncmd.exe /c \r\nntdll.dll\r\n")
	if want := []string{"VirtualAlloc", "kernel32.dll", "cmd.exe /c", "ntdll.dll"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
	notes := messagesOf(r, "input/trimmed")
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "2 line(s) of standard input have white space at an end") || !strings.Contains(notes[0], `"  kernel32.dll\t"`) {
		t.Errorf("input/trimmed %q", notes)
	}
	// A # line with white space before it is both.
	got, r = inputsOf(t, "  #define MAX 10\n")
	if !slices.Equal(got, []string{"#define MAX 10"}) || len(messagesOf(r, "input/hash-line")) != 1 || len(messagesOf(r, "input/trimmed")) != 1 {
		t.Errorf("read %q: %+v", got, r.Diagnostics)
	}
	// Lines that are strings as they stand say nothing.
	if _, r := inputsOf(t, "VirtualAlloc\nkernel32.dll\n"); len(messagesOf(r, "input/trimmed"))+len(messagesOf(r, "input/hash-line")) != 0 {
		t.Errorf("plain lines: %+v", r.Diagnostics)
	}
}

// In a built-in list a # line is a comment, and nothing is said of it: the lists are
// Cerebro's own, and a line of one that says where its names are from is not a name.
func TestHashIsACommentInABuiltInList(t *testing.T) {
	t.Parallel()
	lines, counts, err := readLines(strings.NewReader("# Names from the documentation.\nVirtualAlloc\n  # indented\n#!/bin/sh\n"), true)
	if err != nil || !slices.Equal(lines, []string{"VirtualAlloc"}) || counts.hash != 0 {
		t.Errorf("built-in: %q, %+v, %v", lines, counts, err)
	}
	lines, counts, err = readLines(strings.NewReader("# Names from the documentation.\nVirtualAlloc\n  # indented\n#!/bin/sh\n"), false)
	if err != nil || len(lines) != 4 || counts.hash != 3 || counts.trimmed != 1 || counts.firstHash != "# Names from the documentation." {
		t.Errorf("a file: %q, %+v, %v", lines, counts, err)
	}
	for _, name := range listNames() {
		_, r := inputsOf(t, "", "--list", name, "--max-patterns", "0")
		if n := len(messagesOf(r, "input/hash-line")) + len(messagesOf(r, "input/trimmed")); n != 0 {
			t.Errorf("--list %s: %d note(s) of its lines", name, n)
		}
	}
}

// The notes are printed with the rules too, and -q leaves them out.
func TestLineNotesArePrinted(t *testing.T) {
	t.Parallel()
	const text = "#!/bin/sh\n  /bin/busybox  \n"
	code, out, errOut := run(text, "gen", "-t", "reverse", "--validate", "none")
	if code != ExitOK || !strings.Contains(out, `"hs/nib/!#"`) || !strings.Contains(errOut, "info[input/hash-line]") || !strings.Contains(errOut, "info[input/trimmed]") {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
	if strings.Contains(out, "input/") {
		t.Errorf("a note in the rules:\n%s", out)
	}
	code, _, errOut = run(text, "gen", "-t", "reverse", "--validate", "none", "-q")
	if code != ExitOK || strings.Contains(errOut, "input/") {
		t.Errorf("-q: exit %d\n%s", code, errOut)
	}
	// A note is no warning: --strict passes.
	if code, _, errOut = run(text, "gen", "-t", "reverse", "--validate", "none", "--strict"); code != ExitOK {
		t.Errorf("--strict: exit %d\n%s", code, errOut)
	}
	// estimate counts the same four patterns, and reports only what would stop gen.
	code, out, _ = run(text, "estimate", "-t", "reverse", "--format", "json")
	if code != ExitOK || !strings.Contains(out, `"inputs": 2`) || strings.Contains(out, "input/") {
		t.Errorf("estimate: exit %d\n%s", code, out)
	}
}
