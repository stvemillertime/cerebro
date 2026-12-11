package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/lists"
)

// minListName is the shortest name a built-in list may hold: a name of 1 to 3 bytes gives
// patterns of 3 bytes or fewer, which match by chance in any file, and a list rule fires
// on any one of its patterns.
const minListName = 4

// Every built-in list, read as --list reads it, holds only names of minListName bytes or
// more.
func TestBuiltInListsHoldNoShortNames(t *testing.T) {
	t.Parallel()
	for _, name := range listNames() {
		f, builtIn, err := openList(name)
		if err != nil || !builtIn {
			t.Fatalf("%s: built in %v, %v", name, builtIn, err)
		}
		names, _, err := readLines(f, builtIn)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var short []string
		for _, n := range names {
			if len(n) < minListName {
				short = append(short, n)
			}
		}
		if len(short) > 0 {
			t.Errorf("%s holds %d name(s) under %d bytes: %q", name, len(short), minListName, short)
		}
	}
}

// The lists for Linux and network devices are built in, hold each string once as --list
// reads it, and hold no line that starts with #, which a list file reads as a comment.
func TestLinuxLists(t *testing.T) {
	_, listed, _ := run("", "list", "--json")
	for _, name := range []string{"linux_system_paths", "linux_shell_commands", "busybox_applets"} {
		if !strings.Contains(listed, `"`+name+`"`) {
			t.Errorf("cerebro list --json does not name %s", name)
		}
		raw, err := lists.FS.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		names, _, err := readLines(bytes.NewReader(raw), true) // as a built-in list is read: a line that starts with # is a comment
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(names) != len(lines) {
			t.Errorf("%s: %d of its %d lines are read (a blank line, or one that starts with #)", name, len(names), len(lines))
		}
		seen := map[string]bool{}
		for i, n := range names {
			if seen[n] {
				t.Errorf("%s holds %q twice", name, n)
			}
			seen[n] = true
			if i < len(lines) && lines[i] != n {
				t.Errorf("%s line %d is %q and is read as %q", name, i+1, lines[i], n)
			}
		}
		if len(names) < 40 {
			t.Errorf("%s holds only %d strings", name, len(names))
		}
	}
	// A list runs under the preset it is meant for, which keeps the names long enough to
	// be told from chance and drops the rest.
	code, out, errOut := run("", "gen", "--list", "busybox_applets", "-t", "xor", "--preset", "edge", "--validate", "none", "-q")
	if code != ExitOK || !strings.Contains(out, `"dnsdomainname" xor`) || strings.Contains(out, `"wget" xor`) {
		t.Errorf("--list busybox_applets --preset edge: exit %d\n%s", code, errOut)
	}
	if _, out, _ := run("", "gen", "--list", "busybox_applets", "-t", "xor", "--validate", "none", "-q"); !strings.Contains(out, `"wget" xor`) {
		t.Error("--list busybox_applets without the preset drops wget")
	}
}
