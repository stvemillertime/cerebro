package cli

import (
	"testing"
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
		f, err := openList(name)
		if err != nil {
			t.Fatal(err)
		}
		names, err := readLines(f)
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
