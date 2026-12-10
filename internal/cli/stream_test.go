package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"weak"

	"github.com/stvemillertime/cerebro/internal/gen"
)

// follow records the patterns made for inputs whose names start with prefix, without
// keeping them alive, and says how many of them something still holds. The tests that use
// it are not parallel: the hook is the generator's, and every run would be followed.
type follow struct {
	mu   sync.Mutex
	made []weak.Pointer[gen.Pattern]
}

func followPatterns(t *testing.T, prefix string) *follow {
	f := &follow{}
	gen.PatternHook = func(p *gen.Pattern) {
		if strings.HasPrefix(p.Input, prefix) {
			f.mu.Lock()
			f.made = append(f.made, weak.Make(p))
			f.mu.Unlock()
		}
	}
	t.Cleanup(func() { gen.PatternHook = nil })
	return f
}

func (f *follow) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.made)
}

func (f *follow) alive() int {
	runtime.GC()
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, w := range f.made {
		if w.Value() != nil {
			n++
		}
	}
	return n
}

// streamArgs is a run of 300 patterns of 256 atoms, which --max-atoms 2000 divides
// into about 43 files of seven.
func streamArgs() []string {
	args := []string{"gen", "-t", "rot13 | xor(0-255)", "-t", "reverse | xor(0-255)", "--group", "combined", "--name", "big", "--max-atoms", "2000", "--max-patterns", "0", "--date", "2026-01-01"}
	for i := range 150 {
		args = append(args, "-s", fmt.Sprintf("Stream%04dEx", i))
	}
	return args
}

// A run whose rules are written as several files renders, checks and writes each file as
// it comes, and lets go of it: it holds a few files of patterns at once, whatever its size.
func TestGenHoldsAFewFilesAtATime(t *testing.T) {
	for _, mode := range []string{"none", "yara-x"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "yara-x" {
				needEngine(t)
			}
			f := followPatterns(t, "Stream")
			var mu sync.Mutex
			most, files := 0, 0
			fileDone = func() {
				mu.Lock()
				defer mu.Unlock()
				files++
				most = max(most, f.alive())
			}
			t.Cleanup(func() { fileDone = nil })
			out := filepath.Join(t.TempDir(), "rules.yar")
			code, _, errOut := run("", append(streamArgs(), "--validate", mode, "-o", out)...)
			if code != ExitOK || files < 40 {
				t.Fatalf("exit %d, %d files:\n%s", code, files, errOut)
			}
			// At most: the files being checked side by side (4), the file being filled, the
			// part of the rule being filled, and the first file, held until a second comes.
			if made := f.count(); most > 7*7+8 {
				t.Errorf("the run held %d of its %d patterns at once, in files of 7: it keeps what it has written", most, made)
			}
			for i := range files {
				if b, err := os.ReadFile(partPath(out, i)); err != nil || !strings.Contains(string(b), "rule big_") {
					t.Fatalf("part %d: %v", i+1, err)
				}
			}
			if _, err := os.Stat(partPath(out, files)); err == nil {
				t.Errorf("more files written than there are")
			}
			leftovers(t, filepath.Dir(out))
		})
	}
}

// leftovers fails the test for a temporary file left in dir.
func leftovers(t *testing.T, dir string) {
	t.Helper()
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("%s was left behind", e.Name())
		}
	}
}

// To standard output there is nowhere to put several files. The run stops at the second:
// making the rest would only give the number of files, which is what estimate is for.
func TestGenWithNowhereForSeveralFilesStopsAtTheSecond(t *testing.T) {
	f := followPatterns(t, "Stream")
	code, out, errOut := run("", append(streamArgs(), "--validate", "none")...)
	if code != ExitInvalid || out != "" || !strings.Contains(errOut, "error[output/split]") || !strings.Contains(errOut, "-o FILE") || !strings.Contains(errOut, "cerebro estimate") {
		t.Errorf("exit %d, stdout %d bytes:\n%s", code, len(out), errOut)
	}
	if n := f.count(); n > 30 {
		t.Errorf("the run made %d of its 300 patterns before it stopped", n)
	}
}

// A file that can't be written stops the run there, with the error, and nothing is left.
func TestGenThatCannotWriteStops(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory its owner can't write to")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	code, _, errOut := run("", append(streamArgs(), "--validate", "none", "-o", filepath.Join(dir, "rules.yar"))...)
	if code != ExitInvalid || !strings.Contains(errOut, "permission denied") || strings.Contains(errOut, "wrote") {
		t.Errorf("exit %d:\n%s", code, errOut)
	}
	if es, _ := os.ReadDir(dir); len(es) != 0 {
		t.Errorf("%d files left", len(es))
	}
}

// A run that fails writes none of its files and leaves what an earlier run wrote, and no
// temporary file, behind.
func TestGenThatFailsWritesNoFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	out := filepath.Join(dir, "rules.yar")
	earlier := map[string]string{out: "earlier\n", partPath(out, 0): "earlier 1\n"}
	for p, s := range earlier {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// --condition 2 cannot hold across the parts of a divided rule: the run fails at the end.
	code, _, errOut := run("", append(streamArgs(), "--condition", "2", "--validate", "none", "-o", out)...)
	if code != ExitInvalid || !strings.Contains(errOut, "rule/split-count") {
		t.Fatalf("exit %d:\n%s", code, errOut)
	}
	for p, s := range earlier {
		if b, err := os.ReadFile(p); err != nil || string(b) != s {
			t.Errorf("%s: %q, %v: an earlier run's file was changed", filepath.Base(p), b, err)
		}
	}
	if _, err := os.Stat(partPath(out, 1)); err == nil {
		t.Error("a failed run wrote rules")
	}
	leftovers(t, dir)
}
