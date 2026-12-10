package diag

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// codeRe finds a code where one is made: diag.New(severity, "x/y", …) and the warn("x/y",
// …) helper of the gen package.
var codeRe = regexp.MustCompile(`(?:\bNew\([^,()]+,\s*|\bwarn\()"([a-z0-9]+/[a-z0-9-]+)"`)

// TestEveryCodeRegistered holds Codes to the source: every code Cerebro emits is in it, with
// a meaning, and it holds none that nothing emits. Codes are a compatibility surface, and
// `cerebro help agents` and the README list them from here.
func TestEveryCodeRegistered(t *testing.T) {
	used := map[string]bool{}
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range codeRe.FindAllStringSubmatch(string(b), -1) {
				used[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(used) < 30 {
		t.Fatalf("found only %d codes in the source: the pattern no longer matches how codes are made", len(used))
	}
	registered := map[string]bool{}
	for i, c := range Codes {
		if registered[c.ID] {
			t.Errorf("%s is registered twice", c.ID)
		}
		registered[c.ID] = true
		if i > 0 && Codes[i-1].ID > c.ID {
			t.Errorf("Codes is not in order at %s", c.ID)
		}
		if c.Meaning == "" || c.Severity == "" {
			t.Errorf("%s has no meaning or severity", c.ID)
		}
		if !used[c.ID] {
			t.Errorf("%s is registered but nothing emits it", c.ID)
		}
	}
	var missing []string
	for c := range used {
		if !registered[c] {
			missing = append(missing, c)
		}
	}
	sort.Strings(missing)
	for _, c := range missing {
		t.Errorf("%s is emitted but not in Codes", c)
	}
}
