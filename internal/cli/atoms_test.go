package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/validate"
)

// TestAtomsAgainstYaraX measures how many atoms YARA-X really extracts from generated
// rules and compares that with Cerebro's estimate. YARA-X does not print the number, so it
// is found from the limit: a text pattern with the xor modifier is exactly 256 atoms, and
// the most such patterns that still compile next to the rules says how many atoms the
// rules took. Each case compiles around sixteen million atoms several times, which takes
// minutes, so the test runs only when CEREBRO_ATOMS_TEST is set. Run it when YARA-X is
// upgraded; testdata/yarax/README.md has the last results.
func TestAtomsAgainstYaraX(t *testing.T) {
	t.Parallel()
	if os.Getenv("CEREBRO_ATOMS_TEST") == "" {
		t.Skip("slow; set CEREBRO_ATOMS_TEST=1 to run")
	}
	needEngine(t)
	eng, _ := validate.Find("")
	cases := [][]string{
		{"--set", "tight", "--arch", "sparc"},
		{"--set", "tight", "--arch", "ppcle"},
		{"--set", "tight", "--arch", "ppc"},
		{"--set", "tight", "--arch", "riscv32"},
		{"--set", "tight", "--arch", "arm"},
		{"--set", "tight", "--arch", "x64"},
		{"--set", "stack"},
		{"--set", "decoded"},
	}
	const step = 512 // filler patterns: the measurement is good to step*256 atoms
	for _, c := range cases {
		c := c
		t.Run(strings.Join(c, " "), func(t *testing.T) {
			t.Parallel()
			args := append([]string{"gen", "-s", "kernel32.dll", "--max-patterns", "0", "--max-atoms", "0", "--validate", "none", "--json", "-q"}, c...)
			_, out, _ := run("", args...)
			var rep struct {
				Yar   string
				Files []struct{ Atoms int }
			}
			if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Files) != 1 {
				t.Fatalf("no report: %v", err)
			}
			est := rep.Files[0].Atoms
			path := filepath.Join(t.TempDir(), "m.yar")
			compiles := func(fillers int) bool {
				var sb strings.Builder
				sb.WriteString(rep.Yar)
				sb.WriteString("rule filler {\n  strings:\n")
				for i := 0; i < fillers; i++ {
					fmt.Fprintf(&sb, "    $f%d = \"q%05dzzzz\" xor\n", i, i)
				}
				sb.WriteString("  condition:\n    any of them\n}\n")
				if fillers == 0 {
					sb.Reset()
					sb.WriteString(rep.Yar)
				}
				if err := os.WriteFile(path, []byte(sb.String()), 0o644); err != nil {
					t.Fatal(err)
				}
				ds, err := eng.Check(path)
				if err != nil {
					t.Fatal(err)
				}
				for _, d := range ds {
					if strings.Contains(d.Message, "too many atoms") {
						return false
					}
				}
				return true
			}
			if !compiles(0) {
				t.Fatalf("the rules alone are over the limit; estimate %d", est)
			}
			lo, hi := 0, (ir.MaxAtoms+1)/256
			for hi-lo > step {
				if mid := (lo + hi) / 2; compiles(mid) {
					lo = mid
				} else {
					hi = mid
				}
			}
			most, least := ir.MaxAtoms-256*lo, max(0, ir.MaxAtoms-256*hi) // the real count lies between
			t.Logf("estimate %d, measured between %d and %d", est, least, most)
			// The default --max-atoms is a quarter of the limit. Hold the estimate to twice
			// under at most, so that half of that margin is left for inputs not tried here.
			if least > 2*est {
				t.Errorf("estimate %d is less than half the real count (at least %d)", est, least)
			}
			if est > 4*most+step*256 {
				t.Errorf("estimate %d is more than four times the real count (at most %d)", est, most)
			}
		})
	}
}
