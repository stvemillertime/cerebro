package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/gen"
)

var splitArgs = []string{"gen", "-s", "kernel32.dll", "-s", "VirtualAlloc", "-s", "LoadLibraryA", "-t", "rot13 | xor(0-255),reverse",
	"--group", "combined", "--name", "big", "--max-atoms", "300", "--date", "2026-01-01", "-q"}

func TestSplitOutput(t *testing.T) {
	t.Parallel()
	// To standard output there is nowhere to put several files: exit 2 and no rules.
	code, out, errOut := run("", append(splitArgs, "--validate", "none")...)
	if code != ExitInvalid || out != "" || !strings.Contains(errOut, "output/split") || !strings.Contains(errOut, "-o FILE") {
		t.Errorf("stdout: exit %d, out %q, stderr %q", code, out, errOut)
	}

	// Over the pattern budget as well, the run stops at the budget with one error, which
	// names estimate; and estimate gives both things to add in one go, the count and -o,
	// so that the run does not fail on the budget now and on the missing -o once that is raised.
	for _, more := range [][]string{nil, {"-o", filepath.Join(t.TempDir(), "rules.yar")}, {"--format", "json"}} {
		code, out, errOut = run("", append(append(splitArgs, "--validate", "none", "--max-patterns", "2"), more...)...)
		if code != ExitInvalid || strings.Count(out+errOut, "budget/exceeded") != 1 || strings.Contains(out+errOut, "output/split") || !strings.Contains(out+errOut, "cerebro estimate") {
			t.Errorf("over the budget with %v: exit %d, out %q, stderr %q", more, code, out, errOut)
		}
	}
	est := append([]string{"estimate"}, splitArgs[1:]...)
	if code, out, _ = run("", append(est, "--max-patterns", "2")...); code != ExitOK || !strings.Contains(out, "add --max-patterns 6 ") || !strings.Contains(out, "gen would write 3 files (it needs -o)") {
		t.Errorf("estimate over the budget and over one file: exit %d, out %q", code, out)
	}

	// With -o the files are numbered after the path, and the path itself is not written.
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yar")
	code, _, errOut = run("", append(splitArgs, "--validate", "none", "-o", path)...)
	if code != ExitOK {
		t.Fatalf("-o: exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("rules.yar was written next to its numbered parts")
	}
	for i, want := range []string{"rule big_001 {", "rule big_002 {", "rule big_003 {"} {
		b, err := os.ReadFile(partPath(path, i))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(b), "\nrule ") != 1 || !strings.Contains(string(b), want) {
			t.Errorf("part %d does not hold exactly %q:\n%s", i+1, want, b)
		}
	}
	if code, _, _ = run("", append(splitArgs, "--validate", "none", "--strict", "-o", path)...); code != ExitInvalid {
		t.Errorf("--strict with divided rules: exit %d, want %d", code, ExitInvalid)
	}

	// JSON carries every file; yar is empty because no single text compiles.
	code, out, _ = run("", append(splitArgs, "--validate", "none", "--format", "json")...)
	var rep struct {
		Yar   string
		Files []struct {
			Index, Atoms int
			Rules        []string
			Yar          string
		}
		Diagnostics []struct{ Severity, Code string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != ExitOK || rep.Yar != "" || len(rep.Files) != 3 || rep.Files[2].Index != 3 || rep.Files[1].Rules[0] != "big_002" ||
		!strings.Contains(rep.Files[1].Yar, "rule big_002 {") || rep.Files[0].Atoms != 257 {
		t.Errorf("json: exit %d, yar %q, files %+v", code, rep.Yar, rep.Files)
	}

	// One file is the usual case: yar and files[0].yar are the same text.
	code, out, _ = run("", "gen", "-s", "kernel32.dll", "-t", "reverse", "--validate", "none", "--format", "json", "-q")
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if code != ExitOK || len(rep.Files) != 1 || rep.Yar == "" || rep.Files[0].Yar != rep.Yar {
		t.Errorf("single file: exit %d, %d files", code, len(rep.Files))
	}
}

func TestSplitFilesValidate(t *testing.T) {
	t.Parallel()
	needEngine(t)
	path := filepath.Join(t.TempDir(), "rules.yar")
	code, _, errOut := run("", append(splitArgs[:len(splitArgs)-1], "--validate", "yara-x", "-o", path)...)
	if code != ExitOK || !strings.Contains(errOut, "in 3 files") || !strings.Contains(errOut, "self-test 12/12") {
		t.Errorf("exit %d, summary %q", code, errOut)
	}
}

func TestReferenceIsCurrent(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "transforms.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != Reference() {
		t.Error("docs/transforms.md is out of date: run `go run ./cmd/cerebro docs > docs/transforms.md`")
	}
}

// An example's input and output are bytes, shown a byte at a time: EBCDIC "Hi" is C8 89,
// which also reads as UTF-8 for ȉ, and a byte past 0x7f is never shown as a character.
func TestExampleBytesShownAsBytes(t *testing.T) {
	t.Parallel()
	for _, want := range []string{"`\"\\xc8\\x89Z\"`", "`\"k\\xe9\"`"} {
		if !strings.Contains(Reference(), want) {
			t.Errorf("docs/transforms.md lacks %s", want)
		}
	}
	code, out, _ := run("", "describe", "ebcdic")
	if code != ExitOK || !strings.Contains(out, `"Hi!" → "\xc8\x89Z"`) {
		t.Errorf("describe ebcdic: %d\n%s", code, out)
	}
	for _, line := range strings.Split(Reference(), "\n") {
		if strings.HasPrefix(line, "- `") && strings.Contains(line, " → ") {
			for _, r := range line {
				if r > 0x7f && r != '→' {
					t.Errorf("example shows a byte as a character: %s", line)
					break
				}
			}
		}
	}
}

// Not parallel: it sets the build's version, which every other test reads. The parallel
// tests wait until the tests that are not have finished.
func TestVersionShowsBuild(t *testing.T) {
	v, c, d := gen.Version, gen.Commit, gen.Date
	defer func() { gen.Version, gen.Commit, gen.Date = v, c, d }()
	gen.Version, gen.Commit, gen.Date = "1.2.3", "0123456789abcdef0123", "2026-12-05T00:00:00Z"
	_, out, _ := run("", "version")
	if !strings.HasPrefix(out, "cerebro 1.2.3 (commit 0123456789ab, 2026-12-05T00:00:00Z)\n") {
		t.Errorf("version: %q", out)
	}
	_, out, _ = run("", "version", "--json")
	var j map[string]string
	if err := json.Unmarshal([]byte(out), &j); err != nil || j["version"] != "1.2.3" || j["commit"] != "0123456789abcdef0123" || j["date"] != "2026-12-05T00:00:00Z" || j["engine"] == "" {
		t.Errorf("version --json: %q (%v)", out, err)
	}
}

func TestJSONEverywhere(t *testing.T) {
	t.Parallel()
	// estimate takes --json like list and describe, and reports the atom estimate.
	code, out, _ := run("", "estimate", "-s", "kernel32.dll", "-t", "xor(33-255),reverse", "--json")
	var est struct{ Patterns, Atoms, Files int }
	if err := json.Unmarshal([]byte(out), &est); err != nil || code != ExitOK || est.Patterns != 2 || est.Atoms != 224 || est.Files != 1 {
		t.Errorf("estimate --json: exit %d, %+v (%v)", code, est, err)
	}
	// Every pattern and mutation that matches only at the start says so in JSON too.
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "-t", "base58", "--validate", "none", "--json", "-q")
	if !strings.Contains(out, `"limit": "only at the start of the encoded data"`) {
		t.Errorf("base58 pattern has no limit in JSON:\n%s", out)
	}
	_, out, _ = run("", "describe", "base58", "--json")
	if !strings.Contains(out, `"limits": "Matches only when the string is the start`) {
		t.Errorf("describe base58 --json has no limits:\n%s", out)
	}
}

func TestCheckJSON(t *testing.T) {
	t.Parallel()
	needEngine(t)
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yar"), filepath.Join(dir, "bad.yar")
	if err := os.WriteFile(good, []byte("rule a { strings: $a = \"abcd\" condition: $a }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("rule b { condition: nonsense }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("", "check", "--json", good, bad)
	var rep struct {
		ExitCode int
		Engine   string
		Files    []struct {
			Path, Status string
			Diagnostics  []struct{ Severity, Origin string }
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if code != ExitCompile || rep.ExitCode != ExitCompile || !strings.HasPrefix(rep.Engine, "YARA-X") || len(rep.Files) != 2 ||
		rep.Files[0].Status != "pass" || rep.Files[1].Status != "fail" || len(rep.Files[1].Diagnostics) == 0 || rep.Files[1].Diagnostics[0].Origin != "yara-x" {
		t.Errorf("check --json: exit %d, %+v", code, rep)
	}
}
