package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// shellWords splits a command line as sh would for the plain quoting the README uses:
// words, '…' and "…", and a # outside quotes that starts a comment.
func shellWords(line string) []string {
	var words []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'' || c == '"':
			j := strings.IndexByte(line[i+1:], c)
			if j < 0 {
				j = len(line) - i - 1
			}
			cur.WriteString(line[i+1 : i+1+j])
			i += j + 1
			inWord = true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == '#' && !inWord:
			i = len(line)
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

var readmeGenRe = regexp.MustCompile("(?m)^(?:\\$ )?((?:printf .*\\| )?cerebro gen .*)$|`(cerebro gen [^`]*)`")

// Every `cerebro gen` example in the README runs as written and exits 0: none is over the
// budget or refused. Files it names are made in a temporary directory.
func TestReadmeExamplesRun(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(keys, []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	matches := readmeGenRe.FindAllStringSubmatch(readRepoFile(t, "README.md"), -1)
	if len(matches) < 10 {
		t.Fatalf("found %d examples in the README", len(matches))
	}
	for i, m := range matches {
		line := m[1] + m[2]
		stdin := ""
		if before, after, piped := strings.Cut(line, "| cerebro gen"); piped {
			if w := shellWords(before); len(w) == 2 && w[0] == "printf" {
				stdin = strings.ReplaceAll(w[1], `\n`, "\n")
			}
			line = "cerebro gen" + after
		}
		words := shellWords(line)[1:]
		args := []string{}
		for j := 0; j < len(words); j++ {
			switch words[j] {
			case "-o":
				j++
				args = append(args, "-o", filepath.Join(dir, strconv.Itoa(i)+"-"+words[j]))
			case "--keys-file":
				j++
				args = append(args, "--keys-file", keys)
			default:
				args = append(args, words[j])
			}
		}
		code, out, errOut := run(stdin, append(args, "--validate", "none", "-q")...)
		if code != ExitOK {
			t.Errorf("README example %q: exit %d\n%s%s", line, code, firstLines(out, 3), firstLines(errOut, 3))
		}
	}
}

func firstLines(s string, n int) string {
	lines := strings.SplitN(s, "\n", n+1)
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

var (
	estimateCountRe = regexp.MustCompile(`→ (\d+) pattern\(s\)`)
	readmeNumberRe  = regexp.MustCompile(`\d{1,3}(?:,\d{3})+|\d+`)
	readmeRangeRe   = regexp.MustCompile(`(\d{1,3}(?:,\d{3})+|\d+) to (\d{1,3}(?:,\d{3})+|\d+)`)
)

func estimateCount(t *testing.T, args ...string) int {
	t.Helper()
	code, out, errOut := run("", append([]string{"estimate"}, args...)...)
	m := estimateCountRe.FindStringSubmatch(out)
	if code != ExitOK || m == nil {
		t.Fatalf("estimate %v: exit %d\n%s%s", args, code, out, errOut)
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// near reports whether the text holds a number within 5% of n (or 3 of it, for small n),
// or a range "A to B" that holds n.
func near(text string, n int) bool {
	num := func(s string) int { v, _ := strconv.Atoi(strings.ReplaceAll(s, ",", "")); return v }
	for _, m := range readmeRangeRe.FindAllStringSubmatch(text, -1) {
		if num(m[1]) <= n && n <= num(m[2]) {
			return true
		}
	}
	for _, s := range readmeNumberRe.FindAllString(text, -1) {
		v := num(s)
		d := v - n
		if d < 0 {
			d = -d
		}
		if d*20 <= n || d <= 3 {
			return true
		}
	}
	return false
}

// The README's table of sets gives the count of each for kernel32.dll; each must be what
// estimate says, within 5%.
func TestReadmeSetCounts(t *testing.T) {
	t.Parallel()
	rowRe := regexp.MustCompile("(?m)^\\| `([a-z0-9]+)` \\|.*\\| ([^|]*) \\|$")
	rows := rowRe.FindAllStringSubmatch(readRepoFile(t, "README.md"), -1)
	seen := map[string]bool{}
	for _, r := range rows {
		set, counts := r[1], r[2]
		if seen[set] {
			continue // the first table is the sets; later ones are other lists
		}
		seen[set] = true
		if n := estimateCount(t, "-s", "kernel32.dll", "--set", set); !near(counts, n) {
			t.Errorf("README: set %s for kernel32.dll is %d patterns; the table says %q", set, n, counts)
		}
	}
	if !seen["all"] || !seen["default"] {
		t.Fatalf("did not find the table of sets (%d rows)", len(rows))
	}
}

// A set's description that gives its count per input (which `describe` and
// docs/transforms.md show) must hold the count for kernel32.dll, within 5%.
func TestSetDescriptionCounts(t *testing.T) {
	t.Parallel()
	sentenceRe := regexp.MustCompile(`[^.]*patterns per input[^.]*`)
	checked := 0
	for _, s := range sets.All() {
		for _, sentence := range sentenceRe.FindAllString(s.Desc, -1) {
			checked++
			if n := estimateCount(t, "-s", "kernel32.dll", "--set", s.Name); !near(sentence, n) {
				t.Errorf("set %s for kernel32.dll is %d patterns; its description says %q", s.Name, n, sentence)
			}
		}
	}
	if checked < 5 {
		t.Fatalf("found %d counts in the set descriptions", checked)
	}
}

// "Deterministic" holds for the same inputs, flags and --date: without --date the rules
// carry the day they were made. The README must say so where it makes the claim.
func TestReadmeDeterminismNamesDate(t *testing.T) {
	t.Parallel()
	readme := readRepoFile(t, "README.md")
	for _, para := range strings.Split(readme, "\n\n") {
		if strings.Contains(strings.ToLower(para), "deterministic") && !strings.Contains(para, "--date") {
			t.Errorf("README calls the output deterministic without naming --date:\n%s", para)
		}
	}
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--validate", "none", "-q")
	if code != ExitOK || !regexp.MustCompile(`date = "\d{4}-\d{2}-\d{2}"`).MatchString(out) {
		t.Errorf("without --date the rules should carry today's date: exit %d\n%s", code, out)
	}
}

// bin/ holds the local build (`go build -o bin/cerebro`); the repository's own .gitignore
// must keep it out, not a checkout's private exclude file.
func TestGitignoreKeepsOutBin(t *testing.T) {
	t.Parallel()
	for _, line := range strings.Split(readRepoFile(t, ".gitignore"), "\n") {
		if l := strings.TrimSpace(line); l == "/bin/" || l == "bin/" {
			return
		}
	}
	t.Error(".gitignore does not list /bin/")
}
