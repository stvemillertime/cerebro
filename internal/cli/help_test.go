package cli

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
)

// TestHelpOnEveryCommand: -h and --help print help on standard output and exit 0, whatever
// the command, so an agent can probe any of them.
func TestHelpOnEveryCommand(t *testing.T) {
	for _, cmd := range []string{"gen", "estimate", "list", "describe", "check", "version"} {
		for _, h := range []string{"-h", "--help"} {
			code, out, errOut := run("", cmd, h)
			if code != ExitOK {
				t.Errorf("%s %s: exit %d, stderr %q", cmd, h, code, errOut)
			}
			if !strings.Contains(out, "cerebro "+cmd) || !strings.Contains(out, "cerebro help") {
				t.Errorf("%s %s: no usage for the command on stdout: %.200q", cmd, h, out)
			}
			if len(out) > 8000 {
				t.Errorf("%s %s: %d bytes, help and not the command's output", cmd, h, len(out))
			}
		}
	}
	// A string that reads like a flag is still a string.
	if code, out, _ := run("", "gen", "-s", "--help", "-t", "reverse", "--validate", "none", "-q"); code != ExitOK || !strings.Contains(out, "pleh--") {
		t.Errorf("gen -s --help: exit %d, %.200q", code, out)
	}
}

func TestHelpAgents(t *testing.T) {
	code, out, _ := run("", "help", "agents")
	if code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, c := range diag.Codes {
		if !strings.Contains(out, c.ID) || !strings.Contains(out, c.Meaning) {
			t.Errorf("help agents lacks %s and its meaning", c.ID)
		}
	}
	for _, want := range []string{"list --json", "describe ID --json", "estimate", "--format json", "jsonl", "--date", "validation.status", "130", "143", "exitCode"} {
		if !strings.Contains(out, want) {
			t.Errorf("help agents does not mention %q", want)
		}
	}
	if code, _, errOut := run("", "help", "nope"); code != ExitInvalid || !strings.Contains(errOut, "agents") {
		t.Errorf("help nope: exit %d, %q", code, errOut)
	}
	if _, out, _ := run("", "help"); !strings.Contains(out, "cerebro help agents") {
		t.Error("the main help does not point to help agents")
	}
}

// TestReadmeListsEveryCode: the README's For agents section names every diagnostic code.
func TestReadmeListsEveryCode(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	i := strings.Index(readme, "## For agents")
	j := strings.Index(readme, "## Validation")
	if i < 0 || j < i {
		t.Fatal("no For agents section")
	}
	section := readme[i:j]
	if !strings.Contains(section, "cerebro help agents") {
		t.Error("For agents does not mention cerebro help agents")
	}
	for _, c := range diag.Codes {
		if !strings.Contains(section, "`"+c.ID+"`") {
			t.Errorf("README For agents does not list %s", c.ID)
		}
	}
}
