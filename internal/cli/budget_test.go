package cli

import (
	"strings"
	"testing"
)

// Naming the all set is asking for everything, which is always over the default budget:
// the default does not apply to it, and a budget that is given still does.
func TestSetAllLiftsTheDefaultBudget(t *testing.T) {
	base := []string{"gen", "-s", "cmd.exe", "--arch", "x64", "--validate", "none", "--format", "json", "-q"}
	for _, set := range []string{"all", "encodings, all", "encrypted"} {
		code, out, _ := run("", append(base, "--set", set)...)
		if r := parse(t, out); code != ExitOK || strings.Contains(out, "budget/exceeded") || len(r.Patterns) <= 2000 {
			t.Errorf("--set %q without --max-patterns: exit %d, %d patterns", set, code, len(r.Patterns))
		}
	}
	if code, out, _ := run("", append(base, "--set", "all", "--max-patterns", "2000")...); code != ExitInvalid || !strings.Contains(out, "budget/exceeded") {
		t.Errorf("--set all over a budget that was given: exit %d", code)
	}
	if code, out, _ := run("", "estimate", "-s", "cmd.exe", "--arch", "x64", "--set", "all"); code != ExitOK || !strings.Contains(out, "no budget (--set all)") || strings.Contains(out, "EXCEEDED") {
		t.Errorf("estimate --set all: exit %d: %s", code, strings.SplitN(out, "\n", 2)[0])
	}
	if code, out, _ := run("", "estimate", "-s", "cmd.exe", "--arch", "x64", "--set", "all", "--max-patterns", "2000"); code != ExitOK || !strings.Contains(out, "budget 2000: EXCEEDED") {
		t.Errorf("estimate --set all --max-patterns 2000: exit %d: %s", code, strings.SplitN(out, "\n", 2)[0])
	}
}

// Naming the encrypted set asks for all of it too.
func TestSetEncryptedLiftsTheDefaultBudget(t *testing.T) {
	if code, out, _ := run("", "estimate", "-s", "VirtualAlloc", "--set", "encrypted"); code != ExitOK || !strings.Contains(out, "no budget (--set encrypted)") || strings.Contains(out, "EXCEEDED") {
		t.Errorf("estimate --set encrypted: exit %d: %s", code, strings.SplitN(out, "\n", 2)[0])
	}
}

// The set encrypted finds everything the sets crypto, kdf, iv and keyshape find, but their
// repeating XOR: the same bytes, pattern for pattern.
func TestEncryptedCoversTheCipherSets(t *testing.T) {
	t.Parallel()
	rendered := func(set string) map[string]string {
		code, out, _ := run("", "gen", "-s", "VirtualAlloc", "--set", set, "--max-patterns", "0", "--validate", "none", "--format", "json", "-q")
		if code != ExitOK {
			t.Fatalf("--set %s: exit %d", set, code)
		}
		m := map[string]string{}
		for _, p := range parse(t, out).Patterns {
			if !strings.HasPrefix(p.Pipeline, "xor") {
				m[p.Rendered] = p.ID
			}
		}
		return m
	}
	all, parts := rendered("encrypted"), rendered("crypto,kdf,iv,keyshape")
	missing := 0
	for r, id := range parts {
		if _, ok := all[r]; !ok {
			if missing++; missing <= 10 {
				t.Errorf("encrypted lacks %s %s", id, r)
			}
		}
	}
	if len(all) <= len(parts) {
		t.Errorf("encrypted has %d patterns, the four sets %d", len(all), len(parts))
	}
}

// Every pattern of the set encrypted compiles and finds its planted sample. About 150,000
// patterns take a minute, so this is in the full run only; the reduced run compiles the
// sets it is made from.
func TestEncryptedSetCompiles(t *testing.T) {
	needEngine(t)
	if !fullTests(t) {
		t.Skip("in the full run only")
	}
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "--set", "encrypted", "--format", "json", "-q")
	r := parse(t, out)
	if code != ExitOK || !r.Validation.Compiled || r.Validation.SelfTest == nil {
		t.Fatalf("exit %d, validation %+v", code, r.Validation)
	}
	if st := r.Validation.SelfTest; st.Passed != st.Samples || len(r.Patterns) < 100000 {
		t.Errorf("%d patterns, self-test %d of %d", len(r.Patterns), st.Passed, st.Samples)
	}
}
