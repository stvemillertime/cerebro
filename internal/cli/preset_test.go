package cli

import (
	"strings"
	"testing"
)

// --preset edge is --elf --min-quality good, and a flag given beside it wins.
func TestPresetEdge(t *testing.T) {
	base := []string{"gen", "-s", "/bin/busybox", "-s", "wget", "--set", "default", "--validate", "none", "--date", "2026-01-01", "-q"}
	gen := func(extra ...string) string {
		t.Helper()
		code, out, errOut := run("", append(append([]string{}, base...), extra...)...)
		if code != ExitOK {
			t.Fatalf("%v: exit %d\n%s", extra, code, errOut)
		}
		return out
	}
	for _, c := range []struct{ preset, same []string }{
		{[]string{"--preset", "edge"}, []string{"--elf", "--min-quality", "good"}},
		{[]string{"--preset", "edge", "--min-quality", "ok"}, []string{"--elf", "--min-quality", "ok"}},
		{[]string{"--min-quality", "weak", "--preset", "edge"}, []string{"--elf", "--min-quality", "weak"}},
		{[]string{"--preset", "edge", "--pe"}, []string{"--pe", "--min-quality", "good"}},
		{[]string{"--preset", "edge", "--elf=false"}, []string{"--min-quality", "good"}},
		{[]string{"--preset", "edge", "--elf", "--macho"}, []string{"--elf", "--macho", "--min-quality", "good"}},
	} {
		if got, want := gen(c.preset...), gen(c.same...); got != want {
			t.Errorf("%v does not write what %v writes", c.preset, c.same)
		}
	}
	edge, plain := gen("--preset", "edge"), gen()
	if n := strings.Count(edge, "uint32be(0) == 0x7f454c46 and "); n == 0 || n != strings.Count(edge, "condition:") {
		t.Errorf("--preset edge: %d of %d rules have the ELF condition", n, strings.Count(edge, "condition:"))
	}
	if strings.Count(edge, " = ") >= strings.Count(plain, " = ") {
		t.Error("--preset edge keeps every pattern: --min-quality good was not applied")
	}
	code, _, errOut := run("", "gen", "-s", "wget", "--preset", "router", "--validate", "none")
	if code != ExitInvalid || !strings.Contains(errOut, "--preset must be one of edge") {
		t.Errorf("an unknown preset: exit %d\n%s", code, errOut)
	}
	if code, _, errOut := run("", "estimate", "-s", "/bin/busybox", "--set", "default", "--preset", "edge"); code != ExitOK {
		t.Errorf("estimate --preset edge: exit %d\n%s", code, errOut)
	}
}

// The usage text and the agent contract name every preset.
func TestPresetsAreDocumented(t *testing.T) {
	_, usage, usageErr := run("", "help")
	_, agents, _ := run("", "help", "agents")
	for name, flags := range presets {
		if !strings.Contains(usage+usageErr, name+": "+flags) {
			t.Errorf("cerebro help does not say that --preset %s is %s", name, flags)
		}
		if !strings.Contains(agents, "--preset "+name) || !strings.Contains(agents, flags) {
			t.Errorf("cerebro help agents does not say that --preset %s is %s", name, flags)
		}
	}
}
