package cli

import (
	"strings"
	"testing"
)

// The default set has stack-string forms for x86, x64, arm64 and arm. With --arch for
// another architecture it used to write none at all, and said so only in the note about
// the pipelines --arch left out.
func TestDefaultSetHasStackFormsForTheNamedArchitecture(t *testing.T) {
	for _, id := range []string{"mips", "mipsel", "mips64", "ppc", "m68k", "sh4", "riscv64", "sparc", "thumb", "arm64be", "wasm", "jvm"} {
		code, out, errOut := run("", "gen", "-s", "/bin/busybox", "--set", "default", "--arch", id, "--validate", "none")
		if code != ExitOK {
			t.Fatalf("--arch %s: exit %d\n%s", id, code, errOut)
		}
		if !strings.Contains(out, "$bin_busybox_stack_"+id+"_") {
			t.Errorf("--set default --arch %s writes no stack-string pattern for %s", id, id)
		}
		if strings.Contains(errOut, "warning[") {
			t.Errorf("--set default --arch %s warns:\n%s", id, errOut)
		}
		for _, other := range []string{"stack_x86", "stack_x64", "stack_arm64_", "stack_arm_"} {
			if strings.Contains(out, "$bin_busybox_"+other) {
				t.Errorf("--set default --arch %s writes patterns of %s", id, other)
			}
		}
	}
	// Two architectures, one of them among the four: each gets its forms.
	_, out, _ := run("", "gen", "-s", "/bin/busybox", "--set", "default", "--arch", "mipsel,arm", "--validate", "none")
	for _, want := range []string{"$bin_busybox_stack_mipsel_", "$bin_busybox_stack_arm_"} {
		if !strings.Contains(out, want) {
			t.Errorf("--arch mipsel,arm: no %s pattern", want)
		}
	}
	// Without --arch, and with one of the four, the set is what it was.
	_, plain, _ := run("", "gen", "-s", "/bin/busybox", "--set", "default", "--validate", "none")
	if strings.Contains(plain, "stack_mips") {
		t.Error("--set default without --arch holds MIPS forms")
	}
	_, x86, _ := run("", "gen", "-s", "/bin/busybox", "--set", "default", "--arch", "x86", "--validate", "none")
	if !strings.Contains(x86, "$bin_busybox_stack_x86_") || strings.Contains(x86, "stack_mips") {
		t.Error("--set default --arch x86 is not the x86 forms alone")
	}
	// Only the default set gains them: a set that was asked for by name holds what it lists.
	_, mods, _ := run("", "gen", "-s", "/bin/busybox", "--set", "modifiers", "--arch", "mips", "--validate", "none")
	if strings.Contains(mods, "stack_mips") {
		t.Error("--set modifiers --arch mips holds stack-string forms")
	}
	// With the stack set as well, a pipeline that both hold is one pipeline.
	code, both, errOut := run("", "gen", "-s", "/bin/busybox", "--set", "default,stack", "--arch", "mips", "--validate", "none")
	if code != ExitOK || strings.Contains(errOut, "warning[") || strings.Contains(errOut, "error[") {
		t.Errorf("--set default,stack --arch mips: exit %d\n%s", code, errOut)
	}
	if n := strings.Count(both, "$bin_busybox_stack_mips_load_4 ="); n != 1 {
		t.Errorf("--set default,stack --arch mips writes the 4-byte load %d times", n)
	}
}

// A run that --arch names an architecture for and that has no stack-string pipeline for
// it writes no rule for that architecture: a warning, since the flag did nothing.
func TestArchWithNoStackPipelineWarns(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string // the architectures the warning names; "" for no warning
	}{
		{[]string{"--set", "modifiers", "--arch", "mips"}, "mips"},
		{[]string{"-t", "xor", "--arch", "mips,arm"}, "mips, arm"},
		{[]string{"-t", "xor", "-t", "stack_x64(store)", "--arch", "arm64"}, "arm64"},
		{[]string{"-t", "stack_x64(store)", "-t", "stack_arm64(load)", "--arch", "arm64,mips"}, "mips"},
		{[]string{"-t", "stack_mips(load,size=4)", "--arch", "mips"}, ""},
		{[]string{"-t", "xor", "-t", "stack_mips(load,size=4)", "--arch", "mips64"}, "mips64"}, // a twin is another architecture
		{[]string{"-t", "stack_mips64(load,size=4)", "--arch", "mips64"}, ""},
		{[]string{"--set", "default", "--arch", "mips"}, ""},
		{[]string{"--set", "default", "--arch", "all"}, ""},
		{[]string{"--set", "modifiers"}, ""},
	} {
		args := append([]string{"gen", "-s", "VirtualAlloc", "--validate", "none"}, c.args...)
		code, _, errOut := run("", args...)
		if code != ExitOK {
			t.Errorf("%v: exit %d\n%s", c.args, code, errOut)
		}
		warned := strings.Contains(errOut, "warning[arch/unused]")
		if warned != (c.want != "") {
			t.Errorf("%v: warned = %v\n%s", c.args, warned, errOut)
		}
		if c.want != "" && !strings.Contains(errOut, "no stack-string pipeline for "+c.want+",") {
			t.Errorf("%v: the warning does not name %q:\n%s", c.args, c.want, errOut)
		}
	}
	// A run left with nothing at all still fails as it did, and now says why first.
	code, _, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "stack_x64(store)", "--arch", "arm64", "--validate", "none")
	if code != ExitInvalid || !strings.Contains(errOut, "arch/unused") || !strings.Contains(errOut, "rule/none") {
		t.Errorf("a run --arch leaves nothing of: exit %d\n%s", code, errOut)
	}
	// --strict turns the warning into a failure, as it does any other.
	if code, _, _ := run("", "gen", "-s", "VirtualAlloc", "--set", "modifiers", "--arch", "mips", "--validate", "none", "--strict"); code == ExitOK {
		t.Error("--strict passes a run whose --arch did nothing")
	}
}
