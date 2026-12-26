package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/sets"
)

// The commands of the code review of 2026-12-07, group 5: stack strings on optimised code.
// The fixtures are testdata/stackstrings/opt: "VirtualAlloc" built on the stack, compiled
// by clang at -O1, -O2 and -Os.

func optFixture(t *testing.T, id, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "stackstrings", "opt", id, name+".o"))
	if err != nil {
		t.Fatalf("%v (run testdata/stackstrings/opt/build.sh)", err)
	}
	return b
}

// S1: `gen -s VirtualAlloc --set stack --arch arm64` matched nothing at -O1, -O2 and -Os.
func TestStackSetFindsOptimisedArm64(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "VirtualAlloc", "--set", "stack", "--arch", "arm64", "--max-patterns", "0")
	for _, name := range []string{"plain.O1", "volatile.O1", "volatile.O2", "volatile.Os"} {
		if scanHits(t, rules, optFixture(t, "arm64", name)) == "" {
			t.Errorf("no rule matches arm64/%s.o", name)
		}
	}
	// A literal-pool load holds no immediates: the string is plain text in the file there.
	for _, name := range []string{"plain.O2", "plain.Os"} {
		if hits := scanHits(t, rules, optFixture(t, "arm64", name)); hits != "" {
			t.Errorf("arm64/%s.o loads the string from a literal pool, and matched: %s", name, hits)
		}
	}
	// The same rules on code that builds another string, and on the x64 code for this one.
	other, err := os.ReadFile(filepath.Join("..", "..", "testdata", "stackstrings", "obj", "arm64", "chars.O0.o"))
	if err != nil {
		t.Fatal(err)
	}
	if hits := scanHits(t, rules, other); hits != "" {
		t.Errorf("rules for VirtualAlloc match code that builds kernel32.dll: %s", hits)
	}
}

// S1: the parts count together and near each other only.
func TestPartsRuleNeedsEveryPartNearby(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "VirtualAlloc", "-t", "stack_arm64(parts)")
	text, _ := os.ReadFile(rules)
	if strings.Contains(string(text), "any of them") || !strings.Contains(string(text), "rule cerebro_str_VirtualAlloc_stack_arm64_parts {") || !strings.Contains(string(text), "all of them and for any i in (1..1024) : (for all of them : ($ in (@VirtualAlloc_stack_arm64_parts_p") {
		t.Fatalf("the parts are not tied together:\n%s", text)
	}
	// In the condition only: a reference in the meta may carry a # of its own.
	if _, cond, _ := strings.Cut(string(text), "\n  condition:"); strings.Contains(cond, "#") {
		t.Errorf("a loop over a match count, which YARA-X warns is slow:\n%s", text)
	}
	whole := optFixture(t, "arm64", "volatile.O2")
	if scanHits(t, rules, whole) == "" {
		t.Fatal("no match on arm64/volatile.O2.o")
	}
	// The loads, in the object's own order, with 4 KiB between one and the next.
	_, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "stack_arm64(parts)", "--validate", "none", "--format", "json")
	var rep struct {
		Patterns []struct {
			ID, Group string
			Span      int
		}
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Patterns) != 10 {
		t.Fatalf("%d patterns, want 10 (one for each different character)", len(rep.Patterns))
	}
	for _, p := range rep.Patterns {
		if p.Group != "$VirtualAlloc_stack_arm64_parts" || p.Span == 0 {
			t.Errorf("%s: group %q span %d", p.ID, p.Group, p.Span)
		}
	}
	a, _ := arch.Get("arm64")
	g, err := a.Parts([]byte("VirtualAlloc"), arch.Options{Form: "parts", Size: 1})
	if err != nil {
		t.Fatal(err)
	}
	// A rule of parts wants a header naming its architecture: an ELF header for arm64.
	elf := make([]byte, 64)
	copy(elf, "\x7fELF\x02\x01\x01")
	elf[18] = 183 // EM_AARCH64
	apart, missing := append([]byte(nil), elf...), append([]byte(nil), elf...)
	for i, p := range g.Parts {
		apart = append(append(apart, p.Samples[0]...), make([]byte, 4096)...)
		if i > 0 {
			missing = append(missing, p.Samples[0]...)
		}
	}
	if hits := scanHits(t, rules, apart); hits != "" {
		t.Errorf("the loads 4 KiB apart match: %s", hits)
	}
	if hits := scanHits(t, rules, missing); hits != "" {
		t.Errorf("nine of the ten loads match: %s", hits)
	}
	var near []byte
	for i := len(g.Parts) - 1; i >= 0; i-- { // any order
		near = append(append(near, g.Parts[i].Samples[0]...), 0x1f, 0x20, 0x03, 0xd5) // nop
	}
	if scanHits(t, rules, append(append([]byte(nil), elf...), near...)) == "" {
		t.Error("the loads next to each other, last first, do not match")
	}
	if hits := scanHits(t, rules, near); hits != "" {
		t.Errorf("the loads with no file header match: %s", hits)
	}
}

// S1: a counting condition counts patterns, and the parts of a group are one string.
func TestPartsLeftOutOfCountingConditions(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "r.yar")
	code, _, e := run("", "gen", "-s", "VirtualAlloc", "-t", "stack_arm64(parts),stack_arm64(load)", "--condition", "all", "--validate", "none", "-o", rules)
	if code != ExitOK || !strings.Contains(e, "stack/parts-condition") {
		t.Fatalf("exit %d:\n%s", code, e)
	}
	if text, _ := os.ReadFile(rules); strings.Contains(string(text), "_parts") {
		t.Errorf("parts under --condition all:\n%s", text)
	}
}

// S1: a group is never divided between rules.
func TestPartsGroupIsNotSplit(t *testing.T) {
	dir := t.TempDir()
	code, _, e := run("", "gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "-s", "LoadLibraryA", "-t", "stack_arm64(parts)", "--max-atoms", "60", "--validate", "none", "-o", filepath.Join(dir, "r.yar"))
	if code != ExitOK {
		t.Fatalf("exit %d:\n%s", code, e)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.yar"))
	if len(files) < 2 {
		t.Fatalf("not divided: %v\n%s", files, e)
	}
	groups := 0
	for _, f := range files {
		text, _ := os.ReadFile(f)
		for _, rule := range strings.Split(string(text), "\nrule ")[1:] {
			groups++
			if strings.Count(rule, "_p0 = ") != 1 || !strings.Contains(rule, "all of them and for any i") {
				t.Errorf("%s: not one whole group:\n%s", f, rule)
			}
			for _, in := range []string{"VirtualAlloc", "kernel32_dll", "LoadLibraryA"} {
				if strings.HasPrefix(rule, "cerebro_set_") && strings.Contains(strings.SplitN(rule, " ", 2)[0], in) != strings.Contains(rule, "$"+in+"_stack_arm64_parts_p0 = ") {
					t.Errorf("%s: the rule is not named for its input:\n%s", f, rule)
				}
			}
		}
	}
	if groups != 3 {
		t.Errorf("%d rules, want one for each of the 3 inputs", groups)
	}
}

// S2: `--set stack --arch x64` matched nothing at -Os.
func TestStackSetFindsSizeOptimisedX64(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "VirtualAlloc", "--set", "stack", "--arch", "x64", "--max-patterns", "0")
	for _, name := range []string{"plain.O1", "plain.O2", "plain.Os", "volatile.O1", "volatile.O2", "volatile.Os"} {
		if scanHits(t, rules, optFixture(t, "x64", name)) == "" {
			t.Errorf("no rule matches x64/%s.o", name)
		}
	}
}

// `--set stack` matched nothing where a string is an initialiser at -Os or -Oz: clang
// stores whole chunks through the register that holds the buffer's address, on x86 last
// chunk first. The rules for another string of the same length do not match that code.
func TestStackSetFindsSizeOptimisedInitialisers(t *testing.T) {
	for _, id := range []string{"x64", "x86"} {
		rules := writeRules(t, "gen", "-s", "VirtualAlloc", "--set", "stack", "--arch", id, "--max-patterns", "0")
		other := writeRules(t, "gen", "-s", "advapi32.dll", "--set", "stack", "--arch", id, "--max-patterns", "0")
		for _, name := range []string{"init.Os", "init.Oz"} {
			data := optFixture(t, id, name)
			if scanHits(t, rules, data) == "" {
				t.Errorf("no rule matches %s/%s.o", id, name)
			}
			if hits := scanHits(t, other, data); hits != "" {
				t.Errorf("rules for advapi32.dll match %s/%s.o: %s", id, name, hits)
			}
		}
	}
}

// S3: `utf16le | stack_thumb(load,size=4,order=rev)` on cmd.exe, which --set stack ships,
// got no hit on thumb/wide.O2.o.
func TestThumbWideO2(t *testing.T) {
	rules := writeRules(t, "gen", "-s", "cmd.exe", "-t", "utf16le | stack_thumb(load,size=4,order=rev)")
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "stackstrings", "obj", "thumb", "wide.O2.o"))
	if err != nil {
		t.Fatal(err)
	}
	if scanHits(t, rules, data) == "" {
		t.Error("no match on thumb/wide.O2.o")
	}
}

// S8: under xorb(1-255) a key that maps a character into the short-constant range gave a
// pattern with bipush where javac emits iconst.
func TestTightJVMShortConstants(t *testing.T) {
	rules := writeRules(t, "gen", "--hex", "0102034142", "-t", "stack_jvm(load)")
	// aload_0, index, value, bastore: iconst_1, iconst_2, iconst_3, bipush 65, bipush 66
	code := []byte{0x2a, 0x03, 0x04, 0x54, 0x2a, 0x04, 0x05, 0x54, 0x2a, 0x05, 0x06, 0x54, 0x2a, 0x06, 0x10, 0x41, 0x54, 0x2a, 0x07, 0x10, 0x42, 0x54}
	if scanHits(t, rules, code) == "" {
		t.Error("no match on iconst_1, iconst_2, iconst_3, bipush 65, bipush 66")
	}
}

// legitMisses are the fixture objects no stack-string pattern can match, with the reason.
// Everything else has to be found by a pipeline of --set stack: S6.
var legitMisses = func() map[string]string {
	m := map[string]string{}
	add := func(reason string, names ...string) {
		for _, n := range names {
			m[n] = reason
		}
	}
	add("copied from data, a byte or a word at a time",
		"arm/init.O0", "armeb/init.O0", "arm64/init.O0", "arm64be/init.O0", "mips/init.O0", "mipsel/init.O0", "mips64/init.O0", "mips64el/init.O0",
		"ppc64/init.O0", "ppc64le/init.O0", "riscv64/init.O0", "sh4/init.O0", "sh4eb/init.O0", "sparc/init.O0", "sparc64/init.O0", "wasm/init.O0", "x64/init.O0", "x86/init.O0",
		"mips/init.O2", "mipsel/init.O2", "mips64/init.O2", "mips64el/init.O2", "sparc/init.O2", "sparc64/init.O2", "wasm/init.O2", "riscv64/init.O2", "x64-gcc/chars.O2",
		"mips-gcc/init.O0", "mipsel-gcc/init.O0", "mips64-gcc/init.O0", "mips64el-gcc/init.O0", "mips-gcc/init.O2", "mipsel-gcc/init.O2", "mips64-gcc/init.O2", "mips64el-gcc/init.O2")
	add("loaded from a literal pool",
		"arm64/chars.O2", "arm64/init.O2", "arm64/wide.O2", "arm64be/chars.O2", "arm64be/init.O2", "arm64be/wide.O2",
		"sh4/chars.O2", "sh4/init.O2", "sh4/wide.O2", "sh4eb/chars.O2", "sh4eb/init.O2", "sh4eb/wide.O2")
	add("loaded from data into a vector register", "x64/wide.O2", "x64-gcc/wide.O2")
	add("64-bit values built with shifts, which hide the string's bytes",
		"mips64/chars.O2", "mips64el/chars.O2", "mips64/wide.O2", "mips64el/wide.O2", "mips64-gcc/chars.O2", "mips64el-gcc/chars.O2", "mips64-gcc/wide.O2", "mips64el-gcc/wide.O2", "ppc64/chars.O2", "ppc64le/chars.O2", "ppc64/init.O2", "ppc64le/init.O2", "ppc64/wide.O2", "ppc64le/wide.O2")
	// lis 3; lis 4; ori 3; stw 3; lis 3; ori 4: three instructions between the halves of a
	// load. `utf16be | stack_ppc(parts,size=4,gap=0-12)` finds it; the set's parts allow two.
	// GCC for big-endian MIPS: lui v0,0x65; lui v1,0x64; sw; sw; addiu v0,v0,120: each low
	// half three or four instructions from its lui.
	add("split loads woven three instructions apart", "ppc/wide.O2", "mips-gcc/wide.O2")
	return m
}()

// S6: no test scanned the compiler fixtures with the pipelines the sets ship. Every
// object is scanned here with the stack set of its architecture, by the tool's own
// matcher, and has to be found unless it is listed with a reason.
func TestStackSetFindsEveryFixture(t *testing.T) {
	stack, err := sets.Expand("stack")
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string][]string{"chars": {"kernel32.dll"}, "init": {"VirtualAllocEx"}, "wide": {"cmd.exe"},
		"Chars": {"kernel32.dll", "VirtualAllocEx"}, "classes": {"kernel32.dll"}}
	dirs, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "stackstrings", "obj", "*"))
	if len(dirs) < 29 {
		t.Fatalf("%d fixture directories", len(dirs))
	}
	found := map[string]bool{}
	for _, dir := range dirs {
		id := strings.TrimSuffix(filepath.Base(dir), "-gcc")
		var pls []*pipeline.Pipeline
		for _, text := range stack {
			if pl, err := pipeline.Resolve(text); err != nil {
				t.Fatal(err)
			} else if pl.Arch == id {
				pls = append(pls, pl)
			}
		}
		if len(pls) == 0 {
			t.Errorf("%s: no pipeline in the stack set", id)
		}
		objects, _ := filepath.Glob(filepath.Join(dir, "*"))
		for _, path := range objects {
			if strings.HasSuffix(path, ".dis") {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			name := filepath.Base(dir) + "/" + strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
			hit := ""
			for _, in := range inputs[strings.SplitN(filepath.Base(path), ".", 2)[0]] {
				for _, pl := range pls {
					if hit == "" && pipelineFinds(pl, in, data) {
						hit = pl.Text
					}
				}
			}
			found[name] = hit != ""
			if reason, legit := legitMisses[name]; legit && hit != "" {
				t.Errorf("%s is listed as a miss (%s) and %s finds it: take it off the list", name, reason, hit)
			} else if !legit && hit == "" {
				t.Errorf("%s: no pipeline of --set stack finds its string; see %s.dis", name, strings.TrimSuffix(path, filepath.Ext(path)))
			}
		}
	}
	for name := range legitMisses {
		if _, seen := found[name]; !seen {
			t.Errorf("%s is listed as a miss and is no fixture", name)
		}
	}
}

// pipelineFinds reports whether a pattern the pipeline gives for the input matches data:
// one pattern, or every part of a group within its span.
func pipelineFinds(pl *pipeline.Pipeline, in string, data []byte) bool {
	at := func(p ir.Pattern) int {
		if p.Kind == ir.Hex {
			return ir.FindHex(p.Tokens, data)
		}
		return bytes.Index(data, p.Value)
	}
	outs, _ := pl.Run([]byte(in))
	type span struct{ lo, hi, span int }
	groups := map[int]*span{}
	for _, o := range outs {
		i := at(o.Pattern)
		if o.Group == 0 {
			if i >= 0 {
				return true
			}
			continue
		}
		g := groups[o.Group]
		if g == nil {
			g = &span{i, i, o.Span}
			groups[o.Group] = g
		}
		g.lo, g.hi = min(g.lo, i), max(g.hi, i)
	}
	for _, g := range groups {
		if g.lo >= 0 && g.hi-g.lo <= g.span {
			return true
		}
	}
	return false
}
