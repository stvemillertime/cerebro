package gen

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/sets"
)

func inputs(vals ...string) []Input {
	var out []Input
	for _, v := range vals {
		out = append(out, Input{Value: []byte(v), Name: v})
	}
	return out
}

func listInputs(t *testing.T, path string) []string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// The patterns for the mutations carried over from the TypeScript implementation must be
// identical to what it produced (fixtures captured in testdata/parity).
func TestParityWithTypeScript(t *testing.T) {
	cases := []struct {
		fixture string
		o       Options
	}{
		// flipflop and swap4 are mode=whole: the TypeScript implementation rearranged the
		// string on its own, which Cerebro now does only when asked (the default is a
		// pattern for each position in a chunk). The identifiers lose the _whole it adds.
		{"combined-gates", Options{Inputs: inputs("VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread"),
			Pipelines: []string{"reverse", "flipflop(mode=whole)", "hex", "wide | base64", "xor(1-255)"}, Grouping: Combined, MinQuality: "ok"}},
		{"encodings", Options{Inputs: inputs("VirtualAlloc", "kernel32.dll", "IsDebuggerPresent"), Grouping: PerPipeline,
			Pipelines: []string{"hex", "hex(style=xesc)", "hex(style=0xs, case=upper)", "decimal(sep=comma)", "octal", "fromcharcode", "vbachr | nocase",
				"pschar | nocase", "bytearray", "url", "percentu", "htmlent", "uesc", "base64x", "base32", "ascii85", "base58", "reverse | hex"}}},
		// The input is the list windows_pipe_functions as it was when the fixture was
		// captured: 16 names without their A and W.
		{"stairwell-classic", Options{Inputs: inputs(append(listInputs(t, "../../testdata/parity/stairwell-classic.input.txt"), "kernel32.dll", "VirtualAlloc")...),
			Grouping: PerPipeline, Pipelines: []string{"flipflop(mode=whole)", "reverse", "fallchill", "rot13", "swap4(mode=whole)", "wide | base64"}}},
	}
	for _, c := range cases {
		raw, err := os.ReadFile("../../testdata/parity/" + c.fixture + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var fx struct {
			Patterns []struct{ ID, Rendered string }
		}
		if err := json.Unmarshal(raw, &fx); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{}
		for _, p := range fx.Patterns {
			want[strings.Replace(p.ID, "$_", "$", 1)] = p.Rendered
		}
		res := Generate(c.o)
		got := map[string]string{}
		for _, p := range res.Patterns {
			id := p.ID
			if strings.HasSuffix(id, "_flipflop_whole") || strings.HasSuffix(id, "_swap4_whole") {
				id = strings.TrimSuffix(id, "_whole")
			}
			got[id] = p.Rendered
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d patterns, TypeScript produced %d", c.fixture, len(got), len(want))
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: %s = %s, TypeScript produced %s", c.fixture, id, got[id], w)
			}
		}
	}
}

func TestGroupingNamingDedupe(t *testing.T) {
	res := Generate(Options{Inputs: inputs("kernel32.dll", "kernel32dll", "KERNEL32.DLL"), Pipelines: []string{"reverse", "rot13", "caesar(13)", "hex | nocase", "hex(case=upper) | nocase"}, Date: "2026-01-01"})
	ids := map[string]bool{}
	rules := map[string]int{}
	for _, p := range res.Patterns {
		if ids[p.Rule+p.ID] {
			t.Errorf("duplicate id %s", p.ID)
		}
		ids[p.Rule+p.ID] = true
		rules[p.Rule]++
	}
	// rot13 and caesar(13) merge; hex lower/upper under nocase merge.
	set := "cerebro_set_" + setHash(inputs("kernel32.dll", "kernel32dll", "KERNEL32.DLL"))
	if rules[set+"_rearrange"] != 3 || rules[set+"_substitute"] != 3 || rules[set+"_encoding"] != 3 {
		t.Errorf("unexpected grouping: %v", rules)
	}
	if !ids[set+"_rearrange$kernel32_dll_reverse"] || !ids[set+"_rearrange$kernel32dll_reverse"] || !ids[set+"_rearrange$KERNEL32_DLL_reverse_2"] {
		t.Errorf("identifier collisions not resolved: %v", ids)
	}
	one := Generate(Options{Inputs: inputs("a b", "a.b"), Pipelines: []string{"reverse"}, Grouping: PerInput})
	if len(one.Rules) != 2 || one.Rules[0].Name != "cerebro_a_b" || one.Rules[1].Name != "cerebro_a_b_2" {
		t.Errorf("per-input rule names: %v", one.Rules)
	}
}

func TestConditionGatesBudget(t *testing.T) {
	res := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"reverse", "flipflop"}, Grouping: Combined, Name: "all", Condition: "2", PE: true, MaxFilesize: "10MB"})
	if got := res.Rules[0].Condition; got != "uint16be(0) == 0x4d5a and filesize < 10MB and 2 of them" {
		t.Errorf("condition = %s", got)
	}
	if res.Rules[0].Name != "all_" {
		t.Errorf("keyword rule name not escaped: %s", res.Rules[0].Name)
	}
	has := func(r *Result, code string) bool {
		for _, d := range r.Diagnostics {
			if d.Code == code {
				return true
			}
		}
		return false
	}
	// Over the budget the run stops where it went over, and keeps nothing: see scale_test.go.
	over := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"add(1-255)"}, MaxPatterns: 100})
	if !has(over, "budget/exceeded") || !over.Over || len(over.Patterns) != 0 || len(over.Rules) != 0 || len(over.Files) != 0 {
		t.Errorf("budget not enforced: %d patterns, %d rules, %d files, %+v", len(over.Patterns), len(over.Rules), len(over.Files), over.Diagnostics)
	}
	if within := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"add(1-255)"}, MaxPatterns: 255}); has(within, "budget/exceeded") || within.Rules[0].Atoms != 255 || len(within.Files) != 1 {
		t.Errorf("a run on the budget: %d atoms, %d files, %+v", within.Rules[0].Atoms, len(within.Files), within.Diagnostics)
	}
	if !has(Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"reverse"}, Condition: "5"}), "condition/unreachable") {
		t.Error("unreachable condition not flagged")
	}
	if !has(Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"nosuch", "reverse"}}), "pipeline/invalid") {
		t.Error("invalid pipeline not flagged")
	}
	short := Generate(Options{Inputs: inputs("ab"), Pipelines: []string{"reverse", "base64"}})
	if len(short.Patterns) != 1 || !has(short, "pattern/short") {
		t.Errorf("short input: %d patterns, %v", len(short.Patterns), short.Diagnostics)
	}
	for _, d := range short.Diagnostics {
		if d.Severity == diag.Error {
			t.Errorf("a too-short input for one pipeline should be skipped, not an error: %v", d)
		}
	}
}

func fixedTokens(bs ...byte) []ir.HexToken {
	out := make([]ir.HexToken, len(bs))
	for i, b := range bs {
		out[i] = ir.HexToken{T: ir.TByte, V: b}
	}
	return out
}

func TestScore(t *testing.T) {
	q := func(v string) string {
		return Generate(Options{Inputs: inputs(v), Pipelines: []string{"ascii"}}).Patterns[0].Noise.Quality
	}
	if q("VirtualAlloc") != "good" || q("cmdexe") != "ok" || q("abc") != "weak" || q("aaaaaaaaaaaa") != "weak" || q("windows") != "weak" {
		t.Errorf("scores: %s %s %s %s %s", q("VirtualAlloc"), q("cmdexe"), q("abc"), q("aaaaaaaaaaaa"), q("windows"))
	}
	text := func(v string, mods ...ir.Modifier) ir.Pattern {
		return ir.Pattern{Kind: ir.Text, Value: []byte(v), Mods: mods}
	}
	xor := ir.Modifier{Kind: ir.Xor, Min: 1, Max: 255}
	for _, c := range []struct {
		name     string
		p        ir.Pattern
		evidence int
		quality  string
	}{
		{"four letters", text("rpar"), 24, "weak"},
		{"four bytes that are not letters", text("\xc6\xc2\xd8\xc6"), 32, "weak"},
		{"five letters", text("hconn"), 30, "weak"},
		{"five bytes that are not letters", text("12.34"), 40, "ok"},
		{"six letters", text("tpdlfu"), 36, "ok"},
		{"six letters under xor", text("socket", xor), 28, "weak"},
		{"six letters in either case", text("socket", ir.Modifier{Kind: ir.Nocase}), 30, "weak"},
		{"eight letters", text("password"), 48, "ok"},
		{"twelve letters under xor", text("VirtualAlloc", xor), 64, "good"},
		{"an xor range of one key takes nothing", text("socket", ir.Modifier{Kind: ir.Xor, Min: 7, Max: 7}), 36, "ok"},
		{"a common word encoded by a modifier", text("windows", ir.Modifier{Kind: ir.Base64}), 42, "ok"},
		{"a common word as it reads", text("Windows", ir.Modifier{Kind: ir.Wide}), 42, "weak"},
		// Text of hex digits and nothing else is 4 bits a byte: the hex of 12345, which
		// hit 92 of 1,087 benign programs when it counted 80.
		{"ten hex digits", text("3132333435"), 40, "ok"},
		{"ten hex digits in either case", text("3132333435", ir.Modifier{Kind: ir.Nocase}), 40, "ok"},
		{"ten hex digits under xor", text("3132333435", xor), 32, "weak"},
		{"eight hex digits", text("77676574"), 32, "weak"},
		{"sixteen hex digits", text("6b65726e656c3332"), 64, "good"},
		{"five digits", text("12345"), 20, "weak"},
		{"a word of the letters a to f", text("decade"), 24, "weak"},
		{"hex digits with anything else among them are not hex text", text("31 32 33 34"), 88, "good"},
		// One unit repeated counts the unit once.
		{"three letters four times", text("xyzxyzxyzxyz"), 18, "weak"},
		{"three letters four times under xor", text("xyzxyzxyzxyz", xor), 10, "weak"},
		{"the last copy cut short", text("xyzwxyzwxy"), 24, "weak"},
		{"eight bytes twice", text("kernel32kernel32"), 52, "ok"},
		{"the base64 of a repeated string", text("eHl6eHl6eHl6"), 26, "weak"}, // eHl6 is three letters and a digit
		{"hex digits repeated", text("41414141"), 8, "weak"},
		{"all but the last byte a repetition", text("xyzxyzxyzxyw"), 72, "good"},
		{"bytes that are not text, repeated", ir.Pattern{Kind: ir.Hex, Tokens: fixedTokens(0x90, 0x01, 0xfe, 0x90, 0x01, 0xfe, 0x90, 0x01, 0xfe)}, 24, "weak"},
		{"bytes that are not text", ir.Pattern{Kind: ir.Hex, Tokens: fixedTokens(0x90, 0x01, 0xfe, 0x7f, 0x02, 0xfd, 0x80, 0x03, 0xfc)}, 72, "good"},
	} {
		n := Score(c.p)
		if n.Evidence != c.evidence || n.Quality != c.quality || (n.Quality == "weak") != (len(n.Reasons) > 0) {
			t.Errorf("%s: evidence %d, %s %v; want %d, %s", c.name, n.Evidence, n.Quality, n.Reasons, c.evidence, c.quality)
		}
	}
}

// Patterns that match the same bytes merge even when their source text differs.
func TestDedupeEquivalent(t *testing.T) {
	count := func(o Options) (patterns, sources int) {
		res := Generate(o)
		for _, d := range res.Diagnostics {
			if d.Severity == diag.Error {
				t.Errorf("%v: %s", o.Pipelines, d.Message)
			}
		}
		for _, p := range res.Patterns {
			sources += len(p.Sources)
		}
		return len(res.Patterns), sources
	}
	cases := []struct {
		input     string
		pipelines []string
		want      int
	}{
		// Under the full xor modifier a value and the value XORed with a constant match alike.
		{"kernel32.dll", []string{"xorinc(0) | xor(0-255)", "xorinc(16) | xor(0-255)", "xordec(15) | xor(0-255)"}, 1},
		{"kernel32.dll", []string{"add(3) | xor(0-255)", "add(99) | xor(0-255)"}, 1},
		{"kernel32.dll", []string{"add(3) | xor(0-255)", "add(4) | xor(0-255)"}, 2},
		{"kernel32.dll", []string{"add(3) | xor(33-255)", "add(99) | xor(33-255)"}, 2},             // a partial range leaves out a different value in each
		{"kernel32.dll", []string{"add(3) | wide | xor(0-255)", "add(99) | wide | xor(0-255)"}, 2}, // xor follows wide
		// Alphabets that differ only in characters the encoded string does not use.
		{"kernel32.dll", []string{"base64(alphabet=urlsafe)", "base64(alphabet=filesafe)", "base64(alphabet=xml)", "base64(alphabet=y64)"}, 1},
		{"kernel32.dll", []string{"base64(alphabet=urlsafe)", "base64(alphabet=z64)"}, 2},
		{"~~~~~~", []string{"base64(alphabet=urlsafe)", "base64(alphabet=xml)"}, 2}, // 0x7e7e7e encodes to character 62
		{"kernel32.dll", []string{"wide | base64(alphabet=urlsafe)", "wide | base64(alphabet=xml)"}, 1},
		{"kernel32.dll", []string{"base64(alphabet=urlsafe)", "wide | base64(alphabet=urlsafe)", "base64wide(alphabet=urlsafe)"}, 3},
	}
	for _, c := range cases {
		o := Options{Inputs: inputs(c.input), Pipelines: c.pipelines, Grouping: Combined}
		if n, src := count(o); n != c.want || src != len(c.pipelines) {
			t.Errorf("%s %v: %d pattern(s) from %d source(s), want %d from %d", c.input, c.pipelines, n, src, c.want, len(c.pipelines))
		}
		o.NoDedupe = true
		if n, _ := count(o); n != len(c.pipelines) {
			t.Errorf("%s %v with NoDedupe: %d pattern(s), want %d", c.input, c.pipelines, n, len(c.pipelines))
		}
	}
}

// A pipeline of a set gives at least one pattern that no pipeline before it gives, for
// some ordinary input: one whose every pattern is always merged into an earlier one only
// lengthens the set. The inputs are not all letters of one case: for those the xor range
// leaves out the case bit, and patterns over a partial range are not merged. Many
// pipelines differ from another only for some inputs (CBC with a zero IV from ECB past the
// first block, base64 alphabets in the characters they differ in, EBCDIC code pages in
// punctuation, a base-128 count from 128 bytes), so one input is long and has them all.
// The stack-string sets are left out: twin architectures give the same instructions and
// are kept apart so that --arch can choose them.
func TestNoSetPipelineAlwaysMerged(t *testing.T) {
	long := "https://[::1]:8080/a|b!c^d?e=f_g-h~i+j/k " + strings.Repeat("\xfb\xff\xfe VirtualAlloc ", 8)
	for _, s := range sets.All() {
		if s.Name == "all" || s.Name == "stack" || s.Name == "tight" {
			continue
		}
		set, pls := s.Name, s.Pipelines
		o := Options{Inputs: inputs("VirtualAlloc", "kernel32.dll", "cmd.exe /c", "GetProcAddress", long), Pipelines: pls, Grouping: Combined}
		if set == "hash" {
			o.Condition = "2" // a combined rule that one pattern sets off holds no 4-byte hash value
		}
		res := Generate(o)
		for _, d := range res.Diagnostics {
			if d.Severity == diag.Error {
				t.Fatalf("%s: %s", set, d.Message)
			}
		}
		first := map[string]bool{}
		for _, p := range res.Patterns {
			first[p.Sources[0].Pipeline] = true
		}
		for _, text := range pls {
			pl, err := pipeline.Resolve(text)
			if err != nil {
				t.Fatal(err)
			}
			if !first[pl.Text] {
				t.Errorf("set %s: every pattern of %s is merged into an earlier pipeline's", set, text)
			}
		}
	}
}

func TestSingleInputRuleNames(t *testing.T) {
	names := func(o Options) string {
		var s []string
		for _, r := range Generate(o).Rules {
			s = append(s, r.Name)
		}
		return strings.Join(s, " ")
	}
	pls := []string{"reverse", "stack_arm(load)"}
	one := inputs("VirtualAlloc")
	two := setHash(inputs("VirtualAlloc", "LoadLibraryA"))
	if other := setHash(inputs("VirtualAlloc", "LoadLibraryW")); len(two) != 8 || other == two {
		t.Fatalf("set hashes %q and %q", two, other)
	}
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{Inputs: one, Pipelines: pls}, "cerebro_str_VirtualAlloc_rearrange cerebro_str_VirtualAlloc_stack_arm"},
		{Options{Inputs: inputs("virtualalloc"), Pipelines: pls}, "cerebro_str_virtualalloc_rearrange cerebro_str_virtualalloc_stack_arm"},
		{Options{Inputs: one, Pipelines: pls, Prefix: "apt"}, "apt_str_VirtualAlloc_rearrange apt_str_VirtualAlloc_stack_arm"},
		{Options{Inputs: one, Pipelines: pls, Grouping: PerPipeline}, "cerebro_str_VirtualAlloc_reverse cerebro_str_VirtualAlloc_stack_arm_load"},
		{Options{Inputs: one, Pipelines: pls, Grouping: Combined}, "cerebro_str_VirtualAlloc"},
		{Options{Inputs: one, Pipelines: pls, Grouping: Combined, Name: "mine"}, "mine"},
		{Options{Inputs: one, Pipelines: pls, Grouping: PerInput}, "cerebro_VirtualAlloc"},
		{Options{Inputs: inputs("kernel32.dll"), Pipelines: pls[:1]}, "cerebro_str_kernel32_dll_rearrange"},
		{Options{Inputs: []Input{{Value: []byte("AB"), Name: "hex_4142", Hex: true}}, Pipelines: pls[:1]}, "cerebro_hex_4142_rearrange"},
		{Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: pls}, "cerebro_set_" + two + "_rearrange cerebro_set_" + two + "_stack_arm"},
		{Options{Inputs: inputs("LoadLibraryA", "VirtualAlloc", "LoadLibraryA"), Pipelines: pls[:1]}, "cerebro_set_" + two + "_rearrange"},
		{Options{Inputs: inputs("VirtualAlloc", "LoadLibraryW"), Pipelines: pls[:1]}, "cerebro_set_" + setHash(inputs("VirtualAlloc", "LoadLibraryW")) + "_rearrange"},
		{Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: pls, Grouping: Combined}, "cerebro_set_" + two},
		{Options{Inputs: inputs("VirtualAlloc", "LoadLibraryA"), Pipelines: pls, Grouping: Combined, Name: "mine"}, "mine"},
	} {
		if got := names(c.o); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.o.Grouping, got, c.want)
		}
	}
}

func stackSet(t *testing.T) []string {
	t.Helper()
	pls, err := sets.Expand("stack")
	if err != nil {
		t.Fatal(err)
	}
	return pls
}

// An architecture that names a twin must give exactly the twin's patterns: that is what
// lets the twin's rule stand for both when no header gate tells them apart.
func TestTwinArchitecturesGiveTheSamePatterns(t *testing.T) {
	pls := append(stackSet(t), "xorb(1-3) | stack_sparc64(load,size=4)", "xorb(1-3) | stack_sparc(load,size=4)")
	res := Generate(Options{Inputs: inputs("VirtualAlloc"), Pipelines: pls, ArchGate: true})
	by := map[string][]string{}
	for _, p := range res.Patterns {
		by[p.Arch] = append(by[p.Arch], p.Rendered)
	}
	twins := 0
	for _, a := range arch.All() {
		if a.Twin == "" {
			continue
		}
		twins++
		if _, ok := arch.Get(a.Twin); !ok {
			t.Fatalf("%s names the unknown twin %s", a.ID, a.Twin)
		}
		got, want := strings.Join(by[a.ID], "\n"), strings.Join(by[a.Twin], "\n")
		if got == "" || got != want {
			t.Errorf("%s (%d patterns) does not give the patterns of its twin %s (%d)", a.ID, len(by[a.ID]), a.Twin, len(by[a.Twin]))
		}
	}
	if twins != 3 { // MIPS64 was one until it had daddiu, which MIPS32 has not
		t.Errorf("%d architectures name a twin, want ppc64, ppc64le and sparc64", twins)
	}
}

func TestTwinArchitecturesFold(t *testing.T) {
	rules := func(o Options) (map[string]*Rule, *Result) {
		o.Inputs = inputs("VirtualAlloc")
		res := Generate(o)
		out := map[string]*Rule{}
		for _, r := range res.Rules {
			out[r.Name] = r
		}
		return out, res
	}
	metaOf := func(r *Rule, key string) string {
		for _, kv := range r.Meta {
			if kv[0] == key {
				return kv[1]
			}
		}
		return ""
	}
	const base, twin = "cerebro_str_VirtualAlloc_stack_sparc", "cerebro_str_VirtualAlloc_stack_sparc64"

	// By default the twin is not emitted, the rule that stands for it says so, and so
	// does a diagnostic.
	rs, res := rules(Options{Pipelines: stackSet(t)})
	if rs[twin] != nil || rs[base] == nil {
		t.Fatalf("default: want %s without %s", base, twin)
	}
	if got := metaOf(rs[base], "cerebro_arch"); got != "sparc, sparc64" {
		t.Errorf("cerebro_arch = %q, want \"sparc, sparc64\"", got)
	}
	if got := metaOf(rs["cerebro_str_VirtualAlloc_stack_x86"], "cerebro_arch"); got != "" {
		t.Errorf("x86 has no twin, got cerebro_arch = %q", got)
	}
	folded := 0
	for _, d := range res.Diagnostics {
		if d.Code == "arch/folded" {
			folded++
			if d.Severity != diag.Info {
				t.Errorf("arch/folded is %s, want info", d.Severity)
			}
		}
	}
	if folded != 3 {
		t.Errorf("%d arch/folded diagnostics, want one for each of the 3 twins", folded)
	}
	for _, name := range []string{"ppc64", "ppc64le", "sparc64"} {
		if rs["cerebro_str_VirtualAlloc_stack_"+name] != nil {
			t.Errorf("default: stack_%s was emitted", name)
		}
	}
	for _, name := range []string{"riscv64", "arm64be", "x64", "mips64", "mips64el"} { // these differ from their relatives
		if rs["cerebro_str_VirtualAlloc_stack_"+name] == nil {
			t.Errorf("default: stack_%s is missing", name)
		}
	}

	// A header gate tells the two apart, so both are kept.
	rs, _ = rules(Options{Pipelines: stackSet(t), ArchGate: true})
	if rs[twin] == nil || rs[base] == nil || metaOf(rs[base], "cerebro_arch") != "" {
		t.Errorf("--arch-gate: want both rules and no cerebro_arch")
	}
	// Named in --arch, it is kept, with or without its twin.
	rs, _ = rules(Options{Pipelines: stackSet(t), Archs: []string{"sparc64"}})
	if rs[twin] == nil || rs[base] != nil {
		t.Errorf("--arch sparc64: want only %s", twin)
	}
	rs, _ = rules(Options{Pipelines: stackSet(t), Archs: []string{"sparc", "sparc64"}})
	if rs[twin] == nil || rs[base] == nil {
		t.Errorf("--arch sparc,sparc64: want both rules")
	}
	// Asked for on its own in -t, it is kept: nothing else in the run stands for it.
	rs, _ = rules(Options{Pipelines: []string{"stack_sparc64(load)", "stack_sparc(load,size=4)"}})
	if rs[twin] == nil || len(rs[twin].Patterns) != 1 {
		t.Errorf("a lone stack_sparc64 pipeline was folded")
	}
	// Next to the same pipeline of its twin, it folds.
	rs, _ = rules(Options{Pipelines: []string{"xorb(1-3) | stack_sparc64(load)", "xorb(1-3) | stack_sparc(load)"}})
	if rs[twin] != nil || rs[base] == nil || len(rs[base].Patterns) != 3 {
		t.Errorf("the same pipeline for both twins was not folded")
	}
}

func TestGloss(t *testing.T) {
	for _, c := range []struct{ value, input, want string }{
		{"\x04\x00\x00\x94VirtualAlloc", "VirtualAlloc", "....VirtualAlloc"},
		{"j\x00hllochualAhVirt", "VirtualAlloc", "j.hllochualAhVirt"},
		{"s)B\x1c\x1dYUvUFI\x1d", "VirtualAlloc", ""}, // letters by chance
		{"hllochualAhVirt", "VirtualAlloc", ""},       // written as text
	} {
		if got := gloss(ir.Pattern{Kind: ir.Text, Value: []byte(c.value)}, []byte(c.input)); got != c.want {
			t.Errorf("%q: gloss %q, want %q", c.value, got, c.want)
		}
	}
}
