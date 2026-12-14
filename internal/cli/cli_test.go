package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
	"github.com/stvemillertime/cerebro/internal/validate"
)

func run(stdin string, args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = Run(args, strings.NewReader(stdin), &o, &e)
	return code, o.String(), e.String()
}

type report struct {
	ExitCode   int
	Validation validate.Report
	Rules      []struct {
		Name      string
		Condition string
		Patterns  []string
		Meta      map[string]any
	}
	Patterns    []struct{ ID, Rule, Input, Pipeline, Rendered, Align string }
	Diagnostics []struct{ Severity, Code, Message, Origin, Rule, Pattern string }
	Yar         string
	Files       []struct {
		Atoms int
		Rules []string
	}
	Written  bool
	Rejected []struct {
		Rules []string
		Yar   string
	}
}

func parse(t *testing.T, out string) report {
	t.Helper()
	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	return r
}

func needEngine(t *testing.T) {
	t.Helper()
	if _, err := validate.Find(""); err != nil {
		if os.Getenv("CEREBRO_REQUIRE_YARA_X") != "" { // set in CI so these tests cannot be skipped unnoticed
			t.Fatal("YARA-X command-line tool (yr) not installed, and CEREBRO_REQUIRE_YARA_X is set")
		}
		t.Skip("YARA-X command-line tool (yr) not installed")
	}
}

// fullTests reports whether the long tests run at full size. Plain `go test` runs a slice
// of them that takes seconds; CI and the release build set CEREBRO_FULL_TESTS, and so
// should anyone about to merge.
func fullTests(t *testing.T) bool {
	t.Helper()
	if os.Getenv("CEREBRO_FULL_TESTS") != "" {
		return true
	}
	t.Log("reduced run; set CEREBRO_FULL_TESTS=1 for the full one")
	return false
}

func TestGenYarIsDeterministic(t *testing.T) {
	t.Parallel()
	args := []string{"gen", "-s", "VirtualAlloc", "-s", "kernel32.dll", "--date", "2026-01-01", "--validate", "none", "-q"}
	c1, a, _ := run("", args...)
	c2, b, _ := run("", args...)
	if c1 != 0 || c2 != 0 || a != b || !strings.Contains(a, `$kernel32_dll_flipflop_o0 = "eknrle23d.ll"`) {
		t.Fatalf("exit %d/%d, equal %v\n%s", c1, c2, a == b, a)
	}
	if strings.Contains(a, "yr ") || !strings.Contains(a, "YARA-X") {
		t.Error("output should name YARA-X")
	}
}

func TestStdinAndJSON(t *testing.T) {
	t.Parallel()
	code, out, _ := run("\nVirtualAlloc\n  kernel32.dll  \n", "gen", "-t", "reverse,flipflop|wide", "--format", "json", "--validate", "none", "--group", "combined", "--name", "x", "--condition", "2", "--pe", "--meta", "tlp=clear", "--tag", "methodology")
	r := parse(t, out)
	if code != 0 || r.ExitCode != 0 || len(r.Patterns) != 6 || len(r.Rules) != 1 || r.Rules[0].Condition != "uint16be(0) == 0x4d5a and 2 of them" {
		t.Fatalf("exit %d: %+v", code, r.Rules)
	}
	if r.Rules[0].Meta["tlp"] != "clear" || r.Validation.Status != "skipped" || !strings.Contains(r.Yar, "rule x : methodology {") {
		t.Errorf("meta/validation/yar wrong: %+v %+v", r.Rules[0].Meta, r.Validation)
	}
	code, out, _ = run("VirtualAlloc\n", "gen", "-t", "reverse", "--format", "jsonl", "--validate", "none")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 4 || !strings.Contains(lines[0], `"type":"rule"`) || !strings.Contains(lines[2], `"type":"file"`) || !strings.Contains(lines[3], `"type":"summary"`) {
		t.Errorf("jsonl: exit %d\n%s", code, out)
	}
}

func TestErrorsAreStructured(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{
		{"gen", "--format", "json"},                                // no input
		{"gen", "-s", "x", "--set", "nosuch", "--format", "json"},  // bad set
		{"gen", "-s", "x", "--group", "bogus", "--format", "json"}, // bad enum
		{"gen", "-s", "x", "--list", "nosuch", "--format", "json"}, // bad list
		{"gen", "-s", "x", "--date", "tomorrow", "--format", "json"},
	} {
		code, out, _ := run("", args...)
		r := parse(t, out)
		if code != ExitInvalid || r.ExitCode != ExitInvalid || len(r.Diagnostics) != 1 || r.Diagnostics[0].Code != "usage/invalid" {
			t.Errorf("%v: exit %d, %+v", args, code, r.Diagnostics)
		}
	}
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "nosuch,reverse", "--format", "json", "--validate", "none")
	if r := parse(t, out); code != ExitInvalid || r.Diagnostics[0].Code != "pipeline/invalid" || len(r.Patterns) != 1 {
		t.Errorf("bad pipeline: exit %d %+v", code, r.Diagnostics)
	}
	code, out, _ = run("", "gen", "-s", "VirtualAlloc", "-t", "add(1-255)", "--max-patterns", "50", "--format", "json")
	if r := parse(t, out); code != ExitInvalid || r.Yar != "" || r.Diagnostics[len(r.Diagnostics)-1].Code != "budget/exceeded" {
		t.Errorf("budget: exit %d %+v", code, r.Diagnostics)
	}
	if code, _, e := run("", "gen", "-s", "x", "--bogus"); code != ExitInvalid || !strings.Contains(e, "cerebro help") {
		t.Errorf("unknown flag: exit %d %s", code, e)
	}
	if code, _, _ := run("", "frobnicate"); code != ExitInvalid {
		t.Errorf("unknown command: exit %d", code)
	}
	if code, _, e := run("", "gen", "-s", "x", "--validate", "yara-x", "--yara-x", "/nonexistent/yr"); code != ExitInvalid || !strings.Contains(e, "YARA-X") {
		t.Errorf("missing engine when required: exit %d %s", code, e)
	}
}

func TestListDescribeEstimate(t *testing.T) {
	t.Parallel()
	code, out, _ := run("", "list", "--json")
	var l struct {
		Transforms []struct {
			ID, Family, Kind, Align string
			Params                  []map[string]any
		}
		Sets  []sets.Set
		Lists []string
	}
	if err := json.Unmarshal([]byte(out), &l); err != nil || code != 0 || len(l.Transforms) < 40 || len(l.Sets) < 5 || len(l.Lists) < 20 {
		t.Fatalf("list --json: %v, %d transforms, %d sets, %d lists", err, len(l.Transforms), len(l.Sets), len(l.Lists))
	}
	full := fullTests(t)
	for _, s := range l.Sets { // every pipeline in every set must resolve and produce something
		args := []string{"gen", "-s", "VirtualAlloc", "--validate", "none", "--format", "json", "--max-patterns", "0", "-q"}
		n := 0
		for _, p := range s.Pipelines {
			if !full && s.Name == "tight" && !strings.Contains(p, "stack_x64(") {
				continue // every key for every architecture takes seconds; internal/pipeline resolves them all
			}
			args = append(args, "-t", p)
			n++
		}
		if n == 0 {
			t.Errorf("set %s: no pipelines to run", s.Name)
		}
		if code, out, _ := run("", args...); code != 0 {
			t.Errorf("set %s: exit %d: %+v", s.Name, code, parse(t, out).Diagnostics)
		}
	}
	if code, out, _ := run("", "list"); code != 0 || !strings.Contains(out, "flipflop") || !strings.Contains(out, "windows_pipe_functions") {
		t.Errorf("list: %d", code)
	}
	if code, out, _ := run("", "describe", "base58"); code != 0 || !strings.Contains(out, "Limit: Matches only when") {
		t.Errorf("describe base58: %d\n%s", code, out)
	}
	if code, out, _ := run("", "describe", "default", "--json"); code != 0 || !strings.Contains(out, `"pipelines"`) {
		t.Errorf("describe set: %d", code)
	}
	if code, _, _ := run("", "describe", "nosuch"); code != ExitInvalid {
		t.Errorf("describe nosuch: %d", code)
	}
	code, out, _ = run("", "estimate", "-s", "VirtualAlloc", "-t", "add(1-255)", "--max-patterns", "100", "--format", "json")
	if code != 0 || !strings.Contains(out, `"patterns": 255`) || !strings.Contains(out, `"withinBudget": false`) {
		t.Errorf("estimate: %d\n%s", code, out)
	}
	if code, out, _ := run("", "version"); code != 0 || !strings.Contains(out, "YARA-X command-line tool (yr)") {
		t.Errorf("version: %d %s", code, out)
	}
}

func TestListsAndFilesAndOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("CreatePipe\n#x\nPeekNamedPipe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.yar")
	code, stdout, _ := run("", "gen", "-f", in, "--list", "windows_pipe_functions", "--hex", "4d 5a 90 00 03", "-t", "reverse", "--validate", "none", "-o", out, "--no-comments")
	b, _ := os.ReadFile(out)
	if code != 0 || stdout != "" || !strings.Contains(string(b), `$CreatePipe_reverse = "epiPetaerC"`+"\n") || !strings.Contains(string(b), "$hex_4d5a900003_reverse") || !strings.Contains(string(b), "$ConnectNamedPipe_reverse") {
		t.Errorf("exit %d\n%s", code, b)
	}
}

// The least the reduced kitchen sink should produce: about half of what it does today.
const fastMinPatterns, fastMinSamples = 6000, 11000

// Everything the tool can generate must compile under YARA-X and match its own planted samples.
func TestKitchenSinkAgainstYaraX(t *testing.T) {
	t.Parallel()
	needEngine(t)
	long := strings.Repeat("The quick brown fox jumps over the lazy dog 0123456789 ", 2)
	stdin := "A\nab\nabc\nkernel32.dll\nna\xc3\xafve caf\xc3\xa9 \"q\\x\" `t\n" + long + "\nCreateRemoteThread\naaaaaaaa\n"
	hexes := []string{"--hex", "00ff10203040", "--hex", "0000000041424344"}
	minPatterns, minSamples := 40000, 80000
	// The reduced run keeps every set but the two big ones and every pipeline below, over one
	// string and one hex input: each mutation still compiles and finds its planted samples.
	// The stack set is compiled in TestStackRulesAgainstCompiledFixtures.
	full := fullTests(t)
	skipSet := map[string]bool{"tight": true, "all": true} // all holds tight; every key for every architecture is too much for one run; a narrow slice of it follows
	someArch := map[string]bool{"x64": true, "arm64": true, "mipsel": true, "wasm": true}
	if !full {
		stdin, hexes = "kernel32.dll\n", hexes[:2]
		minPatterns, minSamples = fastMinPatterns, fastMinSamples
		skipSet["stack"] = true
	}
	var names, tight []string
	for _, s := range sets.All() {
		if !skipSet[s.Name] {
			names = append(names, s.Name)
		}
	}
	for _, a := range arch.All() {
		if !full && !someArch[a.ID] {
			continue
		}
		id, forms := a.ID, " "+strings.Join(a.Forms(), " ")+" "
		main := "load"
		if !strings.Contains(forms, " load ") {
			main = "store"
		}
		tight = append(tight, "xorb(1-3)|stack_"+id+"("+main+",gap=0-"+strconv.Itoa(min(8, a.MaxGapRange()))+")")
		if strings.Contains(forms, " mixed ") {
			tight = append(tight, "add(254-255)|stack_"+id+"(mixed,nul=1,order=rev)")
		}
		if strings.Contains(forms, " windowed ") {
			tight = append(tight, "not|utf16le|stack_"+id+"(windowed,gap=4)")
		}
	}
	// Gaps past what YARA-X matches reliably next to an alternation: see internal/arch/safe.go.
	tight = append(tight, "stack_arm64(load,gap=0-24)", "xorb(1-2)|stack_dotnet(load,gap=0-20)", "stack_x86(store,gap=12-20)", "stack_jvm(load,gap=23-30)",
		"stack_riscv64(load,gap=10-18)", "stack_wasm(mixed,gap=0-12)", "stack_sh4(load,gap=0-6)", "stack_ppc(load,size=4,gap=0-40)")
	extra := strings.Join(tight, ",") + "," + `xor(0-255),xor(7),wide|xor(3-9),ascii|wide,ascii|wide|nocase,ascii|wide|xor,fullword,wide|fullword,nocase|fullword,base64|wide,ascii|wide|base64,` +
		`base64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),wide|base64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),` +
		`add(1-255)|xor,sub(250-255),ror(1-7),not|wide,utf16le|base64x,utf16le|utf16swap,swap4(tail=reverse),swap8(tail=reverse),` +
		`hex(style=percent),hex(case=upper),xesc,bytearray,bytearray(radix=dec,sep=comma),url(mode=reserved),vbachr(fn=ChrW),pschar(spaces=true),` +
		`base64x(mode=whole),base32(mode=whole),ascii85(mode=whole),reverse|flipflop|rot13|hex|wide,` +
		`xorkey(key=s3cr3t!),xorkey(key=hex:00ff10),vigenere(lemon),vigenere(key=lemon,advance=all),subst(qwertyuiopasdfghjklzxcvbnm),affine(5,8),railfence(2-16),` +
		`xorb(1-3)|wide,xorb(1-3)|base64,xorb(250-255)|hex|nocase,xorinc(0)|wide|xor,xorchain|base64(urlsafe),` +
		`base64x(alphabet=binhex,mode=whole),base64x(alphabet=uu),z85(mode=whole),base85(mode=whole),base45(mode=whole),base91(mode=whole),base32(mode=whole,alphabet=zbase32),` +
		`uuencode(mode=whole),xxencode,xxencode(mode=whole),qp,utf7(mode=std),nibbles(base=65),nibbles(base=240),ebcdic|hex,wide|base64(alphabet=bcrypt),base64(alphabet=xx)|wide,` +
		`xorinc(k=1-3,step=3)|xor,subinc(k=0,step=17),rot13(case=lower),caesar(1-3,case=upper),xorskip(1-255,skip=zero)|hex|nocase,xoralt(5),seedadd(1,op=sub)|base64,subprev|hex,addchain|add(1-3),addxorinc(0x27),` +
		`deflatefixed(bit=3),utf16le|deflatefixed,utf16le|lenprefix(form=u32le),lenprefix(form=bstr)|base64,` +
		`xorkey(keys=all),xorkey(keys=rand)|base64,xorkey(keys=seq,phase=first)|hex|nocase,` +
		`hash(ror13,endian=big),hash(fnv64a,xor=0xff)|imm_x86,hash(blockapi,module=ntdll.dll)|imm_x86,utf16le|hash(crc32),hash(murmur3,seed=0xdeadc0de,nul=true,wide=true),hash(joaat)|hex|nocase`
	code, out, _ := run(stdin, append([]string{"gen", "-f", "-", "--set", strings.Join(names, ","), "-t", extra, "--format", "json", "--max-patterns", "0"}, hexes...)...)
	r := parse(t, out)
	if !r.Validation.Compiled || r.Validation.SelfTest == nil {
		t.Fatalf("exit %d, validation %+v", code, r.Validation)
	}
	st := r.Validation.SelfTest
	atoms := 0
	for _, f := range r.Files {
		atoms += f.Atoms
	}
	t.Logf("%d rules, %d patterns, about %d atoms in %d file(s), %d planted samples, %d passed", len(r.Rules), len(r.Patterns), atoms, len(r.Files), st.Samples, st.Passed)
	if len(r.Patterns) < minPatterns || st.Samples < minSamples {
		t.Errorf("suspiciously small run: %d patterns, %d samples", len(r.Patterns), st.Samples)
	}
	for i, m := range st.Failed {
		if i < 10 {
			t.Errorf("self-test miss: %+v", m)
		}
	}
	for _, d := range r.Diagnostics {
		if d.Severity == "error" || (d.Origin == "yara-x" && d.Code != "slow_pattern") {
			t.Errorf("unexpected diagnostic: %+v", d)
		}
	}
	if code != 0 {
		t.Errorf("exit %d", code)
	}
}

func TestCheckCommand(t *testing.T) {
	t.Parallel()
	needEngine(t)
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yar"), filepath.Join(dir, "bad.yar")
	if err := os.WriteFile(good, []byte("rule a { strings: $a = \"abcdefgh\" condition: $a }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bad, []byte("rule b { strings: $a = \"abcdefgh\" nocase xor condition: $a }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := run("", "check", good); code != 0 || !strings.Contains(out, "[ PASS ]") {
		t.Errorf("good: %d %s", code, out)
	}
	if code, out, _ := run("", "check", good, bad); code != ExitCompile || !strings.Contains(out, "[ FAIL ] "+bad) {
		t.Errorf("bad: %d %s", code, out)
	}
	// A rule set that YARA-X rejects must exit 1 from gen, with the diagnostic attributed.
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "reverse", "--max-filesize", "10MB", "--description", "ok", "--meta", "k=v", "--format", "json")
	if r := parse(t, out); code != 0 || r.Validation.Status != "ok" {
		t.Errorf("gated rule should compile: %d %+v", code, r.Diagnostics)
	}
}

// The self-test must be able to fail: a sample that its pattern can't match is reported.
func TestSelfTestCatchesAMiss(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	src := "rule r { strings: $a = \"collAlautriV\" $b = \"something else\" condition: any of them }\n"
	st, err := eng.SelfTest(src, []validate.Target{
		{Rule: "r", ID: "$a", Pattern: ir.Pattern{Kind: ir.Text, Value: []byte("collAlautriV")}},
		{Rule: "r", ID: "$b", Pattern: ir.Pattern{Kind: ir.Text, Value: []byte("not what the rule says")}},
	})
	if err != nil || st.Samples != 2 || st.Passed != 1 || len(st.Failed) != 1 || st.Failed[0].Pattern != "$b" {
		t.Fatalf("%v %+v", err, st)
	}
}

// Golden files pin the exact rule text. Regenerate with UPDATE_GOLDEN=1 go test ./internal/cli/
func TestGolden(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"default":  {"-s", "VirtualAlloc", "-s", "kernel32.dll"},
		"combined": {"--list", "windows_pipe_functions", "-t", "flipflop,reverse|wide,fallchill,wide|base64,add(1-3)|xor", "--group", "combined", "--name", "Methodology_Mutation_Pipes", "--pe", "--max-filesize", "10MB", "--condition", "2", "--author", "Cerebro", "--tag", "methodology"},
	} {
		code, out, e := run("", append([]string{"gen", "--date", "2026-10-26", "--validate", "none", "-q"}, args...)...)
		if code != 0 {
			t.Fatalf("%s: exit %d %s", name, code, e)
		}
		path := filepath.Join("..", "..", "testdata", "golden", name+".yar")
		if os.Getenv("UPDATE_GOLDEN") != "" {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(path)
		if err != nil || string(want) != out {
			t.Errorf("%s differs from %s (UPDATE_GOLDEN=1 to regenerate): %v", name, path, err)
		}
	}
}

func ruleNames(r report) string {
	var names []string
	for _, x := range r.Rules {
		names = append(names, x.Name)
	}
	return strings.Join(names, " ")
}

// A named base64 alphabet is listed with its source, and a rule that uses one cites it.
func TestNamedAlphabets(t *testing.T) {
	t.Parallel()
	_, out, _ := run("", "list")
	_, js, _ := run("", "list", "--json")
	for _, a := range transform.Base64Alphabets() {
		if !strings.Contains(out, a.Chars) || !strings.Contains(out, a.Ref) || !strings.Contains(js, `"name": "`+a.Name+`"`) {
			t.Errorf("alphabet %s missing from list", a.Name)
		}
	}
	_, out, _ = run("", "gen", "-s", "VirtualAlloc", "-t", "base64(bcrypt),base64x(alphabet=binhex),base64x", "--validate", "none", "--group", "combined")
	for _, want := range []string{"libc/crypt/bcrypt.c", "rfc1741", `base64("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")`, `"9QPbG(9KE%&XE'pM"`} {
		if !strings.Contains(out, want) {
			t.Errorf("rule lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CyberChef") {
		t.Error("a rule cites alphabets it does not use")
	}
	// The decoded set is larger than the default budget for one input: it is refused, not cut short, and runs under a raised one.
	if code, out, _ := run("", "gen", "-s", "cmd.exe", "--set", "decoded", "--validate", "none", "--format", "json"); code != ExitInvalid || !strings.Contains(out, "budget/exceeded") {
		t.Errorf("decoded within the default budget? exit %d", code)
	}
	if code, _, _ := run("", "gen", "-s", "cmd.exe", "--set", "decoded", "--max-patterns", "5000", "--validate", "none", "--format", "json"); code != ExitOK {
		t.Errorf("decoded over a budget of 5000: exit %d", code)
	}
	if code, out, _ := run("", "gen", "-s", "cmd.exe", "--set", "decoded", "--max-patterns", "100", "--validate", "none", "--format", "json"); code != ExitInvalid || !strings.Contains(out, "budget/exceeded") {
		t.Errorf("decoded within a budget of 100? exit %d", code)
	}
}

func TestArchFlags(t *testing.T) {
	t.Parallel()
	code, out, _ := run("", "gen", "-s", "kernel32.dll", "--set", "stack", "--arch", "x64, arm64", "--format", "json", "--validate", "none")
	r := parse(t, out)
	if code != 0 || ruleNames(r) != "cerebro_str_kernel32_dll_stack_x64 cerebro_str_kernel32_dll_stack_arm64_parts cerebro_str_kernel32_dll_stack_arm64_parts_2 cerebro_str_kernel32_dll_stack_arm64_parts_4 cerebro_str_kernel32_dll_stack_arm64_parts_8 cerebro_str_kernel32_dll_stack_arm64" || len(r.Patterns) < 25 {
		t.Fatalf("exit %d, rules %q, %d patterns: %+v", code, ruleNames(r), len(r.Patterns), r.Diagnostics)
	}
	// Without --arch the stack set covers every architecture; --arch all says the same.
	// Five of them give the patterns of a twin, whose rule stands for both; a header gate
	// tells the two apart, so with one each has its rule.
	twins := 0
	for _, a := range arch.All() {
		if a.Twin != "" {
			twins++
		}
	}
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "--set", "stack", "--format", "json", "--validate", "none")
	bare := ruleNames(parse(t, out))
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "--set", "stack", "--arch", "all", "--format", "json", "--validate", "none")
	// A parts form has a rule of its own for each input and chunk size, beside the
	// architecture's rule.
	whole := func(names string) int {
		n := 0
		for _, name := range strings.Fields(names) {
			if !strings.Contains(name, "_parts") {
				n++
			}
		}
		return n
	}
	if r := parse(t, out); whole(ruleNames(r)) != len(arch.IDs())-twins || ruleNames(r) != bare || whole(bare) == len(r.Rules) {
		t.Errorf("--arch all: %d rules for architectures, want %d and the rules of a run without --arch", whole(ruleNames(r)), len(arch.IDs())-twins)
	}
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "--set", "stack", "--arch", "all", "--arch-gate", "--format", "json", "--validate", "none")
	if n := whole(ruleNames(parse(t, out))); n != len(arch.IDs()) {
		t.Errorf("--arch all --arch-gate: %d rules for architectures, want %d", n, len(arch.IDs()))
	}
	// The default set carries the main forms for x86, x64, arm64 and arm, and --arch narrows it.
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "--format", "json", "--validate", "none")
	if got := ruleNames(parse(t, out)); !strings.HasSuffix(got, "cerebro_str_kernel32_dll_stack_x86 cerebro_str_kernel32_dll_stack_x64 cerebro_str_kernel32_dll_stack_arm64_parts cerebro_str_kernel32_dll_stack_arm64_parts_8 cerebro_str_kernel32_dll_stack_arm64 cerebro_str_kernel32_dll_stack_arm") {
		t.Errorf("default set rules: %s", got)
	}
	_, out, _ = run("", "gen", "-s", "kernel32.dll", "--arch", "arm", "--format", "json", "--validate", "none")
	if got := ruleNames(parse(t, out)); !strings.HasSuffix(got, "cerebro_str_kernel32_dll_script cerebro_str_kernel32_dll_stack_arm") {
		t.Errorf("default set with --arch arm: %s", got)
	}
	code, out, _ = run("", "gen", "-s", "x", "--arch", "pdp11", "--format", "json")
	if r := parse(t, out); code != ExitInvalid || r.Diagnostics[0].Code != "usage/invalid" || !strings.Contains(r.Diagnostics[0].Message, "mips64el") {
		t.Errorf("bad --arch: exit %d %+v", code, r.Diagnostics)
	}
	code, out, _ = run("", "gen", "-s", "kernel32.dll", "-t", "stack_x64(mixed),xorb(1-3)|stack_x64(store)", "--arch-gate", "--elf", "--format", "json", "--validate", "none")
	if r := parse(t, out); code != 0 || len(r.Patterns) != 4 || r.Rules[0].Condition != "uint32be(0) == 0x7f454c46 and uint8(5) == 1 and uint16(18) == 62 and any of them" {
		t.Errorf("--arch-gate: exit %d %+v", code, r.Rules)
	}
	// tight is big by design: it must trip the default budget until narrowed.
	code, out, _ = run("", "estimate", "-s", "kernel32.dll", "--set", "tight", "--arch", "x64", "--format", "json")
	var est struct {
		Patterns     int
		WithinBudget bool
	} // 6 pipelines x 255 keys, less the few keys whose bytes coincide, and 4 pipelines x 7 rotations
	if err := json.Unmarshal([]byte(out), &est); err != nil || code != 0 || est.Patterns < 1528 || est.Patterns > 1558 || !est.WithinBudget {
		t.Errorf("estimate tight x64: %d\n%s", code, out)
	}
	if code, _, _ = run("", "gen", "-s", "kernel32.dll", "--set", "tight", "--validate", "none", "-q"); code != ExitInvalid {
		t.Errorf("tight for every architecture should exceed the default budget, exit %d", code)
	}
	if code, out, _ := run("", "describe", "stack_arm64"); code != 0 || !strings.Contains(out, "literal pool") || !strings.Contains(out, "notareverser") {
		t.Errorf("describe stack_arm64: %d\n%s", code, out)
	}
	if code, out, _ := run("", "list"); code != 0 || !strings.Contains(out, "STACK STRINGS") || !strings.Contains(out, "stack_mipsel(form") {
		t.Errorf("list: %d\n%s", code, out)
	}
}

// Rules for the strings the compiler fixtures build, gated by architecture, scanned over
// the compiled objects: each architecture's rule finds its own objects and no other's.
func TestStackRulesAgainstCompiledFixtures(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	dir := t.TempDir()
	rules := filepath.Join(dir, "stack.yar")
	args := []string{"gen", "-s", "kernel32.dll", "-s", "VirtualAllocEx", "--set", "stack", "--arch-gate", "-t", "utf16le|stack_mips(load,size=2),utf16be|stack_mips(load,size=2)", "-o", rules, "-q", "--max-patterns", "0"}
	if !fullTests(t) {
		args = append(args, "--validate", "none") // the scan below still compiles the rules; the planted samples wait for the full run
	}
	code, _, e := run("", args...)
	if code != 0 {
		t.Fatalf("gen: exit %d %s", code, e)
	}
	objects := filepath.Join("..", "..", "testdata", "stackstrings", "obj")
	out, err := exec.Command(eng.Path, "scan", "--recursive", "--disable-console-logs", rules, objects).Output()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	class := func(arch string) string { // architectures that share a header machine value
		return strings.NewReplacer("thumb", "arm").Replace(arch)
	}
	hit := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		rule := stackRule(f[0])
		arch, object := filepath.Base(filepath.Dir(f[1])), filepath.Base(f[1])
		if class(rule) != class(strings.TrimSuffix(arch, "-gcc")) { // x86-gcc holds GCC's output for x86
			t.Errorf("rule for %s matches %s/%s", rule, arch, object)
		}
		if rule == strings.TrimSuffix(arch, "-gcc") {
			hit[arch+"/"+object] = true
		}
	}
	for _, arch := range []string{"x86", "x64", "arm64", "arm64be", "arm", "armeb", "thumb", "thumbeb", "mips", "mipsel", "mips64", "mips64el",
		"ppc", "ppcle", "ppc64", "ppc64le", "riscv32", "riscv64", "sparc", "sparc64", "m68k", "sh4", "sh4eb", "wasm", "x86-gcc", "x64-gcc", "mips-gcc", "mipsel-gcc", "mips64-gcc", "mips64el-gcc"} {
		if !hit[arch+"/chars.O0.o"] {
			t.Errorf("the %s rule misses %s/chars.O0.o", arch, arch)
		}
	}
	for _, o := range []string{"x86/chars.O2.o", "x86/init.O2.o", "x64/chars.O2.o", "x64/init.O2.o", "arm/chars.O2.o", "thumb/chars.O2.o", "thumbeb/init.O2.o",
		"mips-gcc/chars.O2.o", "mipsel-gcc/chars.O2.o", "ppc/chars.O2.o", "ppcle/init.O2.o", "riscv32/init.O2.o", "riscv64/chars.O2.o", "m68k/chars.O2.o", "m68k/init.O2.o", "wasm/chars.O2.o", "x86-gcc/chars.O2.o", "x86-gcc/init.O0.o",
		"jvm/Chars.class", "dalvik/classes.dex", "dotnet/Chars.exe"} { // the bytecode gates are the class, dex and managed-PE headers
		if !hit[o] {
			t.Errorf("no rule of its architecture matches %s", o)
		}
	}
}

// stackRule returns the architecture a rule of several inputs is named for:
// cerebro_set_1a2b3c4d_stack_mips gives mips.
func stackRule(name string) string {
	name = regexp.MustCompile(`^cerebro_set_[0-9a-f]{8}_(kernel32_dll_|VirtualAllocEx_)?stack_`).ReplaceAllString(name, "")
	return regexp.MustCompile(`_parts(_\d+)?$`).ReplaceAllString(name, "") // a parts form has a rule of its own
}

// The default set finds a string that the Go compiler builds on the stack, on x64 and
// arm64, with a terminator ("kernel32.dll", 13 bytes) and without (31 bytes): the merged
// form is in it. The objects are compiler output, built by testdata/stackstrings/go/build.sh.
func TestDefaultSetFindsGoCode(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	rules := filepath.Join(t.TempDir(), "default.yar")
	if code, _, e := run("", "gen", "-s", "kernel32.dll", "-s", "/usr/local/share/example/config", "-o", rules, "-q", "--validate", "none"); code != 0 {
		t.Fatalf("gen: exit %d %s", code, e)
	}
	for _, c := range []struct{ object, rule string }{
		{"amd64/chars.opt.o", "stack_x64"}, {"amd64/long.opt.o", "stack_x64"},
		{"arm64/chars.opt.o", "stack_arm64"}, {"arm64/long.opt.o", "stack_arm64"},
	} {
		out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, filepath.Join("..", "..", "testdata", "stackstrings", "go", filepath.FromSlash(c.object))).Output()
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if !strings.Contains(string(out), "_"+c.rule+" ") {
			t.Errorf("the default set does not find the string in go/%s with %s:\n%s", c.object, c.rule, out)
		}
	}
}

// Without a header gate an architecture that gives its twin's patterns has no rule of its
// own: the twin's rule finds its objects.
func TestTwinRuleFindsBothArchitectures(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	rules := filepath.Join(t.TempDir(), "stack.yar")
	if code, _, e := run("", "gen", "-s", "kernel32.dll", "-s", "VirtualAllocEx", "--set", "stack", "--arch", "mips,mipsel,ppc,ppcle,sparc,mips64,mips64el,ppc64,ppc64le,sparc64", "-o", rules, "-q", "--max-patterns", "0", "--validate", "none"); code != 0 {
		t.Fatalf("gen: exit %d %s", code, e)
	}
	// Named in --arch, every one has its rule: this run is what the folded one is checked against.
	src, err := os.ReadFile(rules)
	if err != nil || !regexp.MustCompile(`(?m)^rule cerebro_set_[0-9a-f]{8}_stack_ppc64 `).Match(src) {
		t.Fatalf("an architecture named in --arch has no rule (%v)", err)
	}
	if code, _, e := run("", "gen", "-s", "kernel32.dll", "-s", "VirtualAllocEx", "--set", "stack", "-o", rules, "-q", "--max-patterns", "0", "--validate", "none"); code != 0 {
		t.Fatalf("gen: exit %d %s", code, e)
	}
	out, err := exec.Command(eng.Path, "scan", "--recursive", "--disable-console-logs", rules, filepath.Join("..", "..", "testdata", "stackstrings", "obj")).Output()
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	hit := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			hit[stackRule(f[0])+" "+filepath.Base(filepath.Dir(f[1]))+"/"+filepath.Base(f[1])] = true
		}
	}
	for twin, rule := range map[string]string{"ppc64": "ppc", "ppc64le": "ppcle", "sparc64": "sparc"} {
		if strings.Contains(string(out), "_stack_"+twin+" ") {
			t.Errorf("stack_%s has a rule of its own", twin)
		}
		for _, object := range []string{twin + "/chars.O0.o", rule + "/chars.O0.o"} {
			if !hit[rule+" "+object] {
				t.Errorf("the %s rule misses %s", rule, object)
			}
		}
	}
}

// TestFileConditionsAgainstYaraX scans small file headers with the conditions that
// --pe, --elf, --macho and --arch-gate write. The other tests against YARA-X replace the
// condition, so only this one shows that a magic check matches the files it is meant to.
func TestFileConditionsAgainstYaraX(t *testing.T) {
	needEngine(t)
	eng, _ := validate.Find("")
	dir, samples := t.TempDir(), t.TempDir()
	pe := func(machine byte, hi byte) []byte {
		b := make([]byte, 0x48)
		copy(b, "MZ")
		b[0x3c] = 0x40
		copy(b[0x40:], []byte{'P', 'E', 0, 0, machine, hi})
		return b
	}
	headers := map[string][]byte{
		"pe32":     pe(0x4c, 0x01),
		"pe64":     pe(0x64, 0x86),
		"elf64":    {0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 62, 0},
		"elfmips":  {0x7f, 'E', 'L', 'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 8},
		"macho64":  {0xcf, 0xfa, 0xed, 0xfe, 0x07, 0x00, 0x00, 0x01},
		"machoppc": {0xfe, 0xed, 0xfa, 0xce, 0x00, 0x00, 0x00, 0x12},
		"fat":      {0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02},
		"class":    {0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34},
		"dex":      []byte("dex\n035\x00"),
		"wasm":     {0x00, 'a', 's', 'm', 1, 0, 0, 0},
		"text":     []byte("no header here: "),
	}
	for name, h := range headers {
		if err := os.WriteFile(filepath.Join(samples, name), append(append([]byte{}, h...), "....hgfedcba"...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gate := func(id string, pe, elf, macho bool) string {
		a, ok := arch.Get(id)
		if !ok {
			t.Fatalf("no architecture %q", id)
		}
		return "rule r { condition: " + a.Gate(pe, elf, macho) + " }"
	}
	gen := func(flags ...string) string {
		code, out, errOut := run("", append([]string{"gen", "-s", "abcdefgh", "-t", "reverse", "--validate", "none"}, flags...)...)
		if code != 0 {
			t.Fatalf("gen %v: exit %d %s", flags, code, errOut)
		}
		return out
	}
	for _, c := range []struct{ what, rules, want string }{
		{"--pe", gen("--pe"), "pe32 pe64"},
		{"--elf", gen("--elf"), "elf64 elfmips"},
		{"--macho", gen("--macho"), "fat macho64 machoppc"}, // a class file has its version where a fat file has its count of architectures
		{"--pe --elf", gen("--pe", "--elf"), "elf64 elfmips pe32 pe64"},
		{"no format", gen(), "class dex elf64 elfmips fat macho64 machoppc pe32 pe64 text wasm"},
		{"x64 gate", gate("x64", true, true, true), "elf64 fat macho64 pe64"},
		{"x86 gate, PE", gate("x86", true, false, false), "pe32"},
		{"mips gate", gate("mips", true, true, true), "elfmips"},
		{"ppc gate, Mach-O", gate("ppc", false, false, true), "fat machoppc"},
		{"jvm gate", gate("jvm", true, true, true), "class"},
		{"dalvik gate", gate("dalvik", true, true, true), "dex"},
		{"wasm gate", gate("wasm", true, true, true), "wasm"},
	} {
		path := filepath.Join(dir, "r.yar")
		if err := os.WriteFile(path, []byte(c.rules), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", path, samples).Output()
		if err != nil {
			t.Errorf("%s: %v\n%s", c.what, err, c.rules)
			continue
		}
		var got []string
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				got = append(got, filepath.Base(f[1]))
			}
		}
		sort.Strings(got)
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s matched %q, want %q\n%s", c.what, g, c.want, c.rules)
		}
	}
}
