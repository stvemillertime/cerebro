package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

const flossDir = "../../testdata/floss/"

// flossRun runs gen over a FLOSS document and gives the inputs and pipelines of its
// patterns, each once, and the report.
func flossRun(t *testing.T, stdin string, args ...string) (inputs, pipelines []string, r report) {
	t.Helper()
	_, out, errOut := run(stdin, append([]string{"gen", "--format", "json", "--validate", "none", "--max-patterns", "0"}, args...)...)
	r = parse(t, out)
	if r.ExitCode != ExitOK {
		t.Fatalf("%v: exit %d: %s %+v", args, r.ExitCode, errOut, r.Diagnostics)
	}
	for _, p := range r.Patterns {
		if !slices.Contains(inputs, p.Input) {
			inputs = append(inputs, p.Input)
		}
		if !slices.Contains(pipelines, p.Pipeline) {
			pipelines = append(pipelines, p.Pipeline)
		}
	}
	return inputs, pipelines, r
}

// archsOf lists the architectures of stack and tight pipelines, each once, sorted.
func archsOf(t *testing.T, pipelines []string) (out []string) {
	t.Helper()
	for _, p := range pipelines {
		if i := strings.LastIndex(p, " | "); i >= 0 { // the same over UTF-16: utf16le | stack_x64(…)
			p = p[i+3:]
		}
		name, _, _ := strings.Cut(p, "(")
		_, id, ok := strings.Cut(name, "_")
		if !ok || (!strings.HasPrefix(name, "stack_") && !strings.HasPrefix(name, "tight_")) {
			t.Fatalf("pipeline %q is neither a stack nor a tight string", p)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

func flossNote(t *testing.T, r report) string {
	t.Helper()
	notes := messagesIn(r, "input/floss")
	if len(notes) != 1 {
		t.Fatalf("%d input/floss notes: %+v", len(notes), r.Diagnostics)
	}
	return notes[0]
}

func messagesIn(r report, code string) (out []string) {
	for _, d := range r.Diagnostics {
		if d.Code == code {
			out = append(out, d.Message)
		}
	}
	return out
}

// A floss-go document gives the string its file builds on the stack, and with no set or
// architecture asked for the stack and tight sets for the file's own architecture. The
// documents are floss-go's output for this repository's compiled fixtures: see
// testdata/floss/README.md.
func TestFromFlossGo(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, input string
		archs       []string
	}{
		{"floss-go.x64.json", "kernel32.dll", []string{"x64"}},
		{"floss-go.arm.json", "kernel32.dll", []string{"arm", "thumb"}}, // a 32-bit ARM file holds code of both
		{"floss-go.arm64.json", "VirtualAlloc", []string{"arm64"}},
	} {
		inputs, pipelines, r := flossRun(t, "", "--from-floss", flossDir+c.file)
		if !slices.Equal(inputs, []string{c.input}) {
			t.Errorf("%s: inputs %q, want %q", c.file, inputs, c.input)
		}
		if got := archsOf(t, pipelines); !slices.Equal(got, c.archs) {
			t.Errorf("%s: architectures %v, want %v", c.file, got, c.archs)
		}
		note := flossNote(t, r)
		if !strings.Contains(note, "--set stack is taken") { // no tight strings in it, so no tight set
			t.Errorf("%s: %s", c.file, note)
		}
		if !strings.HasPrefix(note, "1 string(s) taken from "+flossDir+c.file+": 1 stack, 0 tight, 0 decoded; 0 more left out") || !strings.Contains(note, "for "+strings.Join(c.archs, ", ")+" ") {
			t.Errorf("%s: %s", c.file, note)
		}
	}
}

// A FLARE FLOSS document: every kind of recovered string once, without the one the file
// also holds as a plain string, and x86 and x64 for a document that names no architecture.
func TestFromFloss(t *testing.T) {
	t.Parallel()
	want := []string{"VirtualAlloc", "cmd.exe /c", "http://example.test/gate"}
	inputs, pipelines, r := flossRun(t, "", "--from-floss", flossDir+"floss.json")
	slices.Sort(inputs)
	if !slices.Equal(inputs, want) {
		t.Errorf("inputs %q, want %q", inputs, want)
	}
	if got := archsOf(t, pipelines); !slices.Equal(got, []string{"x64", "x86"}) {
		t.Errorf("architectures %v", got)
	}
	if note := flossNote(t, r); !strings.Contains(note, "3 string(s) taken") || !strings.Contains(note, "1 stack, 1 tight, 1 decoded; 1 more left out") || !strings.Contains(note, "--set stack,tight is taken") {
		t.Error(note)
	}
	// The tight set is there for the tight string: more patterns than the stack set alone has.
	if _, _, alone := flossRun(t, "", "--from-floss", flossDir+"floss.json", "--set", "stack", "--arch", "x86,x64"); len(r.Patterns) <= len(alone.Patterns) {
		t.Errorf("%d patterns with the tight set, %d with the stack set alone", len(r.Patterns), len(alone.Patterns))
	}
	// On standard input, and one document a line as floss-go writes for several files.
	a, _ := os.ReadFile(flossDir + "floss-go.x64.json")
	b, _ := os.ReadFile(flossDir + "floss-go.arm64.json")
	inputs, pipelines, r = flossRun(t, string(a)+"\n"+string(b)+"\n", "--from-floss", "-")
	if !slices.Equal(inputs, []string{"kernel32.dll", "VirtualAlloc"}) || !slices.Equal(archsOf(t, pipelines), []string{"arm64", "x64"}) {
		t.Errorf("two documents: %q for %v", inputs, archsOf(t, pipelines))
	}
	if note := flossNote(t, r); !strings.Contains(note, "2 string(s) taken from standard input: 2 stack") {
		t.Error(note)
	}
}

// A set, a pipeline or an architecture that is asked for is what the run uses: the
// document then gives the strings and nothing else. Strings given another way are added.
func TestFromFlossWithAChoice(t *testing.T) {
	t.Parallel()
	inputs, pipelines, r := flossRun(t, "", "--from-floss", flossDir+"floss-go.x64.json", "-t", "reverse", "-s", "ntdll.dll")
	if !slices.Equal(inputs, []string{"ntdll.dll", "kernel32.dll"}) || !slices.Equal(pipelines, []string{"reverse"}) {
		t.Errorf("-t reverse: %q, %q", inputs, pipelines)
	}
	if note := flossNote(t, r); strings.Contains(note, "is taken for them") {
		t.Error(note)
	}
	_, pipelines, _ = flossRun(t, "", "--from-floss", flossDir+"floss-go.x64.json", "--arch", "mips")
	for _, p := range pipelines {
		if strings.Contains(p, "stack_") && !strings.Contains(p, "stack_mips(") {
			t.Fatalf("--arch mips: %s", p)
		}
	}
	_, pipelines, _ = flossRun(t, "", "--from-floss", flossDir+"floss-go.x64.json", "--set", "rearrange")
	if slices.ContainsFunc(pipelines, func(p string) bool { return strings.Contains(p, "stack_") }) {
		t.Errorf("--set rearrange: %q", pipelines)
	}
}

func TestFromFlossRefuses(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stack := `{"strings": {"stack_strings": [{"string": "kernel32.dll"}], "static_strings": []}, "floss_go": {"arch": "tilegx", "endianness": "little", "bits": 64}}`
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"text", []string{"--from-floss", write("a.json", "kernel32.dll\n")}, "not a FLOSS result document"},
		{"other JSON", []string{"--from-floss", write("b.json", `{"rules": []}`)}, "it has no strings object"},
		{"empty", []string{"--from-floss", write("c.json", "")}, "it is empty"},
		{"only plain strings", []string{"--from-floss", write("d.json", `{"strings": {"stack_strings": [{"string": "abcdef"}], "static_strings": [{"string": "abcdef"}]}}`)}, "holds no stack, tight or decoded string"},
		{"an architecture with no table", []string{"--from-floss", write("e.json", stack)}, "no stack-string table for the file's architecture (tilegx)"},
		{"no such file", []string{"--from-floss", filepath.Join(dir, "none.json")}, "none.json"},
	} {
		code, _, errOut := run("", append([]string{"gen", "--validate", "none"}, c.args...)...)
		if code != ExitInvalid || !strings.Contains(errOut, c.want) {
			t.Errorf("%s: exit %d, want %q in:\n%s", c.name, code, c.want, errOut)
		}
	}
	// With a set asked for, the architecture is not needed.
	if inputs, _, _ := flossRun(t, "", "--from-floss", write("f.json", stack), "--set", "rearrange"); !slices.Equal(inputs, []string{"kernel32.dll"}) {
		t.Errorf("tilegx with --set: %q", inputs)
	}
}

func TestFlossArchitectures(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, endianness string
		bits             int
		want             string
	}{
		{"x86", "little", 32, "x86"}, {"x86_64", "little", 64, "x64"}, {"x86_64", "little", 32, "x64"},
		{"aarch64", "little", 64, "arm64"}, {"aarch64", "big", 64, "arm64be"},
		{"arm", "little", 32, "arm,thumb"}, {"arm", "big", 32, "armeb,thumbeb"},
		{"mips", "big", 32, "mips"}, {"mipsel", "little", 32, "mipsel"}, {"mips", "little", 32, "mipsel"},
		{"mips64", "big", 64, "mips64"}, {"mips64", "little", 64, "mips64el"},
		{"ppc", "big", 32, "ppc"}, {"ppc", "little", 32, "ppcle"}, {"ppc64", "big", 64, "ppc64"}, {"ppc64", "little", 64, "ppc64le"},
		{"sparc", "big", 32, "sparc"}, {"sparc", "big", 64, "sparc64"}, {"m68k", "big", 32, "m68k"},
		{"sh", "little", 32, "sh4"}, {"sh", "big", 32, "sh4eb"}, {"riscv64", "little", 64, "riscv64"},
		{"tilegx", "little", 64, ""}, {"unknown", "little", 32, ""},
	} {
		if got := strings.Join(flossArch(c.name, c.endianness, c.bits), ","); got != c.want {
			t.Errorf("%s %s %d: %q, want %q", c.name, c.endianness, c.bits, got, c.want)
		}
	}
}

// The rules made from a document find the string in the file the document is of.
func TestFromFlossFindsItsFile(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	for doc, object := range map[string]string{
		"floss-go.x64.json": "../../testdata/stackstrings/obj/x64/chars.O0.o",
		"floss-go.arm.json": "../../testdata/stackstrings/obj/arm/chars.O0.o",
	} {
		rules := filepath.Join(t.TempDir(), "r.yar")
		if code, _, errOut := run("", "gen", "--from-floss", flossDir+doc, "--max-patterns", "0", "-q", "-o", rules); code != ExitOK {
			t.Fatalf("%s: exit %d: %s", doc, code, errOut)
		}
		hit, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, object).Output()
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if len(strings.TrimSpace(string(hit))) == 0 {
			t.Errorf("the rules from %s do not find %s", doc, object)
		}
	}
}
