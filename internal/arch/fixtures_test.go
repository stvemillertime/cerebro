package arch

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/ir"
)

const fixtures = "../../testdata/stackstrings"

func utf16(s string, be bool) string {
	var b []byte
	for _, c := range []byte(s) {
		if be {
			b = append(b, 0, c)
		} else {
			b = append(b, c, 0)
		}
	}
	return string(b)
}

// The strings the fixture sources build: see testdata/stackstrings/src.
func fixtureInput(a *Arch, object string) string {
	switch strings.SplitN(object, ".", 2)[0] {
	case "chars":
		return "kernel32.dll"
	case "init":
		return "VirtualAllocEx"
	case "wide":
		return utf16("cmd.exe", a.DataBE)
	}
	return "kernel32.dll" // the bytecode fixtures: see src/bytecode
}

// gccDirs are fixture directories that hold a second compiler's output for an architecture.
var gccDirs = map[string]string{"x86-gcc": "x86", "x64-gcc": "x64", "mips-gcc": "mips", "mipsel-gcc": "mipsel", "mips64-gcc": "mips64", "mips64el-gcc": "mips64el"}

// fixtureArch returns the architecture a fixture directory belongs to.
func fixtureArch(t *testing.T, dir string) *Arch {
	if id, ok := gccDirs[dir]; ok {
		return must(t, id)
	}
	return must(t, dir)
}

// fixtureDirs lists every fixture directory: one per architecture, and the GCC ones.
func fixtureDirs() []string {
	dirs := IDs()
	for d := range gccDirs {
		dirs = append(dirs, d)
	}
	return dirs
}

// objects lists a fixture directory's files: everything but the listings.
func objects(t *testing.T, a *Arch, dir string) []string {
	t.Helper()
	all, _ := filepath.Glob(filepath.Join(fixtures, "obj", dir, "*"))
	var out []string
	for _, f := range all {
		if !strings.HasSuffix(f, ".dis") {
			out = append(out, f)
		}
	}
	want := 6 // three C sources at two optimisation levels
	if a.Unit == 1 && a.ID != "x86" && a.ID != "x64" && a.ID != "wasm" {
		want = 1 // one compiled class, dex or assembly
	}
	if len(out) != want {
		t.Fatalf("%s: %d fixture objects, want %d (run testdata/stackstrings/build.sh --docker)", dir, len(out), want)
	}
	return out
}

// Reality check: the patterns must match what a real compiler emitted. Each line names an
// object under testdata/stackstrings/obj/<arch>/ and the form that has to find its string.
func TestPatternsMatchCompilerOutput(t *testing.T) {
	type want struct {
		object string // "name" or "name:input" when the object holds more than one string
		o      Options
	}
	byteWise := []want{{"chars.O0", Options{Form: "load", Size: 1}}, {"chars.O0", Options{Form: "load", Size: 1, Nul: 1}}, {"wide.O0", Options{Form: "load", Size: 2}}}
	armO2 := append(append([]want(nil), byteWise...),
		want{"chars.O2", Options{Form: "load", Size: 4, Rev: true}}, want{"chars.O2", Options{Form: "mixed", Rev: true, Nul: 1}},
		want{"init.O2", Options{Form: "load", Size: 4, Rev: true}})
	mips32 := append(append([]want(nil), byteWise...),
		want{"chars.O2", Options{Form: "load", Size: 4, Rev: true, GapMax: 4}}) // an unrelated sb sits between ori and sw
	ppc32 := append(append([]want(nil), byteWise...),
		want{"chars.O2", Options{Form: "load", Size: 4}}, want{"chars.O2", Options{Form: "mixed", Nul: 1}}, want{"init.O2", Options{Form: "load", Size: 4, Rev: true}})
	charsO2 := append(append([]want(nil), byteWise...), want{"chars.O2", Options{Form: "load", Size: 1}}) // these compilers keep the byte stores at -O2
	// GCC without optimisation: the frame pointer copied before every character
	superh := []want{{"chars.O0", Options{Form: "rebase", Size: 1}}, {"chars.O0", Options{Form: "rebase", Size: 1, Nul: 1}}, {"wide.O0", Options{Form: "rebase", Size: 2}}}
	for id, wants := range map[string][]want{
		"x86": {{"chars.O0", Options{Form: "store", Size: 1}}, {"chars.O0", Options{Form: "store", Size: 1, Base: "bp", Nul: 1}},
			{"wide.O0", Options{Form: "store", Size: 2}}, {"wide.O0", Options{Form: "store", Size: 2, Nul: 2}},
			{"chars.O2", Options{Form: "store", Size: 4, Base: "sp"}}, {"chars.O2", Options{Form: "mixed", Nul: 1}}, {"chars.O2", Options{Form: "windowed", Nul: 1}},
			{"init.O2", Options{Form: "store", Size: 4, Rev: true}}, {"wide.O2", Options{Form: "store", Size: 4}}},
		"x64": {{"chars.O0", Options{Form: "store", Size: 1}}, {"wide.O0", Options{Form: "store", Size: 2}},
			{"chars.O2", Options{Form: "load", Size: 8}}, {"chars.O2", Options{Form: "mixed", Nul: 1}}, // movabs + store, then a dword and a byte
			{"init.O2", Options{Form: "load", Size: 8}}},
		// GCC: immediate stores through esp and ebp; on x64 a movabs, the stack adjustment, then the store
		"x86-gcc": {{"chars.O0", Options{Form: "store", Size: 1, Base: "bp"}}, {"wide.O0", Options{Form: "store", Size: 2}},
			{"chars.O2", Options{Form: "store", Size: 4, Base: "sp"}}, {"chars.O2", Options{Form: "mixed", Nul: 1}}, {"init.O0", Options{Form: "store", Size: 4, Base: "bp"}}},
		"x64-gcc": {{"chars.O0", Options{Form: "store", Size: 1}}, {"wide.O0", Options{Form: "store", Size: 2}}, {"init.O0", Options{Form: "load", Size: 8}},
			{"init.O2", Options{Form: "load", Size: 8, GapMax: 4}}},
		"arm64":    byteWise,
		"arm64be":  {{"chars.O0", Options{Form: "load", Size: 1}}, {"wide.O0", Options{Form: "load", Size: 2}}},
		"arm":      armO2,
		"armeb":    armO2,
		"thumb":    armO2,
		"thumbeb":  armO2,
		"mips":     mips32,
		"mipsel":   mips32,
		"mips64":   byteWise,
		"mips64el": byteWise,
		"ppc":      ppc32,
		"ppcle":    ppc32,
		"ppc64":    byteWise,
		"ppc64le":  byteWise,
		// lui+addi with the carry (and c.lui for "Ex"), stored with sw, c.swsp and sh
		"riscv32": append(append([]want(nil), charsO2...), want{"init.O2", Options{Form: "load", Size: 4, Rev: true}}, want{"init.O2", Options{Form: "mixed", Rev: true, Nul: 1}}),
		"riscv64": charsO2,
		"sparc":   charsO2,
		"sparc64": charsO2,
		"m68k": {{"chars.O0", Options{Form: "store", Size: 1}}, {"wide.O0", Options{Form: "store", Size: 2}},
			{"chars.O2", Options{Form: "store", Size: 4}}, {"init.O2", Options{Form: "mixed"}}, {"wide.O2", Options{Form: "mixed", Nul: 2}},
			{"init.O0", Options{Form: "store", Size: 4, GapMin: 2, GapMax: 2}}}, // through (a0), which addq steps along
		"sh4":   superh,
		"sh4eb": superh,
		"wasm": append(append([]want(nil), byteWise...),
			want{"chars.O2", Options{Form: "load", Size: 8}}, want{"chars.O2", Options{Form: "mixed", Rev: true, Nul: 1}}, // i64.const, i32.const and a zero byte
			want{"wide.O2", Options{Form: "mixed", Rev: true, Nul: 2}}),
		"jvm":    {{"Chars", Options{Form: "load", Size: 1}}, {"Chars:VirtualAllocEx", Options{Form: "load", Size: 1}}}, // castore, and javac's byte-array initialiser
		"dalvik": {{"classes", Options{Form: "load", Size: 1}}},
		"dotnet": {{"Chars", Options{Form: "load", Size: 1}}, {"Chars:VirtualAllocEx", Options{Form: "load", Size: 1}}},
	} {
		a := fixtureArch(t, id)
		for _, w := range wants {
			var data []byte
			for _, path := range objects(t, a, id) {
				if name, _, _ := strings.Cut(w.object, ":"); strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)) == name {
					data, _ = os.ReadFile(path)
				}
			}
			if data == nil {
				t.Fatalf("%s: no fixture %s (run testdata/stackstrings/build.sh --docker)", id, w.object)
			}
			in := fixtureInput(a, w.object)
			if _, other, ok := strings.Cut(w.object, ":"); ok {
				in = other
			}
			r, err := a.Emit([]byte(in), w.o)
			if err != nil {
				t.Errorf("%s %s %+v: %v", id, w.object, w.o, err)
			} else if ir.FindHex(r.Tokens, data) < 0 {
				t.Errorf("%s: %+v does not match %s; see %s.dis", id, w.o, w.object, w.object)
			}
		}
	}
}

// No pattern for a string the fixtures do not contain may match any of them, and a
// literal-pool load (AArch64 and SuperH at -O2) or a data table (d8's array initialiser)
// is not a stack string: those objects match nothing.
func TestPatternsDoNotMatchOtherCode(t *testing.T) {
	for _, dir := range fixtureDirs() {
		t.Run(dir, func(t *testing.T) {
			t.Parallel()
			patternsDoNotMatchOtherCode(t, dir)
		})
	}
}

func patternsDoNotMatchOtherCode(t *testing.T, dir string) {
	a := fixtureArch(t, dir)
	for _, path := range objects(t, a, dir) {
		data, _ := os.ReadFile(path)
		object := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		inputs := []string{"LoadLibraryA", utf16("ntdll", a.DataBE)}
		if (strings.HasPrefix(dir, "arm64") || strings.HasPrefix(dir, "sh4")) && strings.HasSuffix(object, ".O2") && !strings.HasPrefix(object, "wide") {
			inputs = append(inputs, fixtureInput(a, object))
		}
		if a.ID == "dalvik" {
			inputs = append(inputs, "VirtualAllocEx")
		}
		for _, in := range inputs {
			for _, form := range a.Forms() {
				sizes := a.Sizes(form)
				if len(sizes) == 0 {
					sizes = []int{0}
				}
				for _, size := range sizes {
					for _, o := range []Options{{}, {Rev: true, Nul: 1}, {GapMax: 8}} {
						o.Form, o.Size = form, size
						if r, err := a.Emit([]byte(in), o); err == nil && ir.FindHex(r.Tokens, data) >= 0 {
							t.Errorf("%s %q %+v matches %s", a.ID, in, o, object)
						}
					}
				}
			}
		}
	}
}

// sampleListing is the hex of the bytes the tables assemble, in the form llvm-mc reads.
// build.sh disassembles it into samples/<arch>.dis, so every table entry is checked by a
// real disassembler and not only against itself.
func sampleListing(a *Arch) string {
	var sb strings.Builder
	for _, form := range []string{"store", "load", "rebase", "push", "mixed"} {
		sizes := a.Sizes(form)
		if len(sizes) == 0 {
			sizes = []int{0}
		}
		for _, size := range sizes {
			r, err := a.Emit([]byte("kernel32"), Options{Form: form, Size: size})
			if err != nil {
				continue
			}
			for i, s := range r.Samples {
				fmt.Fprintf(&sb, "# %s size %d sample %d\n", form, size, i)
				for _, b := range s {
					fmt.Fprintf(&sb, "0x%02x ", b)
				}
				sb.WriteString("\n")
			}
		}
	}
	return sb.String()
}

// Regenerate with UPDATE_SAMPLES=1 go test ./internal/arch/ and then run build.sh --docker.
func TestAssembledSamplesDisassemble(t *testing.T) {
	mnemonics := map[string][]string{
		"x86":     {"movb\t$107, 8(%ebp)", "movl\t$1852990827", "pushl\t$842230885", "movw\t$25963"},
		"x64":     {"movabsq\t$3617354108609127787, %rax", "movq\t%rax, 8(%rbp)", "pushq\t%rax", "movabsq\t$3617354108609127787, %r8\n\tpushq\t%r8"},
		"arm64":   {"mov\tw8, #107", "strb\tw8, [sp, #8]", "movk\tx8, #12851, lsl #48", "str\tx8, [sp, #64]"},
		"arm":     {"movw\tr0, #107", "strb\tr0, [sp, #8]", "movt\tr0, #28274", "str\tr0, [sp, #8]"},
		"thumb":   {"movs\tr0, #107", "strb.w\tr0, [sp, #8]", "movt\tr0, #28274", "str.w\tr0, [sp, #8]"},
		"mips":    {"addiu\t$1, $zero, 107", "sb\t$1, 8($fp)", "lui\t$1, 27493", "ori\t$1, $1, 29294", "sw\t$1, 8($fp)"},
		"ppc":     {"li 3, 107", "stb 3, 8(1)", "stb 3, 8(31)", "lis 3, 27493", "ori 3, 3, 29294", "stw 3, 8(1)", "sth 3, 10(31)"},
		"ppc64le": {"li 3, 107", "lis 3, 28274", "ori 3, 3, 25963", "stw 3, 8(1)"},
		"riscv32": {"li\ta0, 107", "sb\ta0, 8(sp)", "lui\ta0, 452390", "addi\ta0, a0, 1387", "sw\ta0, 8(sp)", "sh\ta0, 8(sp)"},
		"riscv64": {"li\ta0, 107", "lui\ta0, 452390", "addiw\ta0, a0, 1387", "sw\ta0, 8(sp)"},
		"sparc":   {"mov\t107, %i0", "stb %i0, [%fp+8]", "sethi 1661708, %i0", "or %i0, 622, %i0", "st %i0, [%fp+8]", "sth %i0, [%fp+8]"},
		"m68k":    {"moveb #107,%fp@(8)", "movew #27493,%fp@(8)", "movel #1801810542,%fp@(8)", "movel #1801810542,%sp@-", "pea 0x6b65726e", "moveb #107,%fp@\n"},
		"sh4": {"mov\t#107,r2", "mov.b\tr2,@r14", "mov\t#101,r0", "mov.b\tr0,@(9,r14)", // load: the first character, then through r0
			"mov\t#101,r2\n   6:\t23 60       \tmov\tr2,r0", // or by way of another register
			"mov\tr14,r1", "add\t#8,r1", "mov.b\tr0,@(8,r1)", "mov.b\tr2,@r1"}, // rebase
		"sh4eb": {"mov\t#107,r2", "mov.b\tr2,@r14", "mov\t#101,r0", "mov.b\tr0,@(9,r14)", "mov\tr14,r1", "mov.b\tr2,@r1"},
	}
	for _, a := range All() {
		switch a.ID {
		case "armeb", "thumbeb":
			continue // llvm-mc reads ARM code as little-endian whatever the triple; the compiled objects cover these
		case "dotnet", "jvm", "dalvik", "wasm":
			continue // their disassemblers read whole files, not loose bytecode; the compiled fixtures cover these
		}
		hexPath := filepath.Join(fixtures, "samples", a.ID+".hex")
		want := sampleListing(a)
		if os.Getenv("UPDATE_SAMPLES") != "" {
			if err := os.MkdirAll(filepath.Dir(hexPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(hexPath, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(hexPath); err != nil || string(got) != want {
			t.Errorf("%s is out of date (UPDATE_SAMPLES=1 go test ./internal/arch/, then build.sh --docker): %v", hexPath, err)
			continue
		}
		dis, err := os.ReadFile(filepath.Join(fixtures, "samples", a.ID+".dis"))
		if err != nil {
			t.Errorf("%v (run testdata/stackstrings/build.sh --docker)", err)
			continue
		}
		if !bytes.HasPrefix(dis, []byte("# sha256 "+sum(want)+"\n")) {
			t.Errorf("samples/%s.dis was not made from the current %s.hex: rerun build.sh --docker", a.ID, a.ID)
		}
		for _, bad := range []string{"invalid", "warning", "error", "unknown", "<unknown>", "illegal", ".word", ".short", ".byte"} {
			if bytes.Contains(bytes.ToLower(dis), []byte(bad)) {
				t.Errorf("samples/%s.dis: the disassembler reports %q", a.ID, bad)
			}
		}
		for _, m := range mnemonics[a.ID] {
			if !bytes.Contains(dis, []byte(m)) {
				t.Errorf("samples/%s.dis lacks %q", a.ID, m)
			}
		}
	}
}

func sum(s string) string { return hex.EncodeToString(sha256sum([]byte(s))) }
