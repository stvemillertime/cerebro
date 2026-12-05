package arch

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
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
	}
	return utf16("cmd.exe", a.DataBE)
}

// Reality check: the patterns must match what a real compiler emitted. Each line names an
// object under testdata/stackstrings/obj/<arch>/ and the form that has to find its string.
func TestPatternsMatchCompilerOutput(t *testing.T) {
	type want struct {
		object string
		o      Options
	}
	byteWise := []want{{"chars.O0", Options{Form: "load", Size: 1}}, {"chars.O0", Options{Form: "load", Size: 1, Nul: 1}}, {"wide.O0", Options{Form: "load", Size: 2}}}
	armO2 := append(append([]want(nil), byteWise...),
		want{"chars.O2", Options{Form: "load", Size: 4, Rev: true}}, want{"chars.O2", Options{Form: "mixed", Rev: true, Nul: 1}},
		want{"init.O2", Options{Form: "load", Size: 4, Rev: true}})
	mips32 := append(append([]want(nil), byteWise...),
		want{"chars.O2", Options{Form: "load", Size: 4, Rev: true, GapMax: 4}}) // an unrelated sb sits between ori and sw
	for id, wants := range map[string][]want{
		"x86": {{"chars.O0", Options{Form: "store", Size: 1}}, {"chars.O0", Options{Form: "store", Size: 1, Base: "bp", Nul: 1}},
			{"wide.O0", Options{Form: "store", Size: 2}}, {"wide.O0", Options{Form: "store", Size: 2, Nul: 2}},
			{"chars.O2", Options{Form: "store", Size: 4, Base: "sp"}}, {"chars.O2", Options{Form: "mixed", Nul: 1}}, {"chars.O2", Options{Form: "windowed", Nul: 1}},
			{"init.O2", Options{Form: "store", Size: 4, Rev: true}}, {"wide.O2", Options{Form: "store", Size: 4}}},
		"x64": {{"chars.O0", Options{Form: "store", Size: 1}}, {"wide.O0", Options{Form: "store", Size: 2}},
			{"chars.O2", Options{Form: "load", Size: 8}}, {"chars.O2", Options{Form: "mixed", Nul: 1}}, // movabs + store, then a dword and a byte
			{"init.O2", Options{Form: "load", Size: 8}}},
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
	} {
		a := must(t, id)
		for _, w := range wants {
			data, err := os.ReadFile(filepath.Join(fixtures, "obj", id, w.object+".o"))
			if err != nil {
				t.Fatalf("%v (run testdata/stackstrings/build.sh --docker)", err)
			}
			r, err := a.Emit([]byte(fixtureInput(a, w.object)), w.o)
			if err != nil {
				t.Errorf("%s %s %+v: %v", id, w.object, w.o, err)
			} else if ir.FindHex(r.Tokens, data) < 0 {
				t.Errorf("%s: %+v does not match %s; see %s.dis", id, w.o, w.object, w.object)
			}
		}
	}
}

// No pattern for a string the fixtures do not contain may match any of them, and a
// literal-pool load (AArch64 at -O2) is not a stack string: those objects match nothing.
func TestPatternsDoNotMatchOtherCode(t *testing.T) {
	for _, a := range All() {
		objects, _ := filepath.Glob(filepath.Join(fixtures, "obj", a.ID, "*.o"))
		if len(objects) != 6 {
			t.Fatalf("%s: %d fixture objects, want 6", a.ID, len(objects))
		}
		for _, path := range objects {
			data, _ := os.ReadFile(path)
			object := strings.TrimSuffix(filepath.Base(path), ".o")
			inputs := []string{"LoadLibraryA", utf16("ntdll", a.DataBE)}
			if strings.HasPrefix(a.ID, "arm64") && strings.HasSuffix(object, ".O2") {
				inputs = append(inputs, fixtureInput(a, object))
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
}

// sampleListing is the hex of the bytes the tables assemble, in the form llvm-mc reads.
// build.sh disassembles it into samples/<arch>.dis, so every table entry is checked by a
// real disassembler and not only against itself.
func sampleListing(a *Arch) string {
	var sb strings.Builder
	for _, form := range []string{"store", "load", "push", "mixed"} {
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
		"x86":   {"movb\t$107, 8(%ebp)", "movl\t$1852990827", "pushl\t$842230885", "movw\t$25963"},
		"x64":   {"movabsq\t$3617354108609127787, %rax", "movq\t%rax, 8(%rbp)", "pushq\t%rax"},
		"arm64": {"mov\tw8, #107", "strb\tw8, [sp, #8]", "movk\tx8, #12851, lsl #48", "str\tx8, [sp, #64]"},
		"arm":   {"movw\tr0, #107", "strb\tr0, [sp, #8]", "movt\tr0, #28274", "str\tr0, [sp, #8]"},
		"thumb": {"movs\tr0, #107", "strb.w\tr0, [sp, #8]", "movt\tr0, #28274", "str.w\tr0, [sp, #8]"},
		"mips":  {"addiu\t$1, $zero, 107", "sb\t$1, 8($fp)", "lui\t$1, 27493", "ori\t$1, $1, 29294", "sw\t$1, 8($fp)"},
	}
	for _, a := range All() {
		if a.ID == "armeb" || a.ID == "thumbeb" {
			continue // llvm-mc reads ARM code as little-endian whatever the triple; the compiled objects cover these
		}
		hexPath := filepath.Join(fixtures, "samples", a.ID+".hex")
		want := sampleListing(a)
		if os.Getenv("UPDATE_SAMPLES") != "" {
			os.MkdirAll(filepath.Dir(hexPath), 0o755)
			os.WriteFile(hexPath, []byte(want), 0o644)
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
		for _, bad := range []string{"invalid", "warning", "error", "unknown", "<unknown>"} {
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
