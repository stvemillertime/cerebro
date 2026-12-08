package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
)

func runOne(t *testing.T, text, in string) (*Pipeline, []Output, []diag.Diagnostic) {
	t.Helper()
	pl, err := Resolve(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	outs, ds := pl.Run([]byte(in))
	return pl, outs, ds
}

func TestStackEmitters(t *testing.T) {
	for _, c := range []struct{ text, in, ident, arch, want string }{
		{"stack_x86(push)", "kernel32.dll", "stack_x86_push", "x86", `"h.dllhel32hkern"`},
		// Tight strings are composition: an encoding step, then a stack form.
		{"xorb(1) | stack_x86(push)", "kernel32", "xorb1_stack_x86_push", "x86", `"hdm23hjdso"`},
		{"add(1) | stack_x86(push)", "HAL!", "add1_stack_x86_push", "x86", `"hIBM\""`},
		// Fixed bytes that aren't all printable are hex, though the pattern is kept as text.
		{"stack_x86(push,nul=1)", "cmd.exe!", "stack_x86_push_nul1", "x86", "{ (6a 00 | 5?) 68 65 78 65 21 68 63 6d 64 2e }"},
		// Wide strings are composition too.
		{"utf16le | stack_x86(store,size=2,base=bp)", "cm", "utf16le_stack_x86_store_2_bp", "x86", "{ 66 c7 (45 ?? | 85 ?? ?? ?? ??) 63 00 66 c7 (45 ?? | 85 ?? ?? ?? ??) 6d 00 }"},
		{"utf32le | stack_x86(store,size=4,base=bp)", "c", "utf32le_stack_x86_store_4_bp", "x86", "{ c7 (45 ?? | 85 ?? ?? ?? ??) 63 00 00 00 }"},
		{"stack_x86(callover,nul=1)", "cmd", "stack_x86_callover_nul1", "x86", "{ e8 04 00 00 00 63 6d 64 00 }"},
		{"stack_mips(load,size=4,order=rev,gap=0-4)", "abcdefgh", "stack_mips_load_4_gap0_4_rev", "mips", ""},
	} {
		pl, outs, ds := runOne(t, c.text, c.in)
		if len(ds) > 0 || len(outs) != 1 {
			t.Errorf("%s: %d outputs, %v", c.text, len(outs), ds)
			continue
		}
		got, err := outs[0].Pattern.Render()
		if err != nil || (c.want != "" && got != c.want) {
			t.Errorf("%s:\n got %s (%v)\nwant %s", c.text, got, err, c.want)
		}
		if pl.Ident != c.ident || pl.Arch != c.arch || pl.Family != "stack_"+c.arch {
			t.Errorf("%s: ident %q arch %q family %q", c.text, pl.Ident, pl.Arch, pl.Family)
		}
		if hex := strings.HasPrefix(got, "{"); outs[0].Pattern.WrittenAsHex() != hex || len(outs[0].Samples) == 0 {
			t.Errorf("%s: want samples, and a hex pattern unless every byte is fixed and printable", c.text)
		}
		for _, s := range outs[0].Samples {
			if outs[0].Pattern.Kind == ir.Hex && ir.FindHex(outs[0].Pattern.Tokens, s) < 0 {
				t.Errorf("%s: sample %x is not matched", c.text, s)
			}
		}
	}
}

// A rotation moves the key's bits too, so xorb with a range of keys in front of it is not
// the xor modifier over the same range behind it.
func TestXorbBeforeRotationResolves(t *testing.T) {
	if _, err := Resolve("xorb(1-9) | rol(3)"); err != nil {
		t.Error(err)
	}
}

func TestStackEmitterErrors(t *testing.T) {
	for text, want := range map[string]string{
		"stack_arm64(push)":           "form must be one of", // arm64 has no push form
		"stack_x86(push,size=4)":      "size does not apply", // push chooses its own chunk size
		"stack_x86(load,size=8)":      "size",                // eight-byte chunks are x64 only
		"stack_arm64(load,base=sp)":   "no parameter",        // only x86 distinguishes base registers
		"stack_x86(store) | reverse":  "can't follow",        // bytes steps come first
		"stack_x86(store) | wide":     "private",             // hex patterns take only the private modifier
		"xorb(1-255)":                 "xor modifier",        // as a last step it only reproduces the modifier
		"xorb(5) | reverse":           "xor modifier",        // XOR then reverse is reverse then XOR
		"xorb(1-9) | not | flipflop":  "xor modifier",
		"stack_x86(callover,gap=4)":   "gap does not apply",
		"stack_x86(store,gap=0-24)":   "too wide", // alternative addressing forms next to a wide jump: YARA-X would miss matches
		"stack_x86(push,base=sp)":     "base does not apply",
		"stack_x64(callover,base=bp)": "base does not apply",
		"stack_x86(store,gap=8-2)":    "min > max",
		"stack_x86(mixed,nul=3)":      "out of range",
	} {
		_, err := Resolve(text)
		if err == nil {
			pl, _ := Resolve(text)
			outs, ds := pl.Run([]byte("kernel32.dll"))
			if len(outs) == 0 && len(ds) > 0 && ds[0].Severity == diag.Error && strings.Contains(ds[0].Message, want) {
				continue
			}
			for _, o := range outs {
				for _, d := range o.Diagnostics {
					if d.Severity == diag.Error && strings.Contains(d.Message, want) {
						err = nil
						want = ""
					}
				}
			}
			if want != "" {
				t.Errorf("%s: no error, want one mentioning %q", text, want)
			}
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want mention of %q", text, err, want)
		}
	}
	// xorb is fine once another step or an emitter follows it.
	for _, text := range []string{"xorb(5) | add(1)", "xorb(5) | stack_x64(mixed)", "xorb(5) | hex"} {
		if _, err := Resolve(text); err != nil {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// An input too short for a form is skipped with a note, not reported as an error.
func TestStackEmitterSkips(t *testing.T) {
	for _, text := range []string{"stack_x86(windowed)", "stack_x64(load,size=8)", "stack_arm64(load,size=4)"} {
		_, outs, ds := runOne(t, text, "a")
		if len(outs) != 0 || len(ds) != 1 || ds[0].Severity != diag.Info || !strings.Contains(ds[0].Message, "skipped") {
			t.Errorf("%s: %d outputs, %v", text, len(outs), ds)
		}
	}
}
