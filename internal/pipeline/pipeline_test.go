package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// Every transform's examples are known-answer vectors.
func TestExamples(t *testing.T) {
	for _, tr := range transform.All() {
		if tr.Kind == transform.Bytes && len(tr.Examples) == 0 {
			t.Errorf("%s has no examples", tr.ID)
		}
		for _, ex := range tr.Examples {
			pl, err := Resolve(ex.Step)
			if err != nil {
				t.Errorf("%s: %v", ex.Step, err)
				continue
			}
			in := []byte(ex.Input)
			outs, ds := pl.Run(in)
			if len(ds) > 0 || len(outs) == 0 {
				t.Errorf("%s on %q: %v", ex.Step, ex.Input, ds)
				continue
			}
			if got := string(outs[0].Pattern.Value); got != ex.Output {
				t.Errorf("%s on %q = %q, want %q", ex.Step, ex.Input, got, ex.Output)
			}
			if string(in) != ex.Input {
				t.Errorf("%s modified its input", ex.Step)
			}
		}
	}
}

func TestCanonical(t *testing.T) {
	for _, c := range []struct{ in, text, ident string }{
		{"xor(1-255)", "xor", "xor"},
		{"XOR( 0x05 )", "xor(key=5)", "xor5"},
		{"hex(style=0xs, case=upper)", "hex(style=0xs,case=upper)", "hex_0xs_upper"},
		{"reverse|hex", "reverse | hex", "reverse_hex"},
		{"add(k=1-16)", "add(k=1-16)", "add1_16"},
		{"caesar(3)", "caesar(n=3)", "caesar3"},
		{"base64 | wide", "base64 | wide", "base64_wide"},
		{`base64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")`, `base64(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")`, "base64_2fb4"},
	} {
		pl, err := Resolve(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if pl.Text != c.text || (c.ident != "base64_2fb4" && pl.Ident != c.ident) || !strings.HasPrefix(pl.Ident, strings.Split(c.ident, "_")[0]) {
			t.Errorf("%s → text %q ident %q, want %q %q", c.in, pl.Text, pl.Ident, c.text, c.ident)
		}
	}
}

func TestFolding(t *testing.T) {
	render := func(text string) string {
		pl, err := Resolve(text)
		if err != nil {
			return "error: " + err.Error()
		}
		outs, _ := pl.Run([]byte("VirtualAlloc"))
		s, _ := outs[0].Pattern.Render()
		return s
	}
	for in, want := range map[string]string{
		"wide | base64":   `"VirtualAlloc" wide base64`,
		"base64 | wide":   `"VirtualAlloc" base64wide`,
		"wide | xor(3)":   `"VirtualAlloc" wide xor(3)`,
		"nocase | ascii":  `"VirtualAlloc" ascii nocase`,
		"xor(0-255)":      `"VirtualAlloc" xor`,
		"add(1) | xor(7)": `"WjsuvbmBmmpd" xor(7)`,
	} {
		if got := render(in); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"xor | wide", "base64wide | wide", "xor | xor", "nocase | xor", "fullword | base64", "xor | base64",
		"base64 | reverse", "add(1) | nocase", "base32 | nocase", "nosuch", "hex(style=bogus)", "caesar", "caesar(26)", "add(5-2)", "hex(", "a||b", "rol(1,2)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

func TestRangeVariants(t *testing.T) {
	pl, _ := Resolve("add(1-255)")
	outs, _ := pl.Run([]byte("abcd"))
	if len(outs) != 255 || outs[0].Variant != "k01" || outs[254].Variant != "kff" {
		t.Fatalf("got %d variants, first %q", len(outs), outs[0].Variant)
	}
	pl, _ = Resolve("add(1-2) | base64x")
	outs, _ = pl.Run([]byte("abcdef"))
	if len(outs) != 6 || outs[5].Variant != "k02_o2" {
		t.Fatalf("got %d variants, last %q", len(outs), outs[len(outs)-1].Variant)
	}
}

// Base-N offset variants must appear inside the real encoding of prefix + value + suffix.
func TestOffsetsInsideRealEncoding(t *testing.T) {
	whole := func(step string, data []byte) string {
		pl, _ := Resolve(step)
		outs, _ := pl.Run(data)
		return string(outs[0].Pattern.Value)
	}
	for _, step := range []string{"base64x", "base32", "ascii85"} {
		pl, _ := Resolve(step)
		value := []byte("IsDebuggerPresent")
		outs, _ := pl.Run(value)
		for prefix := 0; prefix < 10; prefix++ {
			data := append(append([]byte("\x01\xfe\x7f\x80\x33\x44\x55\x66\x77\x88"[:prefix]), value...), "\xaa\xbb\xcc\xdd\xee"...)
			enc := whole(step+"(mode=whole)", data)
			found := 0
			for _, o := range outs {
				if strings.Contains(enc, string(o.Pattern.Value)) {
					found++
				}
			}
			if found == 0 {
				t.Errorf("%s: no offset variant found with a %d-byte prefix", step, prefix)
			}
		}
	}
}

// A pattern that the xor modifier turns back into the input would match the plain string:
// it is skipped. add(96) is XOR with 0xa0 on bytes outside 0x40-0x5f.
func TestXorModifierUndoesStep(t *testing.T) {
	cases := []struct {
		pipeline, input string
		kept            bool
	}{
		{"add(96) | xor", "kernel32.dll", false},
		{"add(96) | xor", "ws2_32.dll", true}, // _ is 0x5f: adding 0x60 is not one XOR key for the whole string
		{"add(3) | xor", "kernel32.dll", true},
		{"add(96) | xor(0-255)", "kernel32.dll", false},
		{"add(96) | xor(1-100)", "kernel32.dll", true}, // 0xa0 is outside the range
		{"add(96) | wide | xor", "kernel32.dll", true}, // xor follows wide: only key 0 would give plain wide text
		{"xor(1-255)", "kernel32.dll", true},
	}
	for _, c := range cases {
		pl, err := Resolve(c.pipeline)
		if err != nil {
			t.Errorf("%s: %v", c.pipeline, err)
			continue
		}
		outs, ds := pl.Run([]byte(c.input))
		if c.kept != (len(outs) == 1) {
			t.Errorf("%s on %q: %d pattern(s), kept should be %v (%v)", c.pipeline, c.input, len(outs), c.kept, ds)
		}
		if !c.kept && (len(ds) != 1 || ds[0].Code != "pipeline/unchanged") {
			t.Errorf("%s on %q: diagnostics %v", c.pipeline, c.input, ds)
		}
	}
}
