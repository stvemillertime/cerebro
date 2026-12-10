package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
)

// runNoCase is runOne for a run that asked to leave key 0x20 out (--no-xor-case).
func runNoCase(t *testing.T, text, in string) (*Pipeline, []Output, []diag.Diagnostic) {
	t.Helper()
	pl, err := Resolve(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	pl.NoCaseKey = true
	outs, ds := pl.Run([]byte(in))
	return pl, outs, ds
}

func xorRangesOf(outs []Output) string {
	var s []string
	for _, o := range outs {
		m, _ := o.Pattern.Mod(ir.Xor)
		s = append(s, m.String())
	}
	return strings.Join(s, " ")
}

// A range of single-byte XOR keys holds key 0x20 like any other: a path, an address or a
// command under it is no text (/bin/busybox is 0f 42 49 4e 0f 42 55 53 59 42 4f 58), and
// whether the other case of a name is noise depends on what is looked for. Key 0, the
// text itself, is never in a range over the text.
func TestXorRangeKeepsTheCaseBit(t *testing.T) {
	for _, c := range []struct{ pipeline, in, want string }{
		{"xor(1-255)", "/bin/busybox", "xor(1-255)"},
		{"xor(1-255)", "192.168.1.1", "xor(1-255)"},
		{"xor(1-255)", "kernel32.dll", "xor(1-255)"},
		{"xor(1-255)", "wget http", "xor(1-255)"},
		{"xor(1-255)", "caf\xc3\xa9", "xor(1-255)"},
		{"xor(1-255)", "calc", "xor(1-255)"},
		{"xor(1-255)", "CALC", "xor(1-255)"},
		{"xor(1-255)", "VirtualAlloc", "xor(1-255)"},
		{"xor", "calc", "xor(1-255)"}, // xor alone is keys 0-255: key 0 goes
		{"wide | xor(1-255)", "/bin/sh", "xor(1-255)"},
		{"hex | xor(1-255)", "calc", "xor(1-255)"},
		{"reverse | xor(1-255)", "calc", "xor(1-255)"},
		{"xor(32-64)", "calc", "xor(32-64)"},
		{"xor(16-32)", "calc", "xor(16-32)"},
		{"xor(0x20)", "calc", "xor(32)"},
		{"xor(0x20)", "/bin/busybox", "xor(32)"},
		{"add(1) | xor(0-255)", "VirtualAlloc", "xor"}, // a second layer keeps key 0 too
	} {
		_, outs, ds := runOne(t, c.pipeline, c.in)
		if got := xorRangesOf(outs); got != c.want {
			t.Errorf("%s on %q: %s, want %s", c.pipeline, c.in, got, c.want)
		}
		if hasCode(ds, "pipeline/xor-case") {
			t.Errorf("%s on %q: a pipeline/xor-case note, and the key was not left out", c.pipeline, c.in)
		}
	}
	// xorb as the first step: one pattern for every key, 0x20 among them.
	for _, in := range []string{"VirtualAlloc", "/bin/busybox"} {
		_, outs, ds := runOne(t, "xorb(1-255) | add(1)", in)
		k20 := false
		for _, o := range outs {
			k20 = k20 || strings.Contains(o.Variant, "k20")
		}
		if len(outs) != 255 || !k20 || hasCode(ds, "pipeline/xor-case") {
			t.Errorf("xorb(1-255) | add(1) on %q: %d patterns, key 0x20 %v", in, len(outs), k20)
		}
	}
}

// A range that holds only key 0 has no key left: no pattern and a note, and no range that
// runs backwards (xor(0) once gave the range 1-0, which the self-test divided by).
func TestXorRangeOfKeyZeroAlone(t *testing.T) {
	for _, text := range []string{"xor(0)", "xor(0-0)", "wide | xor(0)"} {
		for _, run := range []func(*testing.T, string, string) (*Pipeline, []Output, []diag.Diagnostic){runOne, runNoCase} {
			_, outs, ds := run(t, text, "busybox")
			if len(outs) != 0 || !hasCode(ds, "pipeline/unchanged") {
				t.Errorf("%s: %d pattern(s) %s, diagnostics %v", text, len(outs), xorRangesOf(outs), ds)
			}
		}
	}
	if _, outs, ds := runOne(t, "xor(0-255)", "busybox"); xorRangesOf(outs) != "xor(1-255)" || !hasCode(ds, "pipeline/unchanged") {
		t.Errorf("xor(0-255): %s, diagnostics %v", xorRangesOf(outs), ds)
	}
	if _, outs, _ := runOne(t, "xor(0-1)", "busybox"); xorRangesOf(outs) != "xor(1)" {
		t.Errorf("xor(0-1): %s, want xor(1)", xorRangesOf(outs))
	}
}

// Q2: XOR with 0x20 turns letters of one case into the other, so "calc" xor(1-255)
// matches plain CALC, and VirtualAlloc becomes vIRTUALaLLOC, which nothing has encoded.
// A run that asks for it (--no-xor-case) leaves that key out of every range of
// single-byte XOR keys over the text. A range from 0 after another step is a second
// layer, where 0x20 is one more key of that step, and a key named on its own is kept.
func TestXorRangeLeavesOutTheCaseBitWhenAsked(t *testing.T) {
	for _, c := range []struct {
		pipeline, in, want string
		note               bool
	}{
		{"xor(1-255)", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(1-255)", "CALC", "xor(1-31) xor(33-255)", true},
		{"ascii | wide | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(32-64)", "calc", "xor(33-64)", true},
		{"xor(16-32)", "calc", "xor(16-31)", true},
		{"xor(32)", "calc", "xor(32)", false},
		{"reverse | xor", "calc", "xor(1-31) xor(33-255)", true},
		// Both cases, other characters, wide text, encoded text: the key is left out too.
		{"xor(1-255)", "VirtualAlloc", "xor(1-31) xor(33-255)", true},
		{"xor(1-255)", "cmd.exe", "xor(1-31) xor(33-255)", true},
		{"wide | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"hex | xor", "calc", "xor(1-31) xor(33-255)", true},
		{"xor(1-31)", "calc", "xor(1-31)", false},
		// A second layer keeps every key, 0 and 0x20 included.
		{"add(1) | xor(0-255)", "VirtualAlloc", "xor", false},
		{"xorinc(5) | xor(0-255)", "VirtualAlloc", "xor", false},
	} {
		_, outs, ds := runNoCase(t, c.pipeline, c.in)
		if got := xorRangesOf(outs); got != c.want {
			t.Errorf("%s on %q: %s, want %s", c.pipeline, c.in, got, c.want)
		}
		if got := hasCode(ds, "pipeline/xor-case"); got != c.note {
			t.Errorf("%s on %q: pipeline/xor-case note present = %v, want %v", c.pipeline, c.in, got, c.note)
		}
	}
	// xorb as the first step XORs the text itself: a range leaves out 0x20 there too. A
	// key named on its own is kept, and so is 0x20 in a later layer, where the bytes
	// are no text.
	keys := func(outs []Output) (n int, k20 bool) {
		for _, o := range outs {
			n++
			k20 = k20 || strings.Contains(o.Variant, "k20")
		}
		return
	}
	for _, c := range []struct {
		pipeline string
		n        int
		k20      bool
	}{
		{"xorb(1-255) | add(1)", 254, false},
		{"xorb(16-48) | add(1)", 32, false},
		{"add(1) | xorb(1-255) | sub(1)", 255, true},
	} {
		_, outs, ds := runNoCase(t, c.pipeline, "VirtualAlloc")
		if n, k20 := keys(outs); n != c.n || k20 != c.k20 {
			t.Errorf("%s: %d patterns, key 0x20 %v; want %d, %v", c.pipeline, n, k20, c.n, c.k20)
		}
		if got := hasCode(ds, "pipeline/xor-case"); got == c.k20 {
			t.Errorf("%s: pipeline/xor-case note present = %v", c.pipeline, got)
		}
	}
	if _, outs, ds := runNoCase(t, "xorb(0x20) | add(1)", "VirtualAlloc"); len(outs) != 1 || hasCode(ds, "pipeline/xor-case") {
		t.Errorf("xorb(0x20) | add(1), a key named on its own: %d patterns, %v", len(outs), ds)
	}
	// The two halves need identifiers of their own.
	_, outs, _ := runNoCase(t, "xor(1-255)", "calc")
	if len(outs) != 2 || outs[0].Variant == outs[1].Variant || outs[0].Variant == "" || outs[1].Variant == "" {
		t.Errorf("%d patterns, want 2 with variants of their own", len(outs))
	}
}
