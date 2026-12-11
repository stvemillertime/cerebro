package gen

import (
	"strings"
	"testing"
)

func diagCodes(r *Result) string {
	var s []string
	for _, d := range r.Diagnostics {
		s = append(s, d.Code)
	}
	return strings.Join(s, " ")
}

func TestArchFilter(t *testing.T) {
	o := Options{Inputs: inputs("kernel32.dll"), Pipelines: []string{"reverse", "stack_x86(push)", "stack_arm64(load)", "xorb(1-2) | stack_mips(load)"}}
	all := Generate(o)
	if len(all.Patterns) != 5 || len(all.Rules) != 4 || all.Rules[1].Name != "cerebro_str_kernel32_dll_stack_x86" || all.Patterns[1].Arch != "x86" || all.Patterns[0].Arch != "" {
		t.Fatalf("unfiltered: %d patterns, %d rules: %s", len(all.Patterns), len(all.Rules), diagCodes(all))
	}
	o.Archs = []string{"arm64", "mips"}
	some := Generate(o)
	var ids []string
	for _, p := range some.Patterns {
		ids = append(ids, p.ID)
	}
	if got := strings.Join(ids, " "); got != "$kernel32_dll_reverse $kernel32_dll_stack_arm64_load $kernel32_dll_xorb1_2_stack_mips_load_k01 $kernel32_dll_xorb1_2_stack_mips_load_k02" {
		t.Errorf("filtered to arm64 and mips: %s", got)
	}
}

func TestArchGate(t *testing.T) {
	o := Options{Inputs: inputs("kernel32.dll"), Pipelines: []string{"stack_x64(store)", "stack_mips(load)"}, ArchGate: true}
	res := Generate(o)
	x64, mips := res.Rules[0].Condition, res.Rules[1].Condition
	if !strings.HasPrefix(x64, "(uint32be(0) == 0x7f454c46 and uint8(5) == 1 and uint16(18) == 62 or uint16be(0) == 0x4d5a") || !strings.HasSuffix(x64, ") and any of them") {
		t.Errorf("x64: %s", x64)
	}
	if mips != "uint32be(0) == 0x7f454c46 and uint8(4) == 1 and uint8(5) == 2 and uint16be(18) == 8 and any of them" {
		t.Errorf("mips: %s", mips)
	}
	// A format flag narrows the gate to that format.
	o.ELF, o.MaxFilesize = true, "1MB"
	if got := Generate(o).Rules[0].Condition; got != "uint32be(0) == 0x7f454c46 and uint8(5) == 1 and uint16(18) == 62 and filesize < 1MB and any of them" {
		t.Errorf("x64 --elf: %s", got)
	}
	// An architecture with no form in the chosen format keeps the plain format gate and says so.
	o.ELF, o.PE, o.MaxFilesize = false, true, ""
	res = Generate(o)
	if got := res.Rules[1].Condition; got != "uint16be(0) == 0x4d5a and any of them" || !strings.Contains(diagCodes(res), "gate/unavailable") {
		t.Errorf("mips --pe: %s (%s)", got, diagCodes(res))
	}
	// A rule that mixes architectures matches any of them; one that also holds patterns not
	// tied to an architecture can't be gated.
	o.PE, o.Grouping, o.Name = false, Combined, "mixed"
	if got := Generate(o).Rules[0].Condition; !strings.Contains(got, "uint16(18) == 62") || !strings.Contains(got, "uint16be(18) == 8") {
		t.Errorf("combined: %s", got)
	}
	o.Pipelines = append(o.Pipelines, "reverse")
	res = Generate(o)
	if got := res.Rules[0].Condition; got != "any of them" || !strings.Contains(diagCodes(res), "gate/mixed") {
		t.Errorf("mixed with text: %s (%s)", got, diagCodes(res))
	}
}

// A RISC stack pattern has few fixed bytes in a row but many fixed bits overall: it is
// rated on the bits. Very short strings stay weak.
func TestScoreHexByFixedBits(t *testing.T) {
	q := func(pipe, in string) Noise {
		res := Generate(Options{Inputs: inputs(in), Pipelines: []string{pipe}})
		if len(res.Patterns) != 1 {
			t.Fatalf("%s %q: %s", pipe, in, diagCodes(res))
		}
		return res.Patterns[0].Noise
	}
	if n := q("stack_arm64(load)", "kernel32.dll"); n.Quality == "weak" || n.Atom >= 4 || n.FixedBits < 300 {
		t.Errorf("arm64 12 chars: %+v", n)
	}
	if n := q("stack_arm64(load)", "ab"); n.Quality != "weak" || len(n.Reasons) == 0 {
		t.Errorf("arm64 2 chars: %+v", n)
	}
	if n := q("stack_x86(push)", "kernel32.dll"); n.Quality != "good" || n.FixedBits != 120 || n.Atom != 15 {
		t.Errorf("x86 push: %+v", n)
	}
	if n := q("reverse", "VirtualAlloc"); n.FixedBits != 96 {
		t.Errorf("text: %+v", n)
	}
}

// A rule of parts is gated on a file header naming its architecture even without
// --arch-gate: its parts are common instructions that tables and other processors' code
// hold near each other. The gate names the architectures folded into the rule too, other
// stack rules stay ungated, and a parts rule no chosen format can name is left out.
func TestPartsAlwaysGated(t *testing.T) {
	o := Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"stack_sparc(parts,size=4)", "stack_sparc64(parts,size=4)", "stack_sparc(load)"}}
	res := Generate(o)
	var parts, load string
	for _, r := range res.Rules {
		switch {
		case strings.Contains(r.Name, "_parts"):
			parts = r.Condition
		case strings.HasSuffix(r.Name, "stack_sparc"):
			load = r.Condition
		}
	}
	// ELF machine 2 is SPARC, 18 its V8+ form, and 43 SPARC V9.
	sparc := "uint32be(0) == 0x7f454c46 and uint8(5) == 2 and (uint16be(18) == 2 or uint16be(18) == 18)"
	sparc64 := "uint32be(0) == 0x7f454c46 and uint8(5) == 2 and uint16be(18) == 43"
	if !strings.HasPrefix(parts, "("+sparc+" or "+sparc64+") and all of them and for any i") {
		t.Errorf("parts: %s", parts)
	}
	if load != "any of them" {
		t.Errorf("load: %s", load)
	}
	// SPARC has no PE form: under --pe its parts rule is left out.
	o.PE = true
	res = Generate(o)
	for _, r := range res.Rules {
		if strings.Contains(r.Name, "_parts") {
			t.Errorf("--pe kept %s: %s", r.Name, r.Condition)
		}
	}
	if !strings.Contains(diagCodes(res), "gate/unavailable") {
		t.Errorf("--pe: no gate/unavailable (%s)", diagCodes(res))
	}
	// Little-endian MIPS has one.
	o.Pipelines = []string{"stack_mipsel(parts)"}
	res = Generate(o)
	if len(res.Rules) != 1 || !strings.Contains(res.Rules[0].Condition, "uint16(") {
		t.Errorf("mipsel --pe: %+v", res.Rules)
	}
}
