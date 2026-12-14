package gen

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// Every family has words of its own for the description of its rules: a new family must
// not fall back to the general ones without anybody deciding that.
func TestEveryFamilyIsDescribed(t *testing.T) {
	for _, f := range transform.Families {
		if _, ok := looksFor[f]; !ok && f != hashFamily && !strings.HasPrefix(f, stackPrefix) {
			t.Errorf("family %s has no entry in looksFor", f)
		}
	}
	for f := range looksFor {
		if !contains(transform.Families, f) {
			t.Errorf("looksFor describes %s, which is no family", f)
		}
	}
}

// The description says what the rule's own patterns find: the form for its family, a hash
// or stack-string code where the file holds no form of the string, and how many of several
// inputs a match needs.
func TestDescriptionFollowsTheRule(t *testing.T) {
	desc := func(o Options) map[string]string {
		o.Date = "2026-01-01"
		out := map[string]string{}
		for _, r := range Generate(o).Rules {
			for _, kv := range r.Meta {
				if kv[0] == "description" {
					out[r.Name] = kv[1]
				}
			}
		}
		return out
	}
	one := desc(Options{Inputs: inputs("VirtualAlloc"), Pipelines: []string{"reverse", "hex | nocase", "reverse | base64", "hash(fnv64a)",
		"stack_x64(form=store)", "xorb(1-3) | stack_arm64(form=load)", "lenprefix"}})
	for rule, want := range map[string]string{
		"cerebro_str_VirtualAlloc_rearrange":   "containing 'VirtualAlloc' with its bytes rearranged: reversed, swapped in pairs or chunks, or widened to UTF-16 or UTF-32, in some patterns combined with another encoding.",
		"cerebro_str_VirtualAlloc_encoding":    "containing 'VirtualAlloc' written out in a text or character encoding", // nocase is no second encoding
		"cerebro_str_VirtualAlloc_hash":        "containing a hash of 'VirtualAlloc', as held by code that finds a function or library by the hash of its name (API hashing).",
		"cerebro_str_VirtualAlloc_stack_x64":   "with code that builds 'VirtualAlloc' from immediate values, as a stack string. Architecture: x64 (64-bit x86).",
		"cerebro_str_VirtualAlloc_stack_arm64": "as a stack string, in encoded form. Architecture: AArch64.",
		"cerebro_str_VirtualAlloc_layout":      "containing 'VirtualAlloc' stored with its length in front",
	} {
		got := one[rule]
		if !strings.Contains(got, want) || !strings.HasPrefix(got, "Looks for files ") || !strings.HasSuffix(got, notAVerdict) {
			t.Errorf("%s: description %q lacks %q", rule, got, want)
		}
	}
	if got := one["cerebro_str_VirtualAlloc_encoding"]; strings.Contains(got, "another encoding") {
		t.Errorf("hex | nocase is described as layered: %q", got)
	}
	for _, c := range []struct {
		o    Options
		want string
	}{
		{Options{Inputs: inputs("VirtualAlloc", "kernel32.dll"), Pipelines: []string{"reverse"}}, "containing any of 'VirtualAlloc' and 'kernel32.dll' with its bytes rearranged"},
		{Options{Inputs: inputs("VirtualAlloc", "kernel32.dll"), Pipelines: []string{"reverse"}, Condition: "all"}, "containing 'VirtualAlloc' and 'kernel32.dll' with their bytes rearranged"},
		{Options{Inputs: inputs("a.dll", "b.dll", "c.dll", "d.dll"), Pipelines: []string{"rot13"}}, "containing any of 'a.dll', 'b.dll', 'c.dll' and 1 more with its letters substituted"},
		{Options{Inputs: inputs("cmd.exe"), Pipelines: []string{"reverse"}, PE: true, ELF: true}, "Looks for PE or ELF files containing 'cmd.exe'"},
		{Options{Inputs: []Input{{Value: []byte("MZ\x90\x00"), Name: "hex_4d5a9000", Hex: true}}, Pipelines: []string{"add(1)"}}, "containing the bytes 4d5a9000 with every byte changed by arithmetic"},
		{Options{Inputs: inputs("cmd.exe"), Pipelines: []string{"reverse", "stack_x64(form=store)"}, Grouping: Combined}, "containing 'cmd.exe' in mutated or encoded form, or code that builds it as a stack string."},
	} {
		for rule, got := range desc(c.o) {
			if !strings.Contains(got, c.want) {
				t.Errorf("%s: description %q lacks %q", rule, got, c.want)
			}
		}
	}
	if got := desc(Options{Inputs: inputs("cmd.exe"), Pipelines: []string{"reverse"}, Description: "mine"}); got["cerebro_str_cmd_exe_rearrange"] != "mine" {
		t.Errorf("--description is not kept: %v", got)
	}
}
