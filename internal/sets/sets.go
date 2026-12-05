// Package sets defines the named groups of pipelines a caller can ask for.
package sets

import (
	"fmt"
	"sort"
	"strings"

	"github.com/stvemillertime/Cerebro-NG/internal/arch"
)

// Set is a named list of pipelines.
type Set struct {
	Name      string   `json:"name"`
	Desc      string   `json:"description"`
	Pipelines []string `json:"pipelines"`
}

var modifiers = []string{
	"base64", "base64wide", "wide | base64",
	"xor(1-255)", "wide | xor(1-255)",
}

var rearrange = []string{"reverse", "reverse | wide", "flipflop", "swap4", "swap8", "halves", "utf16be"}

var substitute = []string{"rot13", "rot47", "atbash", "fallchill", "caesar(1-25)"}

var arith = []string{"add(1-8)", "sub(1-8)", "rol(1-7)"}

var encodings = []string{
	"hex | nocase", "hex(style=space) | nocase", "hex(style=xesc) | nocase", "hex(style=0x) | nocase", "hex(style=0xs) | nocase",
	"reverse | hex | nocase",
	"decimal", "decimal(sep=comma)", "decimal(sep=commaspace)", "octal", "octal(style=space)", "binary", "binary(sep=none)",
	"url | nocase", "percentu | nocase", "percentu(unit=pair) | nocase", "uesc | nocase", "htmlent", "htmlent(radix=hex) | nocase",
	"base32", "ascii85", "base58", "reverse | base64", "base64x | reverse",
}

var script = []string{
	"fromcharcode", "fromcharcode(sep=commaspace)", "vbachr | nocase", "vbachr(spaces=false) | nocase", "pschar | nocase",
	"split", "split(quote=sq)", "caret", "backtick",
}

// stackMain is the short list of stack-string forms in the default set: the forms
// compilers emit most, for the four most common architectures.
var stackMain = []string{
	"stack_x86(store)", "stack_x86(store,size=4)", "stack_x86(push)", "stack_x86(mixed)",
	"stack_x64(store)", "stack_x64(mixed)", "stack_x64(load,size=8)",
	"stack_arm64(load)", "stack_arm64(load,size=4)",
	"stack_arm(load)", "stack_arm(load,size=4)", "stack_arm(load,size=4,order=rev)",
}

func has(list []int, n int) bool {
	for _, x := range list {
		if x == n {
			return true
		}
	}
	return false
}

// stackForms lists every stack-string form of one architecture.
func stackForms(a *arch.Arch) []string {
	id := "stack_" + a.ID
	var out []string
	main := "load"
	for _, form := range a.Forms() {
		switch form {
		case "store", "load":
			if form == "store" {
				main = "store"
			}
			for _, n := range a.Sizes(form) {
				if !a.General(n) {
					continue // only small values fit: of use for UTF-16 below, not for text
				}
				out = append(out, fmt.Sprintf("%s(%s,size=%d)", id, form, n))
				if n >= 4 {
					out = append(out, fmt.Sprintf("%s(%s,size=%d,order=rev)", id, form, n))
				}
			}
		case "push":
			out = append(out, id+"(push)", id+"(push,nul=1)", id+"(push,nul=2)")
		case "mixed":
			out = append(out, id+"(mixed)", id+"(mixed,nul=1)", id+"(mixed,order=rev)")
		case "windowed":
			out = append(out, id+"(windowed)")
		case "callover":
			out = append(out, id+"(callover)", id+"(callover,nul=1)")
		}
	}
	// UTF-16 strings: the same forms over two bytes per character.
	wide := "utf16le"
	if a.DataBE {
		wide = "utf16be"
	}
	for _, n := range []int{2, 4} {
		if has(a.Sizes(main), n) {
			out = append(out, fmt.Sprintf("%s | %s(%s,size=%d)", wide, id, main, n))
		}
	}
	if main == "store" && has(a.Sizes("load"), 2) {
		out = append(out, fmt.Sprintf("%s | %s(load,size=2)", wide, id)) // a character per register
	}
	if main == "store" && has(a.Sizes("store"), 4) && !a.DataBE {
		out = append(out, fmt.Sprintf("utf32le | %s(store,size=4)", id)) // a character per dword
	}
	return out
}

// tightForms lists the encoded stack strings of one architecture: single-byte XOR and
// add under every key, over the byte-wise form and the 4-byte form.
func tightForms(a *arch.Arch) []string {
	id, main := "stack_"+a.ID, "load"
	if has(a.Sizes("store"), 1) {
		main = "store"
	}
	var out []string
	for _, enc := range []string{"xorb(1-255)", "add(1-255)"} {
		for _, n := range []int{1, 4} {
			if has(a.Sizes(main), n) && a.General(n) {
				out = append(out, fmt.Sprintf("%s | %s(%s,size=%d)", enc, id, main, n))
			}
		}
	}
	return out
}

func perArch(f func(*arch.Arch) []string) []string {
	var out []string
	for _, a := range arch.All() {
		out = append(out, f(a)...)
	}
	return out
}

func cat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

var all = []Set{
	{"default", "A compact everyday set: native YARA-X modifiers, rearrangements, letter substitutions, small byte arithmetic, text encodings, script forms, and the main stack-string forms for x86, x64, arm64 and arm.",
		cat(modifiers, rearrange, substitute, arith, encodings, script, stackMain)},
	{"modifiers", "Only what YARA-X does natively: base64 in its alignments and single-byte XOR, plain and wide. One pattern each.", modifiers},
	{"rearrange", "The same bytes in a different order.", rearrange},
	{"substitute", "Letter-substitution ciphers.", substitute},
	{"encodings", "Text encodings: hex, decimal, octal, binary, URL and escape forms, base-N.", encodings},
	{"script", "Script-language obfuscation: character-code calls, concatenation, escape characters.", script},
	{"stack", "Stack strings: every form for every architecture (narrow with --arch). The string is built on the stack by code, so these are hex patterns over instructions.", perArch(stackForms)},
	{"tight", "Tight strings: stack strings whose bytes are XORed or added to under every single-byte key, to be decoded in place. Up to 1,000 patterns per architecture and input: narrow with --arch and raise --max-patterns.", perArch(tightForms)},
}

// All returns every set.
func All() []Set { return all }

// Names returns the set names, sorted.
func Names() []string {
	var out []string
	for _, s := range all {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

// Expand turns a comma-separated list of set names into pipelines.
func Expand(names string) ([]string, error) {
	var out []string
	for _, n := range strings.Split(names, ",") {
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		found := false
		for _, s := range all {
			if s.Name == n {
				out, found = append(out, s.Pipelines...), true
			}
		}
		if !found {
			return nil, fmt.Errorf("unknown set %q; available: %s", n, strings.Join(Names(), ", "))
		}
	}
	return out, nil
}
