// Package sets defines the named groups of pipelines a caller can ask for.
package sets

import (
	"fmt"
	"sort"
	"strings"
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

func cat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

var all = []Set{
	{"default", "A compact everyday set: native YARA-X modifiers, rearrangements, letter substitutions, small byte arithmetic, text encodings and script forms.",
		cat(modifiers, rearrange, substitute, arith, encodings, script)},
	{"modifiers", "Only what YARA-X does natively: base64 in its alignments and single-byte XOR, plain and wide. One pattern each.", modifiers},
	{"rearrange", "The same bytes in a different order.", rearrange},
	{"substitute", "Letter-substitution ciphers.", substitute},
	{"encodings", "Text encodings: hex, decimal, octal, binary, URL and escape forms, base-N.", encodings},
	{"script", "Script-language obfuscation: character-code calls, concatenation, escape characters.", script},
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
