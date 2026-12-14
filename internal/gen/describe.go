package gen

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// looksFor says what the rules of a family look for, as the words that follow "Looks for
// <files> containing <the inputs> ". A rule's family is that of the last step of its
// pipelines that is not a modifier, so the words name that step's kind of change and leave
// the particular pipelines to cerebro_pipeline. {its} and {it} follow the number of inputs. The hash and stack-string families are
// worded on their own in description: a file with them holds no form of the string itself.
var looksFor = map[string]string{
	"modifier":   "under an encoding that a YARA-X modifier matches: single-byte XOR, base64 or UTF-16",
	"rearrange":  "with {its} bytes rearranged: reversed, swapped in pairs or chunks, or widened to UTF-16 or UTF-32",
	"substitute": "with {its} letters substituted: ROT13, a Caesar shift or another substitution cipher",
	"arith":      "with every byte changed by arithmetic: an add, subtract, rotate, negation or XOR",
	"encoding":   "written out in a text or character encoding: hex, decimal, octal or binary digits, URL, HTML and Unicode escapes, quoted-printable, UTF-7, EBCDIC",
	"basen":      "in a base-N encoding: base32, base58, base85 and the like, or base64 under another alphabet",
	"script":     "as a script writes {it}: character codes, pieces joined together, or carets, backticks and empty quotes inside {it}",
	"decoded":    "enciphered byte by byte, as a decoding loop undoes {it}: rising, chained, repeating and skipping XOR and add keys",
	"compress":   "compressed, as literals in a DEFLATE block with fixed Huffman codes",
	"layout":     "stored with {its} length in front, as Pascal, BSTR, .NET and Java strings are",
}

const (
	hashFamily  = "hash"
	stackPrefix = "stack_"
	notAVerdict = " Methodology rule: labels a technique, not a verdict."
)

// layered reports whether a pipeline puts one scheme inside another: two steps that change
// the bytes, or one under a modifier that encodes (wide, xor, base64). A modifier that
// only widens the match (nocase, fullword) is no layer.
func layered(pl *pipeline.Pipeline) bool {
	steps, enc := 0, false
	for _, st := range pl.Steps {
		switch {
		case st.T.Kind != transform.Modifier:
			steps++
		case st.T.ID == ir.Wide || st.T.ID == ir.Xor || st.T.ID == ir.Base64 || st.T.ID == ir.Base64Wide:
			enc = true
		}
	}
	return steps > 1 || steps == 1 && enc
}

// description is the default description of a rule: which files it looks in, the strings it
// was made from, and what its family of patterns finds of them.
func description(o Options, patterns []*Pattern, layers map[string]bool, folded map[string][]string) string {
	var ins, fams, archs []string
	some, every := false, true // patterns of a pipeline that layers encodings
	for _, p := range patterns {
		ins, fams = addUnique(ins, p.Input), addUnique(fams, p.Family)
		if p.Arch != "" && !contains(archs, p.Arch) {
			archs = append(archs, p.Arch)
			for _, t := range folded[p.Arch] {
				archs = addUnique(archs, t)
			}
		}
		some, every = some || layers[p.Pipeline], every && layers[p.Pipeline]
	}
	files := targetFiles(o)
	if len(fams) != 1 {
		return "Looks for " + files + " containing " + mixed(o, ins, fams) + "." + notAVerdict
	}
	fam := fams[0]
	// One input, or any one of several, is "it"; all of several are "them".
	its, it := "its", "it"
	if len(ins) > 1 && strings.TrimSpace(o.Condition) == "all" {
		its, it = "their", "them"
	}
	switch {
	case fam == hashFamily:
		of := "a hash of " + inputList(o, ins, false)
		if len(ins) > 1 {
			of = "hashes of " + inputList(o, ins, true)
		}
		return "Looks for " + files + " containing " + of + ", as held by code that finds a function or library by the hash of its name (API hashing)." + notAVerdict
	case strings.HasPrefix(fam, stackPrefix):
		// A tight string, or one in UTF-16: the code builds the encoded bytes.
		encoded := ""
		switch {
		case some && every:
			encoded = ", in encoded form"
		case some:
			encoded = ", in some patterns in encoded form"
		}
		var labels []string
		for _, id := range archs {
			if a, ok := arch.Get(id); ok {
				labels = append(labels, a.Label)
			}
		}
		for_ := ""
		if len(labels) > 0 {
			for_ = " Architecture: " + strings.Join(labels, "; ") + "."
		}
		return "Looks for " + files + " with code that builds " + inputList(o, ins, false) + " from immediate values, as a stack string" + encoded + "." + for_ + notAVerdict
	}
	how, ok := looksFor[fam]
	if !ok {
		how = "in mutated or encoded form"
	}
	how = strings.NewReplacer("{its}", its, "{it}", it).Replace(how)
	switch {
	case some && every:
		how += ", combined with another encoding"
	case some:
		how += ", in some patterns combined with another encoding"
	}
	return "Looks for " + files + " containing " + inputList(o, ins, false) + " " + how + "." + notAVerdict
}

// mixed words a rule that holds patterns of several families (--group combined or
// per-input): the forms of the strings, and apart from them their hashes and the code that
// builds them, which are no form of the string.
func mixed(o Options, ins, fams []string) string {
	plain, hash, stack := false, false, false
	for _, f := range fams {
		switch {
		case f == hashFamily:
			hash = true
		case strings.HasPrefix(f, stackPrefix):
			stack = true
		default:
			plain = true
		}
	}
	it := "it"
	if len(ins) > 1 {
		it = "them"
	}
	var parts []string
	named := func() string { // the inputs the first time, a pronoun after that
		if len(parts) == 0 {
			return inputList(o, ins, false)
		}
		return it
	}
	if plain {
		parts = append(parts, named()+" in mutated or encoded form")
	}
	if hash {
		parts = append(parts, "a hash of "+named())
	}
	if stack {
		parts = append(parts, "code that builds "+named()+" as a stack string")
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + ", or " + parts[len(parts)-1]
}

// targetFiles names the files the rule's condition lets through: those of the formats
// asked for, any of which will do.
func targetFiles(o Options) string {
	var formats []string
	if o.PE {
		formats = append(formats, "PE")
	}
	if o.ELF {
		formats = append(formats, "ELF")
	}
	if o.MachO {
		formats = append(formats, "Mach-O")
	}
	if len(formats) == 0 {
		return "files"
	}
	return strings.Join(formats, " or ") + " files"
}

// inputList names up to three of a rule's inputs and counts the rest. A string is quoted;
// bytes given with --hex are shown as bytes, not under the name their identifiers carry.
// Under the default condition one input is enough for a match, and the list says so unless
// plural is set (the caller's words already cover several).
func inputList(o Options, names []string, plural bool) string {
	show := func(name string) string {
		for _, in := range o.Inputs {
			if in.Name == name && in.Hex {
				const most = 8
				if len(in.Value) > most {
					return "the bytes " + hex.EncodeToString(in.Value[:most]) + "..."
				}
				return "the bytes " + hex.EncodeToString(in.Value)
			}
		}
		return "'" + name + "'"
	}
	q := make([]string, 0, 3)
	for i, s := range names {
		if i == 3 {
			break
		}
		q = append(q, show(s))
	}
	if len(q) < 2 {
		return strings.Join(q, "")
	}
	list := strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
	if len(names) > 3 {
		list = fmt.Sprintf("%s and %d more", strings.Join(q, ", "), len(names)-3)
	}
	if plural || strings.TrimSpace(o.Condition) == "all" {
		return list
	}
	return "any of " + list
}
