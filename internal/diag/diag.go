// Package diag defines the diagnostic record shared by every stage.
package diag

import "fmt"

const (
	Error   = "error"
	Warning = "warning"
	Info    = "info"
)

// Diagnostic is one problem or note, with a stable machine-readable Code.
type Diagnostic struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	Origin   string `json:"origin"` // "cerebro" or "yara-x"
	Rule     string `json:"rule,omitempty"`
	Pattern  string `json:"pattern,omitempty"`
	Input    string `json:"input,omitempty"`
	Pipeline string `json:"pipeline,omitempty"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
}

// New builds a diagnostic that originates in Cerebro itself.
func New(severity, code, format string, args ...any) Diagnostic {
	return Diagnostic{Severity: severity, Code: code, Message: fmt.Sprintf(format, args...), Origin: "cerebro"}
}

// String renders the one-line form printed on stderr.
func (d Diagnostic) String() string {
	s := fmt.Sprintf("%s[%s]", d.Severity, d.Code)
	if d.Rule != "" {
		s += " " + d.Rule
	}
	if d.Pattern != "" {
		s += " " + d.Pattern
	}
	if d.Input != "" || d.Pipeline != "" {
		s += fmt.Sprintf(" (%s | %s)", d.Input, d.Pipeline)
	}
	return s + ": " + d.Message
}

// Code is one diagnostic code Cerebro emits: its usual severity and what it means. The
// codes are part of the compatibility surface; the message wording is not.
type Code struct {
	ID       string
	Severity string // the usual one; "info|warning" where it depends on the run
	Meaning  string
}

// Codes is every code Cerebro emits, in order. TestEveryCodeRegistered holds it to the
// source, `cerebro help agents` prints it, and the README lists it. Diagnostics from YARA-X
// (origin "yara-x") carry YARA-X's own code, or "yara-x" when it gives none.
var Codes = []Code{
	{"arch/filtered", Info, "--arch left out stack-string pipelines for other architectures"},
	{"arch/folded", Info, "an architecture gives the same patterns as its twin (mips64 and mips, say), so only the twin's rule is written"},
	{"arch/unused", Warning, "--arch names an architecture that the run has no stack-string pipeline for"},
	{"budget/exceeded", Error, "more patterns than --max-patterns; nothing written; check with cerebro estimate, raise the budget or narrow the sets"},
	{"compat/alphabet", Error, "a base64 alphabet that YARA-X or Cerebro cannot use"},
	{"compat/base64-short", Error, "the base64 modifier needs at least 3 bytes"},
	{"compat/blocked", Error, "YARA-X does not allow these modifiers together, or on a hex pattern"},
	{"compat/case-sensitive", Error, "nocase after a step whose output is case-sensitive"},
	{"compat/xor-fullword", Warning, "xor with fullword: the delimiters are XORed with the key too"},
	{"condition/invalid", Error, "--condition is not any, all or a positive number"},
	{"condition/unreachable", Warning, "--condition N needs more patterns than the rule holds"},
	{"gate/mixed", Warning, "a rule mixes stack-string and other patterns, so --arch-gate is not applied to it"},
	{"gate/unavailable", Warning, "an architecture has no header form in the chosen file formats, so its gate is not applied (or a rule of parts is left out)"},
	{"gate/unused", Warning, "--arch-gate was given but the run has no stack-string pipelines"},
	{"hash/chance", "info|warning", "4-byte hash values left out: one alone matches by chance about once per 4 GB"},
	{"hash/condition", Info, "a hash rule counts its 4-byte values two at a time, from two names under one algorithm"},
	{"input/floss", Info, "how many strings --from-floss took from a FLOSS result document, and the set and architectures it chose"},
	{"input/hash-line", Info, "lines of a file or of standard input that start with # are taken as strings; # is a comment only in a built-in list"},
	{"input/non-ascii", Info, "the input has characters outside ASCII and is read as UTF-8; give code-page bytes with --hex"},
	{"input/not-utf8", Warning, "the input has bytes outside ASCII and is not valid UTF-8; it is taken as bytes"},
	{"input/trimmed", Info, "white space at the ends of input lines is not part of the string; give it with -s or --hex"},
	{"lint/modifier", Warning, "a pipeline spells out by hand what a YARA-X modifier does more cheaply"},
	{"output/atoms", Error, "the rules hold more atoms than YARA-X compiles at once and cannot be divided further; nothing written"},
	{"output/resplit", Warning, "YARA-X refused a divided file, so the rules were divided again at a lower --max-atoms"},
	{"output/split", "warning|error", "the rules were divided into several files (warning); without -o and outside JSON there is nowhere to put them (error)"},
	{"output/unwritable", Error, "the JSON report could not be written to -o; it is on standard output instead, with the rules as rejected"},
	{"pattern/duplicate", Info, "the same pattern as another; merged"},
	{"pattern/empty", Error, "the pattern is empty"},
	{"pattern/low-quality", Info, "a pattern scored below --min-quality; dropped"},
	{"pattern/render", Error, "a pattern could not be written as YARA-X"},
	{"pattern/short", Warning, "a very short pattern: expect many matches"},
	{"pipeline/apply", "info|warning", "a step could not be applied to this input; that variant is skipped"},
	{"pipeline/bytes-as-characters", Info, "a character step got bytes that are no longer UTF-8 and takes each byte as one character"},
	{"pipeline/invalid", Error, "the pipeline cannot be parsed or its steps cannot stand in that order"},
	{"pipeline/limit", Info, "a step's output matches only under a stated limit (alignment, position); read the pattern's limit"},
	{"pipeline/unchanged", Info, "the pipeline leaves this input as it is, or as a plain XOR the xor modifier already covers; skipped"},
	{"pipeline/variants-skipped", "info|warning", "some variants of the earlier steps could not go through a step and were left out"},
	{"pipeline/wide-fullword", Warning, "fullword on non-ASCII UTF-16LE text checks only the character after the text"},
	{"pipeline/xor-case", Info, "XOR key 0x20 only swaps the case of letters, and --no-xor-case asked to leave it out of a range"},
	{"rule/none", Error, "no patterns were generated for these inputs and pipelines; nothing written"},
	{"rule/parts", Info, "a rule that fires on any of its patterns held more than 2,000 and was written as several rules, which YARA-X compiles much faster"},
	{"rule/split", Warning, "a rule held too many atoms or patterns and was divided into several rules"},
	{"rule/split-count", Error, "a divided rule cannot keep --condition N; use --condition any, raise --max-atoms or narrow the run"},
	{"scan/slow", Warning, "many patterns under a full xor range, which YARA-X scans slowly and which divide the rules over more files; such sets are for the strings of one sample"},
	{"selftest/condition", Error, "a rule did not fire on a file holding a sample of each pattern its condition needs"},
	{"selftest/miss", Error, "a pattern did not match a sample built from its own bytes"},
	{"selftest/untested", Warning, "patterns with no sample to scan, or a condition with too few samples to stand in one file: compiled but not self-tested"},
	{"stack/partial", Warning, "a stack-string pattern holds only part of the string"},
	{"stack/partial-set", Info, "stack-string patterns of a set that hold only part of the string, kept"},
	{"stack/parts-condition", Warning, "a stack string written as parts is left out under --condition other than any; generate it in a run of its own"},
	{"stack/parts-incomplete", Info, "one part of a stack string cannot be written, so none of the parts is"},
	{"usage/invalid", Error, "bad flags or arguments"},
	{"validate/failed", Error, "YARA-X could not run, compile or scan the rules, or a file given to check could not be read"},
	{"validate/skipped", "warning|error", "YARA-X was not found, so the rules are unchecked; an error under --validate yara-x, --yara-x or CEREBRO_YARA_X"},
}
