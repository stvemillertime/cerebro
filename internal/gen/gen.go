// Package gen turns inputs and pipelines into rules.
package gen

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Input is one value to mutate.
type Input struct {
	Value []byte
	Name  string // used in identifiers and comments
	Hex   bool   // raw bytes given as hex; Name already says so
}

// Grouping modes: how patterns are divided into rules.
const (
	PerFamily   = "per-family"
	PerPipeline = "per-pipeline"
	PerInput    = "per-input"
	Combined    = "combined"
)

// Groupings lists the valid grouping modes.
var Groupings = []string{PerFamily, PerPipeline, PerInput, Combined}

// Options controls generation.
type Options struct {
	Inputs      []Input
	Pipelines   []string
	SetCount    int    // the first SetCount of Pipelines came from a set (--set), the rest were asked for one by one (-t)
	Grouping    string // default per-family
	Prefix      string // default "cerebro"
	Name        string // rule name for combined grouping
	Condition   string // any | all | N
	PE          bool
	ELF         bool
	MachO       bool
	MaxFilesize string
	Tags        []string
	Author      string
	Description string
	Date        string
	Meta        [][2]string
	NoComments  bool
	NoDedupe    bool
	MinQuality  string
	MaxPatterns int      // 0 = no budget; over it the run stops and makes no rules
	CountOnly   bool     // count and size the patterns without keeping them, for estimate: a Pattern has only Pipeline, Family, Arch and Atoms, and many are one
	Archs       []string // keep only stack-string pipelines for these architectures; empty keeps all
	ArchGate    bool     // gate each stack-string rule on a file header naming its architecture
	MaxAtoms    int      // estimated YARA-X atoms per output file; 0 = one file whatever its size
	NoXorCase   bool     // leave key 0x20 out of ranges of single-byte XOR keys over the text itself: under it letters only change case
}

// Source records an input/pipeline pair that produced a pattern.
type Source struct {
	Input    string `json:"input"`
	Pipeline string `json:"pipeline"`
}

// Pattern is one generated pattern with its provenance.
type Pattern struct {
	ID       string     `json:"id"`
	Rule     string     `json:"rule"`
	Input    string     `json:"input"`
	Pipeline string     `json:"pipeline"`
	Family   string     `json:"family"`
	Variant  string     `json:"variant,omitempty"`
	Kind     string     `json:"kind"`
	Arch     string     `json:"arch,omitempty"`
	Align    string     `json:"align"`
	Limit    string     `json:"limit,omitempty"` // where the pattern can match, when narrower than align says
	Rendered string     `json:"rendered"`
	Gloss    string     `json:"-"` // a hex pattern's bytes as ASCII, when part of the input reads in them
	Noise    Noise      `json:"noise"`
	Atoms    int        `json:"atoms"` // what the pattern costs a scan: the estimate of the atoms YARA-X searches for; see ir.Pattern.Atoms
	Sources  []Source   `json:"sources"`
	IR       ir.Pattern `json:"-"`
	Samples  [][]byte   `json:"-"`
	// Group names the group a pattern is one part of: the identifier its parts share. The
	// rule counts a group only when every part is found within Span bytes of one of them.
	Group string `json:"group,omitempty"`
	Span  int    `json:"span,omitempty"`
	// chance marks a bare hash value of 4 bytes, which turns up by chance about once in
	// every 4 GB: it is written only in a rule that needs two patterns or more.
	chance bool
	// either is the same for the patterns that are one pattern written as several (see
	// pipeline.Output.Either), and empty for any other. A condition that counts patterns
	// counts them as one.
	either string
}

// Rule is one generated rule.
type Rule struct {
	Name      string      `json:"name"`
	Tags      []string    `json:"tags,omitempty"`
	Meta      [][2]string `json:"-"`
	Condition string      `json:"condition"`
	Atoms     int         `json:"atoms"` // estimate of the atoms YARA-X extracts; see ir.Pattern.Atoms
	Patterns  []*Pattern  `json:"-"`
	IDs       []string    `json:"patterns"`
	// Counted is set for a rule whose condition counts its patterns (--condition all or
	// a number), for the self-test of the condition.
	Counted *Counted `json:"-"`
}

// Counted is the count in a rule's condition.
type Counted struct {
	Body  string     // the count alone, without what the condition asks of the file: "all of them", "2 of (...)"
	Need  int        // how many of Units it needs
	Units [][]string // the rule's patterns as the count counts them: the patterns that are one pattern written as several are one unit
}

// File is a group of rules that YARA-X can compile together.
type File struct {
	Rules       []*Rule
	Atoms       int
	Diagnostics []diag.Diagnostic // what is said of these rules: how they were divided, their conditions
}

// Result is everything a run produced.
type Result struct {
	Rules       []*Rule
	Files       []*File // the rules in order, divided so that each file stays under Options.MaxAtoms
	Patterns    []*Pattern
	Over        bool // the run stopped over the pattern budget: no rules, no patterns
	Diagnostics []diag.Diagnostic
}

func addUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func align(pl *pipeline.Pipeline) string {
	a := transform.AlignAny
	for _, s := range pl.Steps {
		if s.T.Align == transform.AlignStart {
			a = s.T.Align
		}
	}
	return a
}

// gloss returns a pattern's bytes as ASCII for its comment, when the pattern is text that
// is written in hex and four bytes in a row of the input stand in it unchanged: an
// instruction in front of the string, or pushes of its pieces. Hex hides what a reader
// could have read there. Encoded bytes that happen to be letters are not worth showing.
func gloss(p ir.Pattern, input []byte) string {
	g := p.Gloss()
	if g == "" {
		return ""
	}
	for i := 0; i+4 <= len(input); i++ {
		if bytes.Contains(p.Value, input[i:i+4]) {
			return g
		}
	}
	return ""
}

// dedupeKey is equal for two patterns that match the same bytes. That is more than equal
// source text: under the full xor modifier a value and the same value XORed with a constant
// match alike, and two base64 alphabets match alike when the encoded string uses none of
// the characters they differ in.
func dedupeKey(p ir.Pattern, rendered string) string {
	if p.Kind != ir.Text || len(p.Value) == 0 {
		return rendered
	}
	if p.Has(ir.Nocase) {
		rendered = strings.ToLower(rendered)
	}
	if m, ok := p.Mod(ir.Xor); ok && m.Min == 0 && m.Max == 255 && !p.Has(ir.Wide) { // xor follows wide, so a wide value does not shift by a constant
		q := p
		q.Value = make([]byte, len(p.Value))
		for i, b := range p.Value {
			q.Value[i] = b ^ p.Value[0]
		}
		if r, err := q.Render(); err == nil {
			return "xor\x00" + r
		}
		return rendered
	}
	for _, kind := range []string{ir.Base64, ir.Base64Wide} {
		m, ok := p.Mod(kind)
		if !ok || p.Has(ir.Base64) && p.Has(ir.Base64Wide) || p.Has(ir.Nocase) {
			continue
		}
		data := p.Value
		if p.Has(ir.Wide) {
			if p.Has(ir.Ascii) {
				return rendered // two plaintext forms: keep the source text as the key
			}
			data = make([]byte, 0, 2*len(p.Value))
			for _, b := range p.Value {
				data = append(data, b, 0)
			}
		}
		alphabet := m.Alphabet
		if alphabet == "" {
			alphabet = ir.StdBase64
		}
		key := kind
		for _, enc := range transform.Base64Offsets(data, alphabet) {
			key += "\x00" + string(enc)
		}
		for _, o := range ir.SortMods(p.Mods) {
			if o.Kind != kind && o.Kind != ir.Wide {
				key += "\x00" + o.String()
			}
		}
		return key
	}
	return rendered
}

// anchorTries is how many places the first part of a group is looked at. The condition
// can't loop over every match of a pattern without YARA-X calling the loop slow, so it
// loops over a fixed number: a group is missed only in a file where the part chosen, the
// one with the most fixed bytes, is found this many times before the string is built.
const anchorTries = 1024

// addGroup adds the outputs of one group to b, the rule made for it, as patterns named
// id_p0, id_p1, … It adds all of them or none.
func addGroup(o Options, b *ruleBuild, id string, outs []pipeline.Output, pattern func(*ruleBuild, string, pipeline.Output, string, Noise) *Pattern, note func(diag.Diagnostic, *ruleBuild)) {
	if c := strings.TrimSpace(o.Condition); c != "" && c != "any" {
		note(diag.New(diag.Warning, "stack/parts-condition",
			"left out: its %d patterns are the parts of one string and count together, and --condition %s counts patterns one by one. Generate it in a run of its own without --condition", len(outs), c), nil)
		return
	}
	rendered := make([]string, len(outs))
	var whole []ir.HexToken
	for i, out := range outs {
		bad := false
		for _, d := range out.Diagnostics {
			note(d, b)
			bad = bad || d.Severity == diag.Error
		}
		r, err := out.Pattern.Render()
		if err != nil {
			note(diag.New(diag.Error, "pattern/render", "%v", err), nil)
			bad = true
		}
		if bad {
			note(diag.New(diag.Info, "stack/parts-incomplete", "one part can't be written, so none of the %d is", len(outs)), b)
			return
		}
		rendered[i] = r
		whole = append(whole, out.Pattern.Tokens...)
	}
	// Rated as one pattern: a part alone is one instruction, and never counts alone.
	noise := Score(ir.Pattern{Kind: ir.Hex, Tokens: whole})
	if o.MinQuality != "" && qualityRank(noise.Quality) < qualityRank(o.MinQuality) {
		note(diag.New(diag.Info, "pattern/low-quality", "dropped (%s): %s", noise.Quality, strings.Join(noise.Reasons, "; ")), b)
		return
	}
	group := b.ids.allocate(id)
	for i, out := range outs {
		p := pattern(b, fmt.Sprintf("%s_p%d", group, i), out, rendered[i], noise)
		if !o.CountOnly {
			p.Group, p.Span = group, out.Span
		}
	}
}

// fixedBytes counts the bytes of a hex pattern that are fixed in every alternative.
func fixedBytes(tokens []ir.HexToken) int {
	n := 0
	for _, t := range tokens {
		switch t.T {
		case ir.TByte:
			n++
		case ir.TAlt:
			least := -1
			for _, o := range t.Options {
				if c := fixedBytes(o); least < 0 || c < least {
					least = c
				}
			}
			n += max(least, 0)
		}
	}
	return n
}

// groupClause gives the condition of a rule that holds one group, "" for any other rule:
// every part found, and all of them within the span of one place the anchor part is found
// at. A loop over all the patterns with `$ in (range)` holds when each has a match in the
// range.
func groupClause(patterns []*Pattern) string {
	if len(patterns) == 0 || patterns[0].Group == "" {
		return ""
	}
	anchor := patterns[0]
	for _, p := range patterns {
		if fixedBytes(p.IR.Tokens) > fixedBytes(anchor.IR.Tokens) {
			anchor = p
		}
	}
	if len(patterns) == 1 {
		return "all of them"
	}
	at := "@" + anchor.ID[1:]
	return fmt.Sprintf("all of them and for any i in (1..%d) : (for all of them : ($ in (%s[i] - %d..%s[i] + %d)))", anchorTries, at, anchor.Span, at, anchor.Span)
}

// setHash names a set of inputs: eight hex digits that are the same for the same values in
// any order, and with any value given twice.
func setHash(inputs []Input) string {
	values := make([]string, 0, len(inputs))
	for _, in := range inputs {
		values = append(values, string(in.Value))
	}
	slices.Sort(values)
	values = slices.Compact(values)
	h := fnv.New32a()
	for _, v := range values {
		fmt.Fprintf(h, "%d:", len(v))
		h.Write([]byte(v))
	}
	return fmt.Sprintf("%08x", h.Sum32())
}

// SlowXorPatterns is how many patterns under a wide xor range a run may hold before it
// warns (scan/slow). YARA-X scans a rules file that holds such patterns about six times
// slower than one that holds none, and takes 256 atoms for each, so they fill a file fast
// and the rules are divided over several, each a scan of its own. Measured over 1.4 GB:
// the decoded set for 20 names is 69,000 such patterns in 6 files and 50 CPU seconds,
// against 4 for the default set. 20,000 is the decoded set for 5 names.
const SlowXorPatterns = 20_000

// wideXor reports whether a pattern is under an xor modifier that takes half the keys or
// more: every key, or the upper part of a range written in two.
func wideXor(p ir.Pattern) bool {
	for _, m := range p.Mods {
		if m.Kind == ir.Xor && m.Max-m.Min >= 127 {
			return true
		}
	}
	return false
}

// MaxRulePatterns is the most patterns YARA-X accepts in one rule ("too many patterns in a
// rule", E035, above it).
const MaxRulePatterns = 100_000

// RulePatterns is the most patterns one rule holds when it fires on any one of them.
// YARA-X takes time that grows with the square of the patterns in one rule to compile
// it: 100,000 patterns compile in under a second as rules of 2,000 and in eight as five
// rules of 20,000. A rule that fires on any of its patterns is the same as several that
// each fire on any of theirs, so such a rule is written as parts of this size. A rule
// whose condition counts patterns across the whole rule is not: --condition all or N,
// the two-of-one-algorithm condition of 4-byte hash values, and the parts of one string.
const RulePatterns = 2000

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// archGate builds the header check for a rule whose patterns are all stack-string
// patterns: the file must name one of their architectures. It returns "" when no gate
// applies, with a warning saying why. A rule of parts (see groupClause) is gated with or
// without --arch-gate: each part is a common instruction or two, and a data table or
// another processor's code holds them all near each other (MIPS's li 'u' is 24 08 00 75,
// which is also x86's cmp dword [esp+8], 0; jnz). Its gate also names the architectures
// folded into it (see foldTwins), and skip says to leave out a parts rule that no header
// of the chosen formats can name.
func archGate(o Options, r *Rule, folded map[string][]string) (gate string, skip bool, ds []diag.Diagnostic) {
	parts := len(r.Patterns) > 0
	for _, p := range r.Patterns {
		parts = parts && p.Group != ""
	}
	if !o.ArchGate && !parts {
		return "", false, nil
	}
	var archs []string
	plain := false
	for _, p := range r.Patterns {
		if p.Arch == "" {
			plain = true
		} else {
			archs = addUnique(archs, p.Arch)
			if !o.ArchGate {
				for _, t := range folded[p.Arch] {
					archs = addUnique(archs, t)
				}
			}
		}
	}
	if len(archs) == 0 {
		return "", false, nil
	}
	warn := func(code, format string, args ...any) []diag.Diagnostic {
		d := diag.New(diag.Warning, code, format, args...)
		d.Rule = r.Name
		return []diag.Diagnostic{d}
	}
	if plain {
		return "", false, warn("gate/mixed", "the rule also holds patterns that are not tied to an architecture, so the architecture gate is not applied to it; --group per-family keeps them apart")
	}
	pe, elf, macho := o.PE, o.ELF, o.MachO
	if !pe && !elf && !macho {
		pe, elf, macho = true, true, true
	}
	var terms, missing []string
	for _, id := range archs {
		a, _ := arch.Get(id)
		if g := a.Gate(pe, elf, macho); g != "" {
			terms = append(terms, g)
		} else {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		if parts {
			return "", true, warn("gate/unavailable", "%s has no header form in the selected file format(s), and a rule of parts is written only with one, so it is left out", strings.Join(missing, ", "))
		}
		return "", false, warn("gate/unavailable", "%s has no header form in the selected file format(s), so the architecture gate is not applied", strings.Join(missing, ", "))
	}
	if len(terms) == 1 {
		return terms[0], false, nil
	}
	return "(" + strings.Join(terms, " or ") + ")", false, nil
}

// ConditionOK reports whether c is a condition Options takes: any, all or a positive number.
func ConditionOK(c string) bool {
	_, _, d := condition(Options{Condition: c}, nil, false, "", "")
	return d == nil
}

// counted gives the patterns of a rule as a condition that counts them does: each on its
// own, and the patterns that are one pattern written as several together, since a string
// is found under one of them and never under all. divided says whether any are.
func counted(patterns []*Pattern) (us [][]string, divided bool) {
	at := map[string]int{}
	for _, p := range patterns {
		if i, ok := at[p.either]; ok && p.either != "" {
			us[i] = append(us[i], p.ID)
			divided = true
			continue
		}
		at[p.either] = len(us)
		us = append(us, []string{p.ID})
	}
	return us, divided
}

// countOf writes "q of" what counted gave: of them, when each pattern counts on its own,
// and otherwise of a list in which the patterns that count as one are joined by or.
func countOf(q string, us [][]string, divided bool) string {
	if !divided {
		return q + " of them"
	}
	terms := make([]string, len(us))
	for i, u := range us {
		if terms[i] = u[0]; len(u) > 1 {
			terms[i] = "(" + strings.Join(u, " or ") + ")"
		}
	}
	return q + " of (" + strings.Join(terms, ", ") + ")"
}

// condition writes a rule's condition. us is its patterns as counted gives them; nil when
// only the form of --condition is being checked.
func condition(o Options, us [][]string, divided bool, archGate string, group string) (cond string, count *Counted, d *diag.Diagnostic) {
	body := "any of them"
	switch c := strings.TrimSpace(o.Condition); c {
	case "", "any":
		if group != "" { // a rule that holds one group: all its parts, near each other
			body = group
		}
	case "all":
		body = countOf("all", us, divided)
		count = &Counted{Body: body, Need: len(us), Units: us}
	default:
		var k int
		if _, err := fmt.Sscanf(c, "%d", &k); err != nil || k < 1 || fmt.Sprint(k) != c {
			w := diag.New(diag.Error, "condition/invalid", "condition must be any, all or a positive number, got %q", c)
			return body, nil, &w
		}
		if us != nil && k > len(us) {
			one := ""
			if divided {
				one = " (the key ranges an xor pattern is written in count as one, as a string is under one key)"
			}
			w := diag.New(diag.Warning, "condition/unreachable", "condition needs %d patterns but the rule has only %d, so it can never match%s", k, len(us), one)
			d = &w
		}
		body = countOf(fmt.Sprint(k), us, divided)
		count = &Counted{Body: body, Need: k, Units: us}
	}
	var gates []string
	var magics []string // read big-endian, so that the number reads as the bytes in the file
	if o.PE {
		magics = append(magics, "uint16be(0) == 0x4d5a")
	}
	if o.ELF {
		magics = append(magics, "uint32be(0) == 0x7f454c46")
	}
	if o.MachO {
		magics = append(magics, "uint32be(0) == 0xfeedface", "uint32be(0) == 0xfeedfacf", "uint32be(0) == 0xcefaedfe", "uint32be(0) == 0xcffaedfe",
			"(uint32be(0) == 0xcafebabe and uint32be(4) < 45)") // a fat binary's count of architectures; a Java class file has the same magic and a version of 45 or more there
	}
	if archGate != "" {
		gates = append(gates, archGate) // it checks the format's magic itself
	} else if len(magics) == 1 {
		gates = append(gates, magics[0])
	} else if len(magics) > 1 {
		gates = append(gates, "("+strings.Join(magics, " or ")+")")
	}
	if o.MaxFilesize != "" {
		gates = append(gates, "filesize < "+o.MaxFilesize)
	}
	if len(gates) == 0 {
		return body, count, d
	}
	return strings.Join(gates, " and ") + " and " + body, count, d
}

func quoteList(items []string) string {
	q := make([]string, 0, 3)
	for i, s := range items {
		if i == 3 {
			break
		}
		q = append(q, "'"+s+"'")
	}
	switch {
	case len(items) > 3:
		return fmt.Sprintf("%s and %d more", strings.Join(q, ", "), len(items)-3)
	case len(q) > 1:
		return strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
	}
	return strings.Join(q, "")
}

// foldTwins applies --arch, and then leaves out a stack-string pipeline whose architecture
// has a twin when the same pipeline for the twin is in the run. The two give the same
// patterns, so the twin's rule stands for both. A pipeline is kept when a header gate
// tells the two apart or when --arch names its architecture. It returns the pipelines
// that are left and, for each architecture that stands for others, their ids.
func foldTwins(o Options, pls []*pipeline.Pipeline, res *Result) ([]*pipeline.Pipeline, map[string][]string) {
	var kept []*pipeline.Pipeline
	texts := map[string]bool{}
	var dropped []string
	for _, pl := range pls {
		if pl.Arch != "" && len(o.Archs) > 0 && !contains(o.Archs, pl.Arch) {
			dropped = append(dropped, pl.Text)
			continue
		}
		kept = append(kept, pl)
		texts[pl.Text] = true
	}
	if len(dropped) > 0 {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Info, "arch/filtered",
			"--arch %s left out %d stack-string pipeline(s) for other architectures: %s", strings.Join(o.Archs, ","), len(dropped), quoteList(dropped)))
	}
	// An architecture that --arch names and no pipeline is for: the run was asked for its
	// stack strings and writes none.
	var unused []string
	for _, id := range o.Archs {
		if !slices.ContainsFunc(kept, func(pl *pipeline.Pipeline) bool { return pl.Arch == id }) {
			unused = append(unused, id)
		}
	}
	if len(unused) > 0 {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Warning, "arch/unused",
			"--arch %s: this run has no stack-string pipeline for %s, so no rule is written for it; --set stack, or the default set, has them",
			strings.Join(o.Archs, ","), strings.Join(unused, ", ")))
	}
	if o.ArchGate {
		stack := false
		for _, pl := range kept {
			stack = stack || pl.Arch != ""
		}
		if !stack {
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Warning, "gate/unused",
				"--arch-gate applies only to stack-string rules, and this run has no stack-string pipelines"))
		}
	}
	if o.ArchGate {
		return kept, nil
	}
	folded := map[string][]string{}
	out := kept[:0:0]
	for _, pl := range kept {
		a, ok := arch.Get(pl.Arch)
		if !ok || a.Twin == "" || contains(o.Archs, a.ID) || !texts[twinText(pl.Text, a.ID, a.Twin)] {
			out = append(out, pl)
			continue
		}
		if !contains(folded[a.Twin], a.ID) {
			folded[a.Twin] = append(folded[a.Twin], a.ID)
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Info, "arch/folded",
				"stack_%s gives the same patterns as stack_%s, so it is not written: the %s rule stands for both. --arch-gate tells them apart, and --arch %s keeps it",
				a.ID, a.Twin, a.Twin, a.ID))
		}
	}
	return out, folded
}

// twinText rewrites a pipeline's text to name the step stack_<to> in place of stack_<id>.
func twinText(text, id, to string) string {
	from := "stack_" + id
	var b strings.Builder
	for {
		i := strings.Index(text, from)
		if i < 0 {
			break
		}
		end := i + len(from)
		b.WriteString(text[:i])
		if (i == 0 || !identByte(text[i-1])) && (end == len(text) || !identByte(text[end])) {
			b.WriteString("stack_" + to)
		} else {
			b.WriteString(from)
		}
		text = text[end:]
	}
	b.WriteString(text)
	return b.String()
}

func identByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func meta(o Options, patterns []*Pattern, refsOf map[string][]string, folded map[string][]string) [][2]string {
	var m [][2]string
	var pipes, ins, refs []string
	for _, p := range patterns {
		pipes, ins = addUnique(pipes, p.Pipeline), addUnique(ins, p.Input)
		for _, r := range refsOf[p.Pipeline] {
			refs = addUnique(refs, r)
		}
	}
	if o.Author != "" {
		m = append(m, [2]string{"author", o.Author})
	}
	desc := o.Description
	if desc == "" {
		target := "files"
		switch {
		case o.PE && !o.ELF && !o.MachO:
			target = "PE files"
		case o.ELF && !o.PE && !o.MachO:
			target = "ELF files"
		case o.MachO && !o.PE && !o.ELF:
			target = "Mach-O files"
		}
		desc = fmt.Sprintf("Looks for %s containing %s in mutated or encoded form. Methodology rule: labels a technique, not a verdict.", target, quoteList(ins))
	}
	m = append(m, [2]string{"description", desc}, [2]string{"date", o.Date})
	for _, r := range refs {
		m = append(m, [2]string{"reference", r})
	}
	m = append(m, o.Meta...)
	// A rule that stands for a twin architecture names every architecture it covers.
	var archs []string
	stands := false
	for _, p := range patterns {
		if p.Arch != "" && !contains(archs, p.Arch) {
			archs = append(archs, p.Arch)
			for _, t := range folded[p.Arch] {
				archs, stands = addUnique(archs, t), true
			}
		}
	}
	if stands {
		m = append(m, [2]string{"cerebro_arch", strings.Join(archs, ", ")})
	}
	listed := strings.Join(pipes, "; ")
	if len(pipes) > 12 {
		listed = fmt.Sprintf("%s; and %d more", strings.Join(pipes[:12], "; "), len(pipes)-12)
	}
	return append(m, [2]string{"cerebro_version", Version}, [2]string{"cerebro_pipeline", listed})
}

// nonASCII is the remark for a string with bytes outside ASCII: how the run reads it, and
// what it does not cover. Bytes given with --hex are bytes and need none.
func nonASCII(in Input) []diag.Diagnostic {
	if in.Hex || !transform.NonASCII(in.Value) {
		return nil
	}
	d := diag.New(diag.Info, "input/non-ascii",
		"the string has characters outside ASCII and is read as UTF-8: mutations of bytes work on its UTF-8 bytes, and those of characters (wide, utf16le, uesc, vbachr and the like) on its characters. "+
			"A program that holds it in a code page (é is the one byte e9 in Windows-1252) has other bytes: give those with --hex")
	if !utf8.Valid(in.Value) {
		d = diag.New(diag.Warning, "input/not-utf8",
			"the string has bytes outside ASCII and is not valid UTF-8 (text saved in a code page reads like this): it is taken as bytes, and a mutation of characters (wide, utf16le, uesc, vbachr and the like) takes each byte as one character, as a conversion from Latin-1 does. "+
				"For the characters it stands for, save the text as UTF-8")
	}
	d.Input = in.Name
	return []diag.Diagnostic{d}
}
