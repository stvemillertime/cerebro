// Package gen turns inputs and pipelines into rules.
package gen

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"hash/fnv"
	"math"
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
	MaxPatterns int             // 0 = no budget; over it the run stops and makes no rules
	CountOnly   bool            // count and size the patterns without keeping them, for estimate: a Pattern has only Pipeline, Family, Arch and Atoms, and many are one
	Archs       []string        // keep only stack-string pipelines for these architectures; empty keeps all
	ArchGate    bool            // gate each stack-string rule on a file header naming its architecture
	MaxAtoms    int             // estimated YARA-X atoms per output file; 0 = one file whatever its size
	FileKeys    []transform.Key // the keys of --keys-file, for the cipher steps that take a key set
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
}

// File is a group of rules that YARA-X can compile together.
type File struct {
	Rules []*Rule
	Atoms int
}

// Result is everything a run produced.
type Result struct {
	Rules       []*Rule
	Files       []*File // the rules in order, divided so that each file stays under Options.MaxAtoms
	Patterns    []*Pattern
	Over        bool // the run stopped over the pattern budget: no rules, no patterns
	Diagnostics []diag.Diagnostic
}

type ruleBuild struct {
	rule *Rule
	ids  allocator
	seen map[string]*Pattern
	sums map[[16]byte]struct{} // a counting run: the patterns seen, by a digest of their text
}

// leanKey is what a counting run keeps of a pattern.
type leanKey struct {
	pl    *pipeline.Pipeline
	atoms int
	group bool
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
		if s.T.Align == transform.AlignBlock || (s.T.Align == transform.AlignStart && a == transform.AlignAny) {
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

// Generate runs every pipeline over every input and groups the patterns into rules.
func Generate(o Options) *Result {
	res := &Result{}
	if o.Grouping == "" {
		o.Grouping = PerFamily
	}
	if o.Prefix == "" {
		o.Prefix = "cerebro"
	}
	var pls []*pipeline.Pipeline
	seenPl := map[string]bool{}
	for _, text := range o.Pipelines {
		pl, err := pipeline.ResolveWithKeys(text, o.FileKeys)
		if err != nil {
			d := diag.New(diag.Error, "pipeline/invalid", "%v", err)
			d.Pipeline = text
			res.Diagnostics = append(res.Diagnostics, d)
			continue
		}
		if !seenPl[pl.Text] {
			seenPl[pl.Text] = true
			res.Diagnostics = append(res.Diagnostics, pl.Hints...)
			pls = append(pls, pl)
		}
	}
	// Rule names say what the rules were made from, so that the files of two runs compile
	// together. A lone input is named in every rule, in its own case:
	// cerebro_str_VirtualAlloc_stack_arm. Several inputs are named by a hash of the set:
	// cerebro_set_1a2b3c4d_stack_arm.
	prefix := o.Prefix
	if len(o.Inputs) == 1 && o.Grouping != PerInput {
		in := o.Inputs[0]
		kind := "_str_"
		if in.Hex {
			kind = "_"
		}
		prefix += kind + Sanitize(in.Name)
	} else if len(o.Inputs) > 1 && o.Grouping != PerInput {
		prefix += "_set_" + setHash(o.Inputs)
	}
	pls, folded := foldTwins(o, pls, res)
	names := allocator{}
	builds := map[string]*ruleBuild{}
	refsOf := map[string][]string{} // pipeline text → the sources its steps cite
	var order []*ruleBuild
	// kept counts the patterns as they are made. Over the budget the run stops: the inputs
	// and pipelines that are left are not run to learn a number, which is what estimate
	// is for, and nothing that was made is kept.
	kept := 0
	lean := map[leanKey]*Pattern{}
	var stopped string
inputs:
	for ii, in := range o.Inputs {
		res.Diagnostics = append(res.Diagnostics, nonASCII(in)...)
		for pi, pl := range pls {
			var base string
			switch o.Grouping {
			case PerPipeline:
				base = prefix + "_" + pl.Ident
			case PerInput:
				base = o.Prefix + "_" + Sanitize(in.Name)
			case Combined:
				base = o.Name
				if base == "" {
					base = prefix
				}
			default:
				base = prefix + "_" + pl.Family
			}
			// What the outputs have to say comes after what the run says of all of them,
			// and the run says it last.
			var said []diag.Diagnostic
			note := func(d diag.Diagnostic, rule string) {
				if o.CountOnly && d.Severity == diag.Info {
					return // a counting run reports no notes, and there can be one for every pattern
				}
				d.Input, d.Pipeline, d.Rule = in.Name, pl.Text, rule
				said = append(said, d)
			}
			build := func(base, key string) *ruleBuild {
				if o.Grouping == PerInput {
					key += "\x00" + in.Name // two inputs can sanitise to the same name
				}
				b := builds[key]
				if b == nil {
					b = &ruleBuild{rule: &Rule{Name: names.allocate(RuleName(base)), Tags: o.Tags}, ids: allocator{}, seen: map[string]*Pattern{}, sums: map[[16]byte]struct{}{}}
					builds[key] = b
					order = append(order, b)
				}
				return b
			}
			limitOf := func(out pipeline.Output) string {
				if out.Limit != "" {
					return out.Limit
				}
				switch align(pl) { // the general statement, when the mutation gives no more exact one
				case transform.AlignStart:
					return "only at the start of the encoded data"
				case transform.AlignBlock:
					return "only on a cipher block boundary"
				}
				return ""
			}
			pattern := func(b *ruleBuild, id string, out pipeline.Output, rendered string, noise Noise) *Pattern {
				kept++
				if o.CountOnly {
					// All that is counted of a pattern is its rule, its pipeline and its atoms:
					// the patterns alike in those are one Pattern, listed once for each.
					k := leanKey{pl, out.Pattern.Atoms(), out.Group != 0}
					p := lean[k]
					if p == nil {
						p = &Pattern{Pipeline: pl.Text, Family: pl.Family, Arch: pl.Arch, Atoms: k.atoms}
						if k.group {
							p.Group = "group"
						}
						lean[k] = p
					}
					b.rule.Patterns = append(b.rule.Patterns, p)
					return p
				}
				kind := out.Pattern.Kind
				if out.Pattern.WrittenAsHex() { // the form in the rule, which for text with unprintable bytes is hex
					kind = ir.Hex
				}
				p := &Pattern{ID: b.ids.allocate(id), Rule: b.rule.Name, Input: in.Name, Pipeline: pl.Text, Family: pl.Family, Variant: out.Variant,
					Kind: kind, Arch: pl.Arch, Align: align(pl), Limit: limitOf(out), Rendered: rendered, Noise: noise, Atoms: out.Pattern.Atoms(), Sources: []Source{{in.Name, pl.Text}},
					IR: out.Pattern, Samples: out.Samples, Gloss: gloss(out.Pattern, in.Value)}
				b.rule.Patterns = append(b.rule.Patterns, p)
				b.rule.IDs = append(b.rule.IDs, p.ID)
				return p
			}
			var b *ruleBuild // made when the first pattern is: a run that gives none makes no rule
			one := func(out pipeline.Output, id string) {
				if b == nil {
					b = build(base, base)
				}
				bad := false
				for _, d := range out.Diagnostics {
					note(d, b.rule.Name)
					bad = bad || d.Severity == diag.Error
				}
				if bad {
					return
				}
				rendered, err := out.Pattern.Render()
				if err != nil {
					note(diag.New(diag.Error, "pattern/render", "%v", err), "")
					return
				}
				var noise Noise
				if !o.CountOnly || o.MinQuality != "" {
					noise = Score(out.Pattern)
				}
				if o.MinQuality != "" && qualityRank(noise.Quality) < qualityRank(o.MinQuality) {
					note(diag.New(diag.Info, "pattern/low-quality", "dropped (%s): %s", noise.Quality, strings.Join(noise.Reasons, "; ")), b.rule.Name)
					return
				}
				key := dedupeKey(out.Pattern, rendered)
				if o.CountOnly { // the same patterns are one, as in a full run, and their text is not kept to tell
					sum := sha256.Sum256([]byte(key))
					if _, dup := b.sums[[16]byte(sum[:16])]; !dup || o.NoDedupe {
						b.sums[[16]byte(sum[:16])] = struct{}{}
						pattern(b, id, out, rendered, noise)
					}
					return
				}
				if first := b.seen[key]; first != nil && !o.NoDedupe {
					first.Sources = append(first.Sources, Source{in.Name, pl.Text})
					note(diag.New(diag.Info, "pattern/duplicate", "same pattern as %s, merged", first.ID), b.rule.Name)
					return
				}
				b.seen[key] = pattern(b, id, out, rendered, noise)
			}
			made := false
			ds := pl.Each(in.Value, in.Hex, func(outs []pipeline.Output) bool {
				made = true
				out := outs[0]
				id := "$" + Sanitize(in.Name) + "_" + pl.Ident
				if out.Variant != "" {
					id += "_" + out.Variant
				}
				if out.Group == 0 {
					one(out, id)
				} else {
					// The parts of a group are one string: they go in together or not at all,
					// into a rule of their own, whose condition ties them together.
					// The rule is named for the input and the pipeline, whatever the grouping:
					// cerebro_str_VirtualAlloc_stack_arm64_parts.
					name := prefix
					switch {
					case o.Grouping == PerInput:
						name = o.Prefix + "_" + Sanitize(in.Name)
					case o.Grouping == Combined && o.Name != "":
						name = o.Name + "_" + Sanitize(in.Name)
					case len(o.Inputs) > 1:
						name += "_" + Sanitize(in.Name)
					}
					name += strings.TrimPrefix(id, "$"+Sanitize(in.Name))
					addGroup(o, build(name, name+"\x00group"), id, outs, pattern, note)
				}
				return o.MaxPatterns <= 0 || kept <= o.MaxPatterns
			})
			for _, d := range ds {
				if o.CountOnly && d.Severity == diag.Info {
					continue
				}
				d.Input, d.Pipeline = in.Name, pl.Text
				res.Diagnostics = append(res.Diagnostics, d)
			}
			res.Diagnostics = append(res.Diagnostics, said...)
			if _, known := refsOf[pl.Text]; made && !known {
				refsOf[pl.Text] = nil
				for _, s := range pl.Steps {
					refsOf[pl.Text] = append(refsOf[pl.Text], s.T.RefsFor(s.Params)...)
				}
			}
			if o.MaxPatterns > 0 && kept > o.MaxPatterns {
				stopped = fmt.Sprintf("input %d of %d (%s), pipeline %d of %d (%s)", ii+1, len(o.Inputs), in.Name, pi+1, len(pls), pl.Text)
				break inputs
			}
		}
	}
	if stopped != "" {
		res.Over = true
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "budget/exceeded",
			"the patterns exceed the budget of %d: the run stopped there, at %s, and made no rules. `cerebro estimate` with the same inputs and sets counts them all and says whether the rules need -o as well; then add --max-patterns with that count (or 0 for no limit), or narrow the sets or pipelines",
			o.MaxPatterns, stopped))
		return res
	}
	for _, b := range order {
		if len(b.rule.Patterns) == 0 {
			continue
		}
		parts := splitRule(b.rule, o.MaxAtoms, names, res)
		if c := strings.TrimSpace(o.Condition); len(parts) > 1 && c != "" && c != "any" {
			// `all of them` or `3 of them` in each part would hold for a part's patterns
			// alone: one pattern, where the last part has one. No rule that says less
			// than what was asked for is written.
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "rule/split-count",
				"rule %s had to be divided into %d rules, and --condition %s counts patterns across all of it, which no part can do: use --condition any, raise --max-atoms, or narrow the sets or pipelines until the rule fits",
				b.rule.Name, len(parts), c))
		}
		for _, r := range parts {
			res.Rules = append(res.Rules, r)
			res.Patterns = append(res.Patterns, r.Patterns...)
			if o.CountOnly {
				continue // sized and divided, which is what is counted; not written
			}
			// Each part says what its own patterns are for, not what the undivided rule held.
			m := meta(o, r.Patterns, refsOf, folded)
			gate, gd := archGate(o, r)
			res.Diagnostics = append(res.Diagnostics, gd...)
			cond, d := condition(o, len(r.Patterns), gate, groupClause(r.Patterns))
			if d != nil {
				d.Rule = r.Name
				res.Diagnostics = append(res.Diagnostics, *d)
			}
			r.Condition = cond
			r.Meta = m
		}
	}
	res.Files = pack(res.Rules, o.MaxAtoms)
	return res
}

// anchorTries is how many places the first part of a group is looked at. The condition
// can't loop over every match of a pattern without YARA-X calling the loop slow, so it
// loops over a fixed number: a group is missed only in a file where the part chosen, the
// one with the most fixed bytes, is found this many times before the string is built.
const anchorTries = 1024

// addGroup adds the outputs of one group to b, the rule made for it, as patterns named
// id_p0, id_p1, … It adds all of them or none.
func addGroup(o Options, b *ruleBuild, id string, outs []pipeline.Output, pattern func(*ruleBuild, string, pipeline.Output, string, Noise) *Pattern, note func(diag.Diagnostic, string)) {
	if c := strings.TrimSpace(o.Condition); c != "" && c != "any" {
		note(diag.New(diag.Warning, "stack/parts-condition",
			"left out: its %d patterns are the parts of one string and count together, and --condition %s counts patterns one by one. Generate it in a run of its own without --condition", len(outs), c), "")
		return
	}
	rendered := make([]string, len(outs))
	var whole []ir.HexToken
	for i, out := range outs {
		bad := false
		for _, d := range out.Diagnostics {
			note(d, b.rule.Name)
			bad = bad || d.Severity == diag.Error
		}
		r, err := out.Pattern.Render()
		if err != nil {
			note(diag.New(diag.Error, "pattern/render", "%v", err), "")
			bad = true
		}
		if bad {
			note(diag.New(diag.Info, "stack/parts-incomplete", "one part can't be written, so none of the %d is", len(outs)), b.rule.Name)
			return
		}
		rendered[i] = r
		whole = append(whole, out.Pattern.Tokens...)
	}
	// Rated as one pattern: a part alone is one instruction, and never counts alone.
	noise := Score(ir.Pattern{Kind: ir.Hex, Tokens: whole})
	if o.MinQuality != "" && qualityRank(noise.Quality) < qualityRank(o.MinQuality) {
		note(diag.New(diag.Info, "pattern/low-quality", "dropped (%s): %s", noise.Quality, strings.Join(noise.Reasons, "; ")), b.rule.Name)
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

// MaxRulePatterns is the most patterns YARA-X accepts in one rule ("too many patterns in a
// rule", E035, above it).
const MaxRulePatterns = 100_000

// splitRule divides a rule whose patterns hold more atoms than one YARA-X compilation
// takes, or that are more than one rule takes, into rules named name_001, name_002, … that
// each fit. Other rules come back as they are.
func splitRule(r *Rule, maxAtoms int, names allocator, res *Result) []*Rule {
	atoms := make([]int, len(r.Patterns))
	for i, p := range r.Patterns {
		atoms[i] = p.Atoms
		r.Atoms += atoms[i]
	}
	overAtoms := maxAtoms > 0 && r.Atoms > maxAtoms
	if (!overAtoms && len(r.Patterns) <= MaxRulePatterns) || r.Patterns[0].Group != "" {
		return []*Rule{r} // a group stays whole: its condition names every part
	}
	var parts []*Rule
	var cur *Rule
	for i, p := range r.Patterns {
		a := atoms[i]
		if cur == nil || (overAtoms && cur.Atoms+a > maxAtoms) || len(cur.Patterns) == MaxRulePatterns {
			cur = &Rule{Tags: r.Tags}
			parts = append(parts, cur)
		}
		cur.Atoms += a
		cur.Patterns = append(cur.Patterns, p)
		cur.IDs = append(cur.IDs, p.ID)
	}
	for i, part := range parts {
		part.Name = names.allocate(fmt.Sprintf("%s_%03d", r.Name, i+1))
		for _, p := range part.Patterns {
			p.Rule = part.Name
		}
	}
	for i := range res.Diagnostics { // diagnostics already written against the undivided rule
		if d := &res.Diagnostics[i]; d.Rule == r.Name {
			d.Rule = ""
		}
	}
	d := diag.New(diag.Warning, "rule/split", "rule %s holds about %d atoms, over the limit of %d for one file (--max-atoms), so it was divided into %s to %s",
		r.Name, r.Atoms, maxAtoms, parts[0].Name, parts[len(parts)-1].Name)
	if !overAtoms {
		d = diag.New(diag.Warning, "rule/split", "rule %s holds %d patterns and YARA-X takes at most %d in a rule, so it was divided into %s to %s",
			r.Name, len(r.Patterns), MaxRulePatterns, parts[0].Name, parts[len(parts)-1].Name)
	}
	res.Diagnostics = append(res.Diagnostics, d)
	return parts
}

// pack puts the rules, in order, into as few files as keep each under maxAtoms.
func pack(rules []*Rule, maxAtoms int) []*File {
	var files []*File
	for _, r := range rules {
		if n := len(files); n == 0 || (maxAtoms > 0 && files[n-1].Atoms+r.Atoms > maxAtoms) {
			files = append(files, &File{})
		}
		f := files[len(files)-1]
		f.Rules = append(f.Rules, r)
		f.Atoms += r.Atoms
	}
	return files
}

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
// applies, with a warning saying why.
func archGate(o Options, r *Rule) (string, []diag.Diagnostic) {
	if !o.ArchGate {
		return "", nil
	}
	var archs []string
	plain := false
	for _, p := range r.Patterns {
		if p.Arch == "" {
			plain = true
		} else {
			archs = addUnique(archs, p.Arch)
		}
	}
	if len(archs) == 0 {
		return "", nil
	}
	warn := func(code, format string, args ...any) []diag.Diagnostic {
		d := diag.New(diag.Warning, code, format, args...)
		d.Rule = r.Name
		return []diag.Diagnostic{d}
	}
	if plain {
		return "", warn("gate/mixed", "the rule also holds patterns that are not tied to an architecture, so the architecture gate is not applied to it; --group per-family keeps them apart")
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
		return "", warn("gate/unavailable", "%s has no header form in the selected file format(s), so the architecture gate is not applied", strings.Join(missing, ", "))
	}
	if len(terms) == 1 {
		return terms[0], nil
	}
	return "(" + strings.Join(terms, " or ") + ")", nil
}

// ConditionOK reports whether c is a condition Options takes: any, all or a positive number.
func ConditionOK(c string) bool {
	_, d := condition(Options{Condition: c}, math.MaxInt, "", "")
	return d == nil
}

func condition(o Options, n int, archGate string, group string) (string, *diag.Diagnostic) {
	var d *diag.Diagnostic
	body := "any of them"
	switch c := strings.TrimSpace(o.Condition); c {
	case "", "any":
		if group != "" { // a rule that holds one group: all its parts, near each other
			body = group
		}
	case "all":
		body = "all of them"
	default:
		var k int
		if _, err := fmt.Sscanf(c, "%d", &k); err != nil || k < 1 || fmt.Sprint(k) != c {
			w := diag.New(diag.Error, "condition/invalid", "condition must be any, all or a positive number, got %q", c)
			return body, &w
		}
		if k > n {
			w := diag.New(diag.Warning, "condition/unreachable", "condition needs %d patterns but the rule has only %d", k, n)
			d = &w
		}
		body = fmt.Sprintf("%d of them", k)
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
		magics = append(magics, "uint32be(0) == 0xfeedface", "uint32be(0) == 0xfeedfacf", "uint32be(0) == 0xcefaedfe", "uint32be(0) == 0xcffaedfe", "uint32be(0) == 0xcafebabe")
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
		return body, d
	}
	return strings.Join(gates, " and ") + " and " + body, d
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
	for _, pl := range pls {
		if pl.Arch != "" && len(o.Archs) > 0 && !contains(o.Archs, pl.Arch) {
			continue
		}
		kept = append(kept, pl)
		texts[pl.Text] = true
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
