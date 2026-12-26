package gen

import (
	"crypto/sha256"
	"fmt"
	"iter"
	"runtime"
	"slices"
	"strings"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// PatternHook, when set, is given every pattern a run makes. Tests set it to follow what a
// run holds; it is nil in a run.
var PatternHook func(*Pattern)

// Generate runs every pipeline over every input and groups the patterns into rules. It
// keeps everything the run makes: Stream is the run that keeps one file at a time.
func Generate(o Options) *Result {
	res := &Result{}
	var later []diag.Diagnostic // what was said of the rules, after what the run said
	res.Over = Stream(o, func(d diag.Diagnostic) { res.Diagnostics = append(res.Diagnostics, d) }, func(f *File) bool {
		res.Files = append(res.Files, f)
		later = append(later, f.Diagnostics...)
		return true
	})
	if res.Over {
		res.Files = nil // the run stopped over the budget, and nothing it made is kept
		return res
	}
	res.Diagnostics = append(res.Diagnostics, later...)
	for _, f := range res.Files {
		for _, r := range f.Rules {
			res.Rules = append(res.Rules, r)
			res.Patterns = append(res.Patterns, r.Patterns...)
		}
	}
	return res
}

// ruleBuild is a rule being made. A rule that grows past what one file takes is divided as
// it grows: each part is handed over when it is full, and only the part being filled is held.
type ruleBuild struct {
	name     string // the rule's name; the base of its parts' names, once it is divided
	rule     *Rule  // the part being filled: the whole rule, while it is not divided
	ids      allocator
	seen     map[[16]byte]string   // every pattern of the rule, by a digest of its text: its ID
	live     map[[16]byte]*Pattern // the patterns of the part being filled, by the same digest
	group    bool                  // the parts of one string, which are never divided
	parts    int                   // the parts handed over
	first    string                // the name of the first part
	atoms    int                   // of the whole rule
	patterns int                   // of the whole rule
	held     []diag.Diagnostic     // warnings and errors that name the rule, while it is not known whether it will be divided
	counted  bool                  // the rule's condition counts patterns across it (hash values): not divided at RulePatterns
	forced   bool                  // a part was handed over because it was full: --max-atoms or MaxRulePatterns
}

// leanKey is what a counting run keeps of a pattern.
type leanKey struct {
	pl    *pipeline.Pipeline
	atoms int
	group bool
}

// unit is the inputs and pipelines whose patterns go into the same rule: the rule is
// finished, and handed over, when they have all been run.
type unit struct{ ins, pls []int }

// codeRun is one input through one pipeline that ends in code patterns, by their indexes.
type codeRun struct{ in, pl int }

// madeRun is what a codeRun gave: the outputs as Pipeline.Each hands them over, and what it said.
type madeRun struct {
	outs [][]pipeline.Output
	said []diag.Diagnostic
}

// codeRuns gives the runs of the pipelines that make code patterns, in the order Stream takes them.
func codeRuns(us []unit, pls []*pipeline.Pipeline) iter.Seq[codeRun] {
	return func(yield func(codeRun) bool) {
		for _, u := range us {
			for _, ii := range u.ins {
				for _, pi := range u.pls {
					if pls[pi].Arch != "" && !yield(codeRun{ii, pi}) {
						return
					}
				}
			}
		}
	}
}

type streamer struct {
	o       Options
	twoHash bool // a rule holding bare 4-byte hash values needs 2 of its patterns: --condition left at any, several names, rules by family or pipeline
	say     func(diag.Diagnostic)
	emit    func(*File) bool
	names   allocator
	refsOf  map[string][]string // pipeline text → the sources its steps cite
	layers  map[string]bool     // pipeline text → it puts one encoding inside another
	folded  map[string][]string
	file    *File // the file being filled
	stopped bool  // emit said to stop
}

// Stream runs every pipeline over every input and hands the rules over as they are
// finished, a file at a time: the rules that fit in one YARA-X compilation (Options.MaxAtoms),
// with what is said of them. It lets go of a file once emit has it, so that it holds about
// one file of patterns, whatever the size of the run. emit returns false to stop the run
// there. Everything else the run says goes to say, as it is said.
//
// Stream reports whether the run went over the pattern budget. It stops there, and what it
// handed over before is not the run's: a run over the budget makes no rules.
//
// A rule is finished when every input has been run through every pipeline whose patterns go
// into it, so the rules come in the order of their pipelines (per-family, per-pipeline) or
// inputs (per-input). Two things are not what a run that kept everything would give: a
// pattern made again after the part holding its first copy was handed over is dropped
// without being listed among that copy's sources, and a note (not a warning) said of a
// rule before it was divided names the undivided rule.
func Stream(o Options, say func(diag.Diagnostic), emit func(*File) bool) (over bool) {
	if o.Grouping == "" {
		o.Grouping = PerFamily
	}
	if o.Prefix == "" {
		o.Prefix = "cerebro"
	}
	s := &streamer{o: o, say: say, emit: emit, names: allocator{}, refsOf: map[string][]string{}, layers: map[string]bool{}}
	s.twoHash = defaultCondition(o) && distinctInputs(o.Inputs) >= 2 && (o.Grouping == PerFamily || o.Grouping == PerPipeline)
	keepChance := chanceKept(o, s.twoHash)
	var pls []*pipeline.Pipeline
	seenPl := map[string]bool{}
	identOf := map[string]string{} // a pipeline identifier and the pipeline that has it
	// A stack-string variant that holds only part of its string warns when it was asked for
	// by name. One that only a set asked for is said once for the run, as a note: a set
	// holds such variants on purpose (clang -O2 writes a string of 9 to 15 bytes on x64 as two
	// overlapping 8-byte stores, which only the first 8-byte chunk finds).
	setOnly := map[string]bool{}
	for i, text := range o.Pipelines {
		pl, err := pipeline.Resolve(text)
		if err == nil {
			pl.NoCaseKey = o.NoXorCase
			setOnly[pl.Text] = i < o.SetCount && (setOnly[pl.Text] || !seenPl[pl.Text])
		}
		if err != nil {
			d := diag.New(diag.Error, "pipeline/invalid", "%v", err)
			d.Pipeline = text
			say(d)
			continue
		}
		if !seenPl[pl.Text] {
			seenPl[pl.Text] = true
			// Two pipelines can give one identifier (xorkey(keys=ascii) and xorkey(key=ascii) are both
			// xorkey_ascii); the later one is told apart by a hash of its text, so that it gets
			// its own patterns and, with --group per-pipeline, its own rule.
			if other, taken := identOf[pl.Ident]; taken && other != pl.Text {
				pl.Ident += "_" + pipeline.ShortHash(pl.Text)
			}
			identOf[pl.Ident] = pl.Text
			for _, d := range pl.Hints {
				say(d)
			}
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
	folding := &Result{}
	pls, s.folded = foldTwins(o, pls, folding)
	for _, d := range folding.Diagnostics {
		say(d)
	}
	for _, pl := range pls {
		if _, known := s.refsOf[pl.Text]; !known {
			s.refsOf[pl.Text] = nil
			s.layers[pl.Text] = layered(pl)
			for _, st := range pl.Steps {
				s.refsOf[pl.Text] = append(s.refsOf[pl.Text], st.T.RefsFor(st.Params)...)
			}
		}
	}
	// kept counts the patterns as they are made. Over the budget the run stops: the inputs
	// and pipelines that are left are not run to learn a number, which is what estimate
	// is for, and nothing that was made is kept.
	kept := 0
	xors := 0 // those of them under a wide xor range: see SlowXorPatterns
	lean := map[leanKey]*Pattern{}
	told := make([]bool, len(o.Inputs))
	partial := make([][]string, len(o.Inputs)) // for each input, the set's pipelines whose variants hold part of it
	chance := make([][]string, len(o.Inputs))  // for each input, the pipelines whose bare 4-byte hash values were left out
	chanceAsked := make([]bool, len(o.Inputs)) // one of them was asked for by name (-t)
	tellChance := func() {
		for ii, list := range chance {
			if len(list) == 0 {
				continue
			}
			sev, kept := diag.Info, ". The 8-byte values (fnv64, fnv64a) are kept"
			if chanceAsked[ii] {
				sev, kept = diag.Warning, ""
			}
			d := diag.New(sev, "hash/chance",
				"%d hash value(s) of 4 bytes, from %s, were left out: one alone turns up by chance about once in every 4 GB scanned, and the rule would fire on one. "+
					"Give several names, whose hash rule then needs two of them under one algorithm, or --condition 2 or more; or follow hash with imm_x86 for the value inside an instruction%s",
				len(list), quoteList(unique(list)), kept)
			d.Input = o.Inputs[ii].Name
			if u := unique(list); len(u) == 1 {
				d.Pipeline = u[0]
			}
			say(d)
		}
	}
	tellPartial := func() {
		for ii, list := range partial {
			if len(list) == 0 {
				continue
			}
			d := diag.New(diag.Info, "stack/partial-set",
				"%d stack-string pattern(s) of the set, from %s, hold only part of the string: their chunks don't divide its %d bytes (or leave out its terminator), so each also matches code that builds another string starting the same way. They are kept, as code that writes the rest with an overlapping store is found only by them; each rule comment says which bytes are matched",
				len(list), quoteList(unique(list)), len(o.Inputs[ii].Value))
			d.Input = o.Inputs[ii].Name
			say(d)
		}
	}
	us := units(o, pls, prefix)
	// Most of a run's time goes into the code patterns, so they are made ahead, side by
	// side. All else is done below in the order of the run, whatever was made first. Such a
	// pipeline makes all its outputs before it hands over the first, so having them here
	// gives up nothing; the others make theirs one by one, and are run in their turn. One
	// takes up to a hundred times as long as the next, so several for each processor are
	// begun: with one each, the processors wait behind a long one. What is made ahead is
	// held, so there is a limit, and a low one for a counting run, which is to hold little.
	most := min(4*runtime.GOMAXPROCS(0), 64)
	if o.CountOnly {
		most = min(most, 4)
	}
	nextMade, stopMaking := ahead(most, codeRuns(us, pls), func(r codeRun) (m madeRun) {
		in := o.Inputs[r.in]
		m.said = pls[r.pl].Each(in.Value, in.Hex, func(outs []pipeline.Output) bool {
			m.outs = append(m.outs, slices.Clone(outs))
			return true
		})
		return m
	})
	defer stopMaking()
	for _, u := range us {
		var main *ruleBuild // made when the unit's first pattern is: a unit that gives none makes no rule
		for _, ii := range u.ins {
			in := o.Inputs[ii]
			if !told[ii] {
				told[ii] = true
				for _, d := range nonASCII(in) {
					say(d)
				}
			}
			for _, pi := range u.pls {
				pl := pls[pi]
				base := ruleBase(o, prefix, in, pl)
				note := func(d diag.Diagnostic, b *ruleBuild) {
					if o.CountOnly && d.Severity == diag.Info {
						return // a counting run reports no notes, and there can be one for every pattern
					}
					d.Input, d.Pipeline = in.Name, pl.Text
					s.tell(d, b)
				}
				limitOf := func(out pipeline.Output) string {
					if out.Limit != "" {
						return out.Limit
					}
					switch align(pl) { // the general statement, when the mutation gives no more exact one
					case transform.AlignStart:
						return "only at the start of the encoded data"
					}
					return ""
				}
				pattern := func(b *ruleBuild, id string, out pipeline.Output, rendered string, noise Noise) *Pattern {
					kept++
					if wideXor(out.Pattern) {
						xors++
					}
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
						s.add(b, p)
						return p
					}
					kind := out.Pattern.Kind
					if out.Pattern.WrittenAsHex() { // the form in the rule, which for text with unprintable bytes is hex
						kind = ir.Hex
					}
					p := &Pattern{ID: b.ids.allocate(id), Rule: b.rule.Name, Input: in.Name, Pipeline: pl.Text, Family: pl.Family, Variant: out.Variant,
						Kind: kind, Arch: pl.Arch, Align: align(pl), Limit: limitOf(out), Rendered: rendered, Noise: noise, Atoms: out.Pattern.Atoms(), Sources: []Source{{in.Name, pl.Text}},
						IR: out.Pattern, Samples: out.Samples, Gloss: gloss(out.Pattern, in.Value), chance: chanceHash(pl, out.Pattern)}
					if out.Either != "" {
						p.either = fmt.Sprintf("%d\x00%s\x00%s", ii, pl.Text, out.Either)
					}
					if PatternHook != nil {
						PatternHook(p)
					}
					s.add(b, p)
					return p
				}
				one := func(out pipeline.Output, id string) {
					if main == nil {
						main = s.build(base, false)
					}
					b := main
					bad := false
					for _, d := range out.Diagnostics {
						note(d, b)
						bad = bad || d.Severity == diag.Error
					}
					if bad {
						return
					}
					if !keepChance && chanceHash(pl, out.Pattern) {
						chance[ii] = append(chance[ii], pl.Text)
						chanceAsked[ii] = chanceAsked[ii] || !setOnly[pl.Text]
						return
					}
					rendered, err := out.Pattern.Render()
					if err != nil {
						note(diag.New(diag.Error, "pattern/render", "%v", err), nil)
						return
					}
					var noise Noise
					if !o.CountOnly || o.MinQuality != "" {
						noise = Score(out.Pattern)
					}
					if o.MinQuality != "" && qualityRank(noise.Quality) < qualityRank(o.MinQuality) {
						note(diag.New(diag.Info, "pattern/low-quality", "dropped (%s): %s", noise.Quality, strings.Join(noise.Reasons, "; ")), b)
						return
					}
					if o.NoDedupe {
						pattern(b, id, out, rendered, noise)
						return
					}
					// The same patterns are one. They are told apart by a digest of their text,
					// which is all that is kept of the patterns handed over.
					h := sha256.Sum256([]byte(dedupeKey(out.Pattern, rendered)))
					sum := [16]byte(h[:16])
					if firstID, dup := b.seen[sum]; dup {
						if o.CountOnly {
							return
						}
						if first := b.live[sum]; first != nil {
							first.Sources = append(first.Sources, Source{in.Name, pl.Text})
						}
						note(diag.New(diag.Info, "pattern/duplicate", "same pattern as %s, merged", firstID), b)
						return
					}
					p := pattern(b, id, out, rendered, noise)
					b.seen[sum] = p.ID
					if !o.CountOnly {
						b.live[sum] = p
					}
				}
				groups := map[string]*ruleBuild{} // the rules of the groups this input and pipeline give, finished with them
				var made []*ruleBuild
				take := func(outs []pipeline.Output) bool {
					if setOnly[pl.Text] && quietPartial(outs) {
						partial[ii] = append(partial[ii], pl.Text)
					}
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
						g := groups[name]
						if g == nil {
							g = s.build(name, true)
							groups[name] = g
							made = append(made, g)
						}
						addGroup(o, g, id, outs, pattern, note)
					}
					return !s.stopped && (o.MaxPatterns <= 0 || kept <= o.MaxPatterns)
				}
				var ds []diag.Diagnostic
				if pl.Arch != "" {
					m := nextMade()
					ds = m.said
					for _, outs := range m.outs {
						if !take(outs) {
							break
						}
					}
				} else {
					ds = pl.Each(in.Value, in.Hex, take)
				}
				for _, d := range ds {
					if o.CountOnly && d.Severity == diag.Info {
						continue
					}
					d.Input, d.Pipeline = in.Name, pl.Text
					say(d)
				}
				if o.MaxPatterns > 0 && kept > o.MaxPatterns {
					if main != nil {
						for _, d := range main.held {
							say(d)
						}
					}
					say(diag.New(diag.Error, "budget/exceeded",
						"the patterns exceed the budget of %d: the run stopped there, at input %d of %d (%s), pipeline %d of %d (%s), and made no rules. `cerebro estimate` with the same inputs and sets counts them all and says whether the rules need -o as well; then add --max-patterns with that count (or 0 for no limit), or narrow the sets or pipelines",
						o.MaxPatterns, ii+1, len(o.Inputs), in.Name, pi+1, len(pls), pl.Text))
					return true
				}
				for _, g := range made {
					s.finish(g)
				}
				if s.stopped {
					return false
				}
			}
		}
		if main != nil {
			s.finish(main)
		}
		if s.stopped {
			return false
		}
	}
	tellPartial()
	tellChance()
	if xors > SlowXorPatterns {
		say(diag.New(diag.Warning, "scan/slow",
			"%d patterns from %d input(s) are under a full xor range. YARA-X scans a file of rules that holds such patterns several times slower than one without, and takes 256 atoms for each, "+
				"so the rules are divided over more files, each a scan of its own. Sets of this kind (decoded) are for the few strings of one sample: give those, or the pipelines you need with -t",
			xors, len(o.Inputs)))
	}
	if s.file != nil {
		s.flush()
	}
	return false
}

// quietPartial takes the stack/partial warning off a stack-string output, or off the parts
// of a group, and says whether there was one.
func quietPartial(outs []pipeline.Output) bool {
	found := false
	for i := range outs {
		var keep []diag.Diagnostic
		for _, d := range outs[i].Diagnostics {
			if d.Code == "stack/partial" {
				found = true
				continue
			}
			keep = append(keep, d)
		}
		outs[i].Diagnostics = keep
	}
	return found
}

func unique(list []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range list {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// ruleBase is the name a rule is given, before it is made unique, for a pattern of in and pl.
func ruleBase(o Options, prefix string, in Input, pl *pipeline.Pipeline) string {
	switch o.Grouping {
	case PerPipeline:
		return prefix + "_" + pl.Ident
	case PerInput:
		return o.Prefix + "_" + Sanitize(in.Name)
	case Combined:
		if o.Name != "" {
			return o.Name
		}
		return prefix
	}
	return prefix + "_" + pl.Family
}

// units divides the run into the inputs and pipelines of each rule, in the order of the
// rules. Inputs are run in their order, and pipelines in theirs, within each.
func units(o Options, pls []*pipeline.Pipeline, prefix string) []unit {
	all := func(n int) []int {
		s := make([]int, n)
		for i := range s {
			s[i] = i
		}
		return s
	}
	var us []unit
	at := map[string]int{}
	switch o.Grouping {
	case Combined:
		return []unit{{all(len(o.Inputs)), all(len(pls))}}
	case PerInput:
		every := all(len(pls))
		for i, in := range o.Inputs {
			j, ok := at[in.Name]
			if !ok {
				j, at[in.Name] = len(us), len(us)
				us = append(us, unit{pls: every})
			}
			us[j].ins = append(us[j].ins, i)
		}
		return us
	}
	every := all(len(o.Inputs))
	for i, pl := range pls {
		k := ruleBase(o, prefix, Input{}, pl)
		j, ok := at[k]
		if !ok {
			j, at[k] = len(us), len(us)
			us = append(us, unit{ins: every})
		}
		us[j].pls = append(us[j].pls, i)
	}
	return us
}

func (s *streamer) build(base string, group bool) *ruleBuild {
	name := s.names.allocate(RuleName(base))
	return &ruleBuild{name: name, rule: &Rule{Name: name, Tags: s.o.Tags}, ids: allocator{}, seen: map[[16]byte]string{}, live: map[[16]byte]*Pattern{}, group: group}
}

// tell says d of the rule b is building (nil: of no rule). What is said of a rule that may
// yet be divided waits until that is known: a divided rule is no longer there to be named.
func (s *streamer) tell(d diag.Diagnostic, b *ruleBuild) {
	d.Rule = ""
	if b != nil && b.parts == 0 { // once a rule is divided, its notes name none of its parts
		d.Rule = b.rule.Name
		if d.Severity != diag.Info && !b.group {
			b.held = append(b.held, d)
			return
		}
	}
	s.say(d)
}

// add puts p into the rule b is building. A rule that would grow past one file, or past the
// patterns one rule takes, is divided there: the part that is full is handed over.
func (s *streamer) add(b *ruleBuild, p *Pattern) {
	r := b.rule
	b.counted = b.counted || p.Family == "hash"
	if !b.group && len(r.Patterns) > 0 {
		switch {
		case (s.o.MaxAtoms > 0 && r.Atoms+p.Atoms > s.o.MaxAtoms) || len(r.Patterns) == MaxRulePatterns:
			b.forced = true
			s.handOver(b)
			r = b.rule
		case len(r.Patterns) >= RulePatterns && !b.counted && defaultCondition(s.o):
			s.handOver(b)
			r = b.rule
		}
	}
	r.Patterns = append(r.Patterns, p)
	if !s.o.CountOnly {
		r.IDs = append(r.IDs, p.ID)
	}
	r.Atoms += p.Atoms
	b.atoms += p.Atoms
	b.patterns++
}

// handOver names the part of b that is full, puts it in a file and starts the next part.
func (s *streamer) handOver(b *ruleBuild) string {
	part := b.rule
	b.parts++
	part.Name = s.names.allocate(fmt.Sprintf("%s_%03d", b.name, b.parts))
	if !s.o.CountOnly {
		for _, p := range part.Patterns {
			p.Rule = part.Name
		}
	}
	if b.parts == 1 {
		b.first = part.Name
		for _, d := range b.held { // said of the undivided rule, which is not there to be named
			d.Rule = ""
			s.say(d)
		}
		b.held = nil
	}
	b.rule = &Rule{Tags: part.Tags}
	b.live = map[[16]byte]*Pattern{}
	s.place(part)
	return part.Name
}

// finish puts the rest of b into a file, and says how a divided rule was divided.
func (s *streamer) finish(b *ruleBuild) {
	if b.parts == 0 {
		for _, d := range b.held {
			s.say(d)
		}
		b.held = nil
		if len(b.rule.Patterns) > 0 {
			s.place(b.rule)
		}
		return
	}
	last := s.handOver(b)
	if !b.forced {
		// Divided only to compile faster: the parts fire on what the rule would have.
		d := diag.New(diag.Info, "rule/parts", "rule %s holds %d patterns and is written as %d rules of at most %d, %s to %s: YARA-X compiles them much faster than one rule, and each fires on any of its patterns, as the one rule would",
			b.name, b.patterns, b.parts, RulePatterns, b.first, last)
		if s.file != nil {
			s.file.Diagnostics = append(s.file.Diagnostics, d)
		}
		return
	}
	d := diag.New(diag.Warning, "rule/split", "rule %s holds about %d atoms, over the limit of %d for one file (--max-atoms), so it was divided into %s to %s",
		b.name, b.atoms, s.o.MaxAtoms, b.first, last)
	if s.o.MaxAtoms <= 0 || b.atoms <= s.o.MaxAtoms {
		d = diag.New(diag.Warning, "rule/split", "rule %s holds %d patterns and YARA-X takes at most %d in a rule, so it was divided into %s to %s",
			b.name, b.patterns, MaxRulePatterns, b.first, last)
	}
	ds := []diag.Diagnostic{d}
	if c := strings.TrimSpace(s.o.Condition); c != "" && c != "any" {
		// `all of them` or `3 of them` in each part would hold for a part's patterns
		// alone: one pattern, where the last part has one. No rule that says less
		// than what was asked for is written.
		ds = append(ds, diag.New(diag.Error, "rule/split-count",
			"rule %s had to be divided into %d rules, and --condition %s counts patterns across all of it, which no part can do: use --condition any, raise --max-atoms, or narrow the sets or pipelines until the rule fits",
			b.name, b.parts, c))
	}
	if s.file != nil { // the file that holds the last part
		s.file.Diagnostics = append(s.file.Diagnostics, ds...)
	}
}

// place puts r, finished, into the file being filled, and hands that file over first when r
// does not fit in it.
func (s *streamer) place(r *Rule) {
	gate, skip, gd := archGate(s.o, r, s.folded)
	if skip {
		if s.file == nil {
			s.file = &File{}
		}
		s.file.Diagnostics = append(s.file.Diagnostics, gd...)
		return
	}
	if s.file != nil && s.o.MaxAtoms > 0 && s.file.Atoms+r.Atoms > s.o.MaxAtoms {
		s.flush()
	}
	if s.file == nil {
		s.file = &File{}
	}
	f := s.file
	var clause string
	if s.twoHash && !s.o.CountOnly && slices.ContainsFunc(r.Patterns, func(p *Pattern) bool { return p.chance }) {
		var lonely []*Pattern
		clause, lonely = sameAlgClause(r.Patterns)
		if len(lonely) > 0 {
			// A 4-byte value with no other name's value under its algorithm in the rule
			// would have to fire alone, or not be named in the condition, which YARA-X refuses.
			r.Patterns = slices.DeleteFunc(r.Patterns, func(p *Pattern) bool { return slices.Contains(lonely, p) })
			r.IDs = r.IDs[:0]
			r.Atoms = 0
			for _, p := range r.Patterns {
				r.IDs = append(r.IDs, p.ID)
				r.Atoms += p.Atoms
			}
			ids := make([]string, len(lonely))
			for i, p := range lonely {
				ids[i] = p.ID
			}
			n := diag.New(diag.Info, "hash/chance", "%d hash value(s) of 4 bytes left out, as no other name in the rule has a value under the same algorithm: %s", len(lonely), quoteList(ids))
			n.Rule = r.Name
			f.Diagnostics = append(f.Diagnostics, n)
			if len(r.Patterns) == 0 {
				return
			}
		}
		n := diag.New(diag.Info, "hash/condition", "the rule's 4-byte hash values count only two at a time, from two names under one algorithm, as each turns up by chance about once in every 4 GB scanned and a program that resolves functions by hash uses one algorithm for all of them; its other patterns count alone. --condition sets another")
		n.Rule = r.Name
		f.Diagnostics = append(f.Diagnostics, n)
	}
	f.Rules = append(f.Rules, r)
	f.Atoms += r.Atoms
	if s.o.CountOnly {
		return // sized and divided, which is what is counted; not written
	}
	// Each part says what its own patterns are for, not what the undivided rule held.
	m := meta(s.o, r.Patterns, s.refsOf, s.layers, s.folded)
	f.Diagnostics = append(f.Diagnostics, gd...)
	if clause == "" {
		clause = groupClause(r.Patterns)
	}
	us, divided := counted(r.Patterns)
	cond, count, d := condition(s.o, us, divided, gate, clause)
	if d != nil {
		d.Rule = r.Name
		f.Diagnostics = append(f.Diagnostics, *d)
	}
	r.Condition, r.Counted, r.Meta = cond, count, m
}

// flush hands the file being filled over, unless the run was told to stop.
func (s *streamer) flush() {
	f := s.file
	s.file = nil
	if !s.stopped && !s.emit(f) {
		s.stopped = true
	}
}

// chanceHash reports whether out is a bare hash value of 4 bytes: the hash step with no
// code-pattern step after it. Four bytes turn up by chance about once in every 4 GB.
func chanceHash(pl *pipeline.Pipeline, p ir.Pattern) bool {
	last := ""
	for _, st := range pl.Steps {
		if st.T.Kind != transform.Modifier {
			last = st.T.ID
		}
	}
	return last == "hash" && Score(p).FixedBits <= 32
}

// defaultCondition reports whether --condition was left at any.
func defaultCondition(o Options) bool {
	c := strings.TrimSpace(o.Condition)
	return c == "" || c == "any"
}

// chanceKept reports whether a bare 4-byte hash value goes into the run's rules: only when
// the rule that holds it needs two patterns or more, never where one would do.
func chanceKept(o Options, twoHash bool) bool {
	c := strings.TrimSpace(o.Condition)
	switch {
	case defaultCondition(o):
		return twoHash
	case c == "all":
		return true
	}
	var k int
	_, err := fmt.Sscanf(c, "%d", &k)
	return err == nil && k >= 2
}

// distinctInputs counts the different values among the inputs.
func distinctInputs(inputs []Input) int {
	seen := map[string]bool{}
	for _, in := range inputs {
		seen[string(in.Value)] = true
	}
	return len(seen)
}

// sameAlgClause gives the condition of a rule that holds 4-byte hash values from several
// names: any pattern that is not one of them, or two of them from one algorithm (one
// pipeline), since a program that resolves functions by hash hashes every name the same way
// and two chance matches under one algorithm are far rarer than two under any of 60. A
// value two pipelines share (ror13 and ror13 in lower case, for a name in lower case)
// counts in both. It also returns the 4-byte values that no other value shares an algorithm
// with, which the rule can't hold.
func sameAlgClause(patterns []*Pattern) (string, []*Pattern) {
	var strong []string
	var order []string
	byPipeline := map[string][]*Pattern{}
	for _, p := range patterns {
		if !p.chance {
			strong = append(strong, p.ID)
			continue
		}
		for _, src := range p.Sources {
			// blockapi with module=common gives a value for each library: a variant is
			// one algorithm, so that two libraries' values for one name don't make two.
			key := src.Pipeline + "\x00" + p.Variant
			if !slices.Contains(byPipeline[key], p) {
				if byPipeline[key] == nil {
					order = append(order, key)
				}
				byPipeline[key] = append(byPipeline[key], p)
			}
		}
	}
	counted := map[*Pattern]bool{}
	var terms []string
	if len(strong) > 0 {
		terms = append(terms, "any of ("+strings.Join(strong, ", ")+")")
	}
	for _, key := range order {
		group := byPipeline[key]
		if len(group) < 2 {
			continue
		}
		ids := make([]string, len(group))
		for i, p := range group {
			ids[i] = p.ID
			counted[p] = true
		}
		terms = append(terms, "2 of ("+strings.Join(ids, ", ")+")")
	}
	var lonely []*Pattern
	for _, p := range patterns {
		if p.chance && !counted[p] {
			lonely = append(lonely, p)
		}
	}
	if len(terms) == 1 && len(strong) == 0 && len(lonely) == 0 && len(counted) == len(patterns) {
		return "2 of them", nil // one algorithm, as in a rule by pipeline
	}
	if len(terms) == 1 {
		return terms[0], lonely
	}
	return "(\n      " + strings.Join(terms, " or\n      ") + "\n    )", lonely
}
