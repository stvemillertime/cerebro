package cli

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/gen"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/render"
	"github.com/stvemillertime/cerebro/internal/validate"
)

// fileDone, when set, is called as each file of a run is done with: checked, or written
// when it is not checked. Tests set it.
var fileDone func()

// produced is one run of the generator: its rules taken a file at a time as they are made,
// each file rendered, checked and, when the rules are several files written to -o, written
// beside its path to take its place at the end. Only what the report needs is kept of a
// file, unless the report is JSON, which holds everything.
type produced struct {
	e    env
	g    *genFlags
	keep bool // --format json or jsonl

	res    *gen.Result   // kept: the rules and patterns, for JSON; the diagnostics, for JSON
	files  []render.File // every file; its text only when kept
	first  string        // the first file's text, until a second comes
	staged []string      // the temporary files, by file, of rules written as several files
	ofFile []diag.Diagnostic

	over, nowhere          bool
	refused, indivisible   atomic.Bool
	writeErr               error
	rules, patterns, atoms int
	notes                  []diag.Diagnostic // notes said before the first file: with no rules made, they say why
	errs, warns            int
	compile                bool // YARA-X reported an error
	said, before           map[[16]byte]bool

	eng     *validate.Engine
	engErr  error
	looked  bool
	slots   chan struct{}
	wg      sync.WaitGroup
	checked []*checked // by file, when the files are checked
	vr      validate.Report
}

type checked struct {
	text     string // dropped once checked
	outcome  validate.Outcome
	patterns int
	// What scanning the conditions that count patterns gave, when the file has any and
	// compiled.
	cond    validate.ConditionTest
	condErr error
}

// produce runs the generator once. before holds what earlier runs of it said, which is not
// said again.
func (e env) produce(g *genFlags, before map[[16]byte]bool) *produced {
	p := &produced{e: e, g: g, keep: g.format == "json" || g.format == "jsonl", res: &gen.Result{}, said: map[[16]byte]bool{}, before: before,
		slots: make(chan struct{}, max(1, min(runtime.GOMAXPROCS(0), 4))), vr: validate.Report{Status: "skipped", Reason: "--validate none"}}
	take := p.take
	var held []*gen.File
	if g.o.MaxPatterns > 0 {
		// Under a budget, nothing is checked or written until the run is known to be within
		// it: a run over it makes no rules. What is held is no more than the budget.
		take = func(f *gen.File) bool { held = append(held, f); return true }
	}
	// What reading the input said is said first, and in text output even when there are
	// rules: it is of strings the user gave, which the rules then hold as they were read.
	for _, d := range g.notes {
		if p.keep {
			p.res.Diagnostics = append(p.res.Diagnostics, d)
		} else if !g.quiet {
			p.print(d)
		}
	}
	p.over = gen.Stream(g.o, p.say, take)
	if !p.over {
		for i, f := range held {
			held[i] = nil
			if !p.take(f) {
				break
			}
		}
	}
	held = nil
	p.wg.Wait()
	p.finish()
	return p
}

// say is what the generator says as it runs: printed at once, or kept for the report.
func (p *produced) say(d diag.Diagnostic) {
	p.count(d)
	switch {
	case p.keep:
		p.res.Diagnostics = append(p.res.Diagnostics, d)
	case d.Severity == diag.Info:
		if len(p.files) == 0 {
			p.notes = append(p.notes, d)
		}
	default:
		p.print(d)
	}
}

func (p *produced) count(d diag.Diagnostic) {
	switch d.Severity {
	case diag.Error:
		p.errs++
		p.compile = p.compile || d.Origin == "yara-x"
	case diag.Warning:
		p.warns++
	}
}

// print writes d to standard error, unless an earlier run of the generator, which was
// started again, said it.
func (p *produced) print(d diag.Diagnostic) {
	s := d.String()
	h := sha256.Sum256([]byte(s))
	k := [16]byte(h[:16])
	p.said[k] = true
	if !p.before[k] {
		fmt.Fprintln(p.e.stderr, s)
	}
}

// take is given each file as the generator finishes it. It returns false to stop the run.
func (p *produced) take(f *gen.File) bool {
	if p.refused.Load() || p.writeErr != nil {
		return false
	}
	i := len(p.files)
	if i == 1 && p.g.format == "yar" && p.g.out == "" {
		p.nowhere = true // the rest would only say how many files there are, which estimate does
		return false
	}
	p.notes = nil // there are rules: the notes say nothing a run needs
	p.ofFile = append(p.ofFile, f.Diagnostics...)
	text := render.Yara(f.Rules, render.Options{NoComments: p.g.o.NoComments})
	rf := render.File{Index: i + 1, Atoms: f.Atoms}
	n := 0
	for _, r := range f.Rules {
		rf.Rules = append(rf.Rules, r.Name)
		n += len(r.Patterns)
	}
	p.rules += len(f.Rules)
	p.patterns += n
	p.atoms += f.Atoms
	if p.keep {
		rf.Yar = text
		p.res.Rules = append(p.res.Rules, f.Rules...)
		for _, r := range f.Rules {
			p.res.Patterns = append(p.res.Patterns, r.Patterns...)
		}
	}
	p.files = append(p.files, rf)
	switch {
	case i == 0:
		p.first = text // one file is written where -o says, or to standard output, at the end
	case p.g.format == "yar" && p.g.out != "":
		if i == 1 {
			p.stage(0, p.first)
			p.first = ""
		}
		p.stage(i, text)
	}
	if p.g.validate != "none" && p.engine() != nil {
		c := &checked{text: text, patterns: n}
		p.checked = append(p.checked, c)
		p.slots <- struct{}{} // a few files are checked side by side: compiling a large one takes half a gigabyte
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer func() { <-p.slots }()
			p.check(c, f)
		}()
	} else if fileDone != nil {
		fileDone()
	}
	return !p.refused.Load() && p.writeErr == nil
}

// engine is the YARA-X tool that checks the files, looked for when the first file comes.
func (p *produced) engine() *validate.Engine {
	if !p.looked {
		p.looked = true
		p.eng, p.engErr = validate.Find(p.g.yaraX)
	}
	return p.eng
}

// check compiles a file with YARA-X and scans its planted samples.
func (p *produced) check(c *checked, f *gen.File) {
	var targets []validate.Target
	plain := true // every condition is `any of them` and no pattern is private, as the self-test needs it
	for _, r := range f.Rules {
		for _, pt := range r.Patterns {
			targets = append(targets, validate.Target{Rule: pt.Rule, ID: pt.ID, Pattern: pt.IR, Samples: pt.Samples})
			plain = plain && !pt.IR.Has(ir.Private)
		}
		plain = plain && r.Condition == "any of them"
	}
	anySrc := ""
	if !plain {
		anySrc = render.Yara(f.Rules, render.Options{NoComments: true, SelfTest: true})
	}
	c.outcome = p.eng.CheckAndSelfTest(c.text, anySrc, targets)
	locate(c.outcome.Diagnostics, c.text)
	// A condition that counts patterns is scanned as it is written, on a file that holds
	// what it needs: `any of them` above says nothing of whether the rule can fire.
	var counting []validate.Counting
	for _, r := range f.Rules {
		if r.Counted != nil {
			counting = append(counting, validate.Counting{Rule: r.Name, Need: r.Counted.Need, Units: r.Counted.Units})
		}
	}
	compiled := c.outcome.Err == nil && c.outcome.SelfTestErr == nil && !slices.ContainsFunc(c.outcome.Diagnostics, func(d diag.Diagnostic) bool { return d.Severity == diag.Error })
	if len(counting) > 0 && compiled {
		c.cond, c.condErr = p.eng.ConditionTest(render.Yara(f.Rules, render.Options{NoComments: true, SelfTest: true, Counting: true}), targets, counting)
	}
	c.text = ""
	for _, d := range c.outcome.Diagnostics {
		if d.Origin == "yara-x" && strings.Contains(d.Message, "too many atoms") {
			// The atom estimate was too low for these patterns: the run is started again
			// with a lower limit, unless this file can't be divided any further.
			one := len(f.Rules) == 1 && (len(f.Rules[0].Patterns) == 1 || f.Rules[0].Patterns[0].Group != "")
			if one {
				p.indivisible.Store(true)
			}
			p.refused.Store(true)
		}
	}
	if fileDone != nil {
		fileDone()
	}
}

// isNull reports whether path is the null device, which has no numbered files beside it:
// rules divided over several files are thrown away there like any others.
func isNull(path string) bool {
	if path == os.DevNull {
		return true
	}
	a, aerr := os.Stat(path)
	b, berr := os.Stat(os.DevNull)
	return aerr == nil && berr == nil && os.SameFile(a, b)
}

// stage writes the text of file i beside its path.
func (p *produced) stage(i int, text string) {
	if p.writeErr != nil || isNull(p.g.out) {
		return
	}
	tmp, err := stage(partPath(p.g.out, i), func(w io.Writer) error { _, err := io.WriteString(w, text); return err })
	if err != nil {
		p.writeErr = err
		return
	}
	p.staged = append(p.staged, tmp)
}

// discard removes the files written beside their paths.
func (p *produced) discard() {
	for _, tmp := range p.staged {
		unstage(tmp)
	}
	p.staged = nil
}

// finish says, after the run, what is said of the files: how they were divided, and what
// checking them found.
func (p *produced) finish() {
	tail := p.ofFile
	p.ofFile = nil
	switch {
	case p.over:
		p.vr.Reason = "pattern budget exceeded"
	case p.nowhere:
		tail = append(tail, diag.New(diag.Error, "output/split", "the rules hold more atoms than the limit of %d for one file (--max-atoms), so they need several files, and the run stopped at the second: give -o FILE to have them written as numbered files, use --format json, or narrow the sets (`cerebro estimate` says how many files they need)", p.g.o.MaxAtoms))
		p.vr.Reason = "the rules need several files and no -o was given"
		p.rules, p.patterns = 0, 0 // the run stopped there and made no rules
	case len(p.files) == 0:
		p.vr.Reason = "nothing generated"
	default:
		if len(p.files) > 1 {
			tail = append(tail, diag.New(diag.Warning, "output/split", "the rules hold about %d atoms, over the limit of %d for one file (--max-atoms), so they are divided into %d files; compile and scan with each file on its own", p.atoms, p.g.o.MaxAtoms, len(p.files)))
		}
		if p.g.validate != "none" {
			tail = p.validated(tail)
		}
	}
	for _, d := range tail {
		p.count(d)
	}
	if p.keep {
		p.res.Diagnostics = append(p.res.Diagnostics, tail...)
	} else {
		p.res.Diagnostics = tail
	}
}

// validated adds to ds what checking the files found, and sets the report of it.
func (p *produced) validated(ds []diag.Diagnostic) []diag.Diagnostic {
	if p.eng == nil {
		// Rules nothing has checked are not the rules of a validated run: say so even under
		// -q, and let --strict fail on it. A tool that was asked for or named, by flag or
		// by the environment, and cannot be used is an error.
		sev := diag.Warning
		if p.g.validate == "yara-x" || p.g.yaraX != "" || os.Getenv(validate.EnvPath) != "" {
			sev = diag.Error
		}
		if _, bad := validate.Timeout(); bad != nil { // a time for YARA-X that is none was meant as one
			sev = diag.Error
		}
		p.vr = validate.Report{Status: "skipped", Reason: p.engErr.Error()}
		return append(ds, diag.New(sev, "validate/skipped", "%v", p.engErr))
	}
	vr := validate.Report{Status: "ok", Engine: p.eng.Version, Compiled: true}
	for _, c := range p.checked {
		o := c.outcome
		if o.Err != nil {
			p.vr = validate.Report{Status: "failed", Engine: p.eng.Version, Reason: o.Err.Error()}
			return append(ds, diag.New(diag.Error, "validate/failed", "%v", o.Err))
		}
		ds = append(ds, o.Diagnostics...)
		for _, d := range o.Diagnostics {
			if d.Severity == diag.Error {
				vr.Status, vr.Compiled = "failed", false
			}
		}
		if !vr.Compiled {
			continue // the remaining files are still compiled, so every error is reported
		}
		if o.SelfTestErr != nil {
			vr.Status, vr.Reason = "failed", o.SelfTestErr.Error()
			p.vr = vr
			return append(ds, diag.New(diag.Error, "validate/failed", "%v", o.SelfTestErr))
		}
		st := o.SelfTest
		if vr.SelfTest == nil {
			vr.SelfTest = &validate.SelfTest{Failed: []validate.Miss{}}
		}
		vr.SelfTest.Patterns += st.Patterns
		if n := c.patterns - st.Patterns; n > 0 {
			// Not reached today: every pattern has a sample. A form of pattern that the
			// self-test cannot build one for must not pass as tested.
			ds = append(ds, diag.New(diag.Warning, "selftest/untested", "%d pattern(s) had no sample to be scanned against: they are compiled, and not self-tested", n))
		}
		vr.SelfTest.Samples += st.Samples
		vr.SelfTest.Passed += st.Passed
		vr.SelfTest.Failed = append(vr.SelfTest.Failed, st.Failed...)
		if c.condErr != nil {
			vr.Status, vr.Reason = "failed", c.condErr.Error()
			p.vr = vr
			return append(ds, diag.New(diag.Error, "validate/failed", "%v", c.condErr))
		}
		vr.SelfTest.Conditions += c.cond.Tested
		vr.SelfTest.Samples += c.cond.Tested
		vr.SelfTest.Passed += c.cond.Tested - len(c.cond.Missed)
		for _, m := range c.cond.Missed {
			d := diag.New(diag.Error, "selftest/condition", "a file holding a sample of each pattern the condition needs did not set the rule off: the condition cannot be met as written; the file starts %s", m.SampleHex)
			d.Rule = m.Rule
			ds = append(ds, d)
			vr.Status = "failed"
		}
		vr.SelfTest.Failed = append(vr.SelfTest.Failed, c.cond.Missed...)
		for _, name := range c.cond.Untested {
			d := diag.New(diag.Warning, "selftest/untested", "the condition was not self-tested: too few of the rule's patterns have a sample that can stand beside others in one file (one under both xor and fullword cannot)")
			d.Rule = name
			ds = append(ds, d)
		}
		for _, m := range st.Failed {
			d := diag.New(diag.Error, "selftest/miss", "a planted sample (%s) was not matched by its own pattern; sample starts %s", m.Form, m.SampleHex)
			d.Rule, d.Pattern = m.Rule, m.Pattern
			ds = append(ds, d)
			vr.Status = "failed"
		}
	}
	if !vr.Compiled {
		vr.SelfTest = nil
	}
	p.vr = vr
	return ds
}

// commit puts the files written beside their paths in their places, in order.
func (p *produced) commit() error {
	if isNull(p.g.out) {
		return nil
	}
	for i, tmp := range p.staged {
		path := partPath(p.g.out, i)
		if err := place(tmp, path); err != nil {
			for _, t := range p.staged[i+1:] {
				unstage(t)
			}
			return fmt.Errorf("%v (files before %s were written)", err, filepath.Base(path))
		}
	}
	p.staged = nil
	fmt.Fprintf(p.e.stderr, "cerebro: wrote %s to %s\n", partPath(p.g.out, 0), filepath.Base(partPath(p.g.out, len(p.files)-1)))
	// Files of an earlier run are left alone, but they would be picked up by a glob.
	var stale []string
	for _, old := range []string{p.g.out, partPath(p.g.out, len(p.files))} {
		if _, err := os.Stat(old); err == nil {
			stale = append(stale, old)
		}
	}
	if len(stale) > 0 {
		fmt.Fprintf(p.e.stderr, "cerebro: %s is from an earlier run and is not part of this output; remove it before scanning with these files\n", strings.Join(stale, " and "))
	}
	return nil
}

// writeReport writes the JSON report where -o says, or to standard output. The report of
// a failed run goes to standard output whatever -o says: a failed run writes nothing to
// -o and leaves what an earlier run put there, and the report is what says why it failed.
func (e env) writeReport(g *genFlags, rep render.Report) error {
	write := rep.JSON
	if g.format == "jsonl" {
		write = rep.JSONL
	}
	if g.out == "" || !rep.Written {
		return write(e.stdout)
	}
	return writeFile(g.out, write)
}

// staging holds the temporary files written and not yet in their places, so that a run that
// is stopped removes them.
var staging = struct {
	sync.Mutex
	files     map[string]bool
	abandoned bool
}{files: map[string]bool{}}

// errAbandoned is the error of a file written after the run was told to stop.
var errAbandoned = errors.New("the run is stopping")

// Abandon removes the temporary files of a run that is being stopped, and any written after.
func Abandon() {
	staging.Lock()
	defer staging.Unlock()
	staging.abandoned = true
	for tmp := range staging.files {
		_ = os.Remove(tmp) // the run is ending: nothing more can be done about one that stays
	}
	staging.files = map[string]bool{}
}

// stage writes what write produces to a new temporary file beside path, with the mode a new
// file at path would have, or the one there has.
func stage(path string, write func(io.Writer) error) (string, error) {
	mode := os.FileMode(0o644)
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		mode = fi.Mode().Perm()
	}
	// Made and recorded under the lock, so that a run being stopped either removes the file
	// or keeps it from being made.
	staging.Lock()
	if staging.abandoned {
		staging.Unlock()
		return "", errAbandoned
	}
	var f *os.File
	var err error
	for i := 0; ; i++ {
		// Created as any new file is, so the umask applies as it would to the path itself.
		f, err = os.OpenFile(fmt.Sprintf("%s.%d-%d.tmp", path, os.Getpid(), i), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err == nil || !os.IsExist(err) || i == 100 {
			break
		}
	}
	if err == nil {
		staging.files[f.Name()] = true
	}
	staging.Unlock()
	if err != nil {
		return "", err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		unstage(f.Name()) // the error to give is the one that left it behind
		return "", err
	}
	return f.Name(), nil
}

// unstage removes a temporary file.
func unstage(tmp string) {
	_ = os.Remove(tmp) // the error to give is the one that made it unwanted
	staging.Lock()
	delete(staging.files, tmp)
	staging.Unlock()
}

// place puts the temporary file tmp at path. A path that is something other than a regular
// file (a link, a device such as /dev/null) is written to directly.
func place(tmp, path string) error {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		defer unstage(tmp)
		src, err := os.Open(tmp)
		if err != nil {
			return err
		}
		defer src.Close() //nolint:errcheck // read only
		dst, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			return err
		}
		if _, err := io.Copy(dst, src); err != nil {
			_ = dst.Close() // the copy failed, and that is the error to give
			return err
		}
		return dst.Close()
	}
	err := os.Rename(tmp, path)
	if err != nil {
		unstage(tmp)
		return err
	}
	staging.Lock()
	delete(staging.files, tmp)
	staging.Unlock()
	return nil
}

// writeFile puts what write produces at path, whole or not at all: it goes to a temporary
// file in the same directory, which takes the path's place once it is complete. A path
// that is something other than a regular file (a link, a device such as /dev/null) is
// written to directly.
func writeFile(path string, write func(io.Writer) error) error {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		// A device (os.DevNull, a terminal) or a pipe is written to as it is: Windows refuses
		// to truncate NUL. A link to a regular file is emptied first.
		flags := os.O_WRONLY
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			flags |= os.O_TRUNC
		}
		f, err := os.OpenFile(path, flags, 0)
		if err != nil {
			return err
		}
		if err := write(f); err != nil {
			_ = f.Close() // the write failed, and that is the error to give
			return err
		}
		return f.Close()
	}
	tmp, err := stage(path, write)
	if err != nil {
		return err
	}
	return place(tmp, path)
}
