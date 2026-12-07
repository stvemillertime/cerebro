// Package cli is the command-line front end.
package cli

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/gen"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/render"
	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
	"github.com/stvemillertime/cerebro/internal/validate"
	"github.com/stvemillertime/cerebro/lists"
)

// Exit codes. These are part of the tool's contract.
const (
	ExitOK       = 0 // rules generated, compiled and self-tested (or validation skipped)
	ExitCompile  = 1 // YARA-X rejected the rules
	ExitInvalid  = 2 // bad usage, budget exceeded, self-test miss, or nothing generated
	ExitInternal = 3 // a bug in cerebro
)

const usage = `cerebro generates YARA-X rules that detect mutated and encoded forms of strings.

Give it strings; it applies mutations (reversal, encodings, ciphers, obfuscation) and
writes rules for YARA-X, VirusTotal's implementation of YARA. Classic YARA is not supported.

Usage:
  cerebro gen       [inputs] [--set NAMES | -t PIPELINES] [options]   generate rules
  cerebro estimate  [inputs] [--set NAMES | -t PIPELINES] [--json]    count patterns only
  cerebro list      [--json]                                          mutations, sets, wordlists
  cerebro describe  ID [--json]                                       one mutation or set in detail
  cerebro check     [--json] FILE...                                  compile rule files with YARA-X
  cerebro version   [--json]

Inputs (any mix; with none given, lines are read from standard input):
  -s STRING        a string to mutate (repeatable)
  -f FILE          a file with one string per line; - for standard input (repeatable)
  --list NAME      a built-in wordlist, or a path to one (see: cerebro list)
  --hex HEX        raw bytes given as hex (repeatable)

What to generate:
  --set NAMES      comma-separated sets (default: default)
  -t PIPELINES     comma-separated pipelines, e.g. -t 'reverse,flipflop|wide,add(1-8)|xor'
                   steps are joined with |; byte steps first, YARA-X modifiers last
  --keys-file FILE keys for the cipher mutations, one per line: text, or hex digits after hex:
                   (# starts a comment line; spaces are part of a key); every cipher step
                   tries them next to its key set, except a step given its own key=
  --arch LIST      keep stack-string patterns only for these architectures, e.g. x64,arm64
                   (default: all; see: cerebro list)

Rules:
  --group MODE     per-family (default), per-pipeline, per-input, combined
  --prefix TEXT    rule name prefix (default: cerebro); then the input (cerebro_str_VirtualAlloc_stack_arm) or, for several, a hash of them (cerebro_set_1a2b3c4d_stack_arm)
  --name TEXT      rule name, with --group combined
  --condition C    any (default), all, or a number N for "N of them"
  --pe --elf --macho           only match that file format
  --arch-gate      stack-string rules also require a file header naming their architecture
                   (off by default: shellcode and firmware images have no header)
  --max-filesize SIZE          e.g. 10MB
  --author TEXT  --description TEXT  --date YYYY-MM-DD  --tag TAG  --meta KEY=VALUE
  --min-quality Q  drop patterns scored below weak|ok|good
  --max-patterns N stop with an error above N patterns (default 2000; 0 = no limit;
                   --set all has no limit unless one is given)
  --max-atoms N    YARA-X compiles at most 16,777,215 atoms (the short literals it searches
                   for) at once. Above an estimated N per file (default 4000000) the rules
                   are divided: -o rules.yar writes rules_001.yar, rules_002.yar, …, to be
                   compiled and scanned one file at a time; 0 = always one file
  --no-comments  --no-dedupe

Output:
  --format F       yar (default), json, jsonl; --json is short for --format json
  -o FILE          write there instead of standard output; a run that fails writes no rules
  --validate V     auto (default: use YARA-X if installed), yara-x (require it), none
  --yara-x PATH    path to the YARA-X command-line tool (yr); or set CEREBRO_YARA_X.
                   One run of it may take 10 minutes; CEREBRO_YARA_X_TIMEOUT=30m sets
                   another time, 0 no limit
  --strict         treat warnings as failures
  -q               no summary line on standard error

Exit codes: 0 ok · 1 YARA-X compile error · 2 usage, budget or validation failure · 3 internal error

Examples:
  cerebro gen -s VirtualAlloc
  printf 'kernel32.dll\nntdll.dll\n' | cerebro gen --set encodings --format json
  cerebro gen --list windows_pipe_functions -t 'flipflop,reverse|wide' --pe -o pipes.yar
  cerebro gen -s cmd.exe --set stack,tight --arch x64 --max-patterns 5000
  cerebro gen -s kernel32.dll --set crypto --keys-file keys.txt
`

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

// Run executes the command line and returns the exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	e := env{stdin, stdout, stderr}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(stderr, "cerebro: internal error: %v\n", r)
			code = ExitInternal
		}
	}()
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitInvalid
	}
	switch args[0] {
	case "gen":
		return e.gen(args[1:], false)
	case "estimate":
		return e.gen(args[1:], true)
	case "list":
		return e.list(args[1:])
	case "describe":
		return e.describe(args[1:])
	case "docs": // prints docs/transforms.md; see CONTRIBUTING.md
		fmt.Fprint(e.stdout, Reference())
		return ExitOK
	case "check":
		return e.check(args[1:])
	case "version", "--version", "-V":
		return e.version(args[1:])
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(stderr, "cerebro: unknown command %q\n\n%s", args[0], usage)
	return ExitInvalid
}

// readLines reads one string a line. The text is taken as the bytes it is, so it must be
// in the encoding the strings are looked for in: a UTF-8 byte order mark at the start is
// not part of the first string, and UTF-16 text, or any line holding a NUL, is refused.
func readLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<24)
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if n == 1 {
			if strings.HasPrefix(text, "\xff\xfe") || strings.HasPrefix(text, "\xfe\xff") {
				return nil, fmt.Errorf("the input is UTF-16 text (it starts with a UTF-16 byte order mark): save it as UTF-8, or give the bytes of a string with --hex")
			}
			text = strings.TrimPrefix(text, "\xef\xbb\xbf")
		}
		if strings.IndexByte(text, 0) >= 0 {
			return nil, fmt.Errorf("line %d of the input holds a NUL byte: it is not one string a line (UTF-16 text reads like this; save it as UTF-8), and bytes go in with --hex", n)
		}
		line := strings.TrimSpace(text)
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

func openList(name string) (io.ReadCloser, error) {
	for _, p := range []string{name, name + ".txt"} {
		if f, err := os.Open(p); err == nil {
			return f, nil
		}
	}
	for _, p := range []string{name, name + ".txt"} {
		if f, err := lists.FS.Open(p); err == nil {
			return f, nil
		}
	}
	return nil, fmt.Errorf("no wordlist %q: not a file, and not one of the built-in lists (see `cerebro list`)", name)
}

func listNames() []string {
	var out []string
	entries, _ := fs.ReadDir(lists.FS, ".")
	for _, e := range entries {
		out = append(out, strings.TrimSuffix(e.Name(), ".txt"))
	}
	return out
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type genFlags struct {
	strs, files, lists, hexes, pipes, tags, metas multi
	set, format, out, validate, yaraX, archs      string
	strict, quiet                                 bool
	keysFile                                      string
	noBudget                                      bool // --set all with no --max-patterns given
	o                                             gen.Options
}

func (e env) parseGen(args []string) (*genFlags, error) {
	g := &genFlags{}
	fl := flag.NewFlagSet("cerebro gen", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	fl.Var(&g.strs, "s", "")
	fl.Var(&g.files, "f", "")
	fl.Var(&g.lists, "list", "")
	fl.Var(&g.hexes, "hex", "")
	fl.Var(&g.pipes, "t", "")
	fl.Var(&g.tags, "tag", "")
	fl.Var(&g.metas, "meta", "")
	fl.StringVar(&g.set, "set", "", "")
	fl.StringVar(&g.format, "format", "yar", "")
	asJSON := fl.Bool("json", false, "")
	fl.StringVar(&g.out, "o", "", "")
	fl.StringVar(&g.validate, "validate", "auto", "")
	fl.StringVar(&g.yaraX, "yara-x", "", "")
	fl.BoolVar(&g.strict, "strict", false, "")
	fl.BoolVar(&g.quiet, "q", false, "")
	fl.StringVar(&g.o.Grouping, "group", gen.PerFamily, "")
	fl.StringVar(&g.o.Prefix, "prefix", "", "")
	fl.StringVar(&g.o.Name, "name", "", "")
	fl.StringVar(&g.o.Condition, "condition", "any", "")
	fl.BoolVar(&g.o.PE, "pe", false, "")
	fl.BoolVar(&g.o.ELF, "elf", false, "")
	fl.BoolVar(&g.o.MachO, "macho", false, "")
	fl.StringVar(&g.o.MaxFilesize, "max-filesize", "", "")
	fl.StringVar(&g.o.Author, "author", "", "")
	fl.StringVar(&g.o.Description, "description", "", "")
	fl.StringVar(&g.o.Date, "date", "", "")
	fl.StringVar(&g.o.MinQuality, "min-quality", "", "")
	fl.IntVar(&g.o.MaxPatterns, "max-patterns", 2000, "")
	fl.IntVar(&g.o.MaxAtoms, "max-atoms", DefaultMaxAtoms, "")
	fl.BoolVar(&g.o.NoComments, "no-comments", false, "")
	fl.BoolVar(&g.o.NoDedupe, "no-dedupe", false, "")
	fl.StringVar(&g.archs, "arch", "", "")
	fl.StringVar(&g.keysFile, "keys-file", "", "")
	fl.BoolVar(&g.o.ArchGate, "arch-gate", false, "")
	if err := fl.Parse(args); err != nil {
		return g, err
	}
	if fl.NArg() > 0 {
		return g, fmt.Errorf("unexpected argument %q (strings to mutate go after -s)", fl.Arg(0))
	}
	oneOf := func(name, v string, allowed ...string) error {
		for _, a := range allowed {
			if a == v {
				return nil
			}
		}
		return fmt.Errorf("--%s must be one of %s, got %q", name, strings.Join(allowed, ", "), v)
	}
	if *asJSON && g.format == "yar" { // the spelling list, describe and version use
		g.format = "json"
	}
	if err := oneOf("format", g.format, "yar", "json", "jsonl"); err != nil {
		return g, err
	}
	if err := oneOf("validate", g.validate, "auto", "yara-x", "none"); err != nil {
		return g, err
	}
	if err := oneOf("group", g.o.Grouping, gen.Groupings...); err != nil {
		return g, err
	}
	if g.o.MinQuality != "" {
		if err := oneOf("min-quality", g.o.MinQuality, gen.Qualities...); err != nil {
			return g, err
		}
	}
	if g.o.Date == "" {
		g.o.Date = time.Now().UTC().Format("2006-01-02")
	} else if _, err := time.Parse("2006-01-02", g.o.Date); err != nil {
		return g, fmt.Errorf("--date must be YYYY-MM-DD, got %q", g.o.Date)
	}
	if g.o.MaxFilesize != "" && !sizeOK(g.o.MaxFilesize) {
		return g, fmt.Errorf("--max-filesize must be a number of bytes below 2^63 with an optional KB or MB, got %q", g.o.MaxFilesize)
	}
	if !gen.ConditionOK(g.o.Condition) {
		return g, fmt.Errorf("--condition must be any, all or a positive number, got %q", g.o.Condition)
	}
	if g.archs != "" {
		ids, err := arch.ParseList(g.archs)
		if err != nil {
			return g, fmt.Errorf("--arch: %v", err)
		}
		if strings.TrimSpace(g.archs) != "all" { // all names none in particular: twins still fold
			g.o.Archs = ids
		}
	}
	if g.keysFile != "" {
		fh, err := os.Open(g.keysFile)
		if err != nil {
			return g, fmt.Errorf("--keys-file: %v", err)
		}
		keys, err := transform.ReadKeys(fh)
		_ = fh.Close() // read, not written: nothing is lost with it
		if err != nil {
			return g, fmt.Errorf("--keys-file %s: %v", g.keysFile, err)
		}
		g.o.FileKeys = keys
	}
	for _, t := range g.tags {
		if gen.RuleName(t) != t {
			return g, fmt.Errorf("--tag %q is not a valid identifier", t)
		}
		if !slices.Contains(g.o.Tags, t) { // YARA-X refuses a rule that names a tag twice
			g.o.Tags = append(g.o.Tags, t)
		}
	}
	for _, m := range g.metas {
		k, v, ok := strings.Cut(m, "=")
		if !ok || gen.RuleName(k) != k {
			return g, fmt.Errorf("--meta wants KEY=VALUE with an identifier as key, got %q", m)
		}
		g.o.Meta = append(g.o.Meta, [2]string{k, v})
	}

	// Inputs.
	add := func(v string) { g.o.Inputs = append(g.o.Inputs, gen.Input{Value: []byte(v), Name: v}) }
	for _, s := range g.strs {
		if s == "" {
			return g, fmt.Errorf("-s got an empty string")
		}
		add(s)
	}
	stdinUsed := false
	for _, f := range g.files {
		r := e.stdin
		if f != "-" {
			fh, err := os.Open(f)
			if err != nil {
				return g, err
			}
			defer func() { _ = fh.Close() }() // read, not written
			r = fh
		} else {
			stdinUsed = true
		}
		lines, err := readLines(r)
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
	}
	for _, name := range g.lists {
		r, err := openList(name)
		if err != nil {
			return g, err
		}
		lines, err := readLines(r)
		_ = r.Close() // read, not written
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
	}
	for _, h := range g.hexes {
		b, err := hex.DecodeString(strings.NewReplacer(" ", "", "0x", "", ",", "").Replace(h))
		if err != nil || len(b) == 0 {
			return g, fmt.Errorf("--hex wants hex digits, got %q", h)
		}
		name := hex.EncodeToString(b)
		if len(name) > 16 {
			name = name[:16]
		}
		g.o.Inputs = append(g.o.Inputs, gen.Input{Value: b, Name: "hex_" + name, Hex: true})
	}
	if len(g.o.Inputs) == 0 && !stdinUsed && !isTerminal(e.stdin) {
		lines, err := readLines(e.stdin)
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
	}
	if len(g.o.Inputs) == 0 {
		return g, fmt.Errorf("no input: give strings with -s, -f, --list or --hex, or pipe one per line on standard input")
	}

	// Pipelines.
	if g.set == "" && len(g.pipes) == 0 {
		g.set = "default"
	}
	ps, err := sets.Expand(g.set)
	if err != nil {
		return g, err
	}
	// The all set is over the default budget for any input, and naming it asks for all of
	// it: the default is for what was not asked for by name. A budget that is given holds.
	budgetGiven := false
	fl.Visit(func(f *flag.Flag) { budgetGiven = budgetGiven || f.Name == "max-patterns" })
	for _, name := range strings.Split(g.set, ",") {
		if strings.TrimSpace(name) == "all" && !budgetGiven {
			g.noBudget, g.o.MaxPatterns = true, 0
		}
	}
	g.o.Pipelines = ps
	for _, t := range g.pipes {
		list, err := splitPipelines(t)
		if err != nil {
			return g, err
		}
		g.o.Pipelines = append(g.o.Pipelines, list...)
	}
	return g, nil
}

// sizeOK reports whether s is a size as YARA-X reads one: digits with an optional KB or
// MB, and in bytes no more than its integers hold.
func sizeOK(s string) bool {
	d, unit := s, int64(1)
	if v, ok := strings.CutSuffix(s, "KB"); ok {
		d, unit = v, 1<<10
	} else if v, ok := strings.CutSuffix(s, "MB"); ok {
		d, unit = v, 1<<20
	}
	if d == "" || d[0] == '0' {
		return false
	}
	for _, c := range d {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.ParseInt(d, 10, 64)
	return err == nil && n <= math.MaxInt64/unit
}

// DefaultMaxAtoms is the estimated number of atoms above which the output is divided into
// files: a quarter of YARA-X's limit (ir.MaxAtoms), because the estimate is a model of the
// engine and has been measured more than twice too low. When YARA-X is there to validate,
// gen does not rely on it: a refused file makes it divide again at half the limit.
const DefaultMaxAtoms = 4_000_000

// partPath names the i-th of several output files after the -o path: rules.yar gives
// rules_001.yar.
func partPath(out string, i int) string {
	ext := filepath.Ext(out)
	return fmt.Sprintf("%s_%03d%s", strings.TrimSuffix(out, ext), i+1, ext)
}

func (e env) gen(args []string, estimateOnly bool) int {
	g, err := e.parseGen(args)
	jsonOut := g.format == "json" || g.format == "jsonl"
	if err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(e.stdout, usage)
			return ExitOK
		}
		d := diag.New(diag.Error, "usage/invalid", "%v", err)
		if jsonOut {
			if werr := e.emit(g, render.NewReport(&gen.Result{Diagnostics: []diag.Diagnostic{d}}, validate.Report{Status: "skipped", Reason: "nothing generated"}, "", nil, ExitInvalid), nil); werr != nil {
				fmt.Fprintf(e.stderr, "cerebro: %v\n", werr)
			}
		} else {
			fmt.Fprintf(e.stderr, "cerebro: %v\nRun `cerebro help` for usage.\n", err)
		}
		return ExitInvalid
	}
	if estimateOnly {
		return e.estimate(g)
	}
	var (
		res   *gen.Result
		files []render.File
		yar   string
		vr    validate.Report
	)
	first, before := g.o.MaxAtoms, 0
	for {
		res, files, yar, vr = e.build(g)
		refused := false
		for _, d := range res.Diagnostics {
			refused = refused || (d.Origin == "yara-x" && strings.Contains(d.Message, "too many atoms"))
		}
		if !refused {
			break
		}
		// The atom estimate was too low for these patterns. YARA-X has the last word: halve
		// the limit and divide again, until every file compiles.
		if g.o.MaxAtoms <= 1 || (g.o.MaxAtoms != first && len(files) <= before) { // dividing is off, or no longer changes anything
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "output/atoms",
				"YARA-X compiles at most %d atoms at once and these rules hold more; let Cerebro divide them into files (--max-atoms, default %d) or narrow the sets", ir.MaxAtoms, DefaultMaxAtoms))
			break
		}
		before = len(files)
		g.o.MaxAtoms /= 2
	}
	if g.o.MaxAtoms != first {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Warning, "output/resplit",
			"YARA-X refused a file divided at --max-atoms %d (too many atoms: the estimate was too low for these patterns), so the rules were divided again at %d", first, g.o.MaxAtoms))
	}

	code := ExitOK
	errs, warns := 0, 0
	for _, d := range res.Diagnostics {
		switch d.Severity {
		case diag.Error:
			errs++
			if d.Origin == "yara-x" {
				code = ExitCompile
			}
		case diag.Warning:
			warns++
		}
	}
	if code == ExitOK && (errs > 0 || len(res.Rules) == 0 || vr.Status == "failed" || (g.strict && warns > 0)) {
		code = ExitInvalid
	}
	if len(res.Rules) == 0 && errs == 0 {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "rule/none", "no patterns were generated for these inputs and pipelines"))
		errs++
	}

	if !jsonOut {
		for _, d := range res.Diagnostics {
			if d.Severity != diag.Info || (len(res.Rules) == 0 && !res.Over) { // with nothing generated, the notes say why; over the budget the error does
				fmt.Fprintln(e.stderr, d)
			}
		}
	}
	rep := render.NewReport(res, vr, yar, files, code)
	if code != ExitOK && !jsonOut {
		// Rules that failed are not written anywhere a scanner could pick them up, and what
		// an earlier run left at the -o path stays. The JSON report carries them with the
		// reasons.
		if !g.quiet && len(res.Rules) > 0 && (yar != "" || len(files) > 1) {
			fmt.Fprintln(e.stderr, "cerebro: the run failed, so no rules were written (--format json gives them with the diagnostics)")
		}
	} else if werr := e.emit(g, rep, files); werr != nil {
		fmt.Fprintf(e.stderr, "cerebro: %v\n", werr)
		return ExitInvalid
	}
	if !g.quiet {
		v := "validation skipped (" + vr.Reason + ")"
		if vr.Status != "skipped" {
			v = vr.Engine + ": compiled"
			if !vr.Compiled {
				v = vr.Engine + ": FAILED to compile"
			}
			if vr.SelfTest != nil {
				v += fmt.Sprintf(" · self-test %d/%d samples of %d pattern(s)", vr.SelfTest.Passed, vr.SelfTest.Samples, vr.SelfTest.Patterns)
			}
		}
		n := ""
		if len(files) > 1 {
			n = fmt.Sprintf(" in %d files", len(files))
		}
		fmt.Fprintf(e.stderr, "cerebro: %d rule(s), %d pattern(s)%s · %s · %d error(s), %d warning(s) · exit %d\n",
			len(res.Rules), len(res.Patterns), n, v, errs, warns, code)
	}
	return code
}

// build generates the rules, divides them into files and validates each file.
func (e env) build(g *genFlags) (*gen.Result, []render.File, string, validate.Report) {
	res := gen.Generate(g.o)
	var files []render.File
	for i, f := range res.Files {
		rf := render.File{Index: i + 1, Atoms: f.Atoms, Yar: render.Yara(f.Rules, render.Options{NoComments: g.o.NoComments})}
		for _, r := range f.Rules {
			rf.Rules = append(rf.Rules, r.Name)
		}
		if len(res.Files) > 1 && g.format == "yar" && g.out != "" {
			rf.Path = partPath(g.out, i)
		}
		files = append(files, rf)
	}
	yar := ""
	if len(files) == 1 {
		yar = files[0].Yar
	}
	nowhere := len(files) > 1 && g.format == "yar" && g.out == ""
	vr := validate.Report{Status: "skipped", Reason: "--validate none"}
	over := res.Over // the run stopped there: there are no rules, and no files
	if len(files) > 1 {
		d := diag.New(diag.Warning, "output/split", "the rules hold about %d atoms, over the limit of %d for one file (--max-atoms), so they are divided into %d files; compile and scan with each file on its own", totalAtoms(res), g.o.MaxAtoms, len(files))
		if nowhere {
			d = diag.New(diag.Error, "output/split", "the rules hold about %d atoms, over the limit of %d for one file (--max-atoms), and need %d files: give -o FILE to have them written as numbered files, use --format json, or narrow the sets", totalAtoms(res), g.o.MaxAtoms, len(files))
		}
		res.Diagnostics = append(res.Diagnostics, d)
	}
	switch {
	case over:
		vr.Reason, yar, files = "pattern budget exceeded", "", nil
	case len(res.Rules) == 0:
		vr.Reason = "nothing generated"
	case nowhere:
		vr.Reason = "the rules need several files and no -o was given"
	case g.validate != "none":
		vr = e.validate(g, res, files)
	}
	return res, files, yar, vr
}

// report writes v, the JSON a command was asked for, to standard output and returns the
// command's exit code. A report that could not be written is a failed run, whatever it said.
func (e env) report(enc *json.Encoder, v any, code int) int {
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
		return ExitInvalid
	}
	return code
}

func patternsOf(f *gen.File) int {
	n := 0
	for _, r := range f.Rules {
		n += len(r.Patterns)
	}
	return n
}

func totalAtoms(res *gen.Result) int {
	n := 0
	for _, f := range res.Files {
		n += f.Atoms
	}
	return n
}

// validate compiles each output file with YARA-X and scans its planted samples.
func (e env) validate(g *genFlags, res *gen.Result, files []render.File) validate.Report {
	eng, err := validate.Find(g.yaraX)
	if err != nil {
		// Rules nothing has checked are not the rules of a validated run: say so even under
		// -q, and let --strict fail on it. A tool that was asked for or named, by flag or
		// by the environment, and cannot be used is an error.
		sev := diag.Warning
		if g.validate == "yara-x" || g.yaraX != "" || os.Getenv(validate.EnvPath) != "" {
			sev = diag.Error
		}
		if _, bad := validate.Timeout(); bad != nil { // a time for YARA-X that is none was meant as one
			sev = diag.Error
		}
		res.Diagnostics = append(res.Diagnostics, diag.New(sev, "validate/skipped", "%v", err))
		return validate.Report{Status: "skipped", Reason: err.Error()}
	}
	// Compiling is nearly all of the time, and each file is its own compilation: the files
	// are validated side by side, a few at a time (a large one takes half a gigabyte to
	// compile), and reported in order.
	outcomes := make([]validate.Outcome, len(res.Files))
	var wg sync.WaitGroup
	slots := make(chan struct{}, max(1, min(runtime.GOMAXPROCS(0), 4)))
	for i, f := range res.Files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			var targets []validate.Target
			plain := true // every condition is `any of them` and no pattern is private, as the self-test needs it
			for _, r := range f.Rules {
				for _, p := range r.Patterns {
					targets = append(targets, validate.Target{Rule: p.Rule, ID: p.ID, Pattern: p.IR, Samples: p.Samples})
					plain = plain && !p.IR.Has(ir.Private)
				}
				plain = plain && r.Condition == "any of them"
			}
			anySrc := ""
			if !plain {
				anySrc = render.Yara(f.Rules, render.Options{NoComments: true, SelfTest: true})
			}
			outcomes[i] = eng.CheckAndSelfTest(files[i].Yar, anySrc, targets)
		}()
	}
	wg.Wait()
	vr := validate.Report{Status: "ok", Engine: eng.Version, Compiled: true}
	for i, o := range outcomes {
		if o.Err != nil {
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "validate/failed", "%v", o.Err))
			return validate.Report{Status: "failed", Engine: eng.Version, Reason: o.Err.Error()}
		}
		locate(o.Diagnostics, files[i].Yar)
		res.Diagnostics = append(res.Diagnostics, o.Diagnostics...)
		for _, d := range o.Diagnostics {
			if d.Severity == diag.Error {
				vr.Status, vr.Compiled = "failed", false
			}
		}
		if !vr.Compiled {
			continue // the remaining files are still compiled, so every error is reported
		}
		if o.SelfTestErr != nil {
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "validate/failed", "%v", o.SelfTestErr))
			vr.Status, vr.Reason = "failed", o.SelfTestErr.Error()
			return vr
		}
		st := o.SelfTest
		if vr.SelfTest == nil {
			vr.SelfTest = &validate.SelfTest{Failed: []validate.Miss{}}
		}
		vr.SelfTest.Patterns += st.Patterns
		if n := patternsOf(res.Files[i]) - st.Patterns; n > 0 {
			// Not reached today: every pattern has a sample. A form of pattern that the
			// self-test cannot build one for must not pass as tested.
			res.Diagnostics = append(res.Diagnostics, diag.New(diag.Warning, "selftest/untested", "%d pattern(s) had no sample to be scanned against: they are compiled, and not self-tested", n))
		}
		vr.SelfTest.Samples += st.Samples
		vr.SelfTest.Passed += st.Passed
		vr.SelfTest.Failed = append(vr.SelfTest.Failed, st.Failed...)
		for _, m := range st.Failed {
			d := diag.New(diag.Error, "selftest/miss", "a planted sample (%s) was not matched by its own pattern; sample starts %s", m.Form, m.SampleHex)
			d.Rule, d.Pattern = m.Rule, m.Pattern
			res.Diagnostics = append(res.Diagnostics, d)
			vr.Status = "failed"
		}
	}
	if !vr.Compiled {
		vr.SelfTest = nil
	}
	return vr
}

// emit writes the report, or the rules. Rules divided into several files go to the
// numbered paths in files; to standard output nothing is written, and the diagnostic says why.
// A run with no rules to write, such as one over the budget, writes no rules file.
func (e env) emit(g *genFlags, rep render.Report, files []render.File) error {
	if g.format == "yar" && len(files) > 1 {
		for _, f := range files {
			if f.Path == "" {
				return nil
			}
			if err := writeFile(f.Path, func(w io.Writer) error { _, err := io.WriteString(w, f.Yar); return err }); err != nil {
				return fmt.Errorf("%v (files before %s were written)", err, filepath.Base(f.Path))
			}
		}
		fmt.Fprintf(e.stderr, "cerebro: wrote %s to %s\n", files[0].Path, filepath.Base(files[len(files)-1].Path))
		// Files of an earlier run are left alone, but they would be picked up by a glob.
		var stale []string
		for _, old := range []string{g.out, partPath(g.out, len(files))} {
			if _, err := os.Stat(old); err == nil {
				stale = append(stale, old)
			}
		}
		if len(stale) > 0 {
			fmt.Fprintf(e.stderr, "cerebro: %s is from an earlier run and is not part of this output; remove it before scanning with these files\n", strings.Join(stale, " and "))
		}
		return nil
	}
	if g.format == "yar" && rep.Yar == "" {
		return nil // no rules to write: the -o path, and what an earlier run left there, is not touched
	}
	write := func(w io.Writer) error {
		switch g.format {
		case "json":
			return rep.JSON(w)
		case "jsonl":
			return rep.JSONL(w)
		}
		_, err := io.WriteString(w, rep.Yar)
		return err
	}
	if g.out == "" {
		return write(e.stdout)
	}
	return writeFile(g.out, write)
}

// writeFile puts what write produces at path, whole or not at all: it goes to a temporary
// file in the same directory, which takes the path's place once it is complete. A path
// that is something other than a regular file (a link, a device such as /dev/null) is
// written to directly.
func writeFile(path string, write func(io.Writer) error) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
			if err != nil {
				return err
			}
			if err := write(f); err != nil {
				_ = f.Close() // the write failed, and that is the error to give
				return err
			}
			return f.Close()
		}
		mode = fi.Mode().Perm()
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
	if err != nil {
		return err
	}
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name()) // the error to give is the one that left it behind
	}
	return err
}

type count struct {
	Name     string `json:"name"`
	Patterns int    `json:"patterns"`
}

func (e env) estimate(g *genFlags) int {
	budget := g.o.MaxPatterns
	g.o.MaxPatterns, g.o.CountOnly = 0, true // every pattern is counted, and none is kept
	res := gen.Generate(g.o)
	tally := func(key func(*gen.Pattern) string) []count {
		m := map[string]int{}
		var order []string
		for _, p := range res.Patterns {
			k := key(p)
			if m[k] == 0 {
				order = append(order, k)
			}
			m[k]++
		}
		out := make([]count, 0, len(order))
		for _, k := range order {
			out = append(out, count{k, m[k]})
		}
		return out
	}
	byFamily := tally(func(p *gen.Pattern) string { return p.Family })
	byPipeline := tally(func(p *gen.Pattern) string { return p.Pipeline })
	sort.SliceStable(byPipeline, func(i, j int) bool { return byPipeline[i].Patterns > byPipeline[j].Patterns })
	within := budget == 0 || len(res.Patterns) <= budget
	if g.format != "yar" {
		enc := json.NewEncoder(e.stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return e.report(enc, map[string]any{"version": gen.Version, "inputs": len(g.o.Inputs), "patterns": len(res.Patterns), "rules": len(res.Rules),
			"budget": budget, "withinBudget": within, "atoms": totalAtoms(res), "files": len(res.Files), "byFamily": byFamily, "byPipeline": byPipeline}, ExitOK)
	}
	verdict := fmt.Sprintf("budget %d: within", budget)
	if !within {
		verdict = fmt.Sprintf("budget %d: EXCEEDED (gen would exit 2; add --max-patterns %d or narrow the sets)", budget, len(res.Patterns))
	}
	if g.noBudget {
		verdict = "no budget (--set all)"
	}
	fmt.Fprintf(e.stdout, "%d input(s) → %d pattern(s) in %d rule(s); %s\n", len(g.o.Inputs), len(res.Patterns), len(res.Rules), verdict)
	if len(res.Files) > 1 {
		fmt.Fprintf(e.stdout, "About %d atoms: over --max-atoms %d for one file, so gen would write %d files (it needs -o)\n", totalAtoms(res), g.o.MaxAtoms, len(res.Files))
	}
	fmt.Fprint(e.stdout, "\nBy family:\n")
	for _, c := range byFamily {
		fmt.Fprintf(e.stdout, "  %-14s %6d\n", c.Name, c.Patterns)
	}
	fmt.Fprintln(e.stdout, "\nLargest pipelines:")
	for i, c := range byPipeline {
		if i == 15 {
			fmt.Fprintf(e.stdout, "  … and %d more\n", len(byPipeline)-15)
			break
		}
		fmt.Fprintf(e.stdout, "  %-34s %6d\n", c.Name, c.Patterns)
	}
	return ExitOK
}

type checkedFile struct {
	Path        string            `json:"path"`
	Status      string            `json:"status"` // pass | warn | fail
	Diagnostics []diag.Diagnostic `json:"diagnostics"`
}

func (e env) check(args []string) int {
	fl := flag.NewFlagSet("cerebro check", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	yaraX := fl.String("yara-x", "", "")
	asJSON := fl.Bool("json", false, "")
	if err := fl.Parse(args); err != nil || fl.NArg() == 0 {
		fmt.Fprintln(e.stderr, "usage: cerebro check [--yara-x PATH] [--json] FILE...")
		return ExitInvalid
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	eng, err := validate.Find(*yaraX)
	if err != nil {
		if *asJSON {
			e.report(enc, map[string]any{"version": gen.Version, "exitCode": ExitInvalid, "files": []checkedFile{},
				"diagnostics": []diag.Diagnostic{diag.New(diag.Error, "validate/skipped", "%v", err)}}, ExitInvalid)
		} else {
			fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
		}
		return ExitInvalid
	}
	code := ExitOK
	files := []checkedFile{}
	for _, f := range fl.Args() {
		ds, err := eng.Check(f)
		if err != nil {
			ds = append(ds, diag.New(diag.Error, "validate/failed", "%v", err))
		}
		cf := checkedFile{Path: f, Status: "pass", Diagnostics: append([]diag.Diagnostic{}, ds...)}
		for _, d := range ds {
			if !*asJSON {
				if d.Origin == "yara-x" {
					fmt.Fprintf(e.stderr, "%s:%d:%d: %s\n", f, d.Line, d.Column, d)
				} else {
					fmt.Fprintf(e.stderr, "%s: %s\n", f, d.Message)
				}
			}
			if d.Severity == diag.Error {
				cf.Status, code = "fail", ExitCompile
			} else if cf.Status == "pass" {
				cf.Status = "warn"
			}
		}
		files = append(files, cf)
		if !*asJSON {
			fmt.Fprintf(e.stdout, "[ %s ] %s\n", strings.ToUpper(cf.Status), f)
		}
	}
	if *asJSON {
		code = e.report(enc, map[string]any{"version": gen.Version, "engine": eng.Version, "exitCode": code, "files": files, "diagnostics": []diag.Diagnostic{}}, code)
	}
	return code
}

func (e env) version(args []string) int {
	engine := "not found"
	if eng, err := validate.Find(""); err == nil {
		engine = eng.Version + " (" + eng.Path + ")"
	}
	if len(args) > 0 && args[0] == "--json" {
		return e.report(json.NewEncoder(e.stdout), map[string]string{"version": gen.Version, "commit": gen.Commit, "date": gen.Date, "engine": engine}, ExitOK)
	}
	build := ""
	switch {
	case gen.Commit != "" && gen.Date != "":
		build = fmt.Sprintf(" (commit %.12s, %s)", gen.Commit, gen.Date)
	case gen.Commit != "":
		build = fmt.Sprintf(" (commit %.12s)", gen.Commit)
	}
	fmt.Fprintf(e.stdout, "cerebro %s%s\nYARA-X command-line tool (yr): %s\n", gen.Version, build, engine)
	return ExitOK
}

type transformJSON struct {
	ID       string                `json:"id"`
	Family   string                `json:"family"`
	Kind     string                `json:"kind"`
	Label    string                `json:"label"`
	Desc     string                `json:"description"`
	Params   []transform.ParamSpec `json:"params"`
	MinLen   int                   `json:"minLen,omitempty"`
	Align    string                `json:"align"`
	Limits   string                `json:"limits,omitempty"`
	Refs     []string              `json:"references"`
	Examples []transform.Example   `json:"examples"`
}

// alignLimit is the general statement of where a pattern matches, for a mutation that
// gives no more exact one.
func alignLimit(align string) string {
	switch align {
	case transform.AlignStart:
		return "Matches only when the string is the start of (or all of) the encoded data."
	case transform.AlignBlock:
		return "Matches only when the string starts on a cipher block boundary."
	}
	return ""
}

func toJSON(t *transform.Transform) transformJSON {
	// Copy the parameters: the registry's own slice must never be modified.
	j := transformJSON{t.ID, t.Family, t.Kind, t.Label, t.Desc, append([]transform.ParamSpec{}, t.Params...), t.MinLen, t.Align, t.Limits, t.AllRefs(), t.Examples}
	for i, p := range j.Params {
		if r, ok := p.Default.(transform.Range); ok {
			j.Params[i].Default = fmt.Sprintf("%d-%d", r.Min, r.Max)
		}
	}
	if j.Limits == "" {
		j.Limits = alignLimit(t.Align)
	}
	if j.Refs == nil {
		j.Refs = []string{}
	}
	if j.Examples == nil {
		j.Examples = []transform.Example{}
	}
	return j
}

func signature(t *transform.Transform) string {
	if len(t.Params) == 0 {
		return t.ID
	}
	var ps []string
	for _, p := range t.Params {
		n := p.Name
		if !p.Required {
			n += "?"
		}
		ps = append(ps, n)
	}
	return t.ID + "(" + strings.Join(ps, ",") + ")"
}

func (e env) list(args []string) int {
	if len(args) > 0 && args[0] == "--json" {
		ts := []transformJSON{}
		for _, t := range transform.All() {
			ts = append(ts, toJSON(t))
		}
		enc := json.NewEncoder(e.stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		return e.report(enc, map[string]any{"version": gen.Version, "transforms": ts, "sets": sets.All(), "alphabets": transform.Base64Alphabets(), "keySets": transform.KeySets, "commonKeys": transform.CommonKeys, "keyDerivations": transform.KDFs, "keyShapes": transform.KeyShapes, "ivs": transform.IVChoices, "lists": listNames(), "groupings": gen.Groupings, "architectures": arch.IDs()}, ExitOK)
	}
	fmt.Fprintln(e.stdout, "MUTATIONS (use in -t; chain with |; details: cerebro describe ID)")
	for _, fam := range transform.Families {
		if strings.HasPrefix(fam, "stack_") {
			continue
		}
		fmt.Fprintf(e.stdout, "\n  %s\n", fam)
		for _, t := range transform.All() {
			if t.Family == fam {
				fmt.Fprintf(e.stdout, "    %-28s %s\n", signature(t), t.Label)
			}
		}
	}
	fmt.Fprintln(e.stdout, "\nSTACK STRINGS (one per architecture; select with --arch; each makes its own rule family)")
	for _, t := range transform.All() {
		if t.Arch != "" {
			fmt.Fprintf(e.stdout, "    %-48s %s\n", signature(t), t.Label)
		}
	}
	fmt.Fprintln(e.stdout, "\nSETS (use with --set)")
	for _, s := range sets.All() {
		fmt.Fprintf(e.stdout, "  %-12s %3d pipelines  %s\n", s.Name, len(s.Pipelines), s.Desc)
	}
	fmt.Fprintln(e.stdout, "\nBASE64 ALPHABETS (use by name: base64(urlsafe), base64x(alphabet=binhex))")
	for _, a := range transform.Base64Alphabets() {
		if a.Family == "" {
			fmt.Fprintf(e.stdout, "  %-10s %s\n             %s\n             %s\n", a.Name, a.Desc, a.Chars, a.Ref)
		}
	}
	fmt.Fprintln(e.stdout, "\nBASE64 ALPHABETS FROM MALWARE REPORTS (used by name only: base64(alphabet=lowzero); in no set)")
	for _, a := range transform.Base64Alphabets() {
		if a.Family != "" {
			fmt.Fprintf(e.stdout, "  %-10s %s: %s\n             %s\n             %s\n", a.Name, a.Family, a.Desc, a.Chars, a.Ref)
		}
	}
	fmt.Fprintln(e.stdout, "\nKEY SETS (for the cipher mutations: aes(keys=default), rc4(keys=common); one pattern per key)")
	for _, k := range transform.KeySets {
		fmt.Fprintf(e.stdout, "  %-10s %s\n", k.Name, k.Desc)
	}
	fmt.Fprintln(e.stdout, "  In a pattern identifier a key is named by its tag (null, seq0, hexlc, …), then the key size in bits if the cipher has several.")
	fmt.Fprintln(e.stdout, "  The common set, by tag:")
	for _, k := range transform.CommonKeys {
		fmt.Fprintf(e.stdout, "    %-11s %-34s %s\n", k.Tag, k.Key, k.Source)
	}
	fmt.Fprintf(e.stdout, "  xorkey takes the sets with keys of more than one byte value (%s): seq and ascii at 4, 8 and 16 bytes, the common keys at their own length.\n", strings.Join(transform.XorKeySets, ", "))
	var passwords []string
	for _, k := range transform.CommonKeys {
		if k.Password {
			passwords = append(passwords, k.Tag)
		}
	}
	fmt.Fprintf(e.stdout, "\nKEY DERIVATIONS (for the cipher mutations: aes(keys=common,kdf=md5), rc4(key=hunter2,kdf=all); the key is derived from a password, and the key sets themselves are not tried)\n")
	fmt.Fprintf(e.stdout, "  The passwords: the empty one (tag empty), the keys of --keys-file, and with keys=common or all the passwords of the common set (%s).\n", strings.Join(passwords, ", "))
	for _, k := range transform.KDFs {
		fmt.Fprintf(e.stdout, "  %-10s %s\n", k.Name, k.Desc)
	}
	fmt.Fprintln(e.stdout, "\nKEY SHAPES (for the cipher mutations: rc4(keys=all,shape=all), aes(key=hunter2,shape=utf16), aes(keys=common,kdf=capi,shape=utf16); a text key as a coding slip leaves it, and the keys as they are are not tried)")
	fmt.Fprintln(e.stdout, "  The text keys: the one given with key=, the keys of --keys-file, with keys=common or all the passwords of the common set, and with keys=ascii, default or all the typed-in text of the set ascii. With kdf=: the passwords of that step.")
	for _, k := range transform.KeyShapes {
		fmt.Fprintf(e.stdout, "  %-10s %s\n", k.Name, k.Desc)
	}
	fmt.Fprintln(e.stdout, "\nIVS (for the block ciphers in every mode but ecb: aes(mode=cbc,iv=key), des3(keys=seq,mode=cbc,iv=seq); every IV is tried with every key of the step)")
	for _, c := range transform.IVChoices {
		fmt.Fprintf(e.stdout, "  %-10s %s\n", c.Name, c.Desc)
	}
	fmt.Fprintf(e.stdout, "\nARCHITECTURES (use with --arch)\n  %s\n", strings.Join(arch.IDs(), ", "))
	fmt.Fprintln(e.stdout, "\nWORDLISTS (use with --list)")
	for _, n := range listNames() {
		fmt.Fprintf(e.stdout, "  %s\n", n)
	}
	return ExitOK
}

func (e env) describe(args []string) int {
	asJSON := false
	var id string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			id = a
		}
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if t, ok := transform.Get(strings.ToLower(id)); ok {
		if asJSON {
			return e.report(enc, toJSON(t), ExitOK)
		}
		fmt.Fprintf(e.stdout, "%s — %s\n\n%s\n\nFamily: %s · Kind: %s\n", signature(t), t.Label, t.Desc, t.Family, t.Kind)
		if l := toJSON(t).Limits; l != "" {
			fmt.Fprintf(e.stdout, "Limit: %s\n", l)
		}
		if t.MinLen > 0 {
			fmt.Fprintf(e.stdout, "Needs at least %d bytes of input.\n", t.MinLen)
		}
		if len(t.Params) > 0 {
			fmt.Fprintln(e.stdout, "\nParameters:")
			for _, p := range t.Params {
				extra := ""
				if len(p.Values) > 0 {
					extra = " [" + strings.Join(p.Values, "|") + "]"
				}
				if p.Required {
					extra += " (required)"
				} else if p.Default != nil {
					def := fmt.Sprint(p.Default)
					if r, ok := p.Default.(transform.Range); ok {
						def = fmt.Sprintf("%d-%d", r.Min, r.Max)
					}
					if len(def) <= 20 {
						extra += " (default " + def + ")"
					}
				}
				fmt.Fprintf(e.stdout, "  %-10s %s%s\n", p.Name, p.Desc, extra)
			}
		}
		if len(t.Examples) > 0 {
			fmt.Fprintln(e.stdout, "\nExamples:")
			for _, x := range t.Examples {
				fmt.Fprintf(e.stdout, "  %-30s %q → %q\n", x.Step, x.Input, x.Output)
			}
		}
		for _, r := range t.AllRefs() {
			fmt.Fprintf(e.stdout, "\nReference: %s", r)
		}
		if len(t.AllRefs()) > 0 {
			fmt.Fprintln(e.stdout)
		}
		return ExitOK
	}
	for _, s := range sets.All() {
		if s.Name == id {
			if asJSON {
				return e.report(enc, s, ExitOK)
			}
			fmt.Fprintf(e.stdout, "set %s — %s\n\n", s.Name, s.Desc)
			for _, p := range s.Pipelines {
				fmt.Fprintf(e.stdout, "  %s\n", p)
			}
			return ExitOK
		}
	}
	fmt.Fprintf(e.stderr, "cerebro: nothing called %q; run `cerebro list` for mutation and set names\n", id)
	return ExitInvalid
}

func splitPipelines(text string) ([]string, error) { return pipeline.SplitList(text) }

// locate fills in the rule and pattern a YARA-X diagnostic points at, from its line number.
func locate(ds []diag.Diagnostic, yar string) {
	lines := strings.Split(yar, "\n")
	for i := range ds {
		n := ds[i].Line - 1
		if n < 0 || n >= len(lines) {
			continue
		}
		if f := strings.Fields(lines[n]); len(f) > 1 && strings.HasPrefix(f[0], "$") && f[1] == "=" {
			ds[i].Pattern = f[0]
		}
		for ; n >= 0; n-- {
			if f := strings.Fields(lines[n]); len(f) > 1 && f[0] == "rule" {
				ds[i].Rule = f[1]
				break
			}
		}
	}
}
