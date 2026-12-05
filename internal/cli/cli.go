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
	"os"
	"sort"
	"strings"
	"time"

	"github.com/stvemillertime/Cerebro-NG/internal/arch"
	"github.com/stvemillertime/Cerebro-NG/internal/diag"
	"github.com/stvemillertime/Cerebro-NG/internal/gen"
	"github.com/stvemillertime/Cerebro-NG/internal/pipeline"
	"github.com/stvemillertime/Cerebro-NG/internal/render"
	"github.com/stvemillertime/Cerebro-NG/internal/sets"
	"github.com/stvemillertime/Cerebro-NG/internal/transform"
	"github.com/stvemillertime/Cerebro-NG/internal/validate"
	"github.com/stvemillertime/Cerebro-NG/lists"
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
  cerebro estimate  [inputs] [--set NAMES | -t PIPELINES]             count patterns only
  cerebro list      [--json]                                          mutations, sets, wordlists
  cerebro describe  ID [--json]                                       one mutation or set in detail
  cerebro check     FILE...                                           compile rule files with YARA-X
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
  --prefix TEXT    rule name prefix (default: cerebro)
  --name TEXT      rule name, with --group combined
  --condition C    any (default), all, or a number N for "N of them"
  --pe --elf --macho           only match that file format
  --arch-gate      stack-string rules also require a file header naming their architecture
                   (off by default: shellcode and firmware images have no header)
  --max-filesize SIZE          e.g. 10MB
  --author TEXT  --description TEXT  --date YYYY-MM-DD  --tag TAG  --meta KEY=VALUE
  --min-quality Q  drop patterns scored below weak|ok|good
  --max-patterns N stop with an error above N patterns (default 2000; 0 = no limit)
  --no-comments  --no-dedupe

Output:
  --format F       yar (default), json, jsonl
  -o FILE          write there instead of standard output
  --validate V     auto (default: use YARA-X if installed), yara-x (require it), none
  --yara-x PATH    path to the YARA-X command-line tool (yr); or set CEREBRO_YARA_X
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

func readLines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<24)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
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
	o                                             gen.Options
}

func (e env) parseGen(args []string) (*genFlags, error) {
	g := &genFlags{}
	transform.SetFileKeys(nil) // the keys of an earlier run in this process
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
		return g, fmt.Errorf("--max-filesize must be a number with an optional KB or MB, got %q", g.o.MaxFilesize)
	}
	g.o.Tags = g.tags
	if g.archs != "" {
		ids, err := arch.ParseList(g.archs)
		if err != nil {
			return g, fmt.Errorf("--arch: %v", err)
		}
		g.o.Archs = ids
	}
	if g.keysFile != "" {
		fh, err := os.Open(g.keysFile)
		if err != nil {
			return g, fmt.Errorf("--keys-file: %v", err)
		}
		keys, err := transform.ReadKeys(fh)
		fh.Close()
		if err != nil {
			return g, fmt.Errorf("--keys-file %s: %v", g.keysFile, err)
		}
		transform.SetFileKeys(keys)
	}
	for _, t := range g.tags {
		if gen.RuleName(t) != t {
			return g, fmt.Errorf("--tag %q is not a valid identifier", t)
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
		var r io.Reader = e.stdin
		if f != "-" {
			fh, err := os.Open(f)
			if err != nil {
				return g, err
			}
			defer fh.Close()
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
		r.Close()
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
		g.o.Inputs = append(g.o.Inputs, gen.Input{Value: b, Name: "hex_" + name})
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

func sizeOK(s string) bool {
	d := strings.TrimSuffix(strings.TrimSuffix(s, "KB"), "MB")
	if d == "" || d[0] == '0' {
		return false
	}
	for _, c := range d {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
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
			e.emit(g, render.NewReport(&gen.Result{Diagnostics: []diag.Diagnostic{d}}, validate.Report{Status: "skipped", Reason: "nothing generated"}, "", ExitInvalid), "")
		} else {
			fmt.Fprintf(e.stderr, "cerebro: %v\nRun `cerebro help` for usage.\n", err)
		}
		return ExitInvalid
	}
	if estimateOnly {
		return e.estimate(g)
	}
	res := gen.Generate(g.o)
	yar := render.Yara(res.Rules, render.Options{NoComments: g.o.NoComments})
	vr := validate.Report{Status: "skipped", Reason: "--validate none"}
	over := false
	for _, d := range res.Diagnostics {
		over = over || d.Code == "budget/exceeded"
	}
	switch {
	case over:
		vr.Reason, yar = "pattern budget exceeded", ""
	case len(res.Rules) == 0:
		vr.Reason = "nothing generated"
	case g.validate != "none":
		vr = e.validate(g, res, yar)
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
			if d.Severity != diag.Info || len(res.Rules) == 0 { // with nothing generated, the notes say why
				fmt.Fprintln(e.stderr, d)
			}
		}
	}
	if werr := e.emit(g, render.NewReport(res, vr, yar, code), yar); werr != nil {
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
				v += fmt.Sprintf(" · self-test %d/%d", vr.SelfTest.Passed, vr.SelfTest.Samples)
			}
		}
		fmt.Fprintf(e.stderr, "cerebro: %d rule(s), %d pattern(s) · %s · %d error(s), %d warning(s) · exit %d\n",
			len(res.Rules), len(res.Patterns), v, errs, warns, code)
	}
	return code
}

func (e env) validate(g *genFlags, res *gen.Result, yar string) validate.Report {
	eng, err := validate.Find(g.yaraX)
	if err != nil {
		sev := diag.Info
		if g.validate == "yara-x" || g.yaraX != "" {
			sev = diag.Error
		}
		res.Diagnostics = append(res.Diagnostics, diag.New(sev, "validate/skipped", "%v", err))
		return validate.Report{Status: "skipped", Reason: err.Error()}
	}
	vr := validate.Report{Status: "ok", Engine: eng.Version, Compiled: true}
	ds, err := eng.CheckSource(yar)
	if err != nil {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "validate/failed", "%v", err))
		return validate.Report{Status: "failed", Engine: eng.Version, Reason: err.Error()}
	}
	locate(ds, yar)
	res.Diagnostics = append(res.Diagnostics, ds...)
	for _, d := range ds {
		if d.Severity == diag.Error {
			vr.Status, vr.Compiled = "failed", false
			return vr
		}
	}
	var targets []validate.Target
	for _, p := range res.Patterns {
		targets = append(targets, validate.Target{Rule: p.Rule, ID: p.ID, Pattern: p.IR, Samples: p.Samples})
	}
	st, err := eng.SelfTest(render.Yara(res.Rules, render.Options{NoComments: true, AnyCondition: true}), targets)
	if err != nil {
		res.Diagnostics = append(res.Diagnostics, diag.New(diag.Error, "validate/failed", "%v", err))
		vr.Status, vr.Reason = "failed", err.Error()
		return vr
	}
	vr.SelfTest = st
	for _, m := range st.Failed {
		d := diag.New(diag.Error, "selftest/miss", "a planted sample (%s) was not matched by its own pattern; sample starts %s", m.Form, m.SampleHex)
		d.Rule, d.Pattern = m.Rule, m.Pattern
		res.Diagnostics = append(res.Diagnostics, d)
		vr.Status = "failed"
	}
	return vr
}

func (e env) emit(g *genFlags, rep render.Report, yar string) error {
	w := e.stdout
	if g.out != "" {
		f, err := os.Create(g.out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch g.format {
	case "json":
		return rep.JSON(w)
	case "jsonl":
		return rep.JSONL(w)
	}
	_, err := io.WriteString(w, yar)
	return err
}

type count struct {
	Name     string `json:"name"`
	Patterns int    `json:"patterns"`
}

func (e env) estimate(g *genFlags) int {
	budget := g.o.MaxPatterns
	g.o.MaxPatterns = 0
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
		enc.Encode(map[string]any{"version": gen.Version, "inputs": len(g.o.Inputs), "patterns": len(res.Patterns), "rules": len(res.Rules),
			"budget": budget, "withinBudget": within, "byFamily": byFamily, "byPipeline": byPipeline})
		return ExitOK
	}
	fmt.Fprintf(e.stdout, "%d input(s) → %d pattern(s) in %d rule(s); budget %d: %s\n\nBy family:\n", len(g.o.Inputs), len(res.Patterns), len(res.Rules), budget,
		map[bool]string{true: "within", false: "EXCEEDED (gen would exit 2; raise --max-patterns or narrow the sets)"}[within])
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

func (e env) check(args []string) int {
	fl := flag.NewFlagSet("cerebro check", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	yaraX := fl.String("yara-x", "", "")
	if err := fl.Parse(args); err != nil || fl.NArg() == 0 {
		fmt.Fprintln(e.stderr, "usage: cerebro check [--yara-x PATH] FILE...")
		return ExitInvalid
	}
	eng, err := validate.Find(*yaraX)
	if err != nil {
		fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
		return ExitInvalid
	}
	code := ExitOK
	for _, f := range fl.Args() {
		ds, err := eng.Check(f)
		status := "PASS"
		if err != nil {
			status, code = "FAIL", ExitCompile
			fmt.Fprintf(e.stderr, "%s: %v\n", f, err)
		}
		for _, d := range ds {
			fmt.Fprintf(e.stderr, "%s:%d:%d: %s\n", f, d.Line, d.Column, d)
			if d.Severity == diag.Error {
				status, code = "FAIL", ExitCompile
			} else if status == "PASS" {
				status = "WARN"
			}
		}
		fmt.Fprintf(e.stdout, "[ %s ] %s\n", status, f)
	}
	return code
}

func (e env) version(args []string) int {
	engine := "not found"
	if eng, err := validate.Find(""); err == nil {
		engine = eng.Version + " (" + eng.Path + ")"
	}
	if len(args) > 0 && args[0] == "--json" {
		json.NewEncoder(e.stdout).Encode(map[string]string{"version": gen.Version, "engine": engine})
		return ExitOK
	}
	fmt.Fprintf(e.stdout, "cerebro %s\nYARA-X command-line tool (yr): %s\n", gen.Version, engine)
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

func toJSON(t *transform.Transform) transformJSON {
	// Copy the parameters: the registry's own slice must never be modified.
	j := transformJSON{t.ID, t.Family, t.Kind, t.Label, t.Desc, append([]transform.ParamSpec{}, t.Params...), t.MinLen, t.Align, t.Limits, t.AllRefs(), t.Examples}
	for i, p := range j.Params {
		if r, ok := p.Default.(transform.Range); ok {
			j.Params[i].Default = fmt.Sprintf("%d-%d", r.Min, r.Max)
		}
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
		enc.Encode(map[string]any{"version": gen.Version, "transforms": ts, "sets": sets.All(), "alphabets": transform.Base64Alphabets(), "keySets": transform.KeySets, "commonKeys": transform.CommonKeys, "lists": listNames(), "groupings": gen.Groupings, "architectures": arch.IDs()})
		return ExitOK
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
		fmt.Fprintf(e.stdout, "  %-10s %s\n             %s\n             %s\n", a.Name, a.Desc, a.Chars, a.Ref)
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
			enc.Encode(toJSON(t))
			return ExitOK
		}
		fmt.Fprintf(e.stdout, "%s — %s\n\n%s\n\nFamily: %s · Kind: %s\n", signature(t), t.Label, t.Desc, t.Family, t.Kind)
		switch {
		case t.Limits != "":
			fmt.Fprintf(e.stdout, "Limit: %s\n", t.Limits)
		case t.Align == transform.AlignStart:
			fmt.Fprintln(e.stdout, "Limit: matches only when the string is the start of (or all of) the encoded data.")
		case t.Align == transform.AlignBlock:
			fmt.Fprintln(e.stdout, "Limit: matches only when the string starts on a cipher block boundary.")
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
				enc.Encode(s)
				return ExitOK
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
