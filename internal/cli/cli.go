// Package cli is the command-line front end.
package cli

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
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
  cerebro check     [--yara-x PATH] [--json] FILE...                  compile rule files with YARA-X
  cerebro version   [--json]
  cerebro help agents     JSON fields, diagnostic codes and exit codes, for scripts and agents

Inputs (any mix; with none given, lines are read from standard input):
  -s STRING        a string to mutate (repeatable)
  -f FILE          a file with one string per line; - for standard input (repeatable).
                   A line that starts with # is a string too; white space at the ends
                   of a line is not
  --list NAME      a built-in wordlist, or a path to one (see: cerebro list)
  --hex HEX        raw bytes given as hex (repeatable)
  --from-floss F   the stack, tight and decoded strings of a FLOSS result document
                   (floss -j or floss-go -j; - for standard input; repeatable). With no
                   --set, -t or --arch: --set stack for the file's architecture, and
                   tight too when the document has tight strings

What to generate:
  --set NAMES      comma-separated sets (default: default)
  -t PIPELINES     comma-separated pipelines, e.g. -t 'reverse,flipflop|wide,add(1-8)|xor'
                   steps are joined with |; byte steps first, YARA-X modifiers last.
                   Keys are a value or range, decimal or hex: xorb(0x0A)|add(1-16).
                   Ranges multiply: check with cerebro estimate. A final xor is every
                   key in one pattern; xorb is XOR as a middle step, one pattern per key
  --arch LIST      keep stack-string patterns only for these architectures, e.g. x64,arm64
                   (default: all; see: cerebro list). The default set gains the main
                   forms of an architecture named here that it has none for, e.g. mipsel
  --no-xor-case    leave key 0x20 out of every range of single-byte XOR keys. Under that
                   key letters only change case ("calc" matches plain CALC), which is
                   noise when the strings are names that programs also hold in the other
                   case. Off by default: a path, an address or a command under 0x20 is
                   encoded like under any other key

Rules:
  --group MODE     per-family (default), per-pipeline, per-input, combined
  --prefix TEXT    rule name prefix (default: cerebro); then the input (cerebro_str_VirtualAlloc_stack_arm) or, for several, a hash of them (cerebro_set_1a2b3c4d_stack_arm)
  --name TEXT      rule name, with --group combined
  --condition C    any (default), all, or a number N for "N of them"; the two key
                   ranges an xor pattern is written in under --no-xor-case count as one
  --pe --elf --macho           only match that file format
  --arch-gate      stack-string rules also require a file header naming their architecture
                   (off by default: shellcode and firmware images have no header; rules of
                   the parts form always require one)
  --max-filesize SIZE          e.g. 10MB
  --author TEXT  --description TEXT  --date YYYY-MM-DD  --tag TAG  --meta KEY=VALUE
  --min-quality Q  drop patterns scored below weak|ok|good
  --preset NAME    flags for a kind of hunt, which a flag given beside it overrides.
                   edge: --elf --min-quality good, for the short, common strings of
                   Linux malware on network devices (see the linux_ and busybox_ lists)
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
            130, 143 stopped by Ctrl-C or SIGTERM, nothing written

Examples:
  Sets
  cerebro gen -s VirtualAlloc                                   the default set
  printf 'kernel32.dll\nntdll.dll\n' | cerebro gen --set encodings --format json
  cerebro gen -s VirtualAlloc --set decoded --max-patterns 5000 -o decoded.yar
  cerebro gen -s cmd.exe --set stack,tight --arch x64 --max-patterns 5000
  cerebro gen -s VirtualAlloc -s VirtualProtect --set hash      API hashes, 2 names
  cerebro gen --list windows_pipe_functions -t 'flipflop,reverse|wide' --pe -o pipes.yar
  cerebro gen --list linux_system_paths -t 'xor,base64' --preset edge -o paths.yar

  Pipelines of your own
  cerebro gen -s VirtualAlloc -t 'reverse|wide|base64'          reversed, UTF-16, base64
  cerebro gen -s VirtualAlloc -t 'rot13|xor'                    ROT13, then any XOR key
  cerebro gen -s VirtualAlloc -t 'xorb(0x0A)|add(0x6B)'         XOR 0A then add 6B: 1 pattern
  cerebro gen -s VirtualAlloc -t 'add(1-127)|xor(0-255)'        any add, then any XOR
  cerebro gen -s VirtualAlloc -t 'xorb(1-127)|add(1-127)|xor(0-255)' --max-patterns 3000
                                                                any XOR, then any add or sub
  cerebro gen -s kernel32.dll -t 'xorkey(key=s3cr3t)'           repeating XOR, a known key
  cerebro gen -s cmd.exe -t 'xorb(1-255)|stack_x64(form=store)'   a tight string, x64
  cerebro gen --hex 4d5a90000300 -t 'reverse|xor'               raw bytes as input

  Before and after
  cerebro estimate -s kernel32.dll --set decoded,layered        count patterns first
  cerebro describe xorb                                         one step, its keys and examples
  cerebro check decoded.yar                                     compile rules with YARA-X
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
	if u, ok := commandUsage[args[0]]; ok && wantsHelp(args[1:]) {
		fmt.Fprint(stdout, u)
		return ExitOK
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
		return e.help(args[1:])
	}
	fmt.Fprintf(stderr, "cerebro: unknown command %q\n\n%s", args[0], usage)
	return ExitInvalid
}

// lineCounts is what reading one string a line did to the lines that are not plainly a
// string each.
type lineCounts struct {
	hash, trimmed           int    // lines kept that start with #; lines with white space at an end, left out
	firstHash, firstTrimmed string // the first of each, as it stood in the input
}

// notes says of the lines of one source (a file's name, or standard input) what a reader
// of it would not see in the rules: a # line of theirs is a string and was a comment
// before, and white space at the ends of a line is not in the string.
func (c lineCounts) notes(source string) []diag.Diagnostic {
	var ds []diag.Diagnostic
	if c.hash > 0 {
		ds = append(ds, diag.New(diag.Info, "input/hash-line", "%d line(s) of %s start with # and are taken as strings (the first: %q); a # line is a comment only in a built-in list", c.hash, source, c.firstHash))
	}
	if c.trimmed > 0 {
		ds = append(ds, diag.New(diag.Info, "input/trimmed", "%d line(s) of %s have white space at an end, which is not taken as part of the string (the first: %q); a string that starts or ends with white space goes in with -s or --hex", c.trimmed, source, c.firstTrimmed))
	}
	return ds
}

// readLines reads one string a line. The text is taken as the bytes it is, so it must be
// in the encoding the strings are looked for in: a UTF-8 byte order mark at the start is
// not part of the first string, and UTF-16 text, or any line holding a NUL, is refused.
//
// White space at the ends of a line is not part of the string, and a line with nothing
// else is none. A line that starts with # is a comment where comments is set, which is in
// the built-in lists: in a file or on standard input it is a string like any other
// (#!/bin/sh, #include), as it is with -s.
func readLines(r io.Reader, comments bool) ([]string, lineCounts, error) {
	var out []string
	var c lineCounts
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<24)
	n := 1
	for ; sc.Scan(); n++ {
		text := sc.Text()
		if n == 1 {
			if strings.HasPrefix(text, "\xff\xfe") || strings.HasPrefix(text, "\xfe\xff") {
				return nil, c, fmt.Errorf("the input is UTF-16 text (it starts with a UTF-16 byte order mark): save it as UTF-8, or give the bytes of a string with --hex")
			}
			text = strings.TrimPrefix(text, "\xef\xbb\xbf")
		}
		if strings.IndexByte(text, 0) >= 0 {
			return nil, c, fmt.Errorf("line %d of the input holds a NUL byte: it is not one string a line (UTF-16 text reads like this; save it as UTF-8), and bytes go in with --hex", n)
		}
		text = strings.TrimSuffix(text, "\r") // the end of a line of a file from Windows
		line := strings.TrimSpace(text)
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			if comments {
				continue
			}
			if c.hash++; c.hash == 1 {
				c.firstHash = text
			}
		}
		if line != text {
			if c.trimmed++; c.trimmed == 1 {
				c.firstTrimmed = text
			}
		}
		out = append(out, line)
	}
	if sc.Err() == bufio.ErrTooLong {
		return nil, c, fmt.Errorf("line %d of the input is over 16 MB, the most that is read as one string: is it a file of one string a line?", n)
	}
	return out, c, sc.Err()
}

// overInput refuses an -o path that is one of the files the strings are read from: writing
// the rules there would destroy the list.
func overInput(out string, files, lists []string) error {
	to, err := os.Stat(out)
	if err != nil || !to.Mode().IsRegular() {
		return nil // a new file, or a device
	}
	for _, name := range lists {
		files = append(files, name, name+".txt") // where openList looks
	}
	for _, f := range files {
		if from, err := os.Stat(f); err == nil && os.SameFile(from, to) {
			return fmt.Errorf("-o %s is also an input (%s), which the rules would replace: give another file", out, f)
		}
	}
	return nil
}

// openList opens a wordlist by name: a file of that name, or one of the built-in lists,
// and says which.
func openList(name string) (r io.ReadCloser, builtIn bool, err error) {
	for _, p := range []string{name, name + ".txt"} {
		if f, err := os.Open(p); err == nil {
			return f, false, nil
		}
	}
	for _, p := range []string{name, name + ".txt"} {
		if f, err := lists.FS.Open(p); err == nil {
			return f, true, nil
		}
	}
	return nil, false, fmt.Errorf("no wordlist %q: not a file, and not one of the built-in lists (see `cerebro list`)", name)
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
	flosses                                       multi
	floss                                         []string // the architectures --from-floss chose
	set, format, out, validate, yaraX, archs      string
	strict, quiet, json                           bool
	noBudget                                      bool   // --set all with no --max-patterns given
	noBudgetSet                                   string // the set that lifted it, for the estimate's verdict
	o                                             gen.Options
	// notes is what reading the input said, before anything was generated.
	notes []diag.Diagnostic
}

// jsonAsked returns the JSON format that the arguments a flag parser stopped before ask
// for, or "". A run with any left has failed, and its report is still to be JSON when a
// flag after the failure says so.
func jsonAsked(rest []string) string {
	for i, a := range rest {
		name, v, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-"), "=")
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if name == "json" && (!hasValue || v == "true") {
			return "json"
		}
		if name == "format" && !hasValue && i+1 < len(rest) {
			v = rest[i+1]
		}
		if name == "format" && (v == "json" || v == "jsonl") {
			return v
		}
	}
	return ""
}

func (e env) parseGen(args []string) (*genFlags, error) {
	g := &genFlags{}
	fl := flag.NewFlagSet("cerebro gen", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	fl.Var(&g.strs, "s", "")
	fl.Var(&g.files, "f", "")
	fl.Var(&g.lists, "list", "")
	fl.Var(&g.hexes, "hex", "")
	fl.Var(&g.flosses, "from-floss", "")
	fl.Var(&g.pipes, "t", "")
	fl.Var(&g.tags, "tag", "")
	fl.Var(&g.metas, "meta", "")
	fl.StringVar(&g.set, "set", "", "")
	fl.StringVar(&g.format, "format", "yar", "")
	fl.BoolVar(&g.json, "json", false, "")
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
	fl.BoolVar(&g.o.ArchGate, "arch-gate", false, "")
	fl.BoolVar(&g.o.NoXorCase, "no-xor-case", false, "")
	preset := fl.String("preset", "", "")
	err := fl.Parse(args)
	// Settled ahead of anything that can fail, so that a failure is reported as JSON too.
	if f := jsonAsked(fl.Args()); f != "" {
		g.format = f
	} else if g.json && g.format == "yar" { // the spelling list, describe and version use
		g.format = "json"
	}
	if err != nil {
		return g, err
	}
	if err := applyPreset(fl, *preset, &g.o); err != nil {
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
	setGiven := false
	fl.Visit(func(f *flag.Flag) { setGiven = setGiven || f.Name == "set" })
	if setGiven && strings.Trim(g.set, ", ") == "" {
		return g, fmt.Errorf("--set got no set name (leave it out for the default set; see `cerebro list`)")
	}
	if err := overInput(g.out, slices.Concat(g.files, g.flosses), g.lists); err != nil {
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
	// The strings FLOSS recovered from a file's code. They are read here, ahead of the
	// other inputs, because with no set and no architecture asked for they choose both.
	var recovered, took []string
	flossStdin, tight := false, false
	choose := g.set == "" && len(g.pipes) == 0 && g.archs == ""
	for _, f := range g.flosses {
		r := e.stdin
		if f != "-" {
			fh, err := os.Open(f)
			if err != nil {
				return g, err
			}
			defer func() { _ = fh.Close() }() // read, not written
			r = fh
		} else {
			f, flossStdin = "standard input", true
		}
		got, err := readFloss(r)
		if err != nil {
			return g, fmt.Errorf("--from-floss %s: %v", f, err)
		}
		recovered = append(recovered, got.strings...)
		tight = tight || got.tight > 0
		if choose {
			// Hidden strings are looked for as other code would build them, for the
			// architecture of the file they came from.
			switch {
			case len(got.archs) > 0:
				g.floss = append(g.floss, got.archs...)
			case got.withoutArch == got.documents: // FLARE FLOSS, which analyses x86 and x64 code and names neither
				g.floss = append(g.floss, "x86", "x64")
			default:
				return g, fmt.Errorf("--from-floss %s: Cerebro has no stack-string table for the file's architecture (%s); give --set, -t or --arch", f, strings.Join(got.noTable, ", "))
			}
		}
		took = append(took, fmt.Sprintf("%d string(s) taken from %s: %d stack, %d tight, %d decoded; %d more left out, which the file also holds as plain strings",
			len(got.strings), f, got.stack, got.tight, got.decoded, got.plain))
	}
	chose := ""
	if len(g.floss) > 0 {
		// The stack set, and the tight set when a document has tight strings: it is some
		// thirty times the stack set's patterns, so it is not taken for nothing.
		g.set = "stack"
		if tight {
			g.set = "stack,tight"
		}
		slices.Sort(g.floss)
		g.floss = slices.Compact(g.floss)
		g.archs = strings.Join(g.floss, ",")
		chose = fmt.Sprintf("; --set %s is taken for them, for %s (give --set, -t or --arch for another choice)", g.set, strings.Join(g.floss, ", "))
	}
	for _, m := range took {
		g.notes = append(g.notes, diag.New(diag.Info, "input/floss", "%s%s", m, chose))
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
		if k == "author" || k == "description" || k == "date" {
			return g, fmt.Errorf("--meta %s=…: every rule has that key already; give it with --%s", k, k)
		}
		if strings.HasPrefix(k, "cerebro_") {
			return g, fmt.Errorf("--meta %s=…: keys starting cerebro_ are written by Cerebro", k)
		}
		g.o.Meta = append(g.o.Meta, [2]string{k, v})
	}
	if g.o.MaxPatterns < 0 {
		return g, fmt.Errorf("--max-patterns must be 0 (no limit) or more, got %d", g.o.MaxPatterns)
	}
	if g.o.MaxAtoms < 0 {
		return g, fmt.Errorf("--max-atoms must be 0 (one file) or more, got %d", g.o.MaxAtoms)
	}
	if g.o.Name != "" && g.o.Grouping != gen.Combined {
		return g, fmt.Errorf("--name names the one rule of --group combined; with --group %s the rules are named from --prefix", g.o.Grouping)
	}

	// Inputs.
	add := func(v string) { g.o.Inputs = append(g.o.Inputs, gen.Input{Value: []byte(v), Name: v}) }
	for _, s := range g.strs {
		if s == "" {
			return g, fmt.Errorf("-s got an empty string")
		}
		add(s)
	}
	for _, v := range recovered {
		add(v)
	}
	stdinUsed := flossStdin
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
		lines, counts, err := readLines(r, false)
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
		if f == "-" {
			f = "standard input"
		}
		g.notes = append(g.notes, counts.notes(f)...)
	}
	for _, name := range g.lists {
		r, builtIn, err := openList(name)
		if err != nil {
			return g, err
		}
		lines, counts, err := readLines(r, builtIn)
		_ = r.Close() // read, not written
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
		if !builtIn {
			g.notes = append(g.notes, counts.notes(name)...)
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
		lines, counts, err := readLines(e.stdin, false)
		if err != nil {
			return g, err
		}
		for _, l := range lines {
			add(l)
		}
		g.notes = append(g.notes, counts.notes("standard input")...)
	}
	if len(g.o.Inputs) == 0 && len(g.flosses) > 0 {
		return g, fmt.Errorf("--from-floss: the document holds no stack, tight or decoded string that the file does not also hold as a plain string")
	}
	if len(g.o.Inputs) == 0 {
		return g, fmt.Errorf("no input: give strings with -s, -f, --list or --hex, or pipe one per line on standard input")
	}
	g.o.Inputs = uniqueInputs(g.o.Inputs)

	// Pipelines.
	if g.set == "" && len(g.pipes) == 0 {
		g.set = "default"
	}
	ps, err := sets.Expand(g.set)
	if err != nil {
		return g, err
	}
	// The default set has stack-string forms for four architectures. --arch with another
	// asks for that one's: without this the run would hold none, and say so only in a note.
	for _, name := range strings.Split(g.set, ",") {
		if strings.TrimSpace(name) == "default" {
			ps = append(ps, sets.StackShort(g.o.Archs)...)
			break
		}
	}
	if g.o.NoXorCase {
		ps = sets.NoCaseFlip(ps)
	}
	// The set all is over the default budget for any input, and naming it
	// asks for all of it: the default is for what was not asked for by name. A budget that
	// is given holds.
	budgetGiven := false
	fl.Visit(func(f *flag.Flag) { budgetGiven = budgetGiven || f.Name == "max-patterns" })
	for _, name := range strings.Split(g.set, ",") {
		if n := strings.TrimSpace(name); n == "all" && !budgetGiven {
			g.noBudget, g.noBudgetSet, g.o.MaxPatterns = true, n, 0
		}
	}
	g.o.Pipelines, g.o.SetCount = ps, len(ps)
	for _, t := range g.pipes {
		list, err := splitPipelines(t)
		if err != nil {
			return g, err
		}
		g.o.Pipelines = append(g.o.Pipelines, list...)
	}
	return g, nil
}

// presets are named groups of flag values for a kind of hunt. edge is for Linux malware
// on network devices: its strings are short and common (wget, /bin/sh), so the rules
// match only ELF files and keep only patterns scored good.
var presets = map[string]string{
	"edge": "--elf --min-quality good",
}

// applyPreset sets what a preset stands for, except where the command line gave a value
// itself: a flag that was given wins, and so does a file format other than the preset's.
func applyPreset(fl *flag.FlagSet, name string, o *gen.Options) error {
	if name == "" {
		return nil
	}
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch name {
	case "edge":
		if !given["elf"] && !given["pe"] && !given["macho"] {
			o.ELF = true
		}
		if !given["min-quality"] {
			o.MinQuality = "good"
		}
	default:
		names := make([]string, 0, len(presets))
		for n := range presets {
			names = append(names, n)
		}
		sort.Strings(names)
		return fmt.Errorf("--preset must be one of %s, got %q", strings.Join(names, ", "), name)
	}
	return nil
}

// uniqueInputs drops an input given twice (the same bytes, the same way), and gives a hex
// input whose name, its first 8 bytes, another hex input already has, a hash of its bytes
// in the name, so that two inputs never share rule names or pattern identifiers.
func uniqueInputs(ins []gen.Input) []gen.Input {
	type key struct {
		v   string
		hex bool
	}
	seen := map[key]bool{}
	names := map[string]bool{}
	out := ins[:0:0]
	for _, in := range ins {
		k := key{string(in.Value), in.Hex}
		if seen[k] {
			continue
		}
		seen[k] = true
		if in.Hex && names[in.Name] {
			h := fnv.New32a()
			h.Write(in.Value)
			in.Name = fmt.Sprintf("%s_%08x", in.Name, h.Sum32())
		}
		names[in.Name] = true
		out = append(out, in)
	}
	return out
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
	jsonOut := g.json || g.format == "json" || g.format == "jsonl"
	if err != nil {
		if err == flag.ErrHelp {
			fmt.Fprint(e.stdout, usage)
			return ExitOK
		}
		d := diag.New(diag.Error, "usage/invalid", "%v", err)
		if jsonOut {
			if werr := e.writeReport(g, render.NewReport(&gen.Result{Diagnostics: []diag.Diagnostic{d}}, validate.Report{Status: "skipped", Reason: "nothing generated"}, "", nil, ExitInvalid)); werr != nil {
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
	// The rules are made, checked and written a file at a time. A file YARA-X refuses for
	// too many atoms (the estimate was too low for these patterns) starts the run again with
	// the limit halved, until every file compiles; YARA-X has the last word.
	before := map[[16]byte]bool{}
	first := g.o.MaxAtoms
	var p *produced
	for {
		p = e.produce(g, before)
		if !p.refused.Load() {
			break
		}
		if g.o.MaxAtoms <= 1 || p.indivisible.Load() { // dividing is off, or can't divide that file
			d := diag.New(diag.Error, "output/atoms",
				"YARA-X compiles at most %d atoms at once and these rules hold more; let Cerebro divide them into files (--max-atoms, default %d) or narrow the sets", ir.MaxAtoms, DefaultMaxAtoms)
			p.count(d)
			p.res.Diagnostics = append(p.res.Diagnostics, d)
			break
		}
		p.discard()
		for k := range p.said {
			before[k] = true
		}
		g.o.MaxAtoms /= 2
	}
	defer p.discard() // what was not put in place: a failed run writes nothing
	if g.o.MaxAtoms != first {
		d := diag.New(diag.Warning, "output/resplit",
			"YARA-X refused a file divided at --max-atoms %d (too many atoms: the estimate was too low for these patterns), so the rules were divided again at %d", first, g.o.MaxAtoms)
		p.count(d)
		p.res.Diagnostics = append(p.res.Diagnostics, d)
	}

	code := ExitOK
	if p.compile {
		code = ExitCompile
	}
	vr := p.vr
	if code == ExitOK && (p.errs > 0 || p.rules == 0 || vr.Status == "failed" || (g.strict && p.warns > 0)) {
		code = ExitInvalid
	}
	if p.rules == 0 && p.errs == 0 {
		d := diag.New(diag.Error, "rule/none", "no patterns were generated for these inputs and pipelines")
		p.count(d)
		p.res.Diagnostics = append(p.res.Diagnostics, d)
	}

	if !jsonOut {
		if p.rules == 0 && !p.over { // with nothing generated, the notes say why; over the budget the error does
			for _, d := range p.notes {
				fmt.Fprintln(e.stderr, d)
			}
		}
		for _, d := range p.res.Diagnostics {
			if d.Severity != diag.Info || (p.rules == 0 && !p.over) {
				fmt.Fprintln(e.stderr, d)
			}
		}
	}
	if p.writeErr != nil { // a file could not be written beside its path: the run stopped there
		fmt.Fprintf(e.stderr, "cerebro: %v\n", p.writeErr)
		return ExitInvalid
	}
	yar := ""
	if len(p.files) == 1 {
		yar = p.first
		if p.keep {
			yar = p.files[0].Yar
		}
	}
	switch {
	case jsonOut:
		files := p.files
		if p.over || p.nowhere {
			files = nil
		}
		if err := e.writeReport(g, render.NewReport(p.res, vr, yar, files, code)); err != nil {
			fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
			if g.out != "" && code == ExitOK { // -o could not be written: the report, now of a failed run, says so on standard output
				p.res.Diagnostics = append(p.res.Diagnostics, diag.New(diag.Error, "output/unwritable", "%v", err))
				if err := e.writeReport(g, render.NewReport(p.res, vr, yar, files, ExitInvalid)); err != nil {
					fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
				}
			}
			return ExitInvalid
		}
	case code != ExitOK:
		// Rules that failed are not written anywhere a scanner could pick them up, and what
		// an earlier run left at the -o path stays. The JSON report carries them with the
		// reasons, as rejected.
		if !g.quiet && p.rules > 0 {
			fmt.Fprintln(e.stderr, "cerebro: the run failed, so no rules were written (--format json gives them, as rejected, with the diagnostics)")
		}
	case len(p.files) > 1:
		if err := p.commit(); err != nil {
			fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
			return ExitInvalid
		}
	case yar != "":
		var err error
		if g.out == "" {
			_, err = io.WriteString(e.stdout, yar)
		} else {
			err = writeFile(g.out, func(w io.Writer) error { _, err := io.WriteString(w, yar); return err })
		}
		if err != nil {
			fmt.Fprintf(e.stderr, "cerebro: %v\n", err)
			return ExitInvalid
		}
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
		if len(p.files) > 1 && !p.nowhere {
			n = fmt.Sprintf(" in %d files", len(p.files))
		}
		fmt.Fprintf(e.stderr, "cerebro: %d rule(s), %d pattern(s)%s · %s · %d error(s), %d warning(s) · exit %d\n",
			p.rules, p.patterns, n, v, p.errs, p.warns, code)
	}
	return code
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

func totalAtoms(res *gen.Result) int {
	n := 0
	for _, f := range res.Files {
		n += f.Atoms
	}
	return n
}

type count struct {
	Name     string `json:"name"`
	Patterns int    `json:"patterns"`
}

func (e env) estimate(g *genFlags) int {
	budget := g.o.MaxPatterns
	g.o.MaxPatterns, g.o.CountOnly = 0, true // every pattern is counted, and none is kept
	res := gen.Generate(g.o)
	// An error (a pipeline that does not resolve, a step that fails) is what gen would stop
	// on: the count would be of a run that cannot happen.
	// Of the warnings only scan/slow is reported: it is about the size of the run, which
	// is what estimate is asked.
	errs := []diag.Diagnostic{}
	var slow []diag.Diagnostic
	for _, d := range res.Diagnostics {
		if d.Severity == diag.Error {
			errs = append(errs, d)
		} else if d.Code == "scan/slow" {
			slow = append(slow, d)
		}
	}
	code := ExitOK
	if len(errs) > 0 {
		code = ExitInvalid
		if g.format == "yar" {
			for _, d := range errs {
				fmt.Fprintln(e.stderr, d)
			}
			fmt.Fprintf(e.stderr, "cerebro: %d error(s): gen would exit 2, so nothing is counted\n", len(errs))
			return code
		}
	}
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
			"budget": budget, "withinBudget": within, "atoms": totalAtoms(res), "files": len(res.Files), "byFamily": byFamily, "byPipeline": byPipeline,
			"exitCode": code, "diagnostics": append(errs, slow...)}, code)
	}
	verdict := fmt.Sprintf("budget %d: within", budget)
	if !within {
		verdict = fmt.Sprintf("budget %d: EXCEEDED (gen would exit 2; add --max-patterns %d or narrow the sets)", budget, len(res.Patterns))
	}
	if g.noBudget {
		verdict = "no budget (--set " + g.noBudgetSet + ")"
	}
	fmt.Fprintf(e.stdout, "%d input(s) → %d pattern(s) in %d rule(s); %s\n", len(g.o.Inputs), len(res.Patterns), len(res.Rules), verdict)
	if len(res.Files) > 1 {
		fmt.Fprintf(e.stdout, "About %d atoms: over --max-atoms %d for one file, so gen would write %d files (it needs -o)\n", totalAtoms(res), g.o.MaxAtoms, len(res.Files))
	}
	for _, d := range slow {
		fmt.Fprintln(e.stderr, d)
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

// fail ends a describe or check that has nothing to show: with rep, completed by what every
// JSON report has, on standard output, or with text on standard error.
func (e env) fail(asJSON bool, rep map[string]any, d diag.Diagnostic, text string) int {
	if !asJSON {
		fmt.Fprintln(e.stderr, text)
		return ExitInvalid
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	rep["version"], rep["exitCode"], rep["diagnostics"] = gen.Version, ExitInvalid, []diag.Diagnostic{d}
	return e.report(enc, rep, ExitInvalid)
}

type checkedFile struct {
	Path        string            `json:"path"`
	Status      string            `json:"status"` // pass | warn | fail
	Diagnostics []diag.Diagnostic `json:"diagnostics"`
}

// readable returns the error of opening a regular file. Anything else (a pipe) can be
// opened only once, and is left to YARA-X.
func readable(path string, st os.FileInfo) error {
	if !st.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

func (e env) check(args []string) int {
	fl := flag.NewFlagSet("cerebro check", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	yaraX := fl.String("yara-x", "", "")
	asJSON := fl.Bool("json", false, "")
	// Flags may come before, between or after the files.
	var paths []string
	const checkUsage = "usage: cerebro check [--yara-x PATH] [--json] FILE..."
	fail := func(code, text string, err error) int {
		return e.fail(*asJSON || jsonAsked(fl.Args()) != "", map[string]any{"files": []checkedFile{}}, diag.New(diag.Error, code, "%v", err), text)
	}
	for rest := args; ; {
		if err := fl.Parse(rest); err != nil {
			return fail("usage/invalid", checkUsage, err)
		}
		if fl.NArg() == 0 {
			break
		}
		paths, rest = append(paths, fl.Arg(0)), fl.Args()[1:]
	}
	if len(paths) == 0 {
		return fail("usage/invalid", checkUsage, fmt.Errorf("no FILE to check"))
	}
	eng, err := validate.Find(*yaraX)
	if err != nil {
		return fail("validate/skipped", fmt.Sprintf("cerebro: %v", err), err)
	}
	code := ExitOK
	files := []checkedFile{}
	for _, f := range paths {
		var ds []diag.Diagnostic
		var err error
		if st, serr := os.Stat(f); serr != nil {
			err = serr
		} else if st.IsDir() {
			err = fmt.Errorf("%s is a directory: give the rule files in it", f)
		} else if err = readable(f, st); err == nil {
			ds, err = eng.Check(f)
		}
		failed := ExitCompile
		if err != nil {
			ds = append(ds, diag.New(diag.Error, "validate/failed", "%v", err))
			failed = ExitInvalid // YARA-X did not refuse it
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
				cf.Status = "fail"
				if code != ExitCompile {
					code = failed
				}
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
		enc := json.NewEncoder(e.stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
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
		return e.report(enc, map[string]any{"version": gen.Version, "transforms": ts, "sets": sets.All(), "alphabets": transform.Base64Alphabets(), "keySets": transform.KeySets, "commonKeys": transform.CommonKeys, "lists": listNames(), "groupings": gen.Groupings, "architectures": arch.IDs()}, ExitOK)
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
	fmt.Fprintln(e.stdout, "\nKEY SETS (for xorkey: xorkey(keys=common), xorkey(keys=all); one group of patterns per key)")
	for _, k := range transform.KeySets {
		fmt.Fprintf(e.stdout, "  %-10s %s\n", k.Name, k.Desc)
	}
	fmt.Fprintln(e.stdout, "  In a pattern identifier a key is named by its tag (seq0, hexlc, deadbeef, …); a generated key is followed by its size in bits (seq0_32).")
	fmt.Fprintln(e.stdout, "  The common set, by tag:")
	for _, k := range transform.CommonKeys {
		fmt.Fprintf(e.stdout, "    %-11s %-18s %s\n", k.Tag, k.Key, k.Source)
	}
	fmt.Fprintln(e.stdout, "  seq, ascii and rand are tried at 4, 8 and 16 bytes, the common keys at their own length; a key of one byte value is left out, as the xor modifier does that.")
	fmt.Fprintf(e.stdout, "\nARCHITECTURES (use with --arch)\n  %s\n", strings.Join(arch.IDs(), ", "))
	fmt.Fprintln(e.stdout, "\nWORDLISTS (use with --list)")
	for _, n := range listNames() {
		fmt.Fprintf(e.stdout, "  %s\n", n)
	}
	return ExitOK
}

func (e env) describe(args []string) int {
	asJSON := false
	var ids []string
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			ids = append(ids, a)
		}
	}
	fail := func(format string, a ...any) int {
		d := diag.New(diag.Error, "usage/invalid", format, a...)
		return e.fail(asJSON, map[string]any{}, d, "cerebro: "+d.Message)
	}
	for _, a := range ids {
		if strings.HasPrefix(a, "-") {
			return fail("unknown flag %s; usage: cerebro describe ID [--json]", a)
		}
	}
	if len(ids) == 0 {
		return fail("no ID to describe; run `cerebro list` for mutation and set names")
	}
	if len(ids) > 1 {
		return fail("unexpected argument %q: describe takes one ID", ids[1])
	}
	id := ids[0]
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
				fmt.Fprintf(e.stdout, "  %-30s %s → %s\n", x.Step, quoteBytes(x.Input), quoteBytes(x.Output))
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
	return fail("nothing called %q; run `cerebro list` for mutation and set names", id)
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
