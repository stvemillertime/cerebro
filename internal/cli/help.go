package cli

import (
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/diag"
)

const helpPointer = "Run `cerebro help` for every option, `cerebro help agents` for JSON fields and codes.\n"

// commandUsage is what -h or --help prints for the commands that take few flags; gen and
// estimate print the main help, which is theirs.
var commandUsage = map[string]string{
	"list":     "usage: cerebro list [--json]\nEvery mutation, set, alphabet, key set, architecture and wordlist.\n" + helpPointer,
	"describe": "usage: cerebro describe ID [--json]\nOne mutation or set in detail: parameters, alignment, limits, references, examples.\n" + helpPointer,
	"check":    "usage: cerebro check [--yara-x PATH] [--json] FILE...\nCompile rule files with YARA-X. Exit 0 when every file compiles, 1 when one does not, 2 when one could not be read.\n" + helpPointer,
	"version":  "usage: cerebro version [--json]\nThe version, commit and build date, and the YARA-X found.\n" + helpPointer,
}

// wantsHelp reports whether a command's arguments ask for help. Only these commands are
// asked, and none of them takes a value that could be -h.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func (e env) help(args []string) int {
	switch {
	case len(args) == 0:
		fmt.Fprint(e.stdout, usage)
		return ExitOK
	case len(args) == 1 && args[0] == "agents":
		fmt.Fprint(e.stdout, agentsHelp())
		return ExitOK
	}
	fmt.Fprintf(e.stderr, "cerebro: no help topic %q; topics: agents\n", strings.Join(args, " "))
	return ExitInvalid
}

const agentsText = `cerebro for scripts and agents

Cerebro never prompts. Every command below is safe to run unattended.

Input
  -s, -f, --list and --hex give strings. With none of them, lines are read from standard
  input, unless it is a terminal. Lines are bytes as they are: a UTF-8 byte order mark is
  dropped, UTF-16 text or a line with a NUL is refused (give bytes with --hex).
  --preset edge is --elf --min-quality good, for the short strings of Linux malware on
  network devices (the linux_ and busybox_ lists); a flag given beside it wins.

Discover
  cerebro list --json          version, transforms, sets, alphabets, keySets,
                               commonKeys, lists, groupings, architectures
  cerebro describe ID --json   a mutation: id, family, kind, label, description, params,
                               align, references, examples (minLen, limits when they apply);
                               or a set: name, description, pipelines
  Read align and limits before trusting a pattern: some match only at a position.

Plan, then generate
  cerebro estimate ... --json  patterns, rules, inputs, budget, withinBudget, atoms, files,
                               byFamily, byPipeline, diagnostics (errors, and scan/slow).
                               Takes the same inputs and sets as gen.
  cerebro gen ... --format json (or --json)
      version, exitCode, validation, rules, patterns, diagnostics, yar, files, written,
      rejected (only of a failed run that made rules)
  --format jsonl               one object a line, each with a type: rule, pattern,
                               diagnostic, file (rejected for a failed run), then a final
                               summary (version, exitCode, validation, yar, written)
  The JSON report is written on standard output even when the run fails: read exitCode
  and diagnostics from it. So it is for estimate, describe and check, bad flags included. The one-line summary goes to standard error (-q drops it).
  validation.status is ok, failed or skipped (skipped carries a reason: YARA-X not found).
  files holds the rules as YARA-X-compilable files; normally one, equal to yar. When the
  rules are divided (output/split) yar is empty and each file has its own yar.
  written is true when the run exits 0 and yar and files hold its rules. A failed run has
  written false, an empty yar and no files; what it made is in rejected (the form of
  files), to read with the diagnostics and not to scan with.

Write and check
  Rules are written only by a run that exits 0. A failed run writes nothing to -o or to
  standard output and leaves an earlier -o file as it was. With --format json its report
  goes to standard output, with -o too.
  cerebro check --json FILE... version, engine, exitCode, files (path, status pass, warn
                               or fail, diagnostics), diagnostics
  cerebro version --json       version, commit, date, engine

Determinism
  The same arguments give the same bytes. --date YYYY-MM-DD pins the only field that
  depends on the clock.

Time
  Each YARA-X run may take up to 10 minutes; CEREBRO_YARA_X_TIMEOUT=30m sets another limit
  (0 none). --validate none skips YARA-X and leaves the rules unchecked.

Exit codes
  0    rules written; compiled and self-tested when YARA-X was found
  1    YARA-X refused to compile the rules
  2    usage error, pattern budget exceeded, several files needed with no -o, nothing
       generated, a file check could not read, or validation failure (warnings too, under
       --strict)
  3    internal error
  130  stopped by Ctrl-C, nothing written
  143  stopped by SIGTERM, nothing written

Diagnostics
  Each has severity (error, warning, info), code, message, origin (cerebro or yara-x) and,
  where it applies, rule, pattern, input, pipeline, line and column. Codes from YARA-X are
  its own, or yara-x. Codes Cerebro emits:

`

const agentsCompat = `
Compatibility
  Stable before 1.0 within a minor version, and from 1.0 within a major one: command and
  flag names, mutation ids and parameter names, set names, JSON field names (fields may be
  added), diagnostic codes, exit codes 0 to 3. Not stable: message wording, rule names,
  pattern ids, comments and meta text.
`

// agentsHelp is the text of `cerebro help agents`: agentsText, the code table from
// diag.Codes, and agentsCompat.
func agentsHelp() string {
	var sb strings.Builder
	sb.WriteString(agentsText)
	w := 0
	for _, c := range diag.Codes {
		w = max(w, len(c.ID))
	}
	for _, c := range diag.Codes {
		fmt.Fprintf(&sb, "  %-*s  %-13s  %s\n", w, c.ID, c.Severity, c.Meaning)
	}
	sb.WriteString(agentsCompat)
	return sb.String()
}
