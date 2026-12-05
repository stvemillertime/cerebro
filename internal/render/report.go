package render

import (
	"encoding/json"
	"io"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/gen"
	"github.com/stvemillertime/cerebro/internal/validate"
)

// Report is the JSON document `--format json` prints.
type Report struct {
	Version     string            `json:"version"`
	ExitCode    int               `json:"exitCode"`
	Validation  validate.Report   `json:"validation"`
	Rules       []ruleJSON        `json:"rules"`
	Patterns    []*gen.Pattern    `json:"patterns"`
	Diagnostics []diag.Diagnostic `json:"diagnostics"`
	Yar         string            `json:"yar"`   // the rules; empty when they are divided into several files
	Files       []File            `json:"files"` // the rules as the files YARA-X can compile; normally one
}

// File is one output file: rules that fit in a single YARA-X compilation.
type File struct {
	Index int      `json:"index"`
	Path  string   `json:"path,omitempty"` // where it was written, when the rules were divided on disk
	Rules []string `json:"rules"`
	Atoms int      `json:"atoms"` // estimate
	Yar   string   `json:"yar"`
}

type ruleJSON struct {
	*gen.Rule
	Meta map[string]any `json:"meta"`
}

func metaJSON(r *gen.Rule) map[string]any {
	m := map[string]any{}
	for _, kv := range r.Meta {
		switch old := m[kv[0]].(type) {
		case nil:
			m[kv[0]] = kv[1]
		case string:
			m[kv[0]] = []string{old, kv[1]}
		case []string:
			m[kv[0]] = append(old, kv[1])
		}
	}
	return m
}

// NewReport assembles the report.
func NewReport(res *gen.Result, v validate.Report, yar string, files []File, exit int) Report {
	rep := Report{Version: gen.Version, ExitCode: exit, Validation: v, Patterns: res.Patterns, Diagnostics: res.Diagnostics, Yar: yar,
		Files: files, Rules: []ruleJSON{}}
	if rep.Files == nil {
		rep.Files = []File{}
	}
	for _, r := range res.Rules {
		rep.Rules = append(rep.Rules, ruleJSON{r, metaJSON(r)})
	}
	if rep.Patterns == nil {
		rep.Patterns = []*gen.Pattern{}
	}
	if rep.Diagnostics == nil {
		rep.Diagnostics = []diag.Diagnostic{}
	}
	return rep
}

// JSON writes the report as one indented document.
func (r Report) JSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// JSONL writes one typed object per line: rules, patterns, diagnostics, then a summary.
func (r Report) JSONL(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	line := func(typ string, v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		m["type"] = typ
		return enc.Encode(m)
	}
	for _, x := range r.Rules {
		if err := line("rule", x); err != nil {
			return err
		}
	}
	for _, x := range r.Patterns {
		if err := line("pattern", x); err != nil {
			return err
		}
	}
	for _, x := range r.Diagnostics {
		if err := line("diagnostic", x); err != nil {
			return err
		}
	}
	for _, x := range r.Files {
		if err := line("file", x); err != nil {
			return err
		}
	}
	return line("summary", map[string]any{"version": r.Version, "exitCode": r.ExitCode, "validation": r.Validation, "yar": r.Yar})
}
