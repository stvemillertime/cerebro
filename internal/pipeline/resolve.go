package pipeline

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Step is a resolved step: a transform with validated parameters.
type Step struct {
	T      *transform.Transform
	Params transform.Params
	Text   string // canonical text, e.g. hex(style=space)
	Ident  string // identifier fragment, e.g. hex_space
}

// Pipeline is a resolved pipeline.
type Pipeline struct {
	Steps  []Step
	Mods   []ir.Modifier
	Text   string
	Ident  string
	Family string            // family of the last non-modifier step, or "modifier"
	Arch   string            // processor architecture of the code-pattern step, if there is one
	Hints  []diag.Diagnostic // lint: a YARA-X modifier would do the same in fewer patterns
}

// ShortHash is the 4-hex-digit FNV-1a tag used to keep identifiers unique.
func ShortHash(s string) string {
	h := fnv.New32a()
	for _, r := range s {
		h.Write([]byte{byte(r)})
	}
	return fmt.Sprintf("%08x", h.Sum32())[:4]
}

var intRe = regexp.MustCompile(`(?i)^(0x[0-9a-f]+|\d+)$`)
var rangeRe = regexp.MustCompile(`(?i)^\s*(0x[0-9a-f]+|\d+)\s*-\s*(0x[0-9a-f]+|\d+)\s*$`)

// leadingZero matches a decimal number written with zeros in front.
var leadingZero = regexp.MustCompile(`^0\d+$`)

// parseInt reads a decimal or 0x… number. A leading zero is refused, not read as octal
// and not dropped: 010 is 8 to one reader and 10 to the next, and a key that is not the
// one meant gives patterns that match nothing. The hash step reads its numbers the same way.
func parseInt(s string) (int, error) {
	if leadingZero.MatchString(s) {
		return 0, fmt.Errorf("%s has a leading zero, which reads as octal to some and as decimal to others: write it without, or as 0x… for hex", s)
	}
	if !intRe.MatchString(s) {
		return 0, fmt.Errorf("not an integer: %q", s)
	}
	n, err := strconv.ParseInt(s, 0, 32)
	return int(n), err
}

func coerce(spec transform.ParamSpec, raw string) (any, error) {
	bounds := func(n int) (int, error) {
		if spec.Bounded && (n < spec.Min || n > spec.Max) {
			return 0, fmt.Errorf("%s=%d is out of range %d-%d", spec.Name, n, spec.Min, spec.Max)
		}
		return n, nil
	}
	// number reads one number of the parameter; what says why a value that is no number is refused.
	number := func(text, what string) (int, error) {
		text = strings.TrimSpace(text)
		n, err := parseInt(text)
		if err != nil && leadingZero.MatchString(text) {
			return 0, fmt.Errorf("%s=%v", spec.Name, err)
		} else if err != nil {
			return 0, fmt.Errorf("%s must be %s", spec.Name, what)
		}
		return n, nil
	}
	switch spec.Type {
	case "int":
		n, err := number(raw, "an integer")
		if err != nil {
			return nil, err
		}
		return bounds(n)
	case "range":
		m := rangeRe.FindStringSubmatch(raw)
		if m == nil {
			n, err := number(raw, "a number or a range like 1-16")
			if err != nil {
				return nil, err
			}
			return bounds(n)
		}
		lo, err := number(m[1], "a number or a range like 1-16")
		if err != nil {
			return nil, err
		}
		hi, err := number(m[2], "a number or a range like 1-16")
		if err != nil {
			return nil, err
		}
		if _, err := bounds(lo); err != nil {
			return nil, err
		}
		if _, err := bounds(hi); err != nil {
			return nil, err
		}
		if lo > hi {
			return nil, fmt.Errorf("%s range %s has min > max", spec.Name, raw)
		}
		if lo == hi {
			return lo, nil
		}
		return transform.Range{Min: lo, Max: hi}, nil
	case "enum":
		for _, v := range spec.Values {
			if v == raw {
				return raw, nil
			}
		}
		return nil, fmt.Errorf("%s must be one of %s", spec.Name, strings.Join(spec.Values, ", "))
	case "bool":
		if raw == "true" || raw == "false" {
			return raw == "true", nil
		}
		return nil, fmt.Errorf("%s must be true or false", spec.Name)
	}
	return raw, nil
}

var bareRe = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)
var identRe = regexp.MustCompile(`^[A-Za-z0-9]{1,8}$`)

func fmtParam(v any) string {
	switch x := v.(type) {
	case transform.Range:
		return fmt.Sprintf("%d-%d", x.Min, x.Max)
	case string:
		if bareRe.MatchString(x) {
			return x
		}
		b, _ := json.Marshal(x)
		return string(b)
	}
	return fmt.Sprint(v)
}

func resolveStep(spec StepSpec, fileKeys []transform.Key) (Step, error) {
	t, ok := transform.Get(spec.ID)
	if !ok {
		return Step{}, fmt.Errorf("unknown transform %q (see `cerebro list`)", spec.ID)
	}
	raw := map[string]string{}
	for i, v := range spec.Positional {
		if i >= len(t.Params) {
			return Step{}, fmt.Errorf("%s takes %d parameter(s), got %d", t.ID, len(t.Params), len(spec.Positional))
		}
		raw[t.Params[i].Name] = v
	}
	for _, k := range spec.order {
		if _, dup := raw[k]; dup {
			return Step{}, fmt.Errorf("%s: parameter %s given twice", t.ID, k)
		}
		known := false
		for _, p := range t.Params {
			known = known || p.Name == k
		}
		if !known {
			return Step{}, fmt.Errorf("%s has no parameter %q", t.ID, k)
		}
		raw[k] = spec.Named[k]
	}
	st := Step{T: t, Params: transform.Params{}, Text: t.ID, Ident: t.ID}
	var explicit []string
	for _, p := range t.Params {
		if r, given := raw[p.Name]; given {
			v, err := coerce(p, r)
			if err != nil {
				return Step{}, fmt.Errorf("%s: %v", t.ID, err)
			}
			st.Params[p.Name] = v
		} else if p.Default != nil {
			st.Params[p.Name] = p.Default
		} else if p.Required {
			return Step{}, fmt.Errorf("%s requires parameter %s (%s)", t.ID, p.Name, p.Desc)
		}
		v, has := st.Params[p.Name]
		if !has || v == p.Default {
			continue
		}
		explicit = append(explicit, p.Name+"="+fmtParam(v))
		if _, text := v.(string); (t.NamedIdents || p.Named) && !text {
			st.Ident += "_" + p.Name
		}
		switch x := v.(type) {
		case transform.Range:
			st.Ident += fmt.Sprintf("%d_%d", x.Min, x.Max)
		case string:
			if identRe.MatchString(x) {
				st.Ident += "_" + x
			} else {
				st.Ident += "_" + ShortHash(x)
			}
		default:
			st.Ident += fmt.Sprint(v)
		}
	}
	if len(explicit) > 0 {
		st.Text += "(" + strings.Join(explicit, ",") + ")"
	}
	st.Params.SetFileKeys(fileKeys)
	if t.Check != nil {
		if err := t.Check(st.Params); err != nil {
			return Step{}, fmt.Errorf("%s: %v", t.ID, err)
		}
	}
	return st, nil
}

// Resolve parses and validates a pipeline. An error means it can never produce a pattern.
func Resolve(text string) (*Pipeline, error) { return ResolveWithKeys(text, nil) }

// ResolveWithKeys is Resolve for a run that has the keys of --keys-file.
func ResolveWithKeys(text string, fileKeys []transform.Key) (*Pipeline, error) {
	specs, err := Parse(text)
	if err != nil {
		return nil, err
	}
	pl := &Pipeline{Family: "modifier"}
	phase := "bytes"
	var mods []namedMod
	var texts, idents []string
	var keyNotes []diag.Diagnostic
	for _, spec := range specs {
		st, err := resolveStep(spec, fileKeys)
		if err != nil {
			return nil, err
		}
		if st.T.FileKeyNotes != nil {
			// With keys=file the file's keys are all the step was asked for: one left out is
			// a warning. Joined to another set, as they are in every cipher step of a run
			// with a keys file, they are a note.
			sev := diag.Info
			if st.Params.Str("keys") == "file" {
				sev = diag.Warning
			}
			for _, n := range st.T.FileKeyNotes(st.Params) {
				keyNotes = append(keyNotes, diag.New(sev, "pipeline/keys-file", "%s: %s", st.Text, n))
			}
		}
		switch st.T.Kind {
		case transform.Bytes:
			if phase != "bytes" {
				return nil, fmt.Errorf("%s can't follow a native modifier or a code-pattern step: byte transforms run first", st.Text)
			}
			pl.Family = st.T.Family
		case transform.Emitter:
			if phase != "bytes" {
				return nil, fmt.Errorf("%s must come before modifiers, and only one code-pattern step is allowed", st.Text)
			}
			phase = "emitted"
			pl.Family, pl.Arch = st.T.Family, st.T.Arch
		case transform.Modifier:
			phase = "mods"
			mods = append(mods, namedMod{st.T.Modifier(st.Params), st.T.ID})
		}
		pl.Steps = append(pl.Steps, st)
		texts = append(texts, st.Text)
		idents = append(idents, st.Ident)
	}
	folded, err := foldModifiers(mods)
	if err != nil {
		return nil, err
	}
	pl.Mods = ir.SortMods(folded)
	pl.Text = strings.Join(texts, " | ")
	pl.Ident = strings.Join(idents, "_")
	if pl.hasEmitter() {
		// A code-pattern step writes hex patterns, which take no modifier but private: refused
		// here once, not for each variant of a run.
		for _, m := range pl.Mods {
			if m.Kind != ir.Private {
				return nil, fmt.Errorf("%s: a code-pattern step writes hex patterns, which take only the private modifier, not %s", pl.Text, m.Kind)
			}
		}
	} else {
		for i := len(pl.Steps) - 1; i >= 0; i-- {
			if st := pl.Steps[i]; st.T.Kind == transform.Bytes {
				if st.T.StepOnly && !pl.has(ir.Wide) && !pl.has(ir.Base64) && !pl.has(ir.Base64Wide) {
					return nil, fmt.Errorf("%s as the last step, or followed only by steps that move or invert bytes, only reproduces YARA-X's xor modifier, which costs one pattern for every key: use xor(k) instead, or follow %s with an encoding or a code-pattern step", st.Text, st.T.ID)
				}
				if st.T.KeepsXor {
					continue
				}
				break
			}
		}
		pl.Hints = pl.lint()
		for _, d := range checkModifiers(ir.Text, pl.Mods, pl.caseSensitiveStep()) {
			if d.Severity == "error" {
				return nil, fmt.Errorf("%s", d.Message)
			}
			d.Pipeline = pl.Text
			pl.Hints = append(pl.Hints, d)
		}
	}
	for _, d := range keyNotes {
		d.Pipeline = pl.Text
		pl.Hints = append(pl.Hints, d)
	}
	return pl, nil
}

func (pl *Pipeline) has(kind string) bool {
	for _, m := range pl.Mods {
		if m.Kind == kind {
			return true
		}
	}
	return false
}

// lint reports a pipeline whose last byte step only does what a YARA-X modifier does.
// The pipeline still works; the modifier is cheaper or covers more.
func (pl *Pipeline) lint() []diag.Diagnostic {
	var last *Step
	for i := range pl.Steps {
		if pl.Steps[i].T.Kind == transform.Bytes {
			last = &pl.Steps[i]
		}
	}
	if last == nil {
		return nil
	}
	hint := func(format string, args ...any) []diag.Diagnostic {
		d := diag.New(diag.Warning, "lint/modifier", format, args...)
		d.Pipeline = pl.Text
		return []diag.Diagnostic{d}
	}
	encoded := pl.has(ir.Base64) || pl.has(ir.Base64Wide)
	switch last.T.ID {
	case "utf16le":
		if !pl.has(ir.Wide) && !pl.has(ir.Fullword) {
			return hint("%s as the last step does what the wide modifier does; with wide, YARA-X can also match the ascii form in the same pattern (ascii | wide)", last.Text)
		}
	case "not":
		if !encoded && !pl.has(ir.Wide) && !pl.has(ir.Xor) {
			return hint("not as the last step is XOR with 0xff: the modifier xor(0xff) does the same, and xor(1-255) covers every key in one pattern")
		}
	case "base64x":
		if a := transform.ResolveAlphabet(last.Params.Str("alphabet")); last.Params.Str("mode") == "offsets" && transform.ModifierAlphabet(a) && !encoded && !pl.has(ir.Xor) && !pl.has(ir.Nocase) && !pl.has(ir.Fullword) {
			return hint("%s as the last step writes one pattern per alignment; the base64 modifier (base64 | wide for wide text) covers all three alignments in one pattern", last.Text)
		}
	}
	return nil
}

func (pl *Pipeline) hasEmitter() bool {
	for _, s := range pl.Steps {
		if s.T.Kind == transform.Emitter {
			return true
		}
	}
	return false
}

func (pl *Pipeline) caseSensitiveStep() string {
	id := ""
	for _, s := range pl.Steps {
		if s.T.Kind != transform.Bytes {
			continue
		}
		if s.T.CaseSensitive || (s.T.CaseSensitiveIf != nil && s.T.CaseSensitiveIf(s.Params)) {
			id = s.T.ID
		} else if s.T.Rewrites {
			id = "" // hex digits of case-sensitive bytes are not themselves case-sensitive
		}
	}
	return id
}
