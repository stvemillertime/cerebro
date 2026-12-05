// Package pipeline parses and runs mutation pipelines such as `reverse | wide | base64`.
//
//	pipeline := step ('|' step)*
//	step     := id ( '(' arg (',' arg)* ')' )?
//	arg      := (name '=')? value
//	value    := int | int-int | "string" | bareword
package pipeline

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// StepSpec is a parsed, unresolved step.
type StepSpec struct {
	ID         string
	Positional []string
	Named      map[string]string
	order      []string
}

// splitTopLevel splits on sep outside quotes and brackets.
func splitTopLevel(s string, sep byte) ([]string, error) {
	var parts []string
	depth, start := 0, 0
	inQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inQuote:
			if c == '\\' {
				i++
			} else if c == '"' {
				inQuote = false
			}
		case c == '"':
			inQuote = true
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unbalanced ')' in %q", s)
			}
		case c == sep && depth == 0:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quote in %q", s)
	}
	if depth != 0 {
		return nil, fmt.Errorf("unbalanced '(' in %q", s)
	}
	return append(parts, s[start:]), nil
}

var stepRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)\s*(?:\((.*)\))?$`)
var nameRe = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.*)$`)

func unquote(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, `"`) {
		var s string
		if err := json.Unmarshal([]byte(v), &s); err != nil {
			return "", fmt.Errorf("bad quoted value %s", v)
		}
		return s, nil
	}
	return v, nil
}

func parseStep(text string) (StepSpec, error) {
	text = strings.TrimSpace(text)
	m := stepRe.FindStringSubmatch(text)
	if m == nil {
		return StepSpec{}, fmt.Errorf("can't parse step %q", text)
	}
	step := StepSpec{ID: strings.ToLower(m[1]), Named: map[string]string{}}
	if strings.TrimSpace(m[2]) == "" {
		return step, nil
	}
	args, err := splitTopLevel(m[2], ',')
	if err != nil {
		return step, err
	}
	for _, a := range args {
		a = strings.TrimSpace(a)
		if nm := nameRe.FindStringSubmatch(a); nm != nil && !strings.HasPrefix(a, `"`) {
			v, err := unquote(nm[2])
			if err != nil {
				return step, err
			}
			if _, dup := step.Named[nm[1]]; dup {
				return step, fmt.Errorf("%s: parameter %s given twice", step.ID, nm[1])
			}
			step.Named[nm[1]] = v
			step.order = append(step.order, nm[1])
			continue
		}
		v, err := unquote(a)
		if err != nil {
			return step, err
		}
		step.Positional = append(step.Positional, v)
	}
	return step, nil
}

// Parse parses one pipeline.
func Parse(text string) ([]StepSpec, error) {
	parts, err := splitTopLevel(text, '|')
	if err != nil {
		return nil, err
	}
	steps := make([]StepSpec, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("empty step in pipeline %q", text)
		}
		s, err := parseStep(p)
		if err != nil {
			return nil, err
		}
		steps = append(steps, s)
	}
	return steps, nil
}

// SplitList splits `flipflop,reverse|base64` into pipeline texts.
func SplitList(text string) ([]string, error) {
	parts, err := splitTopLevel(text, ',')
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out, nil
}
