// Package transform holds the registry of mutations: byte transforms, native YARA-X
// modifiers and code-pattern emitters.
package transform

import (
	"fmt"
	"sort"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/ir"
)

// SkipError is returned by Apply or Emit when an input can't take the transform, usually
// because it is too short. The pipeline reports it as a note, not as a failure.
type SkipError = arch.SkipError

// Kinds of transform.
const (
	Bytes    = "bytes"    // bytes in, one or more byte variants out
	Modifier = "modifier" // a native YARA-X modifier, applied by the engine
	Emitter  = "emitter"  // bytes in, ready-made patterns out (e.g. stack strings)
)

// Where in a buffer a transform's output can match.
const (
	AlignAny   = "any"   // anywhere: the string may sit at any offset of the encoded data
	AlignStart = "start" // only when the string starts the encoded data
	AlignBlock = "block" // only when the string starts on a cipher block boundary
)

// Range is an inclusive integer range parameter value.
type Range struct{ Min, Max int }

// Params holds resolved parameter values: int, Range, string or bool.
type Params map[string]any

// Str returns a string parameter ("" if absent).
func (p Params) Str(name string) string { s, _ := p[name].(string); return s }

// Int returns an int parameter (0 if absent).
func (p Params) Int(name string) int { n, _ := p[name].(int); return n }

// Bool returns a bool parameter (false if absent).
func (p Params) Bool(name string) bool { b, _ := p[name].(bool); return b }

// Keyed is one value of an expanded range, with its variant suffix.
type Keyed struct {
	V    int
	Name string
}

// Expand lists every value of an int-or-range parameter. A single value has no variant
// name; a range names each value `<param><hex>`, e.g. k01 … kff.
func (p Params) Expand(name string) []Keyed {
	switch v := p[name].(type) {
	case int:
		return []Keyed{{V: v}}
	case Range:
		out := make([]Keyed, 0, v.Max-v.Min+1)
		for i := v.Min; i <= v.Max; i++ {
			out = append(out, Keyed{V: i, Name: fmt.Sprintf("%s%02x", name, i)})
		}
		return out
	}
	return nil
}

// ParamSpec describes one parameter of a transform.
type ParamSpec struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"` // int | range | string | enum | bool
	Desc     string   `json:"description"`
	Required bool     `json:"required,omitempty"`
	Default  any      `json:"default,omitempty"`
	Bounded  bool     `json:"-"`
	Named    bool     `json:"-"` // the identifier fragment carries the parameter's name (step3), to keep it apart from the value before it
	Min      int      `json:"min,omitempty"`
	Max      int      `json:"max,omitempty"`
	Values   []string `json:"values,omitempty"`
}

// Variant is one output of a bytes transform.
type Variant struct {
	Bytes []byte
	Name  string // appended to the pattern identifier; empty when there is a single output
	Limit string // where this one output can match, when that is narrower than the transform's Align says; shown in the rule comment
	// Note makes the variant a remark and no output: what the transform could not write
	// for this input next to the outputs it did write. Reported as a note; Bytes is unused.
	Note string
}

// Emitted is one output of an emitter.
type Emitted struct {
	Pattern ir.Pattern
	Name    string
	Samples [][]byte // concrete bytes the pattern must match, for the planted-sample test
	Limit   string   // what of the input this output matches, when that is not all of it; shown in the rule comment
	Warning string   // why the output matches more than its input, if it does; reported as a warning
	// Span marks the output as one part of a group: every Emitted of the call with a Span
	// belongs to it. The parts say nothing alone; they count when all of them are found
	// within Span bytes of one of them. See arch.Group.
	Span int
}

// Example is a known-answer vector: Step is pipeline text such as `hex(style=space)`.
type Example struct {
	Step   string `json:"step"`
	Input  string `json:"input"`
	Output string `json:"output"` // raw bytes as a Go string
}

// Transform is one registered mutation.
type Transform struct {
	ID              string
	Family          string // modifier | rearrange | substitute | arith | encoding | script | basen | …
	Kind            string
	Label           string
	Desc            string
	Refs            []string
	ValueRefs       map[string]string // source of one value of a parameter (an alphabet), cited only when that value is used
	Params          []ParamSpec
	MinLen          int
	Align           string
	Limits          string                  // when the patterns can and cannot match, in a sentence or two; shown by describe in place of the general note for Align
	CaseSensitive   bool                    // output must not be combined with nocase
	CaseSensitiveIf func(p Params) bool     // the same, for a transform whose parameters decide it
	Rewrites        bool                    // writes every byte out as fresh text (hex digits, numbers), so the case of what went in no longer matters
	Arch            string                  // processor architecture of an emitter's patterns; --arch filters on it
	StepOnly        bool                    // as the last step it only reproduces a YARA-X modifier, so it must be followed by another step
	KeepsXor        bool                    // moves or inverts bytes: a byte XOR before this step is the same XOR after it
	NamedIdents     bool                    // identifier fragments carry parameter names (nul1, gap0_8): the transform has several numeric parameters
	Check           func(p Params) error    // optional check across parameters, run when a pipeline is resolved
	FileKeyNotes    func(p Params) []string // optional: which keys of --keys-file the step leaves out and why, said when a pipeline is resolved
	Apply           func(in []byte, p Params) ([]Variant, error)
	Chars           func(c Chars, p Params) ([]Variant, error) // in place of Apply, for a step that works on characters; Apply then takes each byte as one
	CharsIf         func(p Params) bool                        // the parameters under which Chars works on characters and not on the bytes; nil means all
	KeepsText       bool                                       // changes ASCII characters only and one for one: text in UTF-8 is still text after it
	Modifier        func(p Params) ir.Modifier
	Emit            func(in []byte, p Params) ([]Emitted, error)
	Examples        []Example
}

var (
	registry = map[string]*Transform{}
	order    []string
)

// Families lists the families in registry order.
var Families []string

func register(ts ...*Transform) {
	for _, t := range ts {
		if _, dup := registry[t.ID]; dup {
			panic("duplicate transform id " + t.ID)
		}
		if t.Align == "" {
			t.Align = AlignAny
		}
		if t.Chars != nil {
			if t.Apply != nil {
				panic("transform " + t.ID + " has both Apply and Chars")
			}
			chars := t.Chars
			t.Apply = func(in []byte, p Params) ([]Variant, error) { return chars(ByteChars(in), p) }
		}
		registry[t.ID] = t
		order = append(order, t.ID)
		seen := false
		for _, f := range Families {
			seen = seen || f == t.Family
		}
		if !seen {
			Families = append(Families, t.Family)
		}
	}
}

// RefsFor returns the sources to cite for the transform used with the given parameters.
func (t *Transform) RefsFor(p Params) []string {
	out := append([]string(nil), t.Refs...)
	for _, spec := range t.Params {
		v := p.Str(spec.Name)
		if spec.Name == "key" { // a literal key is the key, whatever word it is (key=capi is no CryptDeriveKey)
			continue
		}
		if r := t.ValueRefs[v]; r != "" {
			out = append(out, r)
		}
		if r := AlphabetRef(v); r != "" && spec.Name == "alphabet" {
			out = append(out, r)
		}
	}
	return out
}

// AllRefs returns every source of the transform, whatever its parameters.
func (t *Transform) AllRefs() []string {
	out := append([]string(nil), t.Refs...)
	for _, spec := range t.Params {
		for _, v := range spec.Values {
			if r := t.ValueRefs[v]; r != "" {
				out = append(out, r)
			}
		}
	}
	return out
}

// Get returns the transform with the given id.
func Get(id string) (*Transform, bool) { t, ok := registry[id]; return t, ok }

// All returns every transform in registration order.
func All() []*Transform {
	out := make([]*Transform, len(order))
	for i, id := range order {
		out[i] = registry[id]
	}
	return out
}

// IDs returns every transform id, sorted.
func IDs() []string {
	out := append([]string(nil), order...)
	sort.Strings(out)
	return out
}

func one(b []byte) ([]Variant, error) { return []Variant{{Bytes: b}}, nil }

func mapBytes(in []byte, f func(byte) byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		out[i] = f(b)
	}
	return out
}

func enum(name, desc, def string, values ...string) ParamSpec {
	return ParamSpec{Name: name, Type: "enum", Desc: desc, Default: def, Values: values}
}

const (
	refFrenchStack = "https://gist.github.com/notareverser/4f6b9c644d4fe517889b3fbb0b4271ca"
	refBobStack    = "https://bitsofbinary.github.io/yara/2023/04/05/100daysofyara-day-95.html"
	refFloss       = "https://github.com/mandiant/flare-floss"
	refWeakSignals = "https://stairwell.com/news/hunting-with-weak-signals/"
	refYaraX       = "https://virustotal.github.io/yara-x/docs/writing_rules/patterns/"
)
