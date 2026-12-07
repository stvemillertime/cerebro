package pipeline

import (
	"errors"
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Output is one pattern a pipeline produced for one input.
type Output struct {
	Pattern     ir.Pattern
	Variant     string
	Limit       string // where the pattern can match, when a step said so for this output
	Samples     [][]byte
	Diagnostics []diag.Diagnostic
}

type item struct {
	bytes    []byte
	variants []string
	limit    string
}

func join(vs []string, v string) []string {
	if v == "" {
		return vs
	}
	return append(append([]string(nil), vs...), v)
}

// xorOfInput reports whether a text pattern with an xor modifier matches the input
// itself: its value is the input XORed with one key k, and k is in the modifier's range.
// Not with wide: YARA-X applies xor after widening, to the zero bytes too, so only key 0
// gives back plain wide text.
func xorOfInput(p ir.Pattern, input []byte) (byte, bool) {
	m, ok := p.Mod(ir.Xor)
	if !ok || p.Has(ir.Wide) || p.Has(ir.Base64) || p.Has(ir.Base64Wide) || len(input) == 0 || len(p.Value) != len(input) {
		return 0, false
	}
	k := p.Value[0] ^ input[0]
	for i, b := range p.Value {
		if b^input[i] != k {
			return 0, false
		}
	}
	return k, int(k) >= m.Min && int(k) <= m.Max
}

// Run applies the pipeline to one input. A step that can't handle the input gives no
// outputs and one diagnostic.
func (pl *Pipeline) Run(input []byte) ([]Output, []diag.Diagnostic) {
	cur := []item{{bytes: input}}
	var emitted []transform.Emitted
	var emittedVariants [][]string
	fail := func(sev string, st Step, err error) ([]Output, []diag.Diagnostic) {
		if errors.As(err, new(transform.SkipError)) {
			sev = diag.Info
		}
		return nil, []diag.Diagnostic{diag.New(sev, "pipeline/apply", "%s: %v", st.Text, err)}
	}
	for _, st := range pl.Steps {
		switch st.T.Kind {
		case transform.Bytes:
			var next []item
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
				vs, err := st.T.Apply(c.bytes, st.Params)
				if err != nil {
					return fail(diag.Error, st, err)
				}
				for _, v := range vs {
					limit := c.limit
					if v.Limit != "" {
						limit = v.Limit
					}
					next = append(next, item{v.Bytes, join(c.variants, v.Name), limit})
				}
			}
			cur = next
		case transform.Emitter:
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
				es, err := st.T.Emit(c.bytes, st.Params)
				if err != nil {
					return fail(diag.Error, st, err)
				}
				for _, e := range es {
					emitted = append(emitted, e)
					emittedVariants = append(emittedVariants, join(c.variants, e.Name))
				}
			}
		case transform.Modifier:
			for _, c := range cur {
				if len(c.bytes) < st.T.MinLen {
					return fail(diag.Info, st, fmt.Errorf("needs at least %d bytes, skipped", st.T.MinLen))
				}
			}
		}
	}
	var outs []Output
	if pl.hasEmitter() {
		for i, e := range emitted {
			p := e.Pattern
			p.Mods = ir.SortMods(append(append([]ir.Modifier(nil), p.Mods...), pl.Mods...))
			outs = append(outs, Output{Pattern: p, Variant: strings.Join(emittedVariants[i], "_"), Samples: e.Samples,
				Diagnostics: checkModifiers(ir.Hex, p.Mods, "")}) // code patterns take only private, even when one renders as text
		}
		return outs, nil
	}
	var ds []diag.Diagnostic
	for _, c := range cur {
		if pl.Family != "modifier" && string(c.bytes) == string(input) && !pl.has(ir.Wide) && !pl.has(ir.Xor) && !pl.has(ir.Base64) && !pl.has(ir.Base64Wide) {
			// e.g. rot5 of a string with no digits: the pattern would be the string itself.
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged", "%s leaves this input as it is, skipped", pl.Text))
			continue
		}
		p := ir.Pattern{Kind: ir.Text, Value: c.bytes, Mods: pl.Mods}
		if k, ok := xorOfInput(p, input); ok && pl.Family != "modifier" {
			// e.g. add(96) | xor on lowercase text: adding 0x60 is XOR with 0xa0 there.
			ds = append(ds, diag.New(diag.Info, "pipeline/unchanged",
				"%s is this input XORed with %#02x, which the xor modifier undoes: the pattern would match the plain string, skipped (xor(1-255) covers single-byte XOR)", pl.Text, k))
			continue
		}
		outs = append(outs, Output{Pattern: p, Variant: strings.Join(c.variants, "_"), Limit: c.limit, Diagnostics: checkValue(p)})
	}
	return outs, ds
}
