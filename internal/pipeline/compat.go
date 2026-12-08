package pipeline

import (
	"fmt"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/transform"
)

type namedMod struct {
	m  ir.Modifier
	id string
}

// foldModifiers applies order-sensitive modifier semantics:
// `wide | base64` stays as is (widen, then encode); `base64 | wide` is base64wide.
func foldModifiers(steps []namedMod) ([]ir.Modifier, error) {
	var out []ir.Modifier
	idx := func(kind string) int {
		for i, m := range out {
			if m.Kind == kind {
				return i
			}
		}
		return -1
	}
	for _, s := range steps {
		if s.m.Kind == ir.Wide {
			if idx(ir.Base64Wide) >= 0 {
				return nil, fmt.Errorf("wide can't follow base64wide: the output is already wide")
			}
			if i := idx(ir.Base64); i >= 0 {
				out[i].Kind = ir.Base64Wide
				continue
			}
			if idx(ir.Xor) >= 0 {
				return nil, fmt.Errorf("wide can't follow xor: YARA-X has no form for it; write `wide | xor` to XOR the wide text")
			}
		}
		if idx(s.m.Kind) >= 0 {
			return nil, fmt.Errorf("modifier %s is applied twice", s.m.Kind)
		}
		out = append(out, s.m)
	}
	return out, nil
}

// Pairs YARA-X rejects outright.
var blocked = [][2]string{
	{ir.Nocase, ir.Xor}, {ir.Nocase, ir.Base64}, {ir.Nocase, ir.Base64Wide},
	{ir.Fullword, ir.Base64}, {ir.Fullword, ir.Base64Wide},
	{ir.Xor, ir.Base64}, {ir.Xor, ir.Base64Wide},
}

// checkModifiers reports modifier combinations YARA-X won't accept for the pattern kind.
func checkModifiers(kind string, mods []ir.Modifier, caseSensitive string) []diag.Diagnostic {
	var out []diag.Diagnostic
	has := map[string]bool{}
	for _, m := range mods {
		has[m.Kind] = true
		if kind == ir.Hex && m.Kind != ir.Private {
			out = append(out, diag.New(diag.Error, "compat/blocked", "hex patterns accept only the private modifier, not %s", m.Kind))
		}
		if (m.Kind == ir.Base64 || m.Kind == ir.Base64Wide) && m.Alphabet != "" {
			seen := map[rune]bool{}
			for _, r := range m.Alphabet {
				seen[r] = true
			}
			if len(m.Alphabet) != 64 || len(seen) != 64 {
				out = append(out, diag.New(diag.Error, "compat/alphabet", "a base64 alphabet must be 64 distinct single-byte characters, or a name from `cerebro describe base64`"))
			} else if !transform.ModifierAlphabet(m.Alphabet) {
				out = append(out, diag.New(diag.Error, "compat/alphabet", "YARA-X does not allow a quote, a backslash or = in the alphabet of its base64 modifier; use the step base64x(alphabet=…) instead, which writes the three alignments out"))
			}
		}
	}
	for _, b := range blocked {
		if has[b[0]] && has[b[1]] {
			out = append(out, diag.New(diag.Error, "compat/blocked", "YARA-X does not allow %s together with %s", b[0], b[1]))
		}
	}
	if has[ir.Nocase] && caseSensitive != "" {
		out = append(out, diag.New(diag.Error, "compat/case-sensitive", "nocase makes no sense after %s: its output is case-sensitive", caseSensitive))
	}
	if has[ir.Xor] && has[ir.Fullword] {
		out = append(out, diag.New(diag.Warning, "compat/xor-fullword", "xor with fullword: YARA-X XORs the bytes on either side of the string with the key too, so it matches between encoded delimiters (a NUL encoded is the key byte), not between plain NULs or spaces"))
	}
	return out
}

// checkValue reports problems with one text value.
func checkValue(p ir.Pattern) []diag.Diagnostic {
	switch {
	case len(p.Value) == 0:
		return []diag.Diagnostic{diag.New(diag.Error, "pattern/empty", "the pattern is empty")}
	case (p.Has(ir.Base64) || p.Has(ir.Base64Wide)) && len(p.Value) < 3:
		return []diag.Diagnostic{diag.New(diag.Error, "compat/base64-short", "base64 needs at least 3 bytes")}
	case len(p.Value) < 4:
		return []diag.Diagnostic{diag.New(diag.Warning, "pattern/short", "only %d byte(s): expect many matches", len(p.Value))}
	}
	return nil
}
