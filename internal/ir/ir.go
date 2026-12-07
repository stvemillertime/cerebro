// Package ir is the pattern representation every transform produces and the renderer consumes.
package ir

import (
	"fmt"
	"sort"
	"strings"
)

// Modifier kinds, as YARA-X spells them.
const (
	Ascii      = "ascii"
	Wide       = "wide"
	Nocase     = "nocase"
	Fullword   = "fullword"
	Private    = "private"
	Xor        = "xor"
	Base64     = "base64"
	Base64Wide = "base64wide"
)

// StdBase64 is the standard base64 alphabet.
const StdBase64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var modOrder = map[string]int{Ascii: 0, Wide: 1, Nocase: 2, Fullword: 3, Private: 4, Xor: 5, Base64: 6, Base64Wide: 7}

// Modifier is a native YARA-X pattern modifier.
type Modifier struct {
	Kind     string
	Min, Max int    // xor key range
	Alphabet string // base64 / base64wide custom alphabet; empty means standard
}

// String renders the modifier as YARA-X source.
func (m Modifier) String() string {
	switch m.Kind {
	case Xor:
		if m.Min == 0 && m.Max == 255 {
			return "xor"
		}
		if m.Min == m.Max {
			return fmt.Sprintf("xor(%d)", m.Min)
		}
		return fmt.Sprintf("xor(%d-%d)", m.Min, m.Max)
	case Base64, Base64Wide:
		if m.Alphabet != "" && m.Alphabet != StdBase64 {
			return fmt.Sprintf("%s(\"%s\")", m.Kind, EscapeText([]byte(m.Alphabet)))
		}
	}
	return m.Kind
}

// SortMods returns the modifiers in canonical order.
func SortMods(mods []Modifier) []Modifier {
	out := append([]Modifier(nil), mods...)
	sort.SliceStable(out, func(i, j int) bool { return modOrder[out[i].Kind] < modOrder[out[j].Kind] })
	return out
}

// Hex token kinds.
const (
	TByte = iota
	TMasked
	TJump
	TAlt
)

// MaxAlternatives is the most alternatives YARA-X accepts in one alternation.
const MaxAlternatives = 255

// alternatives counts an alternation's alternatives the way YARA-X does: an alternative
// that is nothing but another alternation counts as that one's alternatives.
func alternatives(t HexToken) int {
	n := 0
	for _, o := range t.Options {
		if len(o) == 1 && o[0].T == TAlt {
			n += alternatives(o[0])
		} else {
			n++
		}
	}
	return n
}

// HexToken is one element of a hex pattern.
type HexToken struct {
	T       int
	V, Mask byte         // TByte: V. TMasked: V under Mask (mask bits set are fixed); only nibble masks render.
	Min     int          // TJump
	Max     int          // TJump; -1 means unbounded
	Options [][]HexToken // TAlt
}

// Pattern kinds.
const (
	Text = "text"
	Hex  = "hex"
)

// Pattern is one YARA-X string definition, without its identifier.
type Pattern struct {
	Kind   string
	Value  []byte     // Text
	Tokens []HexToken // Hex
	Mods   []Modifier
}

// Has reports whether the pattern carries a modifier of the given kind.
func (p Pattern) Has(kind string) bool {
	for _, m := range p.Mods {
		if m.Kind == kind {
			return true
		}
	}
	return false
}

// Mod returns the modifier of the given kind, if present.
func (p Pattern) Mod(kind string) (Modifier, bool) {
	for _, m := range p.Mods {
		if m.Kind == kind {
			return m, true
		}
	}
	return Modifier{}, false
}

// EscapeText escapes bytes for a YARA-X text literal.
func EscapeText(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '"':
			sb.WriteString(`\"`)
		case c == '\\':
			sb.WriteString(`\\`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case printable(c):
			sb.WriteByte(c)
		default:
			fmt.Fprintf(&sb, `\x%02x`, c)
		}
	}
	return sb.String()
}

func renderTokens(tokens []HexToken) (string, error) {
	parts := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		switch t.T {
		case TByte:
			parts = append(parts, fmt.Sprintf("%02x", t.V))
		case TMasked:
			switch t.Mask {
			case 0x00:
				parts = append(parts, "??")
			case 0xf0:
				parts = append(parts, fmt.Sprintf("%x?", t.V>>4))
			case 0x0f:
				parts = append(parts, fmt.Sprintf("?%x", t.V&0x0f))
			case 0xff:
				parts = append(parts, fmt.Sprintf("%02x", t.V))
			default:
				return "", fmt.Errorf("mask %#02x is not a nibble mask", t.Mask)
			}
		case TJump:
			lo, hi := t.Min, t.Max
			for i+1 < len(tokens) && tokens[i+1].T == TJump { // merge consecutive jumps
				i++
				lo += tokens[i].Min
				if hi < 0 || tokens[i].Max < 0 {
					hi = -1
				} else {
					hi += tokens[i].Max
				}
			}
			switch {
			case hi < 0:
				parts = append(parts, fmt.Sprintf("[%d-]", lo))
			case lo == hi:
				parts = append(parts, fmt.Sprintf("[%d]", lo))
			default:
				parts = append(parts, fmt.Sprintf("[%d-%d]", lo, hi))
			}
		case TAlt:
			if n := alternatives(t); n > MaxAlternatives {
				return "", fmt.Errorf("an alternation has %d alternatives; YARA-X allows %d", n, MaxAlternatives)
			}
			opts := make([]string, 0, len(t.Options))
			for _, o := range t.Options {
				if len(o) == 0 || o[0].T == TJump || o[len(o)-1].T == TJump {
					return "", fmt.Errorf("an alternative can't be empty or start or end with a jump")
				}
				s, err := renderTokens(o)
				if err != nil {
					return "", err
				}
				opts = append(opts, s)
			}
			parts = append(parts, "("+strings.Join(opts, " | ")+")")
		}
	}
	return strings.Join(parts, " "), nil
}

func printable(c byte) bool { return c >= 0x20 && c <= 0x7e }

// WrittenAsHex reports whether Render writes the pattern in hex. A hex pattern always is.
// A text pattern is when it has a byte that a text literal would need a \x escape for,
// since a row of escapes is harder to read than hex; unless it carries a modifier that hex
// patterns can't (all but private), and then it stays text. A text pattern of printable
// bytes, tabs and line ends is never written in hex: YARA-X warns that such a pattern
// should be text.
func (p Pattern) WrittenAsHex() bool {
	if p.Kind == Hex {
		return true
	}
	for _, m := range p.Mods {
		if m.Kind != Private {
			return false
		}
	}
	for _, c := range p.Value {
		if !printable(c) && c != '\t' && c != '\n' && c != '\r' {
			return true
		}
	}
	return false
}

// Gloss returns the bytes of a text pattern that is written in hex as they read in ASCII,
// with a dot for each byte that isn't printable, when they hold a run of six or more
// letters and digits: a word that the hex hides, and seldom chance. Otherwise it is empty.
func (p Pattern) Gloss() string {
	if p.Kind != Text || !p.WrittenAsHex() {
		return ""
	}
	out := make([]byte, len(p.Value))
	run, word := 0, false
	for i, c := range p.Value {
		out[i] = '.'
		if printable(c) {
			out[i] = c
		}
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			run++
			word = word || run >= 6
		} else {
			run = 0
		}
	}
	if !word {
		return ""
	}
	return string(out)
}

// Render returns the pattern as YARA-X source: the literal followed by its modifiers.
func (p Pattern) Render() (string, error) {
	var body string
	if p.Kind == Hex {
		if len(p.Tokens) == 0 {
			return "", fmt.Errorf("empty hex pattern")
		}
		if p.Tokens[0].T == TJump || p.Tokens[len(p.Tokens)-1].T == TJump {
			return "", fmt.Errorf("a hex pattern can't start or end with a jump")
		}
		s, err := renderTokens(p.Tokens)
		if err != nil {
			return "", err
		}
		body = "{ " + s + " }"
	} else if p.WrittenAsHex() {
		parts := make([]string, len(p.Value))
		for i, c := range p.Value {
			parts[i] = fmt.Sprintf("%02x", c)
		}
		body = "{ " + strings.Join(parts, " ") + " }"
	} else {
		body = `"` + EscapeText(p.Value) + `"`
	}
	for _, m := range SortMods(p.Mods) {
		body += " " + m.String()
	}
	return body, nil
}
