package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/ir"
)

// Stack strings: code that builds the string on the stack from immediate values, so the
// string never sits in the file as one run of bytes. One emitter per architecture; the
// instruction encodings come from internal/arch.

var formHelp = map[string]string{
	"store":    "store: each chunk stored straight to stack memory as an immediate",
	"load":     "load: each chunk loaded into a register, then the register stored; a repeated or zero chunk may skip the load",
	"rebase":   "rebase: before each chunk the base register is copied to a scratch register, and the chunk is loaded and stored through the copy, as GCC emits without optimisation",
	"push":     "push: chunks pushed last first, so the string reads forwards in memory",
	"mixed":    "mixed: the largest chunks first, then smaller ones for the tail",
	"windowed": "windowed: any 4-byte window of the string moved to the stack, directly followed by another window of it, of 1, 2 or 4 bytes; with nul the windows run over the terminator too, but the store of the terminator alone is not one",
	"callover": "callover: a call or branch-and-link over the string, which sits inline in the code",
}

func stackEmitter(a *arch.Arch) *Transform {
	forms := a.Forms()
	sizeSet := map[int]bool{}
	for _, f := range forms {
		for _, n := range a.Sizes(f) {
			sizeSet[n] = true
		}
	}
	var sizes, help []string
	for _, n := range []int{1, 2, 4, 8} {
		if sizeSet[n] {
			sizes = append(sizes, strconv.Itoa(n))
		}
	}
	for _, f := range forms {
		help = append(help, formHelp[f])
	}
	params := []ParamSpec{
		{Name: "form", Type: "enum", Desc: "How the string gets to the stack", Required: true, Values: forms},
		enum("size", "Bytes per instruction, for store, load and rebase", "1", sizes...),
	}
	if a.Bases {
		params = append(params, enum("base", "Register the stack is addressed through: bp (frame pointer), sp (stack pointer) or any", "any", "any", "bp", "sp"))
	}
	params = append(params,
		ParamSpec{Name: "gap", Type: "range", Desc: "Bytes of unrelated code allowed between instructions, e.g. 0-8. A range wider than 10 bytes is refused where instructions have alternative encodings: YARA-X does not match those reliably next to a long jump", Default: 0, Bounded: true, Min: 0, Max: 64},
		enum("order", "fwd: first chunk first. rev: last chunk first, as optimising compilers often emit", "fwd", "fwd", "rev"),
		ParamSpec{Name: "nul", Type: "int", Desc: "NUL terminator bytes built along with the string", Default: 0, Bounded: true, Min: 0, Max: 2},
	)
	sized := func(form string) bool { return form == "store" || form == "load" || form == "rebase" }
	id := "stack_" + a.ID
	return &Transform{ID: id, Family: id, Kind: Emitter, Arch: a.ID, NamedIdents: true, MinLen: 1,
		Label: "stack string, " + a.Label,
		Desc: "The string built on the stack by " + a.Label + " code, as a hex pattern over the instructions that carry its bytes. Forms: " + strings.Join(help, "; ") + ". " +
			"For UTF-16 put utf16le first (utf16le | " + id + "(...)); for an encoded (tight) string put the encoding step first (xorb(1-255) | " + id + "(...)). " +
			"The pattern is checked against bytes assembled from the same instruction table and, for the forms compilers emit, against compiled fixtures. " + a.Notes,
		Refs:   append([]string{refFrenchStack, refBobStack, refFloss, refWeakSignals}, a.Refs...),
		Params: params,
		Check: func(p Params) error {
			form, size := p.Str("form"), p.Str("size")
			if form == "callover" && p["gap"] != nil && p["gap"] != 0 {
				return fmt.Errorf("gap does not apply to form=callover: the string follows the call directly")
			}
			if (form == "push" || form == "callover") && a.Bases && p.Str("base") != "any" {
				return fmt.Errorf("base does not apply to form=%s, which does not address the stack through a register", form)
			}
			if !sized(form) {
				if size != "1" {
					return fmt.Errorf("size does not apply to form=%s, which chooses its own chunk sizes", form)
				}
				if p.Str("order") == "rev" && form != "mixed" {
					return fmt.Errorf("order does not apply to form=%s", form)
				}
				return nil
			}
			n, _ := strconv.Atoi(size)
			for _, ok := range a.Sizes(form) {
				if ok == n {
					return nil
				}
			}
			return fmt.Errorf("form=%s takes size %s, not %s", form, strings.Trim(strings.Join(strings.Fields(fmt.Sprint(a.Sizes(form))), ", "), "[]"), size)
		},
		Emit: func(in []byte, p Params) ([]Emitted, error) {
			o := arch.Options{Form: p.Str("form"), Base: p.Str("base"), Rev: p.Str("order") == "rev", Nul: p.Int("nul")}
			if sized(o.Form) {
				o.Size, _ = strconv.Atoi(p.Str("size"))
			}
			switch g := p["gap"].(type) {
			case int:
				o.GapMin, o.GapMax = g, g
			case Range:
				o.GapMin, o.GapMax = g.Min, g.Max
			}
			r, err := a.Emit(in, o)
			if err != nil {
				return nil, err
			}
			pat := ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}
			if text := fixedBytes(r.Tokens); text != nil {
				pat = ir.Pattern{Kind: ir.Text, Value: text} // written as text if all of it is printable, as YARA-X wants, and in hex if not
			}
			e := Emitted{Pattern: pat, Samples: r.Samples}
			e.Limit, e.Warning = partial(a, in, o, r)
			return []Emitted{e}, nil
		}}
}

// partial says what a fixed-size form left out of its pattern: the bytes after the last
// whole chunk, the terminator, or both. Such a pattern is also the pattern of every
// other string that starts with the bytes it does hold.
func partial(a *arch.Arch, in []byte, o arch.Options, r *arch.Result) (limit, warning string) {
	if r.Left == 0 && !r.NulLeft {
		return "", ""
	}
	whole := "a size that divides the length"
	for _, f := range a.Forms() {
		if f == "mixed" {
			whole += ", or form=mixed,"
		}
	}
	if r.Left == 0 {
		return "the terminator is not matched",
			fmt.Sprintf("the terminator (nul=%d) does not fill a %d-byte chunk and is not in the pattern, which is the one without nul; %s covers it", o.Nul, o.Size, whole)
	}
	held := in[:len(in)-r.Left]
	rest := fmt.Sprintf("the last %d bytes are", r.Left)
	if r.Left == 1 {
		rest = "the last byte is"
	}
	if r.NulLeft {
		rest = fmt.Sprintf("the last %d and the terminator are", r.Left)
	}
	return fmt.Sprintf("only its first %d bytes (%q) are matched", len(held), held),
		fmt.Sprintf("%d-byte chunks hold only the first %d of %d bytes (%q): %s not in the pattern, so it also matches code that builds any other string starting that way; %s covers the whole string",
			o.Size, len(held), len(in), held, rest, whole)
}

// fixedBytes returns the bytes of a pattern made only of fixed bytes (a push chain is
// one: its opcode 0x68 reads as "h"), or nil if it has any wildcard, jump or alternation.
func fixedBytes(tokens []ir.HexToken) []byte {
	out := make([]byte, 0, len(tokens))
	for _, t := range tokens {
		if t.T != ir.TByte {
			return nil
		}
		out = append(out, t.V)
	}
	return out
}

func init() {
	xorb := keyed("xorb", "byte XOR k (pipeline step)", "Every byte XORed with k, as a step before another step or a stack-string form: xorb(1-255) | stack_x64(mixed) is a tight string. "+
		"On its own, or followed only by steps that move or invert bytes (reverse, flipflop, not), it would only repeat YARA-X's xor modifier at one pattern per key, so a pipeline can't end that way.", "k", 255,
		Example{"xorb(1) | add(1)", "HAL", "JAN"}, func(b byte, k int) byte { return b ^ byte(k) })
	xorb.StepOnly = true
	// After these a byte XOR is still a byte XOR with the same key (of the moved or
	// inverted bytes), so xorb in front of them is the xor modifier behind them. Not so
	// for a rotation, which rotates the key too.
	for _, id := range []string{"reverse", "flipflop", "swap4", "swap8", "halves", "utf16swap", "not"} {
		t, ok := registry[id]
		if !ok {
			panic("no transform " + id)
		}
		t.KeepsXor = true
	}
	register(xorb,
		&Transform{ID: "utf32le", Family: "rearrange", Kind: Bytes, Label: "UTF-32LE as bytes",
			Desc:     "Each byte followed by three 00 bytes, as a pipeline step: a string held as an array of 32-bit characters, or of characters stored as ints.",
			Examples: []Example{{"utf32le", "Hi", "H\x00\x00\x00i\x00\x00\x00"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				out := make([]byte, 4*len(in))
				for i, b := range in {
					out[4*i] = b
				}
				return one(out)
			}})
	for _, a := range arch.All() {
		register(stackEmitter(a))
	}
}
