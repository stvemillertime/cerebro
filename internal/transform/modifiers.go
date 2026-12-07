package transform

import "github.com/stvemillertime/cerebro/internal/ir"

func plainMod(kind, desc string) *Transform {
	return &Transform{ID: kind, Family: "modifier", Kind: Modifier, Label: kind + " modifier", Desc: desc, Refs: []string{refYaraX},
		Modifier: func(Params) ir.Modifier { return ir.Modifier{Kind: kind} }}
}

func b64Mod(kind, desc string) *Transform {
	return &Transform{ID: kind, Family: "modifier", Kind: Modifier, Label: kind + " modifier", Desc: desc, Refs: []string{refYaraX}, MinLen: 3,
		Params: []ParamSpec{alphabetParam()},
		Modifier: func(p Params) ir.Modifier {
			return ir.Modifier{Kind: kind, Alphabet: ResolveAlphabet(p.Str("alphabet"))}
		}}
}

func init() {
	register(
		plainMod(ir.Ascii, "Match the bytes as written (the default; give it with wide to match both)."),
		plainMod(ir.Wide, "Match the UTF-16LE form: each byte followed by 00. For text with characters outside ASCII, where YARA-X would put a zero after each byte of UTF-8, the pattern is written as the UTF-16LE text itself, with no wide modifier; with ascii that makes two patterns."),
		plainMod(ir.Nocase, "Match letters in either case."),
		plainMod(ir.Fullword, "Match only when delimited by non-alphanumeric bytes."),
		plainMod(ir.Private, "Match but never report the pattern in scan output."),
		&Transform{ID: ir.Xor, Family: "modifier", Kind: Modifier, Label: "xor modifier", Refs: []string{refYaraX},
			Desc:   "Single-byte XOR, done by YARA-X itself: one pattern covers every key in the range.",
			Params: []ParamSpec{{Name: "key", Type: "range", Desc: "Key or key range, 0-255", Default: Range{1, 255}, Bounded: true, Min: 0, Max: 255}},
			Modifier: func(p Params) ir.Modifier {
				if r, ok := p["key"].(Range); ok {
					return ir.Modifier{Kind: ir.Xor, Min: r.Min, Max: r.Max}
				}
				return ir.Modifier{Kind: ir.Xor, Min: p.Int("key"), Max: p.Int("key")}
			}},
		b64Mod(ir.Base64, "Base64, done by YARA-X itself: one pattern covers all three alignments. Takes a custom or named alphabet, but YARA-X allows no quote, backslash or = in it: for those (uu, binhex, atom128, megan35, zong22, hazz15) use base64x."),
		b64Mod(ir.Base64Wide, "Base64 whose output text is UTF-16LE. Takes a custom alphabet."),
	)
}
