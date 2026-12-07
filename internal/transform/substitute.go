package transform

// shiftLetters rotates letters k places: all of them, or only one case.
func shiftLetters(in []byte, k int, which string) []byte {
	return mapBytes(in, func(b byte) byte {
		switch {
		case b >= 'a' && b <= 'z' && which != "upper":
			return 'a' + byte((int(b-'a')+k)%26)
		case b >= 'A' && b <= 'Z' && which != "lower":
			return 'A' + byte((int(b-'A')+k)%26)
		}
		return b
	})
}

var lettersParam = enum("case", "Which letters are rotated. lower or upper leaves the other case as it is, as a decoder that tests for one range of letters does", "both", "both", "lower", "upper")

// oneCaseOnly: a rotation of one case's letters does not commute with a change of case, so
// nocase would match the rotation of other strings.
func oneCaseOnly(p Params) bool { return p.Str("case") == "lower" || p.Str("case") == "upper" }

func init() {
	sub := func(t *Transform) *Transform { t.Family, t.Kind, t.KeepsText = "substitute", Bytes, true; return t }
	register(
		sub(&Transform{ID: "rot13", Label: "ROT13", CaseSensitiveIf: oneCaseOnly, ValueRefs: map[string]string{"lower": refMachete}, Desc: "Letters rotated 13 places; everything else unchanged. case=lower or case=upper rotates one case only (Machete names the files it steals with ROT13 of the lowercase letters).",
			Params:   []ParamSpec{lettersParam},
			Examples: []Example{{"rot13", "kernel32.dll", "xreary32.qyy"}, {"rot13", "Kernel32.DLL", "Xreary32.QYY"}, {"rot13(case=lower)", "Kernel32.DLL", "Kreary32.DLL"}, {"rot13(case=upper)", "Kernel32.DLL", "Xernel32.QYY"}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return one(shiftLetters(in, 13, p.Str("case"))) }}),
		sub(&Transform{ID: "rot47", Label: "ROT47", CaseSensitive: true, Desc: "Printable ASCII (! to ~) rotated 47 places.",
			Examples: []Example{{"rot47", "kernel32.dll", "<6C?6=ba]5=="}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				return one(mapBytes(in, func(b byte) byte {
					if b >= 33 && b <= 126 {
						return 33 + (b-33+47)%94
					}
					return b
				}))
			}}),
		sub(&Transform{ID: "atbash", Label: "Atbash", Desc: "Each letter mirrored in the alphabet (a↔z), case kept.",
			Examples: []Example{{"atbash", "Kernel32.dll", "Pvimvo32.woo"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				return one(mapBytes(in, func(b byte) byte {
					switch {
					case b >= 'a' && b <= 'z':
						return 'a' + 'z' - b
					case b >= 'A' && b <= 'Z':
						return 'A' + 'Z' - b
					}
					return b
				}))
			}}),
		sub(&Transform{ID: "fallchill", Label: "FALLCHILL", CaseSensitive: true, Refs: []string{refWeakSignals, "https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf"},
			Desc:     "Lowercase letters mirrored (a↔z), everything else unchanged: the string encoding in Lazarus FALLCHILL.",
			Examples: []Example{{"fallchill", "kernel32.dll", "pvimvo32.woo"}, {"fallchill", "abcz.dll", "zyxa.woo"}, {"fallchill", "Kernel", "Kvimvo"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				return one(mapBytes(in, func(b byte) byte {
					if b >= 'a' && b <= 'z' {
						return 0xdb - b
					}
					return b
				}))
			}}),
		sub(&Transform{ID: "caesar", Label: "Caesar shift", CaseSensitiveIf: oneCaseOnly, ValueRefs: map[string]string{"lower": refMachete}, Desc: "Letters rotated n places, case kept. A range gives one pattern per shift. case=lower or case=upper rotates one case only.",
			Params:   []ParamSpec{{Name: "n", Type: "range", Desc: "Shift or range of shifts, 1-25", Required: true, Bounded: true, Min: 1, Max: 25}, lettersParam},
			Examples: []Example{{"caesar(3)", "kernel32.dll", "nhuqho32.goo"}, {"caesar(n=3,case=lower)", "Kernel32.DLL", "Khuqho32.DLL"}, {"caesar(n=3,case=upper)", "Kernel32.DLL", "Nernel32.GOO"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, k := range p.Expand("n") {
					out = append(out, Variant{Bytes: shiftLetters(in, k.V, p.Str("case")), Name: k.Name})
				}
				return out, nil
			}}),
	)
}
