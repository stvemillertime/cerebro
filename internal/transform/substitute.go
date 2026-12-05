package transform

func shiftLetters(in []byte, k int) []byte {
	return mapBytes(in, func(b byte) byte {
		switch {
		case b >= 'a' && b <= 'z':
			return 'a' + byte((int(b-'a')+k)%26)
		case b >= 'A' && b <= 'Z':
			return 'A' + byte((int(b-'A')+k)%26)
		}
		return b
	})
}

func init() {
	sub := func(t *Transform) *Transform { t.Family, t.Kind = "substitute", Bytes; return t }
	register(
		sub(&Transform{ID: "rot13", Label: "ROT13", Desc: "Letters rotated 13 places; everything else unchanged.",
			Examples: []Example{{"rot13", "kernel32.dll", "xreary32.qyy"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(shiftLetters(in, 13)) }}),
		sub(&Transform{ID: "rot47", Label: "ROT47", Desc: "Printable ASCII (! to ~) rotated 47 places.",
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
		sub(&Transform{ID: "fallchill", Label: "FALLCHILL", Refs: []string{refWeakSignals, "https://lifars.com/wp-content/uploads/2021/09/Lazarus.pdf"},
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
		sub(&Transform{ID: "caesar", Label: "Caesar shift", Desc: "Letters rotated n places, case kept. A range gives one pattern per shift.",
			Params:   []ParamSpec{{Name: "n", Type: "range", Desc: "Shift or range of shifts, 1-25", Required: true, Bounded: true, Min: 1, Max: 25}},
			Examples: []Example{{"caesar(3)", "kernel32.dll", "nhuqho32.goo"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, k := range p.Expand("n") {
					out = append(out, Variant{Bytes: shiftLetters(in, k.V), Name: k.Name})
				}
				return out, nil
			}}),
	)
}
