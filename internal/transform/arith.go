package transform

func keyed(id, label, desc, param string, max int, ex Example, f func(b byte, k int) byte) *Transform {
	return &Transform{ID: id, Family: "arith", Kind: Bytes, Label: label, Desc: desc, CaseSensitive: true, SamePos: true,
		Params:   []ParamSpec{{Name: param, Type: "range", Desc: "Value or range of values", Required: true, Bounded: true, Min: 1, Max: max}},
		Examples: []Example{ex},
		Apply: func(in []byte, p Params) ([]Variant, error) {
			var out []Variant
			for _, k := range p.Expand(param) {
				kv := k.V
				out = append(out, Variant{Bytes: mapBytes(in, func(b byte) byte { return f(b, kv) }), Name: k.Name})
			}
			return out, nil
		}}
}

func init() {
	register(
		keyed("add", "byte + k", "k added to every byte (mod 256). A range gives one pattern per k. Follow with the xor modifier to cover add-then-xor.", "k", 255,
			Example{"add(1)", "HAL", "IBM"}, func(b byte, k int) byte { return b + byte(k) }),
		keyed("sub", "byte - k", "k subtracted from every byte (mod 256). A range gives one pattern per k.", "k", 255,
			Example{"sub(1)", "IBM", "HAL"}, func(b byte, k int) byte { return b - byte(k) }),
		keyed("rol", "rotate left n", "Every byte rotated left n bits.", "n", 7,
			Example{"rol(1)", "\x81A", "\x03\x82"}, func(b byte, n int) byte { return b<<n | b>>(8-n) }),
		keyed("ror", "rotate right n", "Every byte rotated right n bits.", "n", 7,
			Example{"ror(1)", "\x03\x82", "\x81A"}, func(b byte, n int) byte { return b>>n | b<<(8-n) }),
		&Transform{ID: "not", Family: "arith", Kind: Bytes, Label: "bitwise NOT", CaseSensitive: true, SamePos: true,
			Desc:     "Every byte inverted. Same as XOR 0xff, so on its own the xor modifier already covers it; useful as a pipeline step.",
			Examples: []Example{{"not", "\x00\xf0A", "\xff\x0f\xbe"}},
			Apply: func(in []byte, _ Params) ([]Variant, error) {
				return one(mapBytes(in, func(b byte) byte { return ^b }))
			}},
	)
}
