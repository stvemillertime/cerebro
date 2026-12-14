package transform

import (
	"fmt"
	"strings"
)

// Classical ciphers. The ones with no key are in the default set; the keyed ones take
// their key as a parameter.

// letters applies f to the 0-25 index of every letter, keeping its case. n counts the
// letters seen so far.
func letters(in []byte, f func(x, n int) int) []byte {
	out, n := make([]byte, len(in)), 0
	for i, b := range in {
		switch {
		case b >= 'a' && b <= 'z':
			b = 'a' + byte(f(int(b-'a'), n))
			n++
		case b >= 'A' && b <= 'Z':
			b = 'A' + byte(f(int(b-'A'), n))
			n++
		}
		out[i] = b
	}
	return out
}

func rot5(b byte) byte {
	if b >= '0' && b <= '9' {
		return '0' + (b-'0'+5)%10
	}
	return b
}

var keyboardRows = []string{"`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./", "~!@#$%^&*()_+", "QWERTYUIOP{}|", "ASDFGHJKL:\"", "ZXCVBNM<>?"}

func railFence(in []byte, rails int) []byte {
	rows := make([][]byte, rails)
	r, step := 0, 1
	for _, b := range in {
		rows[r] = append(rows[r], b)
		switch r {
		case 0:
			step = 1
		case rails - 1:
			step = -1
		}
		r += step
	}
	var out []byte
	for _, row := range rows {
		out = append(out, row...)
	}
	return out
}

func lettersOnly(name, s string) error {
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return (r|0x20) < 'a' || (r|0x20) > 'z' }) {
		return fmt.Errorf("%s must be letters only", name)
	}
	return nil
}

func init() {
	sub := func(t *Transform) *Transform { t.Family, t.Kind, t.KeepsText = "substitute", Bytes, true; return t }
	register(
		sub(&Transform{ID: "rot5", Label: "ROT5", Desc: "Digits rotated 5 places; everything else unchanged, so a string with no digits comes out as it went in.",
			Refs:     []string{"https://en.wikipedia.org/wiki/ROT13#Variants_and_combinations"},
			Examples: []Example{{"rot5", "kernel32.dll", "kernel87.dll"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(mapBytes(in, rot5)) }}),
		sub(&Transform{ID: "rot18", Label: "ROT18 (ROT13 + ROT5)", Desc: "Letters rotated 13 places and digits 5.",
			Refs:     []string{"https://en.wikipedia.org/wiki/ROT13#Variants_and_combinations"},
			Examples: []Example{{"rot18", "kernel32.dll", "xreary87.qyy"}},
			Apply:    func(in []byte, _ Params) ([]Variant, error) { return one(mapBytes(shiftLetters(in, 13, "both"), rot5)) }}),
		sub(&Transform{ID: "affine", Label: "affine cipher", NamedIdents: true, Refs: []string{"https://en.wikipedia.org/wiki/Affine_cipher"},
			Desc: "Each letter x (a=0 … z=25) becomes a·x + b mod 26, case kept. a must share no factor with 26: 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 or 25. " +
				"a=1 is the Caesar shift and a=25, b=25 is Atbash. A range of b gives one pattern for each.",
			Params: []ParamSpec{{Name: "a", Type: "int", Desc: "Multiplier", Required: true, Bounded: true, Min: 1, Max: 25},
				{Name: "b", Type: "range", Desc: "Shift or range of shifts, 0-25", Required: true, Bounded: true, Min: 0, Max: 25}},
			Check: func(p Params) error {
				if a := p.Int("a"); a%2 == 0 || a == 13 {
					return fmt.Errorf("a=%d shares a factor with 26, so the cipher could not be undone; use an odd number other than 13", a)
				}
				return nil
			},
			Examples: []Example{{"affine(5,8)", "AffineCipher", "IhhwvcSwfrcp"}, {"affine(25,25)", "Kernel32.dll", "Pvimvo32.woo"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, b := range p.Expand("b") {
					out = append(out, Variant{Bytes: letters(in, func(x, _ int) int { return (p.Int("a")*x + b.V) % 26 }), Name: b.Name})
				}
				return out, nil
			}}),
		sub(&Transform{ID: "vigenere", Label: "Vigenère cipher", Refs: []string{"https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher"},
			Desc: "Each letter shifted by the next letter of a repeating key (a=0), case kept. The string can start at any position of the key, so there is one pattern for each. " +
				"advance says whether the key moves on only at letters, the usual way, or at every character.",
			Params: []ParamSpec{{Name: "key", Type: "string", Desc: "The key, letters only", Required: true}, phaseParam,
				enum("advance", "letters or all", "letters", "letters", "all")},
			Check:    func(p Params) error { return lettersOnly("key", p.Str("key")) },
			Examples: []Example{{"vigenere(LEMON)", "ATTACKATDAWN", "LXFOPVEFRNHR"}, {"vigenere(key=abc,phase=first)", "aa-aa", "ab-ca"}, {"vigenere(key=abc,phase=first,advance=all)", "aa-aa", "ab-ab"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				key := strings.ToLower(p.Str("key"))
				return phases(len(key), p.Str("phase") == "all", func(ph int) []byte {
					if p.Str("advance") == "all" {
						out := make([]byte, len(in))
						for i := range in {
							out[i] = shiftLetters(in[i:i+1], int(key[(i+ph)%len(key)]-'a'), "both")[0]
						}
						return out
					}
					return letters(in, func(x, n int) int { return (x + int(key[(n+ph)%len(key)]-'a')) % 26 })
				}), nil
			}}),
		sub(&Transform{ID: "subst", Label: "substitution alphabet", Refs: []string{"https://en.wikipedia.org/wiki/Substitution_cipher"},
			Desc:     "Simple substitution: a is replaced by the first letter of the given alphabet, b by the second, and so on, case kept.",
			Params:   []ParamSpec{{Name: "alphabet", Type: "string", Desc: "The 26 letters that stand for a-z, each once", Required: true}},
			Examples: []Example{{"subst(zyxwvutsrqponmlkjihgfedcba)", "Kernel32", "Pvimvo32"}, {"subst(qwertyuiopasdfghjklzxcvbnm)", "kernel", "atkfts"}},
			Check: func(p Params) error {
				a := strings.ToLower(p.Str("alphabet"))
				if err := lettersOnly("alphabet", a); err != nil || len(a) != 26 || strings.ContainsFunc(a, func(r rune) bool { return strings.Count(a, string(r)) != 1 }) {
					return fmt.Errorf("alphabet must be the 26 letters, each once")
				}
				return nil
			},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				a := strings.ToLower(p.Str("alphabet"))
				return one(letters(in, func(x, _ int) int { return int(a[x] - 'a') }))
			}}),
		sub(&Transform{ID: "kbshift", Label: "keyboard shift", Refs: []string{"https://www.dcode.fr/keyboard-shift-cipher"}, CaseSensitive: true,
			Desc:     "Each character replaced by the key next to it on a US QWERTY keyboard, as if typed with the hands one key off. The last key of a row wraps to the first. Space and control characters stay.",
			Params:   []ParamSpec{enum("dir", "Which neighbour: right or left", "right", "right", "left")},
			Examples: []Example{{"kbshift", "cmd.exe", "v,f/rcr"}, {"kbshift(dir=left)", "v,f/rcr", "cmd.exe"}, {"kbshift", "P=", "{`"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				d := 1
				if p.Str("dir") == "left" {
					d = -1
				}
				return one(mapBytes(in, func(b byte) byte {
					for _, row := range keyboardRows {
						if i := strings.IndexByte(row, b); i >= 0 {
							return row[(i+d+len(row))%len(row)]
						}
					}
					return b
				}))
			}}),
		&Transform{ID: "railfence", Family: "rearrange", Kind: Bytes, Label: "rail fence", Align: AlignStart, MinLen: 3, Refs: []string{"https://en.wikipedia.org/wiki/Rail_fence_cipher"},
			Desc: "The characters written in a zigzag over n rails and read off rail by rail. Where a character lands depends on the length of the whole message, " +
				"so this only matches when the string is the entire message. A range of rails gives one pattern for each.",
			Params:   []ParamSpec{{Name: "rails", Type: "range", Desc: "Number of rails or a range, 2-16", Default: 3, Bounded: true, Min: 2, Max: 16}},
			Examples: []Example{{"railfence", "WEAREDISCOVEREDRUNATONCE", "WECRUOERDSOEERNTNEAIVDAC"}, {"railfence(2)", "abcdef", "acebdf"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				var out []Variant
				for _, r := range p.Expand("rails") {
					out = append(out, Variant{Bytes: railFence(in, r.V), Name: r.Name})
				}
				return out, nil
			}},
	)
}
