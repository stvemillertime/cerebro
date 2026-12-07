package transform

import (
	"bytes"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// Shapes of a text key. A password reaches a cipher as bytes, and the code that turns the
// one into the other is where slips happen: the text is a wide string, sizeof counts the
// terminating zero or measures the pointer, the buffer is filled with spaces or with the
// password over again. Each slip gives one fixed key for a password, so the ciphertext of
// a string is as fixed as under the password itself.

// KeyShape describes one value of the shape parameter of a cipher.
type KeyShape struct {
	Name string `json:"name"`
	Desc string `json:"description"`
}

// KeyShapes lists the values the shape parameter of a cipher takes.
var KeyShapes = []KeyShape{
	{"none", "The key as its bytes, filled with zero bytes to the key size (the default)."},
	{"utf16", "The text as UTF-16LE, two bytes a character: a wide string on Windows, a .NET or Java string turned into bytes without naming an encoding (tag u16). \"password\" is then a 16-byte key."},
	{"utf16nul", "The UTF-16LE text with its terminating zero character: sizeof of a wide string, or (wcslen + 1) * 2 (tag u16z)."},
	{"nul", "The text with its terminating zero byte: sizeof of a string where strlen was meant (tag z). In a key that is filled with zero bytes anyway this changes nothing and no pattern is written; " +
		"it does where the length of the key counts (RC4, Blowfish), where the text fills the key exactly, and under kdf=."},
	{"repeat", "The text over again up to the key size, key[i] = text[i % length], one pattern for each key size above its length (tag rpt). RC4 and Blowfish repeat a short key themselves, so there is nothing to try for them."},
	{"space", "The text filled with spaces up to the key size, one pattern for each key size above its length (tag sp); 16 bytes for RC4 and Blowfish."},
	{"ptr", "The first 4 and the first 8 bytes of the text: sizeof of a pointer to it, in a 32-bit and a 64-bit program (tags ptr4, ptr8). A text one byte shorter is taken with its terminating zero; a shorter one is left out, as what follows it in memory is not known."},
	{"all", "Every shape above. With kdf=: utf16, utf16nul, nul and ptr, the shapes of a password before it is hashed."},
}

func shapeNames() []string {
	out := make([]string, len(KeyShapes))
	for i, s := range KeyShapes {
		out[i] = s.Name
	}
	return out
}

// utf16le is text as UTF-16LE. Bytes that are not UTF-8 are widened one by one, as a
// conversion from a single-byte code page does.
func utf16le(b []byte) []byte {
	var units []uint16
	if utf8.Valid(b) {
		units = utf16.Encode([]rune(string(b)))
	} else {
		for _, c := range b {
			units = append(units, uint16(c))
		}
	}
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// byteShapes lists the shapes of a text that do not depend on the size of the key.
func byteShapes(shape string, text []byte) []password {
	want := func(name string) bool { return shape == name || shape == "all" }
	var out []password
	if want("utf16") {
		out = append(out, password{"u16", utf16le(text)})
	}
	if want("utf16nul") {
		out = append(out, password{"u16z", append(utf16le(text), 0, 0)})
	}
	if want("nul") {
		out = append(out, password{"z", append(append([]byte(nil), text...), 0)})
	}
	if want("ptr") {
		for _, n := range []int{4, 8} {
			switch {
			case len(text) >= n:
				out = append(out, password{fmt.Sprintf("ptr%d", n), text[:n:n]})
			case len(text) == n-1:
				out = append(out, password{fmt.Sprintf("ptr%d", n), append(append([]byte(nil), text...), 0)})
			}
		}
	}
	return out
}

// shapedPasswords lists the passwords a derivation hashes under shape=: every shape of
// every password that is not the password itself or a shape already listed.
func shapedPasswords(pws []password, shape string) []password {
	var out []password
	for _, pw := range pws {
		seen := map[string]bool{string(pw.bytes): true}
		for _, s := range byteShapes(shape, pw.bytes) {
			if !seen[string(s.bytes)] {
				seen[string(s.bytes)] = true
				out = append(out, password{tags(pw.tag, s.tag), s.bytes})
			}
		}
	}
	return out
}

// textKeys lists the text keys of a step: the one given, or those of its key set and of
// the keys file.
func textKeys(p Params, cipherID string) ([]password, error) {
	set := p.Str("keys")
	if _, given := p["key"]; given {
		if set != "" {
			return nil, fmt.Errorf("give either key or keys, not both")
		}
		b, err := ParseKey(p.Str("key"))
		if err != nil {
			return nil, err
		}
		return []password{{"", b}}, nil
	}
	var out []password
	if set == "file" && len(p.fileKeys()) == 0 {
		return nil, fmt.Errorf("keys=file needs a keys file: pass --keys-file FILE")
	}
	if set == "common" || set == "all" {
		for _, c := range CommonKeys {
			if c.Password && c.For(cipherID) {
				b, _ := ParseKey(c.Key)
				out = append(out, password{c.Tag, b})
			}
		}
	}
	if set == "ascii" || set == "default" || set == "all" {
		for _, a := range asciiTexts {
			out = append(out, password{a.tag, []byte(a.text)})
		}
	}
	for _, k := range p.fileKeys() {
		out = append(out, password{k.Tag, k.Bytes})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("shape= is for text keys: give one with key=, or take keys=common, ascii, default or all, or a keys file")
	}
	return out, nil
}

// shapedKeys lists the keys a cipher step tries under shape=: every shape of every text
// key that the cipher can take and that is not the key the step without shape tries.
func shapedKeys(p Params, cipherID string, ks keySizes) ([]Key, error) {
	shape := p.Str("shape")
	texts, err := textKeys(p, cipherID)
	if err != nil {
		return nil, err
	}
	sizes, several := ks.fixed, len(ks.fixed) > 1
	if sizes == nil {
		sizes = []int{ks.nominal}
	}
	canon := func(b []byte) string {
		if ks.canon != nil {
			b = ks.canon(b)
		}
		return string(b)
	}
	var out []Key
	for _, text := range texts {
		seen := map[string]bool{}
		if plain, ok := ks.fit(text.bytes); ok {
			seen[canon(plain)] = true
		}
		add := func(tag string, b []byte) {
			if k, ok := ks.fit(b); ok && !seen[canon(k)] {
				seen[canon(k)] = true
				out = append(out, Key{Tag: tag, Bytes: k})
			}
		}
		for _, s := range byteShapes(shape, text.bytes) {
			add(tags(text.tag, s.tag), s.bytes)
		}
		for _, n := range sizes {
			if len(text.bytes) == 0 || len(text.bytes) >= n {
				continue
			}
			size := ""
			if several {
				size = fmt.Sprint(n * 8)
			}
			// A cipher with a key of any length repeats a short one in its key schedule.
			if (shape == "repeat" || shape == "all") && ks.fixed != nil {
				add(tags(text.tag, "rpt", size), cycle(string(text.bytes), n))
			}
			if shape == "space" || shape == "all" {
				add(tags(text.tag, "sp", size), append(append(make([]byte, 0, n), text.bytes...), bytes.Repeat([]byte{' '}, n-len(text.bytes))...))
			}
		}
	}
	if len(out) == 0 {
		switch {
		case shape == "repeat" && ks.fixed == nil:
			return nil, fmt.Errorf("shape=repeat gives nothing for %s: the cipher repeats a short key itself, so the repeated key is the key", cipherID)
		default:
			return nil, fmt.Errorf("shape=%s gives no key for %s, which takes keys of %s: every shape is too long, or is the key as the step without shape tries it", shape, cipherID, ks)
		}
	}
	return out, nil
}
