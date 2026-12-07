package ir

import "testing"

func TestTextWrittenAsHex(t *testing.T) {
	mod := func(kinds ...string) []Modifier {
		var ms []Modifier
		for _, k := range kinds {
			ms = append(ms, Modifier{Kind: k})
		}
		return ms
	}
	for _, c := range []struct {
		value       string
		mods        []Modifier
		want, gloss string
	}{
		{"hllochualAhVirt", nil, `"hllochualAhVirt"`, ""},
		{`a"b\c`, nil, `"a\"b\\c"`, ""},
		{"j\x00hllochualAhVirt", nil, "{ 6a 00 68 6c 6c 6f 63 68 75 61 6c 41 68 56 69 72 74 }", "j.hllochualAhVirt"},
		{"\x04\x00\x00\x94VirtualAlloc", nil, "{ 04 00 00 94 56 69 72 74 75 61 6c 41 6c 6c 6f 63 }", "....VirtualAlloc"},
		{"[+\x93s+c\x99\x91q#cc", nil, "{ 5b 2b 93 73 2b 63 99 91 71 23 63 63 }", "[+.s+c..q#cc"},
		{"a\tb\r\n", nil, `"a\tb\r\n"`, ""}, // YARA-X warns about hex here
		{"a\tb\x00", nil, "{ 61 09 62 00 }", "a.b."},
		{"\xac\xd2", mod(Private), "{ ac d2 } private", ".."},
		// Hex patterns take no modifier but private, so these stay text.
		{"\xac\xd2", []Modifier{{Kind: Xor, Min: 0, Max: 255}}, `"\xac\xd2" xor`, ""},
		{"\xac\xd2", mod(Base64), `"\xac\xd2" base64`, ""},
		{"\xac\xd2", mod(Nocase), `"\xac\xd2" nocase`, ""},
		{"\x00Virt", mod(Wide, Private), `"\x00Virt" wide private`, ""},
	} {
		p := Pattern{Kind: Text, Value: []byte(c.value), Mods: c.mods}
		got, err := p.Render()
		if err != nil || got != c.want {
			t.Errorf("%q: got %s (%v), want %s", c.value, got, err, c.want)
		}
		if hex := got[0] == '{'; p.WrittenAsHex() != hex {
			t.Errorf("%q: WrittenAsHex is %v", c.value, !hex)
		}
		if g := p.Gloss(); g != c.gloss {
			t.Errorf("%q: gloss %q, want %q", c.value, g, c.gloss)
		}
	}
}
