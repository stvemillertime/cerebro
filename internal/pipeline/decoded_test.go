package pipeline

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

func values(t *testing.T, text string, in []byte) [][]byte {
	t.Helper()
	pl, err := Resolve(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	outs, ds := pl.Run(in)
	for _, d := range ds {
		if d.Code != "pipeline/xor-case" { // the xor range left out 0x20: the values are the same
			t.Fatalf("%s: %v", text, ds)
		}
	}
	var vs [][]byte
	seen := map[string]bool{}
	for _, o := range outs {
		if !seen[string(o.Pattern.Value)] {
			seen[string(o.Pattern.Value)] = true
			vs = append(vs, o.Pattern.Value)
		}
	}
	return vs
}

// Each key-range scheme must give one distinct pattern per key, and each pattern must
// decode back to the input with the loop the scheme stands for.
// rollingDecoders are the loops the rising-key schemes stand for, written apart from the
// transforms.
var rollingDecoders = map[string]func(c []byte, k int) []byte{
	"xorinc": func(c []byte, k int) []byte {
		for i := range c {
			c[i] ^= byte(k + i)
		}
		return c
	},
	"xordec": func(c []byte, k int) []byte {
		for i := range c {
			c[i] ^= byte(k - i)
		}
		return c
	},
	"addinc": func(c []byte, k int) []byte {
		for i := range c {
			c[i] -= byte(k + i)
		}
		return c
	},
	"subinc": func(c []byte, k int) []byte {
		for i := range c {
			c[i] += byte(k + i)
		}
		return c
	},
}

// encodedBy returns buf as the tool encodes it with step, after the decoder written apart
// from the transforms has read buf back from it: an encoding the test can vouch for, and
// not only the tool's word for what its own patterns should be found in.
func encodedBy(t *testing.T, step string, key int, dec func(c []byte, k int) []byte, buf []byte) []byte {
	t.Helper()
	enc := values(t, step, buf)[0]
	if got := dec(append([]byte(nil), enc...), key); !bytes.Equal(got, buf) {
		t.Fatalf("%s: the reference decoder reads %x back from the tool's encoding of %x", step, got, buf)
	}
	return enc
}

func TestDecodedRoundTrips(t *testing.T) {
	in := []byte("IsDebuggerPresent\x00\xff")
	for id, dec := range rollingDecoders {
		vs := values(t, id+"(0-255)", in)
		seen := map[string]bool{}
		for k, v := range vs {
			seen[string(v)] = true
			if got := dec(append([]byte(nil), v...), k); !bytes.Equal(got, in) {
				t.Errorf("%s(%d) does not decode: %q", id, k, got)
			}
		}
		if len(vs) != 256 || len(seen) != 256 {
			t.Errorf("%s: %d patterns, %d distinct, want 256", id, len(vs), len(seen))
		}
	}
	for _, id := range []string{"neg", "nibswap", "bitrev"} {
		if got := values(t, id+" | "+id+" | hex", in)[0]; string(got) != string(values(t, "hex", in)[0]) {
			t.Errorf("%s twice is not the identity", id)
		}
	}
}

// A rising key further into a buffer is a different starting key, and a chained XOR is
// seeded by the byte before: the 256 patterns must cover a string at any offset.
func TestDecodedAtAnyOffset(t *testing.T) {
	value := []byte("VirtualAllocEx")
	for _, id := range []string{"xorinc", "xordec", "addinc", "subinc"} {
		for prefix := 0; prefix < 300; prefix += 37 {
			buf := append(append(bytes.Repeat([]byte{0x5a, 0x13}, prefix)[:prefix], value...), "tail"...)
			enc := encodedBy(t, id+"(7)", 7, rollingDecoders[id], buf)
			found := false
			for _, v := range values(t, id+"(0-255)", value) {
				found = found || bytes.Contains(enc, v)
			}
			if !found {
				t.Errorf("%s: no pattern matches the string after %d bytes", id, prefix)
			}
		}
	}
	// xorprev, worked here byte by byte: the encoding of the buffer from a seed, and what
	// of it depends on the string alone.
	buf := []byte("xx" + string(value) + "yy")
	enc, prev := make([]byte, len(buf)), byte(0x5c)
	for i, b := range buf {
		enc[i], prev = b^prev, b
	}
	want := make([]byte, len(value)-1)
	for i := range want {
		want[i] = value[i+1] ^ value[i]
	}
	if got := values(t, "xorprev", value)[0]; !bytes.Equal(got, want) || !bytes.Contains(enc, got) {
		t.Errorf("xorprev = %x, want %x, which is in the encoding of a longer buffer", got, want)
	}
}

// Keyed schemes with a repeating key: one of the phase patterns must be in the
// encryption of any longer text.
func TestKeyPhases(t *testing.T) {
	value := "GetProcAddress"
	for _, c := range []struct {
		step string
		n    int
	}{{"xorkey(key=s3cr3t!)", 7}, {"xorkey(key=hex:01020304)", 4}, {"xorkey(key=abab)", 2}, {"vigenere(key=lemon)", 5}, {"vigenere(key=lemon,advance=all)", 5}, {"vigenere(key=zz)", 0}} {
		pl, err := Resolve(c.step)
		if err != nil {
			t.Fatalf("%s: %v", c.step, err)
		}
		outs, _ := pl.Run([]byte(value))
		if c.n > 0 && len(outs) != c.n {
			t.Errorf("%s: %d patterns, want %d", c.step, len(outs), c.n)
		}
		first := strings.Replace(strings.TrimSuffix(c.step, ")"), "(", "(phase=first,", 1) + ")"
		for prefix := 0; prefix < 12; prefix++ {
			enc := values(t, first, []byte("Lorem ipsum."[:prefix]+value+" dolor"))[0]
			found := false
			for _, o := range outs {
				found = found || bytes.Contains(enc, o.Pattern.Value)
			}
			if !found {
				t.Errorf("%s: no phase matches after a %d-byte prefix", c.step, prefix)
			}
		}
	}
}

// The offset variants of the later encodings are in TestOffsetsInsideRealEncoding, with the
// first ones: all of them are held to an encoder that is not the tool's.
func TestStreamEncodingsMatchAtTheStart(t *testing.T) {
	value := []byte("IsDebuggerPresent")
	// Stream encodings match at the start of longer data.
	for _, step := range []string{"base91", "utf7"} {
		long := values(t, step, append(append([]byte(nil), value...), "\xaa\xbb\xcc and more"...))[0]
		if short := values(t, step, value)[0]; !bytes.HasPrefix(long, short) {
			t.Errorf("%s: %q is not a prefix of %q", step, short, long)
		}
	}
}

func TestModifierLint(t *testing.T) {
	for text, want := range map[string]string{
		"xorb(5)":                    "xor modifier",
		"xorb(1-255) | reverse":      "xor modifier",
		"xorkey(AAA)":                "xor(0x41)",
		"xorkey(key=hex:5a)":         "xor(0x5a)",
		"xorkey(key=hex:zz)":         "bad hex",
		"base64(alphabet=binhex)":    "base64x",
		"base64(alphabet=atom128)":   "base64x",
		"wide | base64(alphabet=uu)": "base64x",
		"base64(alphabet=nosuch)":    "64 distinct",
		"base64x(alphabet=nosuch)":   "",
		"affine(13,1)":               "factor",
		"affine(4,1)":                "factor",
		"vigenere(key=a1)":           "letters",
		"subst(abc)":                 "26 letters",
		"railfence(1)":               "out of range",
	} {
		pl, err := Resolve(text)
		if err == nil && want == "" { // reported when it runs
			if _, ds := pl.Run([]byte("abcdef")); len(ds) == 0 {
				t.Errorf("%s: no error", text)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %v, want one mentioning %q", text, err, want)
		}
	}
	for text, want := range map[string]string{
		"utf16le":                         "wide modifier",
		"utf16le | base64":                "wide modifier",
		"reverse | utf16le | private":     "wide modifier",
		"not":                             "xor(0xff)",
		"base64x":                         "base64 modifier",
		"hex | base64x(alphabet=urlsafe)": "base64 modifier",
		// Not what a modifier does, so no hint:
		"xorb(5) | wide":           "",
		"xorb(5) | base64":         "",
		"base64x(alphabet=binhex)": "",
		"base64x(mode=whole)":      "",
		"not | wide":               "",
		"utf16le | hex":            "",
	} {
		pl, err := Resolve(text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		got := ""
		if len(pl.Hints) > 0 {
			got = pl.Hints[0].Message
		}
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: hint %q, want one mentioning %q", text, got, want)
		}
	}
	// A named alphabet reaches the modifier as its characters.
	pl, _ := Resolve("base64(urlsafe)")
	outs, _ := pl.Run([]byte("VirtualAlloc"))
	if s, _ := outs[0].Pattern.Render(); s != `"VirtualAlloc" base64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")` || pl.Ident != "base64_urlsafe" {
		t.Errorf("base64(urlsafe) renders as %s, ident %s", s, pl.Ident)
	}
}

// A transform that leaves an input as it is must not emit the input as a pattern.
func TestUnchangedOutputIsSkipped(t *testing.T) {
	for _, text := range []string{"rot5", "rot5 | nocase", "qp", "utf7(mode=std)", "caesar(1-2) | caesar(24-25)"} {
		pl, _ := Resolve(text)
		outs, ds := pl.Run([]byte("VirtualAlloc"))
		for _, o := range outs {
			if string(o.Pattern.Value) == "VirtualAlloc" {
				t.Errorf("%s emitted the input itself", text)
			}
		}
		if len(ds) == 0 || ds[0].Code != "pipeline/unchanged" {
			t.Errorf("%s: diagnostics %v", text, ds)
		}
	}
	pl, _ := Resolve("rot5 | wide")
	if outs, _ := pl.Run([]byte("VirtualAlloc")); len(outs) != 0 {
		t.Error("rot5 | wide gave the plain wide string under the label of rot5; the wide modifier alone gives that pattern")
	}
}

// Every pipeline of every set resolves, and none draws a lint hint.
func TestSetsResolveCleanly(t *testing.T) {
	for _, s := range sets.All() {
		for _, text := range s.Pipelines {
			pl, err := Resolve(text)
			if err != nil {
				t.Errorf("set %s: %s: %v", s.Name, text, err)
			} else if len(pl.Hints) > 0 {
				t.Errorf("set %s: %s: %s", s.Name, text, pl.Hints[0].Message)
			}
		}
	}
	for _, tr := range transform.All() {
		if tr.Family != "modifier" && tr.Kind != transform.Emitter && tr.ID != "xorb" && len(tr.Refs) == 0 && (tr.Family == "decoded" || tr.Family == "basen") {
			t.Errorf("%s has no reference", tr.ID)
		}
	}
}

// The decoded set leans on YARA-X's xor modifier: with it, half of each key range covers
// the whole range, so the set must reach every key of every scheme and stay small.
func TestDecodedSetCoversEveryKey(t *testing.T) {
	in := []byte("VirtualAllocEx")
	type pat struct {
		v   []byte
		xor bool
	}
	var pats []pat
	for _, s := range sets.All() {
		if s.Name != "decoded" {
			continue
		}
		for _, text := range s.Pipelines {
			pl, err := Resolve(text)
			if err != nil {
				t.Fatalf("%s: %v", text, err)
			}
			outs, _ := pl.Run(in)
			for _, o := range outs {
				pats = append(pats, pat{o.Pattern.Value, pl.has("xor")})
			}
		}
	}
	if len(pats) == 0 || len(pats) > 20000 { // before patterns that match the same bytes are merged
		t.Errorf("decoded set gives %d patterns per input, want 1-20000", len(pats))
	}
	covered := func(target []byte) bool {
		for _, p := range pats {
			if len(p.v) != len(target) {
				continue
			}
			k, ok := p.v[0]^target[0], true
			for i := range target {
				ok = ok && p.v[i]^target[i] == k
			}
			if ok && (k == 0 || p.xor) {
				return true
			}
		}
		return false
	}
	enc := func(f func(b byte, i int) byte) []byte {
		out := make([]byte, len(in))
		for i, b := range in {
			out[i] = f(b, i)
		}
		return out
	}
	for k := 0; k < 256; k++ {
		k := byte(k)
		chain := byte(k)
		sum, run, run2, seed := k, k, k, [3]byte{k, k, k}
		for name, target := range map[string][]byte{
			"xorinc":                  enc(func(b byte, i int) byte { return b ^ (k + byte(i)) }),
			"xordec":                  enc(func(b byte, i int) byte { return b ^ (k - byte(i)) }),
			"addinc":                  enc(func(b byte, i int) byte { return b + k + byte(i) }),
			"adddec":                  enc(func(b byte, i int) byte { return b + k - byte(i) }),
			"subinc":                  enc(func(b byte, i int) byte { return b - k - byte(i) }),
			"add then xor":            enc(func(b byte, i int) byte { return (b + k) ^ 0x37 }),
			"xor then add":            enc(func(b byte, i int) byte { return (b ^ k) + 3 }),
			"xor then sub":            enc(func(b byte, i int) byte { return (b ^ k) - 4 }),
			"xor by index":            enc(func(b byte, i int) byte { return b ^ byte(i) ^ k }),
			"xorchain":                enc(func(b byte, i int) byte { chain ^= b; return chain }),
			"two-byte key":            enc(func(b byte, i int) byte { return b ^ [2]byte{0x5a, k}[i%2] }),
			"two-byte key, odd start": enc(func(b byte, i int) byte { return b ^ [2]byte{k, 0x5a}[i%2] }),
			"xor skipping zero and key": enc(func(b byte, i int) byte {
				if b == k {
					return b
				}
				return b ^ k
			}),
			"xor with summed plaintext":    enc(func(b byte, i int) byte { sum += b; return b ^ (sum - b) }),
			"seed xor, plus encoded":       enc(func(b byte, i int) byte { c := b ^ seed[0]; seed[0] += c; return c }),
			"seed add, plus encoded":       enc(func(b byte, i int) byte { c := b + seed[1]; seed[1] += c; return c }),
			"seed sub, plus encoded":       enc(func(b byte, i int) byte { c := b - seed[2]; seed[2] += c; return c }),
			"running sum":                  enc(func(b byte, i int) byte { run += b; return run }),
			"running sum then xor":         enc(func(b byte, i int) byte { run2 += b; return run2 ^ 0x37 }),
			"add key and index, xor index": enc(func(b byte, i int) byte { return (b + k + byte(i)) ^ byte(i) }),
		} {
			if k == 0 && (name == "add then xor" || name == "xor then add" || name == "xor then sub") {
				continue // plain xor or plain add: other sets
			}
			if !covered(target) {
				t.Errorf("%s with key %d is not covered by the decoded set", name, k)
			}
		}
	}
	// XOR then add or subtract: every key of the XOR with every value added (a subtraction
	// is the add of its complement). A pattern under the xor modifier is kept with its
	// first byte XORed to zero, so every XOR of it looks the same.
	norm := func(v []byte) string {
		out := make([]byte, len(v))
		for i := range v {
			out[i] = v[i] ^ v[0]
		}
		return string(out)
	}
	exact, anyXor := map[string]bool{}, map[string]bool{}
	for _, p := range pats {
		exact[string(p.v)] = true
		if p.xor {
			anyXor[norm(p.v)] = true
		}
	}
	missed := 0
	for k := 0; k < 256; k++ {
		for a := 0; a < 256; a++ {
			if k == 0 && a == 0 {
				continue // the string itself
			}
			target := enc(func(b byte, i int) byte { return (b ^ byte(k)) + byte(a) })
			if !exact[string(target)] && !anyXor[norm(target)] {
				if missed++; missed <= 10 {
					t.Errorf("xor 0x%02x then add 0x%02x (sub 0x%02x) is not covered by the decoded set", k, a, byte(256-a))
				}
			}
		}
	}
	if missed > 10 {
		t.Errorf("and %d more XOR-then-add pairs", missed-10)
	}
}

func TestReviewFixes(t *testing.T) {
	if _, err := Resolve("xorchain(0-255)"); err == nil {
		t.Error("xorchain takes no key: the seed is a constant XOR, which the xor modifier carries")
	}
	// A uuencoded line holds 45 bytes, so a longer string is never on one line.
	for _, step := range []string{"uuencode", "xxencode"} {
		pl, _ := Resolve(step)
		outs, ds := pl.Run(bytes.Repeat([]byte("a"), 46))
		if len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
			t.Errorf("%s of 46 bytes: %d patterns, %v", step, len(outs), ds)
		}
		if outs, _ := pl.Run(bytes.Repeat([]byte("a"), 45)); len(outs) != 3 {
			t.Errorf("%s of 45 bytes: %d patterns", step, len(outs))
		}
	}
	if tr, _ := transform.Get("utf7"); tr.Align != transform.AlignStart {
		t.Error("utf7 patterns start with +, so they match only at the start of a run")
	}
	for _, tr := range transform.All() {
		if tr.Family != "modifier" && tr.Kind == transform.Bytes && len(tr.Refs) == 0 {
			switch tr.ID { // from earlier phases, sources in CREDITS.md
			case "rot13", "rot47", "atbash", "caesar", "add", "sub", "rol", "ror", "not", "xorb", "swap4", "swap8", "halves", "utf16be", "utf16le", "utf16swap", "utf32le",
				"xesc", "octal", "binary", "bytearray", "url", "percentu", "htmlent", "uesc", "fromcharcode", "vbachr", "pschar", "split", "caret", "backtick":
			default:
				t.Errorf("%s has no reference", tr.ID)
			}
		}
	}
	// Padding of a whole value follows the alphabet.
	for step, want := range map[string]string{"base64x(mode=whole,alphabet=megan35)": "cL/5", "base64x(mode=whole,alphabet=y64)": "SGk-", "base64x(mode=whole,alphabet=urlsafe)": "SGk="} {
		if got := string(values(t, step, []byte("Hi"))[0]); got != want {
			t.Errorf("%s = %q, want %q", step, got, want)
		}
	}
	// The standard alphabet backwards, with its cases swapped, with the digits between the cases, and with +/ in front (Python: b64encode, then str.translate).
	for step, want := range map[string]string{"base64x(mode=whole,alphabet=reversed)": "qZaNi4qek76Tk5Cc", "base64x(mode=whole,alphabet=swapcase)": "vMLYDhvHBefSBg9J",
		"base64x(mode=whole,alphabet=digitmid)": "Vcbo3HV71EFi1Gz9", "base64x(mode=whole,alphabet=digitmidswap)": "vCBO3hv71efI1gZ9",
		"base64x(mode=whole,alphabet=symuld)": "TkjwbFTfZCDqZE7h", "base64x(mode=whole,alphabet=symlud)": "tKJWBftFzcdQze7H", "base64x(mode=whole,alphabet=symudl)": "Ta9m1FT5ZCDgZEx7",
		"base64x(mode=whole,alphabet=symldu)": "tA9M1ft5zcdGzeX7", "base64x(mode=whole,alphabet=symdul)": "JaZmR5JVP23gP4xX", "base64x(mode=whole,alphabet=symdlu)": "jAzMr5jvp23Gp4Xx"} {
		if got := string(values(t, step, []byte("VirtualAlloc"))[0]); got != want {
			t.Errorf("%s = %q, want %q", step, got, want)
		}
	}
	for text, hint := range map[string]bool{"base64x | wide": true, "base64x | private": true, "base64x | fullword": false} {
		if pl, err := Resolve(text); err != nil || (len(pl.Hints) > 0) != hint {
			t.Errorf("%s: err %v, hints %v", text, err, pl)
		}
	}
	if _, err := Resolve("base64x | base36 | nocase"); err != nil {
		t.Errorf("base36 rewrites its input: %v", err)
	}
}

// The layered set is one encoding inside another. Each case here is built with the
// standard library, not with Cerebro, and one pattern of the named pipeline must occur in it.
func TestLayeredSet(t *testing.T) {
	in := []byte("VirtualAllocEx")
	var layered, def []string
	for _, s := range sets.All() {
		switch s.Name {
		case "layered":
			layered = s.Pipelines
		case "default":
			def = s.Pipelines
		}
	}
	if len(layered) == 0 {
		t.Fatal("no layered set")
	}
	inSet := func(list []string, text string) bool {
		for _, p := range list {
			if p == text {
				return true
			}
		}
		return false
	}
	mapb := func(b []byte, f func(byte) byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[i] = f(c)
		}
		return out
	}
	rev := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[len(b)-1-i] = c
		}
		return out
	}
	wide := func(b []byte) []byte {
		out := make([]byte, 2*len(b))
		for i, c := range b {
			out[2*i] = c
		}
		return out
	}
	xor := func(k byte) func(byte) byte { return func(b byte) byte { return b ^ k } }
	b64 := func(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b)) }
	around := func(pre string) []byte { return []byte(pre + string(in) + " and more") }
	rot13 := func(b byte) byte {
		switch {
		case b >= 'a' && b <= 'z':
			return 'a' + (b-'a'+13)%26
		case b >= 'A' && b <= 'Z':
			return 'A' + (b-'A'+13)%26
		}
		return b
	}

	total := 0
	for _, text := range layered {
		total += len(values(t, text, in))
	}
	if total > 2000 {
		t.Errorf("layered set gives %d patterns per input, want at most 2000", total)
	}

	cases := []struct {
		pipeline string
		modifier string // the modifier YARA-X applies on top, "" for none
		data     []byte // what the pattern's own bytes must occur in
	}{
		{"xorb(1-255) | base64", "base64", mapb(around("x"), xor(0x5a))},
		{"xorb(1-255) | base64", "base64", mapb(around("x"), xor(0x20))},
		{"utf16le | xorb(1-255) | base64", "base64", mapb(wide(around("xy")), xor(0xc3))},
		{"add(1-255) | base64", "base64", mapb(around(""), func(b byte) byte { return b + 0x27 })},
		{"xorb(1-255) | hex | nocase", "nocase", []byte(hex.EncodeToString(mapb(around("x"), xor(0x8f))))},
		{"base64x | xor(1-255)", "xor", b64(around(""))},
		{"base64x | xor(1-255)", "xor", b64(around("x"))},
		{"base64x | xor(1-255)", "xor", b64(around("xy"))},
		{"hex | xor(1-255)", "xor", []byte(hex.EncodeToString(around("x")))},
		{"hex(case=upper) | xor(1-255)", "xor", bytes.ToUpper([]byte(hex.EncodeToString(around("x"))))},
		{"reverse | rot13", "", mapb(rev(around("x")), rot13)},
		{"reverse | base64x | reverse", "", rev(b64(rev(around("xy"))))},
		{"base64x(alphabet=rot13) | reverse", "", rev(mapb(b64(around("x")), rot13))},
	}
	for _, c := range cases {
		if !inSet(layered, c.pipeline) {
			t.Errorf("%s is not in the layered set", c.pipeline)
			continue
		}
		pl, err := Resolve(c.pipeline)
		if err != nil {
			t.Errorf("%s: %v", c.pipeline, err)
			continue
		}
		if c.modifier != "" && !pl.has(c.modifier) {
			t.Errorf("%s: no %s modifier", c.pipeline, c.modifier)
		}
		found := false
		for _, v := range values(t, c.pipeline, in) {
			found = found || bytes.Contains(c.data, v)
		}
		if !found {
			t.Errorf("%s: no pattern occurs in the independently built data", c.pipeline)
		}
	}
	for _, text := range []string{"base64x | xor(1-255)", "hex | xor(1-255)", "hex(case=upper) | xor(1-255)", "reverse | rot13"} {
		if !inSet(def, text) {
			t.Errorf("%s is not in the default set", text)
		}
	}
}
