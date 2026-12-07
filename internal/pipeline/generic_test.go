package pipeline

import (
	"bytes"
	"compress/flate"
	"math/rand"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

func setPipelines(t *testing.T, name string) []string {
	t.Helper()
	for _, s := range sets.All() {
		if s.Name == name {
			return s.Pipelines
		}
	}
	t.Fatalf("no set %s", name)
	return nil
}

// containsUnderXor reports whether v occurs in data XORed with one constant byte: what a
// pattern with the modifier xor(0-255) matches.
func containsUnderXor(data, v []byte) bool {
	for o := 0; o+len(v) <= len(data); o++ {
		k, ok := data[o]^v[0], true
		for i := range v {
			if data[o+i]^v[i] != k {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// The decoders here are the loops the schemes stand for, written apart from the transforms.
var genericDecoders = map[string]func(c []byte, k int) []byte{
	"xorskip": func(c []byte, k int) []byte {
		for i, b := range c {
			if b != 0 && b != byte(k) {
				c[i] = b ^ byte(k)
			}
		}
		return c
	},
	"xorskip(skip=zero)": func(c []byte, k int) []byte {
		for i, b := range c {
			if b != 0 {
				c[i] = b ^ byte(k)
			}
		}
		return c
	},
	"xoralt": func(c []byte, d int) []byte {
		for i := 1; i < len(c); i += 2 {
			c[i] ^= byte(d)
		}
		return c
	},
	"xorsum": func(c []byte, k int) []byte {
		key := byte(k)
		for i := range c {
			c[i] ^= key
			key += c[i]
		}
		return c
	},
	"seedadd": func(c []byte, k int) []byte {
		s := byte(k)
		for i, b := range c {
			c[i] = b ^ s
			s += b
		}
		return c
	},
	"seedadd(op=add)": func(c []byte, k int) []byte {
		s := byte(k)
		for i, b := range c {
			c[i] = b - s
			s += b
		}
		return c
	},
	"seedadd(op=sub)": func(c []byte, k int) []byte {
		s := byte(k)
		for i, b := range c {
			c[i] = b + s
			s += b
		}
		return c
	},
	"addxorinc": func(c []byte, k int) []byte {
		for i, b := range c {
			c[i] = (b ^ byte(i)) - byte(k) - byte(i)
		}
		return c
	},
	"xorinc(step=3)": func(c []byte, k int) []byte {
		for i := range c {
			c[i] ^= byte(k + 3*i)
		}
		return c
	},
	"xordec(step=5)": func(c []byte, k int) []byte {
		for i := range c {
			c[i] ^= byte(k - 5*i)
		}
		return c
	},
	"addinc(step=7)": func(c []byte, k int) []byte {
		for i := range c {
			c[i] -= byte(k + 7*i)
		}
		return c
	},
	"subinc(step=2)": func(c []byte, k int) []byte {
		for i := range c {
			c[i] += byte(k + 2*i)
		}
		return c
	},
	"subinc(step=255)": func(c []byte, k int) []byte {
		for i := range c {
			c[i] += byte(k + 255*i)
		}
		return c
	},
}

// withKey writes the key range into a step: xorinc(step=3) becomes xorinc(1-255,step=3).
func withKey(step, key string) string {
	if id, rest, ok := strings.Cut(step, "("); ok {
		return id + "(" + key + "," + rest
	}
	return step + "(" + key + ")"
}

// Each new key-range scheme gives one distinct pattern per key, and each pattern decodes
// back to the input with the loop the scheme stands for.
func TestGenericRoundTrips(t *testing.T) {
	in := []byte("IsDebuggerPresent\x00\xff")
	for step, dec := range genericDecoders {
		lo := 0
		if strings.HasPrefix(step, "xorskip") || step == "xoralt" {
			lo = 1 // key 0 changes nothing
		}
		pl, err := Resolve(withKey(step, map[int]string{0: "0-255", 1: "1-255"}[lo]))
		if err != nil {
			t.Errorf("%s: %v", step, err)
			continue
		}
		outs, ds := pl.Run(in)
		if len(ds) > 0 {
			t.Errorf("%s: %v", step, ds)
		}
		seen := map[string]bool{}
		for i, o := range outs {
			seen[string(o.Pattern.Value)] = true
			want := in
			if step == "xorskip(skip=zero)" {
				// A byte equal to the key is encoded as zero, and a zero is left alone when decoding:
				// the loss that skipping the key byte as well avoids.
				want = bytes.ReplaceAll(in, []byte{byte(lo + i)}, []byte{0})
			}
			if got := dec(append([]byte(nil), o.Pattern.Value...), lo+i); !bytes.Equal(got, want) {
				t.Errorf("%s with key %d does not decode: %q", step, lo+i, got)
			}
		}
		if want := 256 - lo; len(outs) != want || len(seen) != want {
			t.Errorf("%s: %d patterns, %d distinct, want %d", step, len(outs), len(seen), want)
		}
	}

	// Without a key: the delta of a string and its running sum undo each other.
	delta := values(t, "subprev", in)[0]
	if len(delta) != len(in)-1 {
		t.Fatalf("subprev gives %d bytes for %d", len(delta), len(in))
	}
	sum := in[0]
	for i, d := range delta {
		sum += d
		if sum != in[i+1] {
			t.Fatalf("subprev: running sum gives %#x at %d, want %#x", sum, i+1, in[i+1])
		}
	}
	chain, prev := values(t, "addchain", in)[0], byte(0)
	for i, c := range chain {
		if c-prev != in[i] {
			t.Fatalf("addchain: difference at %d is %#x, want %#x", i, c-prev, in[i])
		}
		prev = c
	}
}

// xorskip leaves zero bytes and bytes equal to the key alone. A key that meets neither in
// the input is plain XOR, which the xor modifier covers, so it gets no pattern.
func TestXorskipDropsPlainXor(t *testing.T) {
	in := []byte("kernel32.dll")
	distinct := map[byte]bool{}
	for _, b := range in {
		distinct[b] = true
	}
	outs := values(t, "xorskip(1-255)", in)
	if len(outs) != len(distinct) {
		t.Errorf("xorskip(1-255) of text with no zero byte: %d patterns, want one per distinct byte (%d)", len(outs), len(distinct))
	}
	for _, o := range outs {
		plain := true
		k := o[0] ^ in[0]
		for i := range o {
			plain = plain && o[i]^in[i] == k
		}
		if plain {
			t.Errorf("xorskip emitted a plain XOR pattern: % x", o)
		}
	}
	for _, text := range []string{"xorskip(1-255,skip=zero)", "xorskip(0x41)"} {
		pl, err := Resolve(text)
		if err != nil {
			t.Fatal(err)
		}
		if outs, ds := pl.Run(in); len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
			t.Errorf("%s: %d patterns, diagnostics %v; want none and one note", text, len(outs), ds)
		}
	}
	if n := len(values(t, "utf16le | xorskip(1-255)", in)); n != 255 {
		t.Errorf("utf16le | xorskip(1-255): %d patterns, want 255", n)
	}
}

// A string further into a buffer must still be found: the state of the loop at the start
// of the string is one of the keys in the range.
func TestGenericAtAnyOffset(t *testing.T) {
	value := []byte("VirtualAllocEx")
	for _, id := range []string{"xorsum", "seedadd", "seedadd(op=add)", "seedadd(op=sub)", "xorinc(step=3)", "xordec(step=5)", "addinc(step=7)", "subinc(step=2)", "xorskip"} {
		all := values(t, withKey(id, "1-255"), append([]byte{0}, value...)) // a zero byte, so that xorskip keeps every key
		if !strings.HasPrefix(id, "xorskip") {
			all = values(t, withKey(id, "0-255"), value)
		}
		for prefix := 0; prefix < 300; prefix += 37 {
			buf := append(append(bytes.Repeat([]byte{0x5a, 0x13, 0x00}, prefix)[:prefix], 0), value...)
			enc := encodedBy(t, withKey(id, "7"), 7, genericDecoders[id], append(buf, "tail"...))
			found := false
			for _, v := range all {
				found = found || bytes.Contains(enc, v)
			}
			if !found {
				t.Errorf("%s: no pattern matches the string after %d bytes", id, prefix)
			}
		}
	}

	// Keyless schemes, and the ones whose seed is a constant the next step carries.
	buf := []byte("xx" + string(value) + "yy")
	// Worked here byte by byte: the difference from the byte before, and the running sum
	// from a seed of 0x99.
	delta, sums, prev, sum := make([]byte, len(buf)), make([]byte, len(buf)), byte(0x5c), byte(0x99)
	for i, b := range buf {
		delta[i], prev = b-prev, b
		sum += b
		sums[i] = sum
	}
	want := make([]byte, len(value)-1)
	for i := range want {
		want[i] = value[i+1] - value[i]
	}
	if got := values(t, "subprev", value)[0]; !bytes.Equal(got, want) || !bytes.Contains(delta, got) {
		t.Errorf("subprev = %x, want %x, which is in the encoding of a longer buffer", got, want)
	}
	seeded := false
	enc := sums
	for _, v := range append(values(t, "addchain | add(1-255)", value), values(t, "addchain", value)...) {
		seeded = seeded || bytes.Contains(enc, v)
	}
	if !seeded {
		t.Error("addchain: no seed matches inside a longer buffer")
	}

	// addxorinc depends on the position, so it matches at the start only.
	if tr := values(t, "addxorinc(9)", []byte(string(value)+"tail"))[0]; !bytes.HasPrefix(tr, values(t, "addxorinc(9)", value)[0]) {
		t.Error("addxorinc does not match at the start of longer data")
	}
	pl, _ := Resolve("addxorinc(9)")
	if pl.Steps[0].T.Align != "start" {
		t.Error("addxorinc must be marked as matching at the start only")
	}
}

// Every two-byte repeating XOR key, with the string at an even or an odd position, is one
// of the 255 xoralt patterns under the xor modifier.
func TestXoraltCoversTwoByteKeys(t *testing.T) {
	value := []byte("GetProcAddress")
	pats := values(t, "xoralt(1-255)", value)
	wide := values(t, "utf16le | xoralt(1-255)", value)
	if len(pats) != 255 || len(wide) != 255 {
		t.Fatalf("%d and %d patterns, want 255 each", len(pats), len(wide))
	}
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 200; n++ {
		key := [2]byte{byte(rng.Intn(256)), byte(rng.Intn(256))}
		if key[0] == key[1] {
			continue // single-byte XOR: the xor modifier
		}
		for prefix := 0; prefix < 4; prefix++ {
			for w, set := range [][][]byte{pats, wide} {
				plain := []byte("Lorem"[:prefix] + string(value) + " ipsum")
				if w == 1 {
					plain = append([]byte("Lorem"[:prefix]), utf16(value)...)
				}
				enc := make([]byte, len(plain))
				for i, b := range plain {
					enc[i] = b ^ key[i%2]
				}
				found := false
				for _, v := range set {
					found = found || containsUnderXor(enc, v)
				}
				if !found {
					t.Fatalf("key % x, prefix %d, wide %v: no xoralt pattern matches under xor", key, prefix, w == 1)
				}
			}
		}
	}
}

func utf16(b []byte) []byte {
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, c, 0)
	}
	return out
}

// The step parameter of the rolling keys and the case parameter of the letter rotations
// are optional: left out, or given their default, the pipeline text and the identifier
// stay what they were.
func TestOptionalParametersKeepNames(t *testing.T) {
	for _, c := range []struct{ in, text, ident string }{
		{"xorinc(0-127)", "xorinc(k=0-127)", "xorinc0_127"},
		{"xorinc(0-127,step=1)", "xorinc(k=0-127)", "xorinc0_127"},
		{"xorinc(5,step=3)", "xorinc(k=5,step=3)", "xorinc5_step3"},
		{"subinc(k=0-255,step=0x11)", "subinc(k=0-255,step=17)", "subinc0_255_step17"},
		{"rot13", "rot13", "rot13"},
		{"rot13(case=both)", "rot13", "rot13"},
		{"rot13(lower)", "rot13(case=lower)", "rot13_lower"},
		{"caesar(3)", "caesar(n=3)", "caesar3"},
		{"caesar(1-25,case=upper)", "caesar(n=1-25,case=upper)", "caesar1_25_upper"},
	} {
		pl, err := Resolve(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if pl.Text != c.text || pl.Ident != c.ident {
			t.Errorf("%s → text %q ident %q, want %q %q", c.in, pl.Text, pl.Ident, c.text, c.ident)
		}
	}
	for _, bad := range []string{"xorinc(1,step=0)", "xorinc(1,step=256)", "rot13(case=title)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	if got := string(values(t, "caesar(1-25,case=lower)", []byte("Kernel32.DLL"))[12]); got != "Kreary32.DLL" {
		t.Errorf("caesar(13,case=lower) = %q", got)
	}
}

// deflatefixed is checked against Go's own DEFLATE writer: short input makes it choose a
// fixed-Huffman block, and with nothing repeated every byte is a literal. One of the eight
// bit-offset patterns must then be in the compressed data.
func TestDeflateFixedInsideRealStream(t *testing.T) {
	for _, value := range [][]byte{[]byte("VirtualAllocEx"), []byte("caf\xe9 na\xefve \xff\x90\x8f!"), utf16([]byte("WinExec"))} {
		pats := values(t, "deflatefixed", value)
		if len(pats) != 8 {
			t.Fatalf("%q: %d patterns, want 8", value, len(pats))
		}
		hit := map[int]bool{}
		// A prefix byte below 144 moves the string by 8 bits and one above by 9, so prefixes
		// of high bytes walk it through every bit offset.
		for high := 0; high < 8; high++ {
			for low := 0; low < 3; low++ {
				plain := append(append(append(bytes.Repeat([]byte{0xf1}, high)[:high], "\x01\x02\x03"[:low]...), value...), 0x7f, 0xf2, 0x03)
				for i := 0; i < high; i++ {
					plain[i] = byte(0xf1 + i) // no repeats, so no back-reference
				}
				var z bytes.Buffer
				w, _ := flate.NewWriter(&z, flate.BestCompression)
				if _, err := w.Write(plain); err != nil {
					t.Fatal(err)
				}
				_ = w.Close()
				enc := z.Bytes()
				if enc[0]>>1&3 != 1 {
					t.Fatalf("flate did not write a fixed-Huffman block for %q: first byte %#x", plain, enc[0])
				}
				found := false
				for i, v := range pats {
					if bytes.Contains(enc, v) {
						found, hit[i] = true, true
					}
				}
				if !found {
					t.Errorf("%q after %d high and %d low bytes: no pattern in % x", value, high, low, enc)
				}
			}
		}
		if len(hit) != 8 {
			t.Errorf("%q: only bit offsets %v were seen, want all 8", value, hit)
		}
	}
	// One byte gives no whole determined byte at most offsets, and none at all is an error-free skip.
	pl, _ := Resolve("deflatefixed(bit=3)")
	if outs, ds := pl.Run([]byte("A")); len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
		t.Errorf("deflatefixed(bit=3) of one byte: %d patterns, %v", len(outs), ds)
	}
}

func TestLengthPrefixForms(t *testing.T) {
	long := bytes.Repeat([]byte("ab"), 100) // 200 bytes
	for _, c := range []struct {
		step string
		in   []byte
		head string // what the pattern must start with
		tail string // and end with
		size int
	}{
		{"lenprefix(form=pascal)", long, "\xc8ab", "ab", 201},
		{"lenprefix(form=varint)", long, "\xc8\x01ab", "ab", 202},
		{"lenprefix(form=varint)", long[:127], "\x7fab", "a", 128},
		{"lenprefix(form=u16be)", bytes.Repeat([]byte("x"), 300), "\x01\x2cx", "x", 302},
		{"lenprefix(form=bstr)", long, "\x90\x01\x00\x00a\x00b\x00", "b\x00\x00\x00", 406},
		// ECMA-335 II.23.2: a length from 0x80 to 0x3fff is two bytes, big-endian, with the top bits 10.
		{"lenprefix(form=dotnetus)", long[:64], "\x80\x81a\x00b\x00", "b\x00\x00", 131},
		{"lenprefix(form=dotnetus)", long[:63], "\x7fa\x00b\x00", "a\x00\x00", 128},
		// ECMA-335 II.24.2.4: the final byte is 1 when a character needs more than plain handling.
		{"lenprefix(form=dotnetus)", []byte("it's"), "\x09i\x00t\x00", "s\x00\x01", 10},
		{"lenprefix(form=dotnetus)", []byte("a-b"), "\x07a\x00", "b\x00\x01", 8},
		{"lenprefix(form=dotnetus)", []byte("a\x7fb"), "\x07a\x00", "b\x00\x01", 8},
		{"lenprefix(form=dotnetus)", []byte("a b"), "\x07a\x00", "b\x00\x00", 8},
		{"lenprefix(form=javautf8)", long, "\x01\x00\xc8ab", "ab", 203},
	} {
		got := values(t, c.step, c.in)[0]
		if !bytes.HasPrefix(got, []byte(c.head)) || !bytes.HasSuffix(got, []byte(c.tail)) || len(got) != c.size {
			t.Errorf("%s of %d bytes = % x … (%d bytes), want prefix % x, suffix % x, %d bytes", c.step, len(c.in), got[:min(8, len(got))], len(got), c.head, c.tail, c.size)
		}
	}
	// What a form cannot hold is skipped with a note, not written wrongly.
	for step, in := range map[string][]byte{
		"lenprefix(form=pascal)":       bytes.Repeat([]byte("x"), 256),
		"lenprefix(form=u16le)":        bytes.Repeat([]byte("x"), 65536),
		"lenprefix(form=javautf8)":     []byte("a\x00b"),            // modified UTF-8 writes NUL as c0 80
		"lenprefix(form=javautf8)|hex": []byte("a\xf0\x9f\x98\x80"), // and a character past U+FFFF as two surrogates
	} {
		pl, err := Resolve(step)
		if err != nil {
			t.Fatal(err)
		}
		if outs, ds := pl.Run(in); len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
			t.Errorf("%s of %d bytes: %d patterns, %v; want a skip", step, len(in), len(outs), ds)
		}
	}
	if n := len(setPipelines(t, "layout")); n != 9 {
		t.Errorf("layout set has %d pipelines, want one per form (9)", n)
	}
}

// The compress and layout sets are opt-in: nothing of them is in the default set.
func TestNewSetsStayOutOfDefault(t *testing.T) {
	for _, p := range setPipelines(t, "default") {
		for _, id := range []string{"deflatefixed", "lenprefix", "xorskip", "xoralt", "xorsum", "seedadd", "subprev", "addchain", "addxorinc"} {
			if strings.Contains(p, id) {
				t.Errorf("default set holds %s", p)
			}
		}
	}
	for _, want := range []string{"deflatefixed"} {
		found := false
		for _, p := range setPipelines(t, "compress") {
			found = found || p == want
		}
		if !found {
			t.Errorf("compress set lacks %s", want)
		}
	}
}
