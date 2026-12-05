package pipeline

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stvemillertime/Cerebro-NG/internal/sets"
	"github.com/stvemillertime/Cerebro-NG/internal/transform"
)

func values(t *testing.T, text string, in []byte) [][]byte {
	t.Helper()
	pl, err := Resolve(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	outs, ds := pl.Run(in)
	if len(ds) > 0 {
		t.Fatalf("%s: %v", text, ds)
	}
	var vs [][]byte
	for _, o := range outs {
		vs = append(vs, o.Pattern.Value)
	}
	return vs
}

// Each key-range scheme must give one distinct pattern per key, and each pattern must
// decode back to the input with the loop the scheme stands for.
func TestDecodedRoundTrips(t *testing.T) {
	in := []byte("IsDebuggerPresent\x00\xff")
	decoders := map[string]func(c []byte, k int) []byte{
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
		"xorchain": func(c []byte, k int) []byte {
			prev := byte(k)
			for i := range c {
				c[i], prev = c[i]^prev, c[i]
			}
			return c
		},
	}
	for id, dec := range decoders {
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
	for _, id := range []string{"xorinc", "xordec", "addinc", "subinc", "xorchain"} {
		for prefix := 0; prefix < 300; prefix += 37 {
			buf := append(append(bytes.Repeat([]byte{0x5a, 0x13}, prefix)[:prefix], value...), "tail"...)
			enc := values(t, id+"(7)", buf)[0]
			found := false
			for _, v := range values(t, id+"(0-255)", value) {
				found = found || bytes.Contains(enc, v)
			}
			if !found {
				t.Errorf("%s: no pattern matches the string after %d bytes", id, prefix)
			}
		}
	}
	buf := []byte("xx" + string(value) + "yy")
	if !bytes.Contains(values(t, "xorprev", buf)[0], values(t, "xorprev", value)[0]) {
		t.Error("xorprev does not match inside a longer buffer")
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

// Offset variants of the new encodings must be found inside the encoding of a longer buffer.
func TestNewOffsetsInsideRealEncoding(t *testing.T) {
	value := []byte("IsDebuggerPresent")
	for _, step := range []string{"base32(alphabet=hex)", "base32(alphabet=zbase32)", "base32(alphabet=crockford)", "z85", "base85", "base45", "uuencode", "uuencode(zero=space)", "xxencode",
		"base64x(alphabet=binhex)", "base64x(alphabet=atom128)"} {
		outs := values(t, step, value)
		whole := strings.Replace(strings.TrimSuffix(step, ")"), "(", "(mode=whole,", 1) + ")"
		if !strings.Contains(step, "(") {
			whole = step + "(mode=whole)"
		}
		for prefix := 0; prefix < 10; prefix++ {
			data := append(append([]byte("\x01\xfe\x7f\x80\x33\x44\x55\x66\x77\x88"[:prefix]), value...), "\xaa\xbb\xcc\xdd\xee"...)
			enc := values(t, whole, data)[0]
			found := false
			for _, o := range outs {
				found = found || bytes.Contains(enc, o)
			}
			if !found {
				t.Errorf("%s: no offset variant found with a %d-byte prefix", step, prefix)
			}
		}
	}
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
		"base64x | wide":           "",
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
	if outs, _ := pl.Run([]byte("VirtualAlloc")); len(outs) != 1 {
		t.Error("rot5 | wide should still give the wide pattern")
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
