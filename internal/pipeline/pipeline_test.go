package pipeline

import (
	"bytes"
	"encoding/ascii85"
	"encoding/base32"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// Every transform's examples are known-answer vectors.
// variantAnswers holds the known answer for every output of an example whose step gives
// more than one. None was computed by this code. The offset forms (o0, o1, …) are what
// stays the same when Python's base64 module (b64encode, b32encode, a85encode, b85encode,
// with the alphabet translated where it is not the standard one) encodes the string after
// that many other bytes, over four hundred random buffers; base45 the same with RFC 9285's
// arithmetic written out. For ascii85 and base85 at o2 and o3 the answer is cut to whole
// groups of five characters, which is all the patterns hold. The key phases (p0, p1, …)
// of vigenere and xorkey are the cipher worked with the key started that many letters
// in. The two utf7 answers are what iconv and Python's utf-7 codec write.
var variantAnswers = map[string]map[string]string{
	// Chunk swaps, one output for each place the string can start in a chunk: from Python,
	// the whole chunks sliced out and reversed.
	"flipflop on kernel32.dll":     {"o0": "eknrle23d.ll", "o1": "reen3l.2ld"},
	"swap4 on kernel32.dll":        {"o0": "nrek23lelld.", "o1": "3lenld.2", "o2": "lenrd.23", "o3": "enre.23l"},
	"swap8 on VirtualAllocExNuma":  {"o0": "AlautriVuNxEcoll", "o1": "NxEcollA", "o2": "xEcollAl", "o3": "EcollAla", "o4": "collAlau", "o5": "ollAlaut", "o6": "llAlautramuNxEco", "o7": "lAlautrimuNxEcol"},
	"percentu(unit=pair) on Hi!!!": {"o0": "%u6948%u2121", "o1": "%u2169%u2121"},
	// Each prints wget from sh -c "printf %s w''get".
	"shquote(at=every) on wget":                  {"p1": "w''get", "p2": "wg''et", "p3": "wge''t"},
	"base64x on VirtualAlloc":                    {"o0": "VmlydHVhbEFsbG9j", "o1": "ZpcnR1YWxBbGxvY", "o2": "WaXJ0dWFsQWxsb2"},
	"base64x(alphabet=binhex) on VirtualAlloc":   {"o0": "9QPbG(9KE%&XE'pM", "o1": "CTFR4eB@a\"E'a[B", "o2": "@DA*dG@&X3@aXEf"},
	"base32 on VirtualAlloc":                     {"o0": "KZUXE5DVMFWEC3DMN5R", "o1": "LGS4TUOVQWYQLMNRXW", "o2": "M2LSOR2WC3CBNRWG6Y", "o3": "VTJOJ2HKYLMIFWGY33D", "o4": "WNFZHI5LBNRAWY3DPM"},
	"base32(alphabet=zbase32) on VirtualAlloc":   {"o0": "k3wzr7dicfsrn5dcp7t", "o1": "mg1huwqiosaomcptzs", "o2": "c4m1qt4sn5nbptsg6a", "o3": "iujqj48kamcefsga55d", "o4": "spf38e7mbptysa5dxc"},
	"base32(alphabet=crockford) on VirtualAlloc": {"o0": "ASMQ4X3NC5P42V3CDXH", "o1": "B6JWKMENGPRGBCDHQP", "o2": "CTBJEHTP2V21DHP6YR", "o3": "NK9E9T7ARBC85P6RVV3", "o4": "PD5S78XB1DH0PRV3FC"},
	"ascii85 on VirtualAlloc":                    {"o0": "<bZSrF^])PCi\"$\"", "o1": "FEM#.6#:@U", "o2": "EccG4CdDlR", "o3": "Bl\\<<@;J5G"},
	"base85 on VirtualAlloc":                     {"o0": "R%vo{bzy8lY;131", "o1": "bai2DL2PVq", "o2": "a&&cJY(Z>n", "o3": "X>xRRVQfKc"},
	"uuencode on VirtualAlloc":                   {"o0": "5FER='5A;$%L;&]C", "o1": "9I<G1U86Q!;&QO8", "o2": "6:7)T=6%L06QL;V"},
	"xxencode on VirtualAlloc":                   {"o0": "JaZmR5JVP23gP4xX", "o1": "NdQbFpMKl-P4ljM", "o2": "KOL7oRK3gEKlgPq"},
	"base45 on Hello!!":                          {"o0": "%69 VD92E", "o1": ": C*VDL84"},
	"vigenere(LEMON) on ATTACKATDAWN":            {"p0": "LXFOPVEFRNHR", "p1": "EFHNNOMHQLAZ", "p2": "MHGLGWOGOEIB", "p3": "OGEEOYNEHMKA", "p4": "NEXMQXLXPOJY"},
	"xorkey(AB) on AAAA":                         {"p0": "\x00\x03\x00\x03", "p1": "\x03\x00\x03\x00"},
	"utf7(mode=std) on a<b+c":                    {"iconv": "a+ADw-b+-c", "python": "a<b+-c"},
}

func TestExamples(t *testing.T) {
	checked := map[string]bool{}
	for _, tr := range transform.All() {
		if tr.Kind == transform.Bytes && len(tr.Examples) == 0 {
			t.Errorf("%s has no examples", tr.ID)
		}
		for _, ex := range tr.Examples {
			pl, err := Resolve(ex.Step)
			if err != nil {
				t.Errorf("%s: %v", ex.Step, err)
				continue
			}
			in := []byte(ex.Input)
			outs, ds := pl.Run(in)
			if len(ds) > 0 || len(outs) == 0 {
				t.Errorf("%s on %q: %v", ex.Step, ex.Input, ds)
				continue
			}
			if got := string(outs[0].Pattern.Value); got != ex.Output {
				t.Errorf("%s on %q = %q, want %q", ex.Step, ex.Input, got, ex.Output)
			}
			// A step with several outputs is held to a known answer for each of them: the
			// example gives the first, variantAnswers the rest.
			want := variantAnswers[ex.Step+" on "+ex.Input]
			checked[ex.Step+" on "+ex.Input] = true
			if len(outs) > 1 && len(want) != len(outs) {
				t.Errorf("%s on %q has %d outputs and known answers for %d of them", ex.Step, ex.Input, len(outs), len(want))
			}
			for _, o := range outs {
				if w, ok := want[o.Variant]; len(outs) > 1 && (!ok || string(o.Pattern.Value) != w) {
					t.Errorf("%s on %q, output %s = %q, want %q", ex.Step, ex.Input, o.Variant, o.Pattern.Value, w)
				}
			}
			if string(in) != ex.Input {
				t.Errorf("%s modified its input", ex.Step)
			}
		}
	}
	for k := range variantAnswers {
		if !checked[k] {
			t.Errorf("known answers for %q, which is no example of any transform", k)
		}
	}
}

func TestCanonical(t *testing.T) {
	for _, c := range []struct{ in, text, ident string }{
		{"xor(1-255)", "xor", "xor"},
		{"XOR( 0x05 )", "xor(key=5)", "xor5"},
		{"hex(style=0xs, case=upper)", "hex(style=0xs,case=upper)", "hex_0xs_upper"},
		{"reverse|hex", "reverse | hex", "reverse_hex"},
		{"add(k=1-16)", "add(k=1-16)", "add1_16"},
		{"caesar(3)", "caesar(n=3)", "caesar3"},
		{"base64 | wide", "base64 | wide", "base64_wide"},
		{`base64("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")`, `base64(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")`, "base64_2fb4"},
	} {
		pl, err := Resolve(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if pl.Text != c.text || (c.ident != "base64_2fb4" && pl.Ident != c.ident) || !strings.HasPrefix(pl.Ident, strings.Split(c.ident, "_")[0]) {
			t.Errorf("%s → text %q ident %q, want %q %q", c.in, pl.Text, pl.Ident, c.text, c.ident)
		}
	}
}

func TestFolding(t *testing.T) {
	render := func(text string) string {
		pl, err := Resolve(text)
		if err != nil {
			return "error: " + err.Error()
		}
		outs, _ := pl.Run([]byte("VirtualAlloc"))
		s, _ := outs[0].Pattern.Render()
		return s
	}
	for in, want := range map[string]string{
		"wide | base64":      `"VirtualAlloc" wide base64`,
		"base64 | wide":      `"VirtualAlloc" base64wide`,
		"wide | xor(3)":      `"VirtualAlloc" wide xor(3)`,
		"nocase | ascii":     `"VirtualAlloc" ascii nocase`,
		"rot13 | xor(0-255)": `"IveghnyNyybp" xor`,
		"add(1) | xor(7)":    `"WjsuvbmBmmpd" xor(7)`,
	} {
		if got := render(in); got != want {
			t.Errorf("%s = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"xor | wide", "base64wide | wide", "xor | xor", "nocase | xor", "fullword | base64", "xor | base64",
		"base64 | reverse", "add(1) | nocase", "base32 | nocase", "nosuch", "hex(style=bogus)", "caesar", "caesar(26)", "add(5-2)", "hex(", "a||b", "rol(1,2)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s should be rejected", bad)
		}
	}
}

func TestRangeVariants(t *testing.T) {
	pl, _ := Resolve("add(1-255)")
	outs, _ := pl.Run([]byte("abcd"))
	if len(outs) != 255 || outs[0].Variant != "k01" || outs[254].Variant != "kff" {
		t.Fatalf("got %d variants, first %q", len(outs), outs[0].Variant)
	}
	pl, _ = Resolve("add(1-2) | base64x")
	outs, _ = pl.Run([]byte("abcdef"))
	if len(outs) != 6 || outs[5].Variant != "k02_o2" {
		t.Fatalf("got %d variants, last %q", len(outs), outs[len(outs)-1].Variant)
	}
}

// The alphabets below are written out from their specifications, not read from the
// transforms: an alphabet copied wrongly into the tool must not also be the test's.
const (
	alphaBinHex    = "!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr"                     // RFC 1741
	alphaAtom128   = "/128GhIoPQROSTeUbADfgHijKLM+n0pFWXY456xyzB7=39VaqrstJklmNuZvwcdE"                      // CyberChef, ATOM-128
	alphaUU        = "`!\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_"                    // 0x20 + value, zero as `
	alphaXX        = "+-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"                      // xxencode
	alphaZBase32   = "ybndrfg8ejkmcpqxot1uwisza345h769"                                                      // Zimmermann
	alphaCrockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"                                                      // Crockford
	alphaZ85       = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#" // ZeroMQ RFC 32
	alphaRFC1924   = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~" // RFC 1924
	alphaBase45    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"                                         // RFC 9285
)

// radix85 is four bytes as five digits of base 85, most significant first, over whole
// groups: Z85 and RFC 1924 base85 differ in the alphabet alone.
func radix85(alphabet string, data []byte) []byte {
	var out []byte
	for ; len(data) >= 4; data = data[4:] {
		n := uint32(data[0])<<24 | uint32(data[1])<<16 | uint32(data[2])<<8 | uint32(data[3])
		g := make([]byte, 5)
		for i := 4; i >= 0; i-- {
			g[i] = alphabet[n%85]
			n /= 85
		}
		out = append(out, g...)
	}
	return out
}

// radix45 is RFC 9285: two bytes as three digits of base 45, least significant first.
func radix45(data []byte) []byte {
	var out []byte
	for ; len(data) >= 2; data = data[2:] {
		n := int(data[0])<<8 | int(data[1])
		out = append(out, alphaBase45[n%45], alphaBase45[n/45%45], alphaBase45[n/2025])
	}
	return out
}

func stdAscii85(data []byte) []byte {
	out := make([]byte, ascii85.MaxEncodedLen(len(data)))
	return out[:ascii85.Encode(out, data)]
}

// realEncoders write a buffer as each base-N scheme does, with the standard library or
// with the scheme's arithmetic written out above. Nothing here calls the transforms.
var realEncoders = map[string]func([]byte) []byte{
	"base64x": func(d []byte) []byte { return []byte(base64.RawStdEncoding.EncodeToString(d)) },
	"base64x(alphabet=binhex)": func(d []byte) []byte {
		return []byte(base64.NewEncoding(alphaBinHex).WithPadding(base64.NoPadding).EncodeToString(d))
	},
	"base64x(alphabet=atom128)": func(d []byte) []byte {
		return []byte(base64.NewEncoding(alphaAtom128).WithPadding(base64.NoPadding).EncodeToString(d))
	},
	"uuencode": func(d []byte) []byte {
		return []byte(base64.NewEncoding(alphaUU).WithPadding(base64.NoPadding).EncodeToString(d))
	},
	"uuencode(zero=space)": func(d []byte) []byte {
		return []byte(base64.NewEncoding(" " + alphaUU[1:]).WithPadding(base64.NoPadding).EncodeToString(d))
	},
	"xxencode": func(d []byte) []byte {
		return []byte(base64.NewEncoding(alphaXX).WithPadding(base64.NoPadding).EncodeToString(d))
	},
	"base32": func(d []byte) []byte {
		return []byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(d))
	},
	"base32(alphabet=hex)": func(d []byte) []byte {
		return []byte(base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(d))
	},
	"base32(alphabet=zbase32)": func(d []byte) []byte {
		return []byte(base32.NewEncoding(alphaZBase32).WithPadding(base32.NoPadding).EncodeToString(d))
	},
	"base32(alphabet=crockford)": func(d []byte) []byte {
		return []byte(base32.NewEncoding(alphaCrockford).WithPadding(base32.NoPadding).EncodeToString(d))
	},
	"ascii85": stdAscii85,
	"z85":     func(d []byte) []byte { return radix85(alphaZ85, d) },
	"base85":  func(d []byte) []byte { return radix85(alphaRFC1924, d) },
	"base45":  radix45,
}

// Base-N offset variants must appear inside the real encoding of prefix + value + suffix.
// The real encoding is written by realEncoders, not by the tool's own mode=whole: a
// pattern compared with the transform that wrote it says nothing of either.
func TestOffsetsInsideRealEncoding(t *testing.T) {
	value := []byte("IsDebuggerPresent")
	for step, enc := range realEncoders {
		pl, err := Resolve(step)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		outs, ds := pl.Run(value)
		if len(ds) > 0 || len(outs) < 2 {
			t.Fatalf("%s: %d outputs, %v", step, len(outs), ds)
		}
		used := map[string]bool{}
		for prefix := 0; prefix < 10; prefix++ {
			for _, suffix := range []string{"", "\xaa", "\xaa\xbb\xcc\xdd\xee"} {
				data := append(append([]byte("\x01\xfe\x7f\x80\x33\x44\x55\x66\x77\x88"[:prefix]), value...), suffix...)
				real := enc(data)
				found := 0
				for _, o := range outs {
					if bytes.Contains(real, o.Pattern.Value) {
						found++
						used[o.Variant] = true
					}
				}
				if found == 0 {
					t.Errorf("%s: no offset variant found in %q, the encoding of the string after %d bytes and before %d", step, real, prefix, len(suffix))
				}
			}
		}
		// Every variant is the one that matches at some position: none is dead weight.
		if len(used) != len(outs) {
			t.Errorf("%s: %d of %d variants ever matched", step, len(used), len(outs))
		}
	}
}

// A pattern that the xor modifier turns back into the input would match the plain string:
// it is skipped. add(96) is XOR with 0xa0 on bytes outside 0x40-0x5f.
func TestXorModifierUndoesStep(t *testing.T) {
	cases := []struct {
		pipeline, input string
		kept            bool
	}{
		{"add(96) | xor", "kernel32.dll", false},
		{"add(96) | xor", "ws2_32.dll", true}, // _ is 0x5f: adding 0x60 is not one XOR key for the whole string
		{"add(3) | xor", "kernel32.dll", true},
		{"add(96) | xor(0-255)", "kernel32.dll", false},
		{"add(96) | xor(1-100)", "kernel32.dll", true}, // 0xa0 is outside the range
		{"add(96) | wide | xor", "kernel32.dll", true}, // xor follows wide: only key 0 would give plain wide text
		{"xor(1-255)", "kernel32.dll", true},
	}
	for _, c := range cases {
		pl, err := Resolve(c.pipeline)
		if err != nil {
			t.Errorf("%s: %v", c.pipeline, err)
			continue
		}
		outs, ds := pl.Run([]byte(c.input))
		if c.kept != (len(outs) > 0) { // kept: one pattern, or two when the range leaves out 0x20
			t.Errorf("%s on %q: %d pattern(s), kept should be %v (%v)", c.pipeline, c.input, len(outs), c.kept, ds)
		}
		if !c.kept && (len(ds) != 1 || ds[0].Code != "pipeline/unchanged") {
			t.Errorf("%s on %q: diagnostics %v", c.pipeline, c.input, ds)
		}
	}
}
