package validate

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/ir"
)

func textPattern(v string, mods ...ir.Modifier) ir.Pattern {
	return ir.Pattern{Kind: ir.Text, Value: []byte(v), Mods: mods}
}

func mod(kind string) ir.Modifier { return ir.Modifier{Kind: kind} }

func formsOf(p ir.Pattern) []form {
	return forms(Target{Rule: "r", ID: "$a", Pattern: p}, rand.New(rand.NewSource(1)))
}

// What a modifier makes of a text is said here from YARA-X's documentation, not by calling
// the code under test: zero bytes between the characters, one XOR key over every byte, the
// text inside standard base64 at each of its three alignments.
func TestFormsOfATextPattern(t *testing.T) {
	const v = "Kernel32.dll"
	wide := "K\x00e\x00r\x00n\x00e\x00l\x003\x002\x00.\x00d\x00l\x00l\x00"

	if fs := formsOf(textPattern(v)); len(fs) != 1 || string(fs[0].bytes) != v {
		t.Errorf("plain: %+v", fs)
	}
	if fs := formsOf(textPattern(v, mod(ir.Wide))); len(fs) != 1 || string(fs[0].bytes) != wide {
		t.Errorf("wide: %+v", fs)
	}
	if fs := formsOf(textPattern(v, mod(ir.Ascii), mod(ir.Wide))); len(fs) != 2 || string(fs[0].bytes) != v || string(fs[1].bytes) != wide {
		t.Errorf("ascii wide: %+v", fs)
	}

	// nocase: the same letters, and over a few patterns not always in the same case.
	changed := false
	for seed := int64(0); seed < 8; seed++ {
		fs := forms(Target{Pattern: textPattern(v, mod(ir.Nocase))}, rand.New(rand.NewSource(seed)))
		if len(fs) != 1 || !strings.EqualFold(string(fs[0].bytes), v) {
			t.Fatalf("nocase: %+v", fs)
		}
		changed = changed || string(fs[0].bytes) != v
	}
	if !changed {
		t.Error("nocase: the sample is always in the pattern's own case, so the modifier is not tested")
	}

	// xor(3-9): both ends of the range and one key of it.
	fs := formsOf(textPattern(v, ir.Modifier{Kind: ir.Xor, Min: 3, Max: 9}))
	keys := map[byte]bool{}
	for _, f := range fs {
		k := f.bytes[0] ^ v[0]
		keys[k] = true
		for i := range f.bytes {
			if f.bytes[i]^k != v[i] {
				t.Errorf("xor: %x is not %q under one key", f.bytes, v)
				break
			}
		}
		if k < 3 || k > 9 {
			t.Errorf("xor: key %d is outside 3-9", k)
		}
	}
	if len(fs) != 3 || !keys[3] || !keys[9] {
		t.Errorf("xor: %d samples with keys %v, want 3 with the keys 3 and 9 among them", len(fs), keys)
	}

	// base64, standard and with an alphabet of its own: decoded by the standard library,
	// the sample holds the text after 0, 1 and 2 other bytes.
	custom := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for _, c := range []struct {
		name  string
		p     ir.Pattern
		dec   *base64.Encoding
		wide  bool // the base64 text itself is widened
		plain string
	}{
		{"base64", textPattern(v, mod(ir.Base64)), base64.StdEncoding, false, v},
		{"base64 with an alphabet", textPattern(v, ir.Modifier{Kind: ir.Base64, Alphabet: custom}), base64.NewEncoding(custom), false, v},
		{"base64wide", textPattern(v, mod(ir.Base64Wide)), base64.StdEncoding, true, v},
		{"wide base64", textPattern(v, mod(ir.Wide), mod(ir.Base64)), base64.StdEncoding, false, wide},
	} {
		fs := formsOf(c.p)
		if len(fs) != 3 {
			t.Errorf("%s: %d samples, want one for each alignment", c.name, len(fs))
			continue
		}
		for a, f := range fs {
			text := f.bytes
			if c.wide {
				var narrow []byte
				for i := 0; i < len(text); i += 2 {
					if text[i+1] != 0 {
						t.Fatalf("%s: not widened: %x", c.name, text)
					}
					narrow = append(narrow, text[i])
				}
				text = narrow
			}
			raw, err := c.dec.DecodeString(string(text))
			if err != nil {
				t.Errorf("%s: %q is not base64: %v", c.name, text, err)
				continue
			}
			if !bytes.HasPrefix(raw[a:], []byte(c.plain)) {
				t.Errorf("%s: alignment %d: decodes to %x, which does not hold the text after %d bytes", c.name, a, raw, a)
			}
		}
	}
	// base64 and base64wide together are alternatives: three samples of each.
	if fs := formsOf(textPattern(v, mod(ir.Base64), mod(ir.Base64Wide))); len(fs) != 6 {
		t.Errorf("base64 base64wide: %d samples, want 6", len(fs))
	}
}

// An instance of a hex pattern has the fixed bytes where they are, the fixed bits of a
// masked byte, a jump of a length the pattern allows and one alternative whole.
func TestInstanceOfAHexPattern(t *testing.T) {
	b := func(v byte) ir.HexToken { return ir.HexToken{T: ir.TByte, V: v} }
	tokens := []ir.HexToken{
		b(0x41),
		{T: ir.TMasked, V: 0x50, Mask: 0xf0},
		{T: ir.TJump, Min: 2, Max: 4},
		b(0xcc),
		{T: ir.TAlt, Options: [][]ir.HexToken{{b(0x01)}, {b(0x02), b(0x03)}}},
		{T: ir.TJump, Min: 1, Max: -1}, // [1-]
		b(0x5a),
	}
	jumps, alts := map[int]bool{}, map[string]bool{}
	for seed := int64(0); seed < 200; seed++ {
		got := instantiate(tokens, rand.New(rand.NewSource(seed)))
		if got[0] != 0x41 || got[1]&0xf0 != 0x50 || got[len(got)-1] != 0x5a {
			t.Fatalf("seed %d: %x", seed, got)
		}
		rest := got[2 : len(got)-1]
		matched := false
		for j := 2; j <= 4 && !matched; j++ {
			if len(rest) <= j || rest[j] != 0xcc {
				continue
			}
			after := rest[j+1:]
			for _, alt := range []string{"\x01", "\x02\x03"} {
				if bytes.HasPrefix(after, []byte(alt)) && len(after)-len(alt) >= 1 {
					matched, jumps[j], alts[alt] = true, true, true
					break
				}
			}
		}
		if !matched {
			t.Fatalf("seed %d: %x is not an instance of the pattern", seed, got)
		}
	}
	if len(jumps) != 3 || len(alts) != 2 {
		t.Errorf("200 instances used jump lengths %v and %d alternatives: want all three lengths and both alternatives", jumps, len(alts))
	}

	// A hex pattern is tested on what its emitter says it must match, and on two instances.
	fs := formsOf(ir.Pattern{Kind: ir.Hex, Tokens: tokens})
	if len(fs) != 2 {
		t.Errorf("hex: %d samples, want 2", len(fs))
	}
	given := []byte{0x41, 0x5f, 9, 9, 0xcc, 0x01, 9, 0x5a}
	fs = forms(Target{Pattern: ir.Pattern{Kind: ir.Hex, Tokens: tokens}, Samples: [][]byte{given}}, rand.New(rand.NewSource(1)))
	if len(fs) != 3 || !bytes.Equal(fs[0].bytes, given) {
		t.Errorf("hex with an emitter's sample: %+v", fs)
	}
}

func TestPlant(t *testing.T) {
	targets := []Target{
		{Rule: "r", ID: "$a", Pattern: textPattern("kernel32.dll")},
		{Rule: "r", ID: "$b", Pattern: textPattern("VirtualAlloc", mod(ir.Fullword))},
		{Rule: "r", ID: "$c", Pattern: textPattern("ntdll.dll", mod(ir.Private))},
		{Rule: "s", ID: "$a", Pattern: textPattern("user32.dll", ir.Modifier{Kind: ir.Xor, Min: 1, Max: 255})},
	}
	ps := plant(targets)
	if !reflect.DeepEqual(ps, plant(targets)) {
		t.Error("the samples of two runs differ")
	}
	count := map[string]int{}
	for _, p := range ps {
		count[p.t.Rule+p.t.ID]++
		v := p.t.Pattern.Value
		switch p.t.ID + p.t.Rule {
		case "$ar", "$cr":
			if !bytes.Contains(p.data, v) || len(p.data) == len(v) {
				t.Errorf("%s: sample %x does not hold the text among other bytes", p.t.ID, p.data)
			}
		case "$br": // a whole word: nothing but NUL bytes around it
			if string(bytes.Trim(p.data, "\x00")) != string(v) || len(p.data) == len(v) {
				t.Errorf("fullword: sample %x", p.data)
			}
		}
	}
	// A private pattern has a sample like any other: the self-test scans a copy of the
	// rules in which no pattern is private.
	if want := map[string]int{"r$a": 1, "r$b": 1, "r$c": 1, "s$a": 3}; !reflect.DeepEqual(count, want) {
		t.Errorf("samples for each pattern: %v, want %v", count, want)
	}
}

func TestJudge(t *testing.T) {
	a := Target{Rule: "r", ID: "$a"}
	b := Target{Rule: "r", ID: "$b"}
	long := bytes.Repeat([]byte{0xab}, 200)
	ps := []planted{{a, "ascii xor 0x1", []byte("one")}, {a, "ascii xor 0xff", long}, {b, "ascii", []byte("three")}}
	hits := map[string]map[string]bool{
		sampleName(0): {"r\x00$a": true},
		sampleName(1): {"r\x00$b": true}, // a hit, but not of the pattern the sample was built for
	}
	st := judge(ps, hits)
	if st.Samples != 3 || st.Passed != 1 || st.Patterns != 2 || len(st.Failed) != 2 {
		t.Fatalf("%+v", st)
	}
	if m := st.Failed[0]; m.Rule != "r" || m.Pattern != "$a" || m.Form != "ascii xor 0xff" || m.SampleHex != strings.Repeat("ab", 96) {
		t.Errorf("first miss: %+v", m)
	}
	if m := st.Failed[1]; m.Pattern != "$b" || m.SampleHex != fmt.Sprintf("%x", "three") {
		t.Errorf("second miss: %+v", m)
	}
	if st := judge(nil, nil); st.Failed == nil || st.Samples != 0 || st.Patterns != 0 {
		t.Errorf("nothing planted: %+v", st)
	}
}

// What `yr check` prints, as YARA-X 1.25.0 printed it.
func TestParseCompilerOutput(t *testing.T) {
	out := `warning[slow_pattern]: slow pattern
 --> /tmp/cerebro-1/rules.yar:4:5
  |
4 |     $b = "A"
  |     -------- this pattern may slow down the scan
  |
error[E009]: unknown identifier ` + "`nope`" + `
 --> /tmp/cerebro-1/rules.yar:12:9
   |
12 |     $a and nope
   |            ^^^^ this identifier has not been declared
   |
error: something without a code
[ FAIL ] /tmp/cerebro-1/rules.yar
`
	want := []diag.Diagnostic{
		{Severity: "warning", Code: "slow_pattern", Message: "slow pattern", Origin: "yara-x", Line: 4, Column: 5},
		{Severity: "error", Code: "E009", Message: "unknown identifier `nope`", Origin: "yara-x", Line: 12, Column: 9},
		{Severity: "error", Code: "yara-x", Message: "something without a code", Origin: "yara-x"},
	}
	if got := parse(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if !failed(want) || failed(want[:1]) {
		t.Error("an error fails a check, a warning does not")
	}
	if got := parse("[ PASS ] rules.yar\n"); got != nil {
		t.Errorf("clean output: %+v", got)
	}
}

// The samples have to be what YARA-X takes each modifier to mean: every form of every
// combination Cerebro writes is found by the pattern written with that combination.
func TestYaraXFindsEveryForm(t *testing.T) {
	e := engine(t)
	xor := ir.Modifier{Kind: ir.Xor, Min: 1, Max: 255}
	custom := ir.Modifier{Kind: ir.Base64, Alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"}
	b := func(v byte) ir.HexToken { return ir.HexToken{T: ir.TByte, V: v} }
	patterns := []ir.Pattern{
		textPattern("kernel32.dll"),
		textPattern("kernel32.dll", mod(ir.Wide)),
		textPattern("kernel32.dll", mod(ir.Ascii), mod(ir.Wide)),
		textPattern("Kernel32.dll", mod(ir.Nocase)),
		textPattern("Kernel32.dll", mod(ir.Wide), mod(ir.Nocase)),
		textPattern("kernel32.dll", mod(ir.Fullword)),
		textPattern("kernel32.dll", mod(ir.Wide), mod(ir.Fullword)),
		textPattern("kernel32.dll", xor),
		textPattern("kernel32.dll", mod(ir.Ascii), mod(ir.Wide), xor),
		textPattern("kernel32.dll", mod(ir.Base64)),
		textPattern("kernel32.dll", custom),
		textPattern("kernel32.dll", mod(ir.Base64Wide)),
		textPattern("kernel32.dll", mod(ir.Base64), mod(ir.Base64Wide)),
		textPattern("kernel32.dll", mod(ir.Wide), mod(ir.Base64)),
		textPattern("kernel32.dll", mod(ir.Wide), mod(ir.Base64Wide)),
		textPattern("a\x00\xff\"\\b c"),
		{Kind: ir.Hex, Tokens: []ir.HexToken{b(0x6b), b(0x65), {T: ir.TMasked, V: 0x70, Mask: 0xf0}, {T: ir.TJump, Min: 0, Max: 3}, b(0x6e),
			{T: ir.TAlt, Options: [][]ir.HexToken{{b(0x65), b(0x6c)}, {b(0x45)}}}, b(0x33), b(0x32)}},
	}
	var src strings.Builder
	var targets []Target
	src.WriteString("rule r {\n  strings:\n")
	for i, p := range patterns {
		rendered, err := p.Render()
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("$p%d", i)
		fmt.Fprintf(&src, "    %s = %s\n", id, rendered)
		targets = append(targets, Target{Rule: "r", ID: id, Pattern: p})
	}
	src.WriteString("  condition:\n    any of them\n}\n")
	st, err := e.SelfTest(src.String(), targets)
	if err != nil {
		t.Fatalf("%v\n%s", err, src.String())
	}
	if st.Patterns != len(patterns) || st.Passed != st.Samples || st.Samples < 40 {
		t.Errorf("%d of %d samples found for %d patterns:\n%+v\n%s", st.Passed, st.Samples, st.Patterns, st.Failed, src.String())
	}

	// A private pattern is not reported by a scan, so in rules that keep it private the
	// sample counts as missed. This is why the self-test scans a copy without the modifier.
	private := "rule r {\n  strings:\n    $a = \"kernel32.dll\" private\n  condition:\n    any of them\n}\n"
	st, err = e.SelfTest(private, []Target{{Rule: "r", ID: "$a", Pattern: textPattern("kernel32.dll", mod(ir.Private))}})
	if err != nil || st.Samples != 1 || st.Passed != 0 {
		t.Errorf("private: %+v, %v", st, err)
	}
}
