package cli

import (
	"crypto/aes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

// The commands of the code review of 2026-12-07, group 3: coverage a pipeline loses
// without saying so.

// genJSON runs one pipeline over one string and returns the report.
func genJSON(t *testing.T, s, pipeline string) report {
	t.Helper()
	_, out, _ := run("", "gen", "-s", s, "-t", pipeline, "--validate", "none", "--format", "json")
	return parse(t, out)
}

func (r report) notes(code string) []string {
	var out []string
	for _, d := range r.Diagnostics {
		if d.Code == code {
			out = append(out, d.Severity+": "+d.Message)
		}
	}
	return out
}

func (r report) errors() []string {
	var out []string
	for _, d := range r.Diagnostics {
		if d.Severity == "error" {
			out = append(out, d.Code+": "+d.Message)
		}
	}
	return out
}

// pattern returns the rendered pattern whose identifier ends in suffix, "" when none does.
func (r report) pattern(suffix string) string {
	for _, p := range r.Patterns {
		if strings.HasSuffix(p.ID, suffix) {
			return p.Rendered
		}
	}
	return ""
}

func (r report) ids() string {
	var out []string
	for _, p := range r.Patterns {
		out = append(out, p.ID)
	}
	return strings.Join(out, " ")
}

func hexPattern(b []byte) string {
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return "{ " + strings.Join(parts, " ") + " }"
}

// aesECB encrypts whole blocks under the key.
func aesECB(t *testing.T, key, plain []byte) []byte {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(plain))
	for i := 0; i < len(plain); i += 16 {
		blk.Encrypt(out[i:], plain[i:])
	}
	return out
}

func zeroPadded(s string, n int) []byte { return append([]byte(s), make([]byte, n-len(s))...) }

// P4: one variant that a later step cannot take is left out with one note; the others stay.
func TestOneRefusedVariantKeepsTheOthers(t *testing.T) {
	want := 0
	for k := 1; k <= 255; k++ {
		ok := true
		for _, c := range []byte("abc") {
			if b := byte(int(c) + k); b == 0 || b >= 0xf0 {
				ok = false
			}
		}
		if ok {
			want++
		}
	}
	r := genJSON(t, "abc", "add(1-255) | lenprefix(form=javautf8)")
	if r.ExitCode != ExitOK || len(r.Patterns) != want {
		t.Fatalf("exit %d with %d patterns, want exit 0 with %d: %v", r.ExitCode, len(r.Patterns), want, r.Diagnostics)
	}
	notes := r.notes("pipeline/variants-skipped")
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "info: ") || !strings.Contains(notes[0], fmt.Sprintf("%d of 255", 255-want)) {
		t.Errorf("want one note that counts the %d variants left out, got %q", 255-want, notes)
	}

	// Two of the three alignments of "abc" in base64 have an odd number of characters.
	r = genJSON(t, "abc", "base64x | utf16swap")
	if r.ExitCode != ExitOK || len(r.Patterns) != 1 || r.Patterns[0].Rendered != `"WYjJ"` {
		t.Fatalf("exit %d, patterns %v, want the one alignment of even length: %v", r.ExitCode, r.Patterns, r.Diagnostics)
	}
	if notes := r.notes("pipeline/variants-skipped"); len(notes) != 1 || !strings.Contains(notes[0], "2 of 3") {
		t.Errorf("want one note for the two alignments left out, got %q", notes)
	}

	// When nothing is left the run fails as before, and an input the step cannot take is a
	// note, not an error of the pipeline.
	r = genJSON(t, "abc", "utf16swap")
	if r.ExitCode != ExitInvalid || len(r.Patterns) != 0 {
		t.Fatalf("exit %d with %d patterns, want a failed run", r.ExitCode, len(r.Patterns))
	}
	if notes := r.notes("pipeline/apply"); len(notes) != 1 || !strings.HasPrefix(notes[0], "info: ") || !strings.Contains(notes[0], "even") {
		t.Errorf("want one note that the input has an odd length, got %q", notes)
	}
}

// B6, P9: a string too short for a base85 pattern gets a reason, and so does an alignment
// that is left out.
func TestBase85SaysWhatItLeavesOut(t *testing.T) {
	for _, step := range []string{"ascii85", "z85", "base85"} {
		r := genJSON(t, "abc", step)
		if notes := r.notes("pipeline/apply"); r.ExitCode != ExitInvalid || len(notes) != 1 || !strings.HasPrefix(notes[0], "info: ") || !strings.Contains(notes[0], "4 bytes") {
			t.Errorf("%s on abc: exit %d, want a failed run with one note that names the 4 bytes, got %q", step, r.ExitCode, notes)
		}
		r = genJSON(t, "abcdef", step)
		if notes := r.notes("pipeline/limit"); r.ExitCode != ExitOK || len(r.Patterns) != 3 || len(notes) != 1 || !strings.Contains(notes[0], "1 of the 4 alignments") {
			t.Errorf("%s on abcdef: exit %d, %d patterns, want 3 and one note for the alignment left out, got %q", step, r.ExitCode, len(r.Patterns), notes)
		}
		if r = genJSON(t, "abcdefg", step); len(r.Patterns) != 4 || len(r.notes("pipeline/limit")) != 0 {
			t.Errorf("%s on abcdefg: %d patterns and notes %q, want all 4 alignments and no note", step, len(r.Patterns), r.notes("pipeline/limit"))
		}
	}
	// Inside a run of several pipelines the reason is in the report too.
	_, out, _ := run("", "gen", "-s", "abc", "-t", "ascii85,hex", "--validate", "none", "--format", "json")
	if r := parse(t, out); r.ExitCode != ExitOK || len(r.notes("pipeline/apply")) != 1 {
		t.Errorf("ascii85,hex on abc: exit %d, want the run to pass with one note for ascii85, got %v", r.ExitCode, r.Diagnostics)
	}
}

// P5: a number with a leading zero is refused: it is 8 to one reader and 10 to another.
func TestLeadingZeroIsRefused(t *testing.T) {
	for _, p := range []string{"xorb(010) | hex", "xorb(08) | hex", "add(01-16) | hex", "add(1-016) | hex", "rc4(offset=007)"} {
		r := genJSON(t, "abcdef", p)
		if errs := r.errors(); r.ExitCode != ExitInvalid || len(errs) != 1 || !strings.Contains(errs[0], "leading zero") {
			t.Errorf("%s: exit %d, want it refused for the leading zero, got %q", p, r.ExitCode, errs)
		}
	}
	for _, p := range []string{"xorb(8) | hex", "xorb(0x08) | hex", "rc4(offset=0)", "add(0x01-0x10) | hex"} {
		if r := genJSON(t, "abcdef", p); r.ExitCode != ExitOK {
			t.Errorf("%s: exit %d, want it accepted: %q", p, r.ExitCode, r.errors())
		}
	}
}

// B3: PowerShell escapes are lowercase letters; a tick before an uppercase letter is the
// letter, and obfuscators write it.
func TestBacktickBeforeUppercase(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"NET", "N`E`T"}, {"net", "n`et"}, {"aBfF0", "a`Bf`F0"}, {"VirtualAlloc", "V`irt`ua`l`A`l`l`o`c"},
	} {
		r := genJSON(t, c.in, "backtick")
		if len(r.Patterns) != 1 || r.Patterns[0].Rendered != `"`+c.want+`"` {
			t.Errorf("backtick on %s = %v, want %s", c.in, r.Patterns, c.want)
		}
	}
}

// B5: utf7(mode=std) writes the string as the encoders do: iconv ends a run with - only
// before a character that could continue it.
func TestUTF7ClosingsOfRealEncoders(t *testing.T) {
	r := genJSON(t, "cmd /c <x> y", "utf7(mode=std)")
	if r.ExitCode != ExitOK {
		t.Fatalf("exit %d: %q", r.ExitCode, r.errors())
	}
	got := map[string]bool{}
	for _, p := range r.Patterns {
		got[p.Rendered] = true
	}
	// iconv -t utf-7; the form with every run closed
	for _, want := range []string{`"cmd /c +ADw-x+AD4 y"`, `"cmd /c +ADw-x+AD4- y"`} {
		if !got[want] {
			t.Errorf("no pattern %s in %v", want, r.Patterns)
		}
	}
	if !strings.Contains(r.Yar, "iconv") {
		t.Errorf("the rule does not say which pattern follows iconv:\n%s", r.Yar)
	}
	// Python leaves < and > as they are: its form is the string itself, which is no pattern.
	if notes := r.notes("pipeline/unchanged"); len(notes) != 1 {
		t.Errorf("want one note for the form that is the string itself, got %q", notes)
	}

	// Python and Perl write # as it is; Perl closes every run, Python only where it must.
	r = genJSON(t, "a#\xe9 b", "utf7(mode=std)")
	got = map[string]bool{}
	for _, p := range r.Patterns {
		got[p.Rendered] = true
	}
	for _, want := range []string{`"a+ACMA6Q b"`, `"a+ACMA6Q- b"`, `"a#+AOk b"`, `"a#+AOk- b"`} {
		if !got[want] {
			t.Errorf("no pattern %s in %v", want, r.Patterns)
		}
	}
	for _, encoder := range []string{"iconv", "Python", "Perl"} {
		if !strings.Contains(r.Yar, encoder) {
			t.Errorf("the rule does not say which pattern follows %s:\n%s", encoder, r.Yar)
		}
	}
}

// A2: a text key is tried at every key size that holds it, and bits= with key= names one.
func TestTextKeyAtEveryAESSize(t *testing.T) {
	plain := append([]byte("abcdefgh"), 8, 8, 8, 8, 8, 8, 8, 8)
	r := genJSON(t, "abcdefgh", "aes(key=password,bits=256,pad=pkcs7)")
	if want := hexPattern(aesECB(t, zeroPadded("password", 32), plain)); r.ExitCode != ExitOK || len(r.Patterns) != 1 || r.Patterns[0].Rendered != want {
		t.Fatalf("aes(key=password,bits=256): exit %d, %v, want %s: %q", r.ExitCode, r.Patterns, want, r.errors())
	}
	for p, id := range map[string]string{"aes(key=password,pad=pkcs7)": "aes_password_pkcs7_%d", "aes(keys=common,pad=pkcs7)": "aes_common_pkcs7_password_%d"} {
		r = genJSON(t, "abcdefgh", p)
		for _, n := range []int{16, 24, 32} {
			if want, got := hexPattern(aesECB(t, zeroPadded("password", n), plain)), r.pattern(fmt.Sprintf(id, n*8)); got != want {
				t.Errorf("%s: password as an AES-%d key is %q, want %s (%s)", p, n*8, got, want, r.ids())
			}
		}
	}
	if r = genJSON(t, "abcdefgh", "aes(key=password,bits=128,pad=pkcs7)"); len(r.Patterns) != 1 {
		t.Errorf("aes(key=password,bits=128): %d patterns, want 1", len(r.Patterns))
	}
	if r = genJSON(t, "abcdefgh", "aes(key=hex:"+strings.Repeat("00", 33)+")"); r.ExitCode != ExitInvalid {
		t.Errorf("a key of 33 bytes: exit %d, want it refused", r.ExitCode)
	}
}

// A3: a published key of one AES size is not filled with zero bytes into a key of another.
func TestPublishedKeysKeepTheirSize(t *testing.T) {
	r := genJSON(t, "abcdefgh", "aes(keys=common,bits=192,pad=pkcs7)")
	for _, tag := range []string{"yellowsub", "sixteen", "sp800a128", "sp800a256"} {
		if strings.Contains(r.ids(), tag) {
			t.Errorf("bits=192 tries %s, which is not a 192-bit key: %s", tag, r.ids())
		}
	}
	for _, tag := range []string{"sp800a192", "password", "changeme"} {
		if !strings.Contains(r.ids(), tag) {
			t.Errorf("bits=192 does not try %s: %s", tag, r.ids())
		}
	}
	r = genJSON(t, "abcdefgh", "aes(keys=common,bits=256,pad=pkcs7)")
	if strings.Contains(r.ids(), "sp800a192") || strings.Contains(r.ids(), "yellowsub") || !strings.Contains(r.ids(), "sp800a256") {
		t.Errorf("bits=256 should try sp800a256 and neither sp800a192 nor yellowsub: %s", r.ids())
	}
	r = genJSON(t, "abcdefgh", "aes(keys=common,pad=pkcs7)")
	plain := append([]byte("abcdefgh"), 8, 8, 8, 8, 8, 8, 8, 8)
	if want, got := hexPattern(aesECB(t, []byte("YELLOW SUBMARINE"), plain)), r.pattern("yellowsub"); got != want {
		t.Errorf("yellowsub is %q, want it once, as the 128-bit key it is: %s (%s)", got, want, r.ids())
	}
	// A key somebody names together with a size is theirs to fill.
	if r = genJSON(t, "abcdefgh", `aes(key="YELLOW SUBMARINE",bits=256,pad=pkcs7)`); r.ExitCode != ExitOK || len(r.Patterns) != 1 {
		t.Errorf("key= with bits=256: exit %d, %d patterns, want 1: %q", r.ExitCode, len(r.Patterns), r.errors())
	}
}

// A4: a C string encrypted with its terminator under PKCS#7 padding, as strlen+1 gives.
func TestPadWithTerminatorThenPKCS7(t *testing.T) {
	key := []byte("YELLOW SUBMARINE")
	plain := append([]byte("abcdefgh\x00"), 7, 7, 7, 7, 7, 7, 7)
	want := hexPattern(aesECB(t, key, plain))
	r := genJSON(t, "abcdefgh", `aes(key="YELLOW SUBMARINE",pad=nulpkcs7)`)
	if r.ExitCode != ExitOK || len(r.Patterns) != 1 || r.Patterns[0].Rendered != want {
		t.Fatalf("pad=nulpkcs7: exit %d, %v, want %s: %q", r.ExitCode, r.Patterns, want, r.errors())
	}
	for _, p := range []string{`aes(key="YELLOW SUBMARINE",pad=all)`, `aes(key="YELLOW SUBMARINE",pad=all,mode=cbc)`} {
		if r = genJSON(t, "abcdefgh", p); r.pattern("nulpkcs7") != want {
			t.Errorf("%s has no pattern for the string with its terminator and PKCS#7 padding: %s", p, r.ids())
		}
	}
	// A string that fills its block with the terminator gets a whole block of padding.
	plain = append([]byte("abcdefghijklmno\x00"), make([]byte, 16)...)
	for i := 16; i < 32; i++ {
		plain[i] = 16
	}
	if r = genJSON(t, "abcdefghijklmno", `aes(key="YELLOW SUBMARINE",pad=nulpkcs7)`); len(r.Patterns) != 1 || r.Patterns[0].Rendered != hexPattern(aesECB(t, key, plain)) {
		t.Errorf("pad=nulpkcs7 on 15 bytes: %v", r.Patterns)
	}
}

// A5: with kdf= a key set that holds no passwords is refused; it gave the empty password
// alone under five different names.
func TestKDFRefusesSetsWithoutPasswords(t *testing.T) {
	for _, set := range []string{"null", "ff", "seq", "ascii", "rand", "default"} {
		r := genJSON(t, "abcdefgh", "aes(keys="+set+",kdf=md5)")
		if errs := r.errors(); r.ExitCode != ExitInvalid || len(errs) != 1 || !strings.Contains(errs[0], "password") {
			t.Errorf("aes(keys=%s,kdf=md5): exit %d, want it refused: the set holds no passwords, got %q", set, r.ExitCode, errs)
		}
	}
	for _, p := range []string{"aes(kdf=md5)", "aes(keys=common,kdf=md5)", "aes(keys=all,kdf=md5)", "aes(key=hunter2,kdf=md5)"} {
		if r := genJSON(t, "abcdefgh", p); r.ExitCode != ExitOK {
			t.Errorf("%s: exit %d, want it accepted: %q", p, r.ExitCode, r.errors())
		}
	}
}

// A6: a digest gives a key of every size it fills, the first 16 bytes of SHA-256 too.
func TestDigestCutToEveryKeySize(t *testing.T) {
	plain := append([]byte("abcdefgh"), 8, 8, 8, 8, 8, 8, 8, 8)
	sum := sha256.Sum256([]byte("password"))
	r := genJSON(t, "abcdefgh", "aes(keys=common,kdf=sha256,pad=pkcs7)")
	for _, n := range []int{16, 24, 32} {
		if want, got := hexPattern(aesECB(t, sum[:n], plain)), r.pattern(fmt.Sprintf("password_sha256_%d", n*8)); got != want {
			t.Errorf("SHA-256 of password as an AES-%d key is %q, want %s (%s)", n*8, got, want, r.ids())
		}
	}
	if r = genJSON(t, "abcdefgh", "aes(keys=common,kdf=sha256,bits=128,pad=pkcs7)"); len(r.Patterns) != 14 {
		t.Errorf("bits=128: %d patterns, want 14, one for each password", len(r.Patterns))
	}
	if r = genJSON(t, "abcdefgh", "aes(keys=common,kdf=sha1,pad=pkcs7)"); len(r.Patterns) != 14 || !strings.Contains(r.ids(), "password_sha1_128") {
		t.Errorf("kdf=sha1: %d patterns, want 14, each a 128-bit key, the one size SHA-1 fills: %s", len(r.Patterns), r.ids())
	}
}
