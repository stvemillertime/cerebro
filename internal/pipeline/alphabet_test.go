package pipeline

import (
	"bytes"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

func familyAlphabets() map[string]transform.Alphabet {
	out := map[string]transform.Alphabet{}
	for _, a := range transform.Base64Alphabets() {
		if a.Family != "" {
			out[a.Name] = a
		}
	}
	return out
}

// Cerebro holds no keys, chains or transforms of single malware families. The base64
// alphabets that reports give for a family resolve by name, and no set uses them, all
// included.
func TestNoFamilyData(t *testing.T) {
	alpha := familyAlphabets()
	if len(alpha) == 0 {
		t.Fatal("no alphabets from reports")
	}
	for _, s := range sets.All() {
		if strings.Contains(s.Name, "famil") {
			t.Errorf("there is a set %s", s.Name)
		}
		for _, text := range s.Pipelines {
			pl, err := Resolve(text)
			if err != nil {
				t.Errorf("set %s: %s: %v", s.Name, text, err)
				continue
			}
			for _, st := range pl.Steps {
				if _, ok := alpha[st.Params.Str("alphabet")]; ok || st.Params.Str("keys") == "families" {
					t.Errorf("set %s holds family data: %s", s.Name, text)
				}
			}
		}
	}
	for _, k := range transform.KeySets {
		if strings.Contains(k.Name, "famil") || strings.Contains(k.Desc, "famil") {
			t.Errorf("the key set %s is about families", k.Name)
		}
	}
	for _, tr := range transform.All() {
		if tr.Family == "family" {
			t.Errorf("%s is a transform of one malware family", tr.ID)
		}
	}
	for _, gone := range []string{"rc4(keys=families)", "xorkey(keys=families)", "bloodalchemy(1)", "sqcsvc"} {
		if _, err := Resolve(gone); err == nil {
			t.Errorf("%s resolved, want an error", gone)
		}
	}
	if _, err := sets.Expand("families"); err == nil {
		t.Error("--set families is still there")
	}
	for name := range alpha {
		if _, err := Resolve("base64x(alphabet=" + name + ")"); err != nil {
			t.Errorf("the alphabet %s does not resolve by name: %v", name, err)
		}
	}
}

// Every alphabet from a report names its family and a public source, and has a name that
// is unique and fits an identifier.
func TestFamilyAlphabetsAreSourced(t *testing.T) {
	tagRe := regexp.MustCompile(`^[a-z][a-z0-9]{1,11}$`)
	seen := map[string]bool{}
	for _, c := range transform.CommonKeys {
		if seen[c.Tag] || !tagRe.MatchString(c.Tag) {
			t.Errorf("common key %q: the tag is repeated or not an identifier", c.Tag)
		}
		seen[c.Tag] = true
	}
	for _, s := range transform.KeySets {
		seen[s.Name] = true
	}
	for _, a := range transform.Base64Alphabets() {
		if seen[a.Name] {
			t.Errorf("alphabet name %q is repeated or is also a key tag", a.Name)
		}
		if a.Family == "" {
			continue
		}
		seen[a.Name] = true
		if !tagRe.MatchString(a.Name) || !strings.HasPrefix(a.Ref, "https://") {
			t.Errorf("alphabet %q: needs an identifier for a name and a public source, has %q", a.Name, a.Ref)
		}
	}
}

// Known answers for every alphabet from a report, from an implementation that is not
// Cerebro's: Python's base64 with str.translate. Input: kernel32.dll.
func TestFamilyAlphabetExamples(t *testing.T) {
	in := []byte("kernel32.dll")
	for name := range familyAlphabets() {
		want, ok := familyVectors[name]
		if !ok {
			t.Errorf("alphabet %s has no known answer", name)
			continue
		}
		if got := string(only(t, "base64x(alphabet="+name+",mode=whole)", in)); got != want {
			t.Errorf("alphabet %s: %q, want %q", name, got, want)
		}
	}
	if len(familyAlphabets()) != len(familyVectors) {
		t.Errorf("%d known answers for %d alphabets", len(familyVectors), len(familyAlphabets()))
	}
}

// xorkey takes a key set in place of a key: the generic sets, as the ciphers do, or the
// keys of --keys-file. Nothing in a set is the key of one malware family.
func TestXorkeyKeySets(t *testing.T) {
	defer func() { testFileKeys = nil }()
	in := []byte("kernel32.dll")
	for _, bad := range []string{"xorkey", "xorkey(key=AB,keys=seq)", "xorkey(keys=file)", "xorkey(keys=families)", "xorkey(keys=null)", "xorkey(keys=ff)", "xorkey(keys=nope)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
	same := func(set, tag, key string) {
		t.Helper()
		if got, want := byVariant(t, "xorkey(keys="+set+",phase=first)", in)[tag], values(t, "xorkey(key="+key+",phase=first)", in)[0]; !bytes.Equal(got, want) {
			t.Errorf("xorkey(keys=%s): the key %s gives %x, want %x (the key %s)", set, tag, got, want, key)
		}
	}
	// Counting sequences and typed-in text at 4, 8 and 16 bytes. Two tags with the same
	// bytes are one key: 0123 is hexlc, hexuc and dig0 at 4 bytes.
	const nseq, nascii = 12, 11
	same("seq", "seq1_32", "hex:01020304")
	same("seq", "seq0_64", "hex:0001020304050607")
	same("ascii", "hexlc_32", "0123")
	same("ascii", "hexuc_128", "0123456789ABCDEF")
	for set, want := range map[string]int{"seq": nseq, "ascii": nascii, "default": nseq + nascii} {
		if m := byVariant(t, "xorkey(keys="+set+",phase=first)", in); len(m) != want {
			t.Errorf("xorkey(keys=%s,phase=first): %d patterns, want %d", set, len(m), want)
		}
	}
	// The common keys at their own length, without padding. A key for one cipher only, and a
	// key of one byte repeated (111111), is left out: that one is the xor modifier's work.
	ncommon := 0
	for _, c := range transform.CommonKeys {
		b, _ := transform.ParseKey(c.Key)
		if c.For("xorkey") && bytes.Count(b, b[:1]) != len(b) {
			ncommon++
		}
	}
	common := byVariant(t, "xorkey(keys=common,phase=first)", in)
	if len(common) != ncommon || common["p111111"] != nil || common["sp800a128"] != nil {
		t.Errorf("xorkey(keys=common,phase=first): %d patterns, want %d", len(common), ncommon)
	}
	same("common", "password", "password")
	same("common", "deadbeef", "hex:deadbeef")
	same("common", "cafebabe", "hex:cafebabe")
	same("common", "abcd", "hex:abcd")
	// One key less in all: the password 12345678 is the typed-in key dig1 at 8 bytes.
	all := byVariant(t, "xorkey(keys=all,phase=first)", in)
	if len(all) != nseq+nascii+ncommon-1 || all["dig1_64"] == nil || all["p12345678"] != nil {
		t.Errorf("xorkey(keys=all,phase=first): %d patterns, want %d", len(all), nseq+nascii+ncommon-1)
	}
	// The filler constants are common keys for RC4 too, and for no block cipher.
	if m := byVariant(t, "rc4(keys=common)", in); m["deadbeef"] == nil || m["cafebabe"] == nil {
		t.Error("rc4(keys=common) lacks deadbeef or cafebabe")
	}
	for tag := range byVariant(t, "aes(keys=common)", in) {
		if strings.HasPrefix(tag, "deadbeef") {
			t.Errorf("aes(keys=common) tries the filler constant %s", tag)
		}
	}
	// Every position of the key: a longer buffer under a common key holds one of the patterns.
	buf := values(t, "xorkey(key=hex:deadbeef,phase=first)", []byte("abc"+string(in)+"tail"))[0]
	found := false
	for _, p := range byVariant(t, "xorkey(keys=common)", in) {
		found = found || bytes.Contains(buf, p)
	}
	if !found {
		t.Error("no xorkey(keys=common) pattern matches inside a longer buffer")
	}

	keys, err := transform.ReadKeys(strings.NewReader("s3cr3t\nhex:0102\nAAAA\nZ\n"))
	if err != nil {
		t.Fatal(err)
	}
	testFileKeys = keys
	// The single-byte keys AAAA and Z are the xor modifier's work and are left out.
	m := byVariant(t, "xorkey(keys=file,phase=first)", in)
	if len(m) != 2 || !bytes.Equal(m["f1"], values(t, "xorkey(key=s3cr3t,phase=first)", in)[0]) || !bytes.Equal(m["f2"], values(t, "xorkey(key=hex:0102,phase=first)", in)[0]) {
		t.Errorf("xorkey(keys=file,phase=first): %v", m)
	}
	// Every phase of every key, each under its own name; and the file's keys join any set.
	if m := byVariant(t, "xorkey(keys=file)", in); len(m) != 8 || m["f1_p5"] == nil || m["f2_p1"] == nil {
		t.Errorf("xorkey(keys=file): %d patterns, want 8: %v", len(m), m)
	}
	if m := byVariant(t, "xorkey(keys=seq,phase=first)", in); len(m) != nseq+2 || m["f1"] == nil {
		t.Errorf("xorkey(keys=seq) with a keys file: %d patterns, want %d", len(m), nseq+2)
	}
	// A longer buffer under a file key holds one of the patterns.
	buf = values(t, "xorkey(key=s3cr3t,phase=first)", []byte("abcd"+string(in)+"tail"))[0]
	found = false
	for _, p := range byVariant(t, "xorkey(keys=file)", in) {
		found = found || bytes.Contains(buf, p)
	}
	if !found {
		t.Error("no xorkey(keys=file) pattern matches inside a longer buffer")
	}
	if _, err := ResolveWithKeys("xorkey(keys=file)", keys[2:]); err == nil {
		t.Error("xorkey(keys=file) with only single-byte keys resolved, want an error")
	}
}

// LOWZERO: the obfuscated C2 field of the configuration that Recorded Future's Insikt
// Group publishes with its decoding script, and the plain text the script gives for it:
// base64 under the alphabet, then every byte inverted.
func TestLowzeroAlphabetAgainstReport(t *testing.T) {
	field, _ := hex.DecodeString("8ecb9db28e94b9b28ecb9db2c7aacaa58887a8b4c7a98994908acc92ac8cc7c99199b4ad86c6cc93a6c8c7c9b5c88eb2a68c8eadb5b1bc9bac99ccc9868c8985918ccdb2b5c6b79288cda8b0")
	plain := "45.77.45.222\t110\tstatic-global-s-msn-com.akamaized.net\t\x01\t"
	not := func(b []byte) []byte {
		out := make([]byte, len(b))
		for i, c := range b {
			out[i] = ^c
		}
		return out
	}
	whole := not(only(t, "base64x(alphabet=lowzero,mode=whole)", []byte(plain)))
	if !bytes.Equal(whole, field) {
		t.Errorf("LOWZERO field: %x, want %x", whole, field)
	}
	found := false
	for _, p := range values(t, "base64x(alphabet=lowzero)", []byte("static-global-s-msn-com")) {
		found = found || bytes.Contains(field, not(p))
	}
	if !found {
		t.Error("no LOWZERO pattern for part of the C2 field matches inside the field")
	}
}

// familyVectors: see TestFamilyAlphabetExamples.
var familyVectors = map[string]string{
	"siesta":     "Aq5mB+5QhndS9bVQ",
	"seinup":     "T0QsVfQoHtGp9FAo",
	"roadsweep":  "jfObkvOV8c4Xi2aV",
	"lowzero":    "SfHZJ9Hl8k5MnuKl",
	"darkgate":   "GIitS4ijsMQD90Fj",
	"darkgate46": "=qWl+aWowmCgp0Ko",
	"astarion":   "ywTsxhTRLtbozIrR",
	"bs2005":     "a2VybmVsMzIuZGxs",
}

// Encoded data that the reports themselves print, or that their authors publish.
func TestFamilyPublishedVectors(t *testing.T) {
	for _, c := range []struct{ step, in, want, source string }{
		// The value of the callback parameter in FireEye's example URL, and the text it decodes to (Python, base64 with the alphabet translated).
		{"base64x(alphabet=seinup,mode=whole)", "MY_COMPUTER_NAME[F]:192.168.1.1{1}", "6QeZky42OCQOLQuZ6dC2LQ7F56iAv6GpH6S+w8npH5oAZk==", "FireEye, Trojan.APT.Seinup"},
		// The first characters of encoded_shellcode in the Lua script Huntress publishes, and the bytes they decode to.
		{"base64x(alphabet=astarion,mode=whole)", raw("5731c0b90a000000534883ec78488d7c2448f3ab488d7c24"), "TtlZoCiZZZXONbBRkGdM3EDb86SbeVqf", "Huntress, AstarionRAT"},
	} {
		if got := string(only(t, c.step, []byte(c.in))); got != c.want {
			t.Errorf("%s: %s gives %q, want %q", c.source, c.step, got, c.want)
		}
	}
}

func raw(s string) string {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
