package pipeline

import (
	"bytes"
	"crypto/rc4"
	"encoding/base64"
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

// Family data is opt-in. No set but families (and all, which is
// every set together) reaches a family alphabet, a family key or a
// family transform, and the key set all holds no family key.
func TestFamilyDataIsOptIn(t *testing.T) {
	alpha := familyAlphabets()
	if len(alpha) == 0 || len(transform.FamilyKeys) == 0 {
		t.Fatalf("%d family alphabets, %d family keys", len(alpha), len(transform.FamilyKeys))
	}
	used := map[string]bool{}
	for _, s := range sets.All() {
		if s.Name == "all" { // every other set together, families included
			continue
		}
		for _, text := range s.Pipelines {
			pl, err := Resolve(text)
			if err != nil {
				t.Errorf("set %s: %s: %v", s.Name, text, err)
				continue
			}
			for _, st := range pl.Steps {
				a, keys := st.Params.Str("alphabet"), st.Params.Str("keys")
				_, isFamily := alpha[a]
				if isFamily || keys == "families" || st.T.Family == "family" {
					if s.Name != "families" {
						t.Errorf("set %s holds family data: %s", s.Name, text)
					}
					used[a], used[st.T.ID+" "+keys], used[st.T.ID] = true, true, true
				}
			}
		}
	}
	for name := range alpha {
		if !used[name] {
			t.Errorf("the families set lacks the alphabet %s", name)
		}
	}
	for _, want := range []string{"rc4 families", "xorkey families"} {
		if !used[want] {
			t.Errorf("the families set lacks %s", want)
		}
	}
	for _, tr := range transform.All() {
		if tr.Family == "family" && !used[tr.ID] {
			t.Errorf("the families set lacks %s", tr.ID)
		}
	}

	in := []byte("kernel32.dll")
	fam, all := byVariant(t, "rc4(keys=families)", in), byVariant(t, "rc4(keys=all)", in)
	if len(fam) == 0 {
		t.Fatal("rc4(keys=families) gives no pattern")
	}
	for tag, b := range fam {
		for other, x := range all {
			if tag == other || bytes.Equal(b, x) {
				t.Errorf("the key set all holds the family key %s (as %s)", tag, other)
			}
		}
	}
	for _, k := range transform.KeySets {
		if k.Name == "all" && strings.Contains(k.Desc, "famil") {
			t.Error("the key set all is described as holding family keys")
		}
	}
}

// Every family alphabet and key names its family and a public source, and has a tag that
// is unique and fits an identifier.
func TestFamilyEntriesAreSourced(t *testing.T) {
	tagRe := regexp.MustCompile(`^[a-z][a-z0-9]{1,11}$`)
	seen := map[string]bool{}
	for _, c := range transform.CommonKeys {
		seen[c.Tag] = true
	}
	for _, s := range transform.KeySets {
		seen[s.Name] = true
	}
	check := func(kind, tag, family, ref string) {
		if seen[tag] || !tagRe.MatchString(tag) {
			t.Errorf("%s %q: the name is repeated or not an identifier", kind, tag)
		}
		seen[tag] = true
		if family == "" || !strings.HasPrefix(ref, "https://") {
			t.Errorf("%s %q: needs a family and a public source, has %q and %q", kind, tag, family, ref)
		}
	}
	for _, a := range transform.Base64Alphabets() {
		if a.Family != "" {
			check("alphabet", a.Name, a.Family, a.Ref)
		} else if seen[a.Name] {
			t.Errorf("alphabet name %q is also a key tag", a.Name)
		}
	}
	for _, k := range transform.FamilyKeys {
		check("key", k.Tag, k.Family, k.Source)
		b, err := transform.ParseKey(k.Key)
		if err != nil {
			t.Errorf("key %q: %v", k.Tag, err)
		}
		switch k.Only {
		case "rc4":
		case "xorkey":
			if len(b) < 2 || bytes.Count(b, b[:1]) == len(b) {
				t.Errorf("key %q is a single-byte XOR key: that is the xor modifier", k.Tag)
			}
		default:
			t.Errorf("key %q: Only is %q, want rc4 or xorkey", k.Tag, k.Only)
		}
	}
}

// Known answers for every family alphabet and key, from implementations that are not
// Cerebro's: Python's base64 with str.translate for the alphabets, and for the keys a
// plain XOR loop and RC4 written out in Python from its definition, checked against
// OpenSSL for the 16-byte keys. Input: kernel32.dll.
func TestFamilyExamples(t *testing.T) {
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
	got := map[string]map[string][]byte{"rc4": byVariant(t, "rc4(keys=families)", in), "xorkey": byVariant(t, "xorkey(keys=families,phase=first)", in)}
	for _, k := range transform.FamilyKeys {
		want, ok := familyVectors[k.Tag]
		if !ok {
			t.Errorf("key %s has no known answer", k.Tag)
			continue
		}
		if g := hex.EncodeToString(got[k.Only][k.Tag]); g != want {
			t.Errorf("key %s: %s gives %s, want %s", k.Tag, k.Only, g, want)
		}
	}
	if n := len(familyAlphabets()) + len(transform.FamilyKeys); n != len(familyVectors) {
		t.Errorf("%d known answers for %d family entries", len(familyVectors), n)
	}
}

// xorkey takes a key set in place of a key: the family keys, or the keys of --keys-file.
func TestXorkeyKeySets(t *testing.T) {
	defer transform.SetFileKeys(nil)
	in := []byte("kernel32.dll")
	for _, bad := range []string{"xorkey", "xorkey(key=AB,keys=families)", "xorkey(keys=file)", "xorkey(keys=all)", "xorkey(keys=nope)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
	nfam := 0
	for _, k := range transform.FamilyKeys {
		if k.Only == "xorkey" {
			nfam++
		}
	}
	if m := byVariant(t, "xorkey(keys=families,phase=first)", in); len(m) != nfam {
		t.Errorf("xorkey(keys=families,phase=first): %d patterns for %d keys", len(m), nfam)
	}

	keys, err := transform.ReadKeys(strings.NewReader("s3cr3t\nhex:0102\nAAAA\nZ\n"))
	if err != nil {
		t.Fatal(err)
	}
	transform.SetFileKeys(keys)
	// The single-byte keys AAAA and Z are the xor modifier's work and are left out.
	m := byVariant(t, "xorkey(keys=file,phase=first)", in)
	if len(m) != 2 || !bytes.Equal(m["f1"], values(t, "xorkey(key=s3cr3t,phase=first)", in)[0]) || !bytes.Equal(m["f2"], values(t, "xorkey(key=hex:0102,phase=first)", in)[0]) {
		t.Errorf("xorkey(keys=file,phase=first): %v", m)
	}
	// Every phase of every key, each under its own name; and the file's keys join the family keys.
	if m := byVariant(t, "xorkey(keys=file)", in); len(m) != 8 || m["f1_p5"] == nil || m["f2_p1"] == nil {
		t.Errorf("xorkey(keys=file): %d patterns, want 8: %v", len(m), m)
	}
	if m := byVariant(t, "xorkey(keys=families,phase=first)", in); len(m) != nfam+2 || m["f1"] == nil {
		t.Errorf("xorkey(keys=families) with a keys file: %d patterns, want %d", len(m), nfam+2)
	}
	// A longer buffer under a file key holds one of the patterns.
	buf := values(t, "xorkey(key=s3cr3t,phase=first)", []byte("abcd"+string(in)+"tail"))[0]
	found := false
	for _, p := range byVariant(t, "xorkey(keys=file)", in) {
		found = found || bytes.Contains(buf, p)
	}
	if !found {
		t.Error("no xorkey(keys=file) pattern matches inside a longer buffer")
	}
	transform.SetFileKeys(keys[2:])
	if _, err := Resolve("xorkey(keys=file)"); err == nil {
		t.Error("xorkey(keys=file) with only single-byte keys resolved, want an error")
	}
}

// bloodalchemyDecrypt is the decryption function Elastic Security Labs publishes for
// BLOODALCHEMY: the first byte of an entry is the key.
func bloodalchemyDecrypt(e []byte) []byte {
	key, out := e[0], make([]byte, len(e)-1)
	for i := range out {
		out[i] = key ^ e[i+1]
		key += key<<(i%5+1) | key>>(7-i%5)
	}
	return out
}

// sqcsvcDecrypt is the Python function Lexfo publishes to decrypt captured SQCSVC traffic.
func sqcsvcDecrypt(data []byte) []byte {
	out := make([]byte, len(data))
	for j, car := range data {
		for i := 5423; i >= 1870; i -= 187 {
			k := byte(i % 256)
			car = k ^ (car + k)
		}
		out[j] = car
	}
	return out
}

func TestFamilyTransforms(t *testing.T) {
	value := []byte("VirtualAllocEx\x00\xff\x80")
	pats := byVariant(t, "bloodalchemy(1-255)", value)
	if len(pats) != 255 {
		t.Fatalf("bloodalchemy(1-255): %d patterns, want 255", len(pats))
	}
	for name, p := range pats {
		if len(p) != len(value)+1 || !bytes.Equal(bloodalchemyDecrypt(p), value) {
			t.Fatalf("bloodalchemy %s: Elastic's function does not give the string back from %x", name, p)
		}
	}
	// An entry that only starts with the string still holds the pattern: it is a prefix.
	if long, short := only(t, "bloodalchemy(0x9b)", []byte("%AppData%\\x")), only(t, "bloodalchemy(0x9b)", []byte("%AppData%")); !bytes.HasPrefix(long, short) {
		t.Errorf("bloodalchemy: %x is not a prefix of %x", short, long)
	}
	if _, err := Resolve("bloodalchemy(0)"); err == nil {
		t.Error("bloodalchemy(0) resolved: the key 0 never changes and leaves the string plain")
	}

	// SQCSVC is a substitution of single bytes, so the pattern matches at any offset.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	if enc := only(t, "sqcsvc", all); !bytes.Equal(sqcsvcDecrypt(enc), all) {
		t.Errorf("sqcsvc: Lexfo's function does not give the bytes back from %x", enc)
	}
	buf := only(t, "sqcsvc", []byte("0000000B\x0230\x02\"cmd.exe\" /c \"ping -n 1 host\"\x02"))
	if !bytes.Contains(buf, only(t, "sqcsvc", []byte("cmd.exe"))) {
		t.Error("sqcsvc does not match inside a longer buffer")
	}
	for _, id := range []string{"bloodalchemy", "sqcsvc"} {
		tr, _ := transform.Get(id)
		if tr == nil || tr.Family != "family" || tr.Limits == "" || len(tr.Refs) == 0 || !strings.HasPrefix(tr.Refs[0], "https://") {
			t.Errorf("%s: needs the family family, Limits and a public source", id)
		}
	}
}

// The fixed chains of the families set, each against the decoder its report publishes.
func TestFamilyChains(t *testing.T) {
	in := []byte("http://example.com/a.php")
	// LCPDot, JPCERT/CC: base64-decode, then chr((ord(i) ^ 0x25) - 0x7a).
	enc := only(t, "add(0x7a) | xorb(0x25) | base64x(mode=whole)", in)
	dec, err := base64.StdEncoding.DecodeString(string(enc))
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range dec {
		dec[i] = (b ^ 0x25) - 0x7a
	}
	if !bytes.Equal(dec, in) {
		t.Errorf("LCPDot chain: JPCERT's decoder gives %q", dec)
	}

	// LOWZERO: the obfuscated C2 field of the configuration that Recorded Future's Insikt
	// Group publishes with its decoding script, and the plain text the script gives for it.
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

	// LOWKEY: XOR 0x77 then RC4, or RC4 then XOR 0x77: the same bytes either way.
	r, _ := rc4.NewCipher([]byte("CreateThread"))
	want := make([]byte, len(in))
	for i, b := range in {
		want[i] = b ^ 0x77
	}
	r.XORKeyStream(want, want)
	got := only(t, "rc4(key=CreateThread)", in) // the chain's xor(0x77) is the modifier, applied by YARA-X
	for i := range got {
		got[i] ^= 0x77
	}
	if !bytes.Equal(got, want) {
		t.Errorf("LOWKEY chain: %x, want %x", got, want)
	}
	for _, chain := range []string{"add(0x7a) | xorb(0x25) | base64", "base64x(alphabet=lowzero) | xor(0xff)", "rc4(key=CreateThread) | xor(0x77)"} {
		ok := false
		for _, p := range setPipelines(t, "families") {
			ok = ok || p == chain
		}
		if !ok {
			t.Errorf("the families set lacks %s", chain)
		}
	}
}

// familyVectors: see TestFamilyExamples. Alphabets as text, keys as hex.
var familyVectors = map[string]string{
	"siesta":       "Aq5mB+5QhndS9bVQ",
	"seinup":       "T0QsVfQoHtGp9FAo",
	"roadsweep":    "jfObkvOV8c4Xi2aV",
	"lowzero":      "SfHZJ9Hl8k5MnuKl",
	"darkgate":     "GIitS4ijsMQD90Fj",
	"darkgate46":   "=qWl+aWowmCgp0Ko",
	"astarion":     "ywTsxhTRLtbozIrR",
	"bs2005":       "a2VybmVsMzIuZGxs",
	"raccoon":      "625d19bf172f9fd0ac275037",
	"pebbledash":   "d7452b42a728d71b99576f11",
	"memload":      "ec3523d3c1b5619849f05a54",
	"kimsukyc2":    "7bae0405733f4c73b9af4345",
	"quarterrig":   "1bf34f2b5fa38944fe9210ff",
	"mykload":      "42bbd7ceea9db38158e58687",
	"tdilocker":    "2414158ac48060d86b1d67f6",
	"canonstager":  "8e5f1724a536fde1906b6b88",
	"canonstager2": "59f8af7e78668846b377cbec",
	"lazarusswf":   "dbaea51ef5fddbb6d70342a2",
	"roadsweeprc4": "eae7f0cc4dddf7b489746613",
	"grunt":        "2e2c285a202b017916362925",
	"icefog":       "41430c30402c035a465c555b",
	"icefog2":      "4d4f2c4425126d17175b055c",
	"applejeus":    "260a0848320556090d10435a",
	"zohomurk":     "1a12070700155c435b0d041b",
	"crazy":        "283733343c2f6173743d2f3e",
	"phantompulse": "9c19fc2ebaad48d7c929ea15",
	"rtlshare64":   "5f04145c565f550619505c0f",
	"rtlshare86":   "58041658030d55004a530e5b",
	"claimloader":  "6a67716a646e30362f666f68",
	"pinhole":      "745e4b497a570a15315f554b",
	"antino":       "c0a8d9a3cea198ff85a9c7a1",
	"careto":       "14750d7e1a7c4c225174137c",
	"blindeagle":   "e37bfa70ed72bb2ca67ae472",
}

// Encoded data that the reports themselves print, or that their authors publish.
func TestFamilyPublishedVectors(t *testing.T) {
	for _, c := range []struct{ step, in, want, source string }{
		// The value of the callback parameter in FireEye's example URL, and the text it decodes to (Python, base64 with the alphabet translated).
		{"base64x(alphabet=seinup,mode=whole)", "MY_COMPUTER_NAME[F]:192.168.1.1{1}", "6QeZky42OCQOLQuZ6dC2LQ7F56iAv6GpH6S+w8npH5oAZk==", "FireEye, Trojan.APT.Seinup"},
		// The first characters of encoded_shellcode in the Lua script Huntress publishes, and the bytes they decode to.
		{"base64x(alphabet=astarion,mode=whole)", raw("5731c0b90a000000534883ec78488d7c2448f3ab488d7c24"), "TtlZoCiZZZXONbBRkGdM3EDb86SbeVqf", "Huntress, AstarionRAT"},
		// A request from the QUARTERRIG report with the plain text the report shows for it.
		{"rc4(key=kusfhuh7874358768HGBJBHeyg3787ycbh) | base64x(mode=whole)", `{"session_id":"1bzwcadk5i11stbgsi8m45u3tmvqblrrq6bgah1nj1mw3zadfjq5n7","method":"recv","salt":"nxfxpmc88cksfu0mogrp"}`,
			"C7ROIEm80xm+qRX3uP/5eOXEmgU0obmjMdgUzWAi/tpiCK+V+j1bILvi67wAjTPdJchYAMvmfa2E1q/QuCLGmIVh1uDvO6LJAFumgOl4o4w+fcWnnD9QEL19uCFod8qnGqx6H6DzhiO5lcipXOQnc17IeAML", "CERT.PL, QUARTERRIG"},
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
