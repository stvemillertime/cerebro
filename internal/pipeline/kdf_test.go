package pipeline

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// A key derived with a plain digest is the published digest of the password: the vectors
// are those of RFC 1321 (MD5) and FIPS 180-4 (SHA-1, SHA-256), cut to the key size.
func TestKDFPublishedDigests(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	for _, tc := range []struct{ derived, variant, raw string }{
		{"rc4(key=abc,kdf=md5)", "md5", "rc4(key=hex:900150983cd24fb0d6963f7d28e17f72)"},
		{"rc4(key=abc,kdf=sha1)", "sha1", "rc4(key=hex:a9993e364706816aba3e25717850c26c9cd0d89d)"},
		{"rc4(key=abc,kdf=sha256)", "sha256", "rc4(key=hex:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad)"},
		{"rc4(kdf=md5)", "empty_md5", "rc4(key=hex:d41d8cd98f00b204e9800998ecf8427e)"},
		{"rc4(kdf=sha1)", "empty_sha1", "rc4(key=hex:da39a3ee5e6b4b0d3255bfef95601890afd80709)"},
		{"aes(kdf=sha256,bits=256,pad=none)", "empty_sha256", "aes(key=hex:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,pad=none)"},
		{"aes(key=abc,kdf=md5,pad=none)", "md5_128", "aes(key=hex:900150983cd24fb0d6963f7d28e17f72,pad=none)"},
		{"aes(key=abc,kdf=sha1,pad=none)", "sha1_128", "aes(key=hex:a9993e364706816aba3e25717850c26c,pad=none)"}, // the first 16 bytes
		{"aes(key=abc,kdf=sha256,bits=256,pad=none)", "sha256", "aes(key=hex:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad,pad=none)"},
		{"aes(key=abc,kdf=sha256,bits=128,pad=none)", "sha256", "aes(key=hex:ba7816bf8f01cfea414140de5dae2223,pad=none)"},
		{"aes(key=abc,kdf=sha256,bits=192,pad=none)", "sha256", "aes(key=hex:ba7816bf8f01cfea414140de5dae2223b00361a396177a9c,pad=none)"},
		{"des(key=abc,kdf=md5,pad=none)", "md5", "des(key=hex:900150983cd24fb0,pad=none)"},
		{"chacha20(key=abc,kdf=sha256)", "sha256", "chacha20(key=hex:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad)"},
	} {
		m := byVariant(t, tc.derived, in)
		if got, want := m[tc.variant], only(t, tc.raw, in); len(m) != 1 || !bytes.Equal(got, want) {
			t.Errorf("%s: variants %v, %q = %x, want %x as %s gives", tc.derived, names(m), tc.variant, got, want, tc.raw)
		}
	}
}

func names(m map[string][]byte) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// CryptDeriveKey, against the table of test_key_derivation in Wine's
// dlls/rsaenh/tests/rsaenh.c, which records what the Microsoft enhanced and AES providers
// return. Test i hashes the 512 bytes i, i+1, … and encrypts the first 4 of them with the
// derived key: block ciphers in CBC with a zero IV and PKCS#7 padding.
func TestKDFCryptDeriveKeyAgainstWine(t *testing.T) {
	for _, tc := range []struct {
		i             int
		step, variant string
		want          string
	}{
		{24, "des(mode=cbc,pad=pkcs7", "capimd5", "F375CC7C6C0BCF93"},
		{25, "des3(mode=cbc,pad=pkcs7", "capimd5_128", "5170E0B7000D3E21"},
		{26, "des3(mode=cbc,pad=pkcs7", "capimd5_192", "582375253F8825EB"},
		{28, "rc4(", "capimd5", "C44CD2F1"},
		{33, "aes(mode=cbc,pad=pkcs7,bits=128", "capimd5", "976692026DEC33F84E821120C7E2E6E8"},
		{34, "aes(mode=cbc,pad=pkcs7,bits=192", "capimd5", "9BDA73F4F3069307C932F1D8D496D17D"},
		{35, "aes(mode=cbc,pad=pkcs7,bits=256", "capimd5", "2A0FE9A96F537C9E07E6C3C915997CA8"},
		{36, "des(mode=cbc,pad=pkcs7", "capisha1", "D4D8AA44AC5E0B8D"},
		{37, "des3(mode=cbc,pad=pkcs7", "capisha1_128", "D81CBC6C92D309BF"},
		{38, "des3(mode=cbc,pad=pkcs7", "capisha1_192", "BD585A8898F8699A"},
		{40, "rc4(", "capisha1", "7A343D3C"},
		{45, "aes(mode=cbc,pad=pkcs7,bits=128", "capisha1", "39CBAFD78B754A3BD20E0DB164578858"},
		{46, "aes(mode=cbc,pad=pkcs7,bits=192", "capisha1", "A91383CA21A2F0BE13BC55043808A9C4"},
		{47, "aes(mode=cbc,pad=pkcs7,bits=256", "capisha1", "E16CA8540E24676DCAA2FE84F09B7866"},
	} {
		data := make([]byte, 512)
		for j := range data {
			data[j] = byte(j + tc.i)
		}
		sep := ","
		if strings.HasSuffix(tc.step, "(") {
			sep = ""
		}
		step := tc.step + sep + "kdf=capi,key=hex:" + hex.EncodeToString(data) + ")"
		if got := byVariant(t, step, data[:4])[tc.variant]; !bytes.Equal(got, unhex(t, tc.want)) {
			t.Errorf("Wine test %d, %skdf=capi) %s = %x, want %s", tc.i, tc.step+sep, tc.variant, got, tc.want)
		}
	}
}

// EVP_BytesToKey without salt, against `openssl enc -nosalt -k`: the key, and in CBC the
// IV that comes out of the same derivation.
func TestKDFAgainstOpenSSL(t *testing.T) {
	needTool(t, "openssl")
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	type c struct {
		step, variant, name string
		extra               []string
	}
	var ciphers []c
	for _, bits := range []int{128, 192, 256} {
		for _, mode := range []string{"ecb", "cbc"} {
			ciphers = append(ciphers, c{fmt.Sprintf("aes(mode=%s,pad=pkcs7,bits=%d,", mode, bits), "", fmt.Sprintf("-aes-%d-%s", bits, mode), nil})
		}
	}
	ciphers = append(ciphers,
		c{"des(mode=ecb,pad=pkcs7,", "", "-des-ecb", legacy}, c{"des(mode=cbc,pad=pkcs7,", "", "-des-cbc", legacy},
		c{"des3(mode=ecb,pad=pkcs7,", "_192", "-des-ede3", nil}, c{"des3(mode=cbc,pad=pkcs7,", "_192", "-des-ede3-cbc", nil},
		c{"des3(mode=ecb,pad=pkcs7,", "_128", "-des-ede", nil}, c{"des3(mode=cbc,pad=pkcs7,", "_128", "-des-ede-cbc", nil},
		c{"blowfish(mode=cbc,pad=pkcs7,", "", "-bf-cbc", legacy},
		c{"rc4(", "", "-rc4", legacy})
	in := []byte("CreateRemoteThreadEx|VirtualAllocEx")
	compared := 0
	for _, ci := range ciphers {
		for _, md := range []string{"md5", "sha256"} {
			for _, pw := range []string{"password", "hunter2", ""} {
				args := append([]string{ci.name, "-nosalt", "-md", md, "-k", pw}, ci.extra...)
				want, ok := openssl(t, in, args...)
				if !ok {
					t.Logf("openssl %s -md %s -k %q does not run here, not compared", ci.name, md, pw)
					continue
				}
				step, variant := ci.step+"kdf=evp,key="+pw+")", "evp"+md+ci.variant
				if pw == "" {
					step, variant = ci.step+"kdf=evp)", "empty_"+variant
				}
				if got := byVariant(t, step, in)[variant]; !bytes.Equal(got, want) {
					t.Errorf("%s %s = %x, openssl %s -nosalt -md %s -k %q gives %x", step, variant, got, ci.name, md, pw, want)
				}
				compared++
			}
		}
	}
	t.Logf("%d ciphertexts compared with openssl", compared)
	if compared < 40 {
		t.Errorf("only %d comparisons ran", compared)
	}
}

func TestKDFKeySets(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	passwords := 1 // the empty one
	for _, c := range transform.CommonKeys {
		if c.Password {
			passwords++
		}
		if want := strings.Contains(" password p123456 p12345678 p123456789 qwerty abc123 p111111 admin letmein p12345 aa123456 p1234567890 pass123 admin123 secret key test changeme ", " "+c.Tag+" "); c.Password != want {
			t.Errorf("common key %s: Password is %v; the passwords are the typed-in words, not the example keys and filler constants", c.Tag, c.Password)
		}
	}
	if passwords != 19 {
		t.Errorf("%d passwords, want 19", passwords)
	}
	for step, want := range map[string]int{
		"aes(kdf=md5,pad=none)":               1,
		"aes(key=abc,kdf=sha256,pad=none)":    3, // a digest is cut to each key size it fills
		"aes(key=abc,kdf=sha1,pad=none)":      1,
		"des3(key=abc,kdf=sha256,pad=none)":   2,
		"aes(keys=common,kdf=md5,pad=none)":   passwords,
		"aes(keys=all,kdf=md5,pad=none)":      passwords,
		"aes(keys=common,kdf=all,pad=none)":   passwords * 13, // md5, sha1, sha256; capimd5 and capisha1 at three sizes; two more sizes each of evpmd5 and evpsha256
		"aes(keys=common,kdf=capi,pad=none)":  passwords * 6,
		"aes(keys=common,kdf=evp,bits=128)":   passwords * 2,
		"des(keys=common,kdf=all,pad=none)":   passwords * 3, // capi and evp give the first 8 bytes of the same digests
		"rc4(keys=common,kdf=all)":            passwords * 5, // md5, sha1, sha256, capisha1, evpsha256
		"rc4(key=hunter2,kdf=sha1)":           1,
		"chacha20(keys=common,kdf=all)":       passwords, // only SHA-256 fills a 256-bit key; CryptoAPI has no ChaCha20, and OpenSSL would derive a nonce
		"tea(keys=common,kdf=md5,pad=none)":   passwords,
		"xxtea(keys=common,kdf=sha256)":       passwords,
		"aes(key=abc,kdf=evp,bits=256)":       2,
		"aes(key=abc,kdf=all,pad=none)":       13,
		"blowfish(key=abc,kdf=all,pad=none)":  4, // md5, sha1, sha256, evpsha256: CryptoAPI has no Blowfish
		"des3(keys=common,kdf=md5,pad=none)":  passwords,
		"des3(keys=common,kdf=capi,pad=none)": passwords * 4,
	} {
		if got := len(byVariant(t, step, in)); got != want {
			t.Errorf("%s: %d patterns, want %d", step, got, want)
		}
	}
	// With kdf the raw keys are not tried: they are the step without it.
	m := byVariant(t, "aes(keys=all,kdf=md5,pad=none)", in)
	if m["password_md5_128"] == nil || m["empty_md5_128"] == nil || m["password"] != nil || m["null_128"] != nil || m["sp800a128_md5_128"] != nil {
		t.Errorf("aes(keys=all,kdf=md5): %v", names(m))
	}
	// EVP_BytesToKey over MD5 is MD5 for a 128-bit key, but in CBC it brings its own IV.
	ecb := byVariant(t, "aes(key=abc,kdf=all,bits=128,pad=none)", in)
	cbc := byVariant(t, "aes(key=abc,kdf=all,bits=128,pad=none,mode=cbc)", in)
	if ecb["evpmd5"] != nil || cbc["evpmd5"] == nil || bytes.Equal(cbc["evpmd5"], cbc["md5"]) || !bytes.Equal(ecb["md5"], cbc["md5"]) {
		t.Errorf("evpmd5 at 128 bits: ecb %v, cbc %v", names(ecb), names(cbc))
	}

	defer func() { testFileKeys = nil }()
	testFileKeys, _ = transform.ReadKeys(strings.NewReader("hunter2\nhex:00112233445566778899aabbccddeeff\n" + strings.Repeat("x", 40) + "\n"))
	if m := byVariant(t, "aes(keys=file,kdf=md5,bits=128,pad=none)", in); len(m) != 3 || m["f1_md5"] == nil || m["f3_md5"] == nil {
		t.Errorf("aes keys=file kdf=md5: %v", names(m)) // a password of any length is derived; no empty password in keys=file
	}
	if m := byVariant(t, "aes(kdf=md5,bits=128,pad=none)", in); len(m) != 4 || m["empty_md5"] == nil || m["f2_md5"] == nil {
		t.Errorf("aes kdf=md5 with a keys file: %v", names(m))
	}
	testFileKeys = nil

	for _, bad := range []string{
		"aes(kdf=nope)", "xorkey(keys=common,kdf=md5)", "chacha20(kdf=md5)", "salsa20(keys=common,kdf=evp)", "aes(key=abc,keys=common,kdf=md5)", "aes(keys=file,kdf=md5)", "tea(kdf=capi)", "xxtea(kdf=evp)",
	} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
}

// The comment of a CBC pattern names the IV it was encrypted under.
func TestKDFPatternLimits(t *testing.T) {
	limit := func(step, variant string) string {
		pl, err := Resolve(step)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		outs, _ := pl.Run([]byte("kernel32.dll\x00\x00\x00\x00"))
		for _, o := range outs {
			if o.Variant == variant {
				return o.Limit
			}
		}
		t.Fatalf("%s: no variant %s", step, variant)
		return ""
	}
	if l := limit("aes(key=abc,kdf=evp,bits=256,mode=cbc,pad=none)", "evpmd5"); !strings.Contains(l, "the IV OpenSSL derives") || strings.Contains(l, "zero IV") {
		t.Errorf("evp in CBC: %q", l)
	}
	if l := limit("aes(key=abc,kdf=capi,bits=256,mode=cbc,pad=none)", "capimd5"); !strings.Contains(l, "zero IV") {
		t.Errorf("capi in CBC: %q", l)
	}
	if l := limit("aes(key=abc,kdf=evp,bits=256,pad=none)", "evpmd5"); strings.Contains(l, "IV") {
		t.Errorf("evp in ECB: %q", l)
	}
}

func TestKdfSet(t *testing.T) {
	ps, err := sets.Expand("kdf")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	total := 0
	for _, text := range ps {
		pl, err := Resolve(text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if !strings.Contains(text, "kdf=") {
			t.Errorf("%s: a pipeline of the set kdf without a derivation", text)
		}
		ids[pl.Steps[0].T.ID] = true
		outs, _ := pl.Run([]byte("kernel32.dll"))
		total += len(outs)
	}
	for _, id := range []string{"rc4", "aes", "des", "des3", "chacha20", "salsa20"} {
		if !ids[id] {
			t.Errorf("set kdf has no %s pipeline", id)
		}
	}
	t.Logf("set kdf: %d pipelines, %d patterns for one 12-byte input before dedupe", len(ps), total)
	// About 1,750 before dedupe and 1,200 after: one input fits the default --max-patterns.
	if total > 2000 {
		t.Errorf("set kdf gives %d patterns for one input: over the default budget once the string is long", total)
	}
	// None of it is in the set crypto, which keeps its size.
	crypto, _ := sets.Expand("crypto")
	for _, text := range crypto {
		if strings.Contains(text, "kdf=") {
			t.Errorf("set crypto has %s", text)
		}
	}
}
