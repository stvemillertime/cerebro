package pipeline

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
	"encoding/hex"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// testFileKeys stands for the keys of --keys-file in the tests that have one.
var testFileKeys []transform.Key

// byVariant runs one pipeline and returns its patterns by variant name.
func byVariant(t *testing.T, step string, in []byte) map[string][]byte {
	t.Helper()
	pl, err := ResolveWithKeys(step, testFileKeys)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	outs, ds := pl.Run(in)
	for _, d := range ds {
		if d.Severity == "error" {
			t.Fatalf("%s: %v", step, d.Message)
		}
	}
	m := map[string][]byte{}
	for _, o := range outs {
		if _, dup := m[o.Variant]; dup {
			t.Errorf("%s: variant name %q used twice", step, o.Variant)
		}
		m[o.Variant] = o.Pattern.Value
	}
	return m
}

func only(t *testing.T, step string, in []byte) []byte {
	t.Helper()
	m := byVariant(t, step, in)
	if len(m) != 1 {
		t.Fatalf("%s: %d patterns, want 1", step, len(m))
	}
	for _, v := range m {
		return v
	}
	return nil
}

// Known answers from the documents that define each cipher. The source of every vector is
// named; none was produced by the code under test.
func TestCipherPublishedVectors(t *testing.T) {
	zero8, zero16 := "0000000000000000", "00000000000000000000000000000000"
	for _, v := range []struct{ source, step, in, want string }{
		{"FIPS 197 C.1", "aes(key=hex:000102030405060708090a0b0c0d0e0f,pad=none)", "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a"},
		{"FIPS 197 C.2", "aes(key=hex:000102030405060708090a0b0c0d0e0f1011121314151617,pad=none)", "00112233445566778899aabbccddeeff", "dda97ca4864cdfe06eaf70a0ec0d7191"},
		{"FIPS 197 C.3", "aes(key=hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f,pad=none)", "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089"},
		{"SP 800-38A F.1.1 ECB-AES128, blocks 1-2", "aes(key=hex:2b7e151628aed2a6abf7158809cf4f3c,pad=none)",
			"6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51", "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"},
		{"SP 800-38A F.2.1 CBC-AES128, block 1 with IV 0 is ECB of block 1", "aes(key=hex:2b7e151628aed2a6abf7158809cf4f3c,mode=cbc,pad=none)",
			"6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97"},
		{"OpenSSL evpciph_des.txt, zero key", "des(key=hex:" + zero8 + ",pad=none)", zero8, "8ca64de9c1b123a7"},
		{"FIPS 81 ECB example", "des(key=hex:0123456789abcdef,pad=none)", "4e6f772069732074", "3fa40e8a984d4815"},
		{"Schneier Blowfish vectors", "blowfish(key=hex:" + zero8 + ",pad=none)", zero8, "4ef997456198dd78"},
		{"Schneier Blowfish vectors", "blowfish(key=hex:0123456789abcdef,pad=none)", "1111111111111111", "61f9c3802281b096"},
		{"Eric Young's Blowfish set_key vectors, 1-byte key", "blowfish(key=hex:f0,pad=none)", "fedcba9876543210", "f9ad597c49db005e"},
		{"the same, 3-byte key", "blowfish(key=hex:f0e1d2,pad=none)", "fedcba9876543210", "e9c2b70a1bc65cf3"},
		{"the same, 8-byte key", "blowfish(key=hex:f0e1d2c3b4a59687,pad=none)", "fedcba9876543210", "e87a244e2cc85e82"},
		{"the same, 24-byte key", "blowfish(key=hex:f0e1d2c3b4a5968778695a4b3c2d1e0f0011223344556677,pad=none)", "fedcba9876543210", "05044b62fa52d080"},
		{"TEA, zero key and block, big-endian words", "tea(key=hex:" + zero16 + ",pad=none,endian=big)", zero8, "41ea3a0a94baa940"},
		{"the same as little-endian words", "tea(key=hex:" + zero16 + ",pad=none)", zero8, "0a3aea4140a9ba94"},
		{"XTEA, zero key and block, big-endian words", "xtea(key=hex:" + zero16 + ",pad=none,endian=big)", zero8, "dee9d4d8f7131ed9"},
		{"the same as little-endian words", "xtea(key=hex:" + zero16 + ",pad=none)", zero8, "d8d4e9ded91e13f7"},
		{"XXTEA, zero key, two zero words", "xxtea(key=hex:" + zero16 + ")", zero8, "ab043705808c5d57"},
		{"RC4, Wikipedia test vector", "rc4(key=Key)", hex.EncodeToString([]byte("Plaintext")), "bbf316e8d940af0ad3"},
		{"RC4, Wikipedia test vector", "rc4(key=Secret)", hex.EncodeToString([]byte("Attack at dawn")), "45a01f645fc35b383552544b9bf5"},
		{"RFC 6229, 40-bit key, offset 0", "rc4(key=hex:0102030405)", zero16, "b2396305f03dc027ccc3524a0a1118a8"},
		{"RFC 6229, 40-bit key, offset 768", "rc4(key=hex:0102030405,drop=768)", zero16, "eb62638d4f0ba1fe9fca20e05bf8ff2b"},
		{"RFC 6229, 40-bit key, offset 768", "rc4(key=hex:0102030405,offset=768)", zero16, "eb62638d4f0ba1fe9fca20e05bf8ff2b"},
		{"RFC 8439 A.1 #1", "chacha20", zero16 + zero16, "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"},
		{"RFC 8439 A.1 #2 (counter 1)", "chacha20(counter=1)", zero16, "9f07e7be5551387a98ba977c732d080d"},
		{"ECRYPT Salsa20/20 256-bit, set 1 vector 0", "salsa20(key=hex:80" + strings.Repeat("00", 31) + ")", zero16 + zero16, "e3be8fdd8beca2e3ea8ef9475b29a6e7003951e1097a5c38d23b7a5fad9f6844"},
	} {
		if got := hex.EncodeToString(only(t, v.step, unhex(t, v.in))); got != v.want {
			t.Errorf("%s: %s = %s, want %s", v.source, v.step, got, v.want)
		}
	}
}

func openssl(t *testing.T, in []byte, args ...string) ([]byte, bool) {
	t.Helper()
	cmd := exec.Command("openssl", append([]string{"enc", "-e"}, args...)...)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.Output()
	return out, err == nil
}

// Every cipher OpenSSL has is compared with `openssl enc` over a spread of keys and inputs.
func TestCiphersAgainstOpenSSL(t *testing.T) {
	needTool(t, "openssl")
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	key := unhex(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	inputs := [][]byte{[]byte("A"), []byte("kernel32.dll"), []byte("CreateRemoteThreadEx"), []byte("0123456789abcdef"), bytes.Repeat([]byte("VirtualAllocEx\x00"), 5)}
	type c struct {
		step, name string
		keyLen, bs int
		extra      []string
	}
	var ciphers []c
	for _, bits := range []int{128, 192, 256} {
		for _, mode := range []string{"ecb", "cbc"} {
			ciphers = append(ciphers, c{"aes(mode=" + mode, fmt.Sprintf("-aes-%d-%s", bits, mode), bits / 8, 16, nil})
		}
	}
	ciphers = append(ciphers,
		c{"des(mode=ecb", "-des-ecb", 8, 8, legacy}, c{"des(mode=cbc", "-des-cbc", 8, 8, legacy},
		c{"des3(mode=ecb", "-des-ede3", 24, 8, nil}, c{"des3(mode=cbc", "-des-ede3-cbc", 24, 8, nil},
		c{"des3(mode=ecb", "-des-ede", 16, 8, nil}, c{"des3(mode=cbc", "-des-ede-cbc", 16, 8, nil},
		c{"blowfish(mode=ecb", "-bf-ecb", 16, 8, legacy}, c{"blowfish(mode=cbc", "-bf-cbc", 16, 8, legacy},
		c{"rc4(", "-rc4", 16, 0, legacy}, c{"chacha20(", "-chacha20", 32, 0, nil})
	compared := 0
	for _, ci := range ciphers {
		k := hex.EncodeToString(key[:ci.keyLen])
		args := append([]string{ci.name, "-K", k}, ci.extra...)
		if ci.bs > 0 || ci.name == "-chacha20" {
			iv := 2 * ci.bs
			if ci.bs == 0 {
				iv = 32 // 4 bytes of counter and 12 of nonce
			}
			if !strings.HasSuffix(ci.name, "-ecb") && ci.name != "-des-ede3" && ci.name != "-des-ede" {
				args = append(args, "-iv", strings.Repeat("0", iv))
			}
		}
		if _, ok := openssl(t, []byte("probe"), args...); !ok {
			t.Logf("openssl has no %s here, not compared", ci.name)
			continue
		}
		for _, in := range inputs {
			sep := ","
			if strings.HasSuffix(ci.step, "(") {
				sep = ""
			}
			if ci.bs == 0 && len(in) < 4 {
				continue // stream ciphers skip strings this short
			}
			if ci.bs == 0 { // stream
				want, _ := openssl(t, in, args...)
				if got := only(t, ci.step+sep+"key=hex:"+k+")", in); !bytes.Equal(got, want) {
					t.Errorf("%s on %q = %x, openssl %s gives %x", ci.step, in, got, ci.name, want)
				}
				compared++
				continue
			}
			want, _ := openssl(t, in, args...)
			if got := only(t, ci.step+",pad=pkcs7,key=hex:"+k+")", in); !bytes.Equal(got, want) {
				t.Errorf("%s pkcs7 on %q = %x, openssl %s gives %x", ci.step, in, got, ci.name, want)
			}
			compared++
			if whole := in[:len(in)/ci.bs*ci.bs]; len(whole) > 0 {
				want, _ := openssl(t, whole, append(args, "-nopad")...)
				if got := only(t, ci.step+",pad=none,key=hex:"+k+")", in); !bytes.Equal(got, want) {
					t.Errorf("%s whole blocks of %q = %x, openssl %s -nopad gives %x", ci.step, in, got, ci.name, want)
				}
				compared++
			}
		}
	}
	t.Logf("%d ciphertexts compared with openssl", compared)
	if compared < 60 {
		t.Errorf("only %d comparisons ran", compared)
	}
}

// What the patterns claim: a string inside a longer plaintext, encrypted by the standard
// library, contains the pattern exactly where describe says it will.
func TestCipherPatternsInsideLongerData(t *testing.T) {
	filler := func(n int, seed byte) []byte {
		b := make([]byte, n)
		for i := range b {
			seed = seed*73 + 41
			b[i] = seed
		}
		return b
	}
	str := []byte("ReflectiveLoader@CreateRemoteThread#kernel32.dll") // 48 bytes
	key := []byte("0123456789abcdef")
	ecb := func(blk cipher.Block, pt []byte) []byte {
		out := make([]byte, len(pt))
		for i := 0; i < len(pt); i += blk.BlockSize() {
			blk.Encrypt(out[i:], pt[i:])
		}
		return out
	}
	a, _ := aes.NewCipher(key)
	d, _ := des.NewCipher(key[:8])
	for _, tc := range []struct {
		step string
		blk  cipher.Block
	}{{"aes(key=0123456789abcdef", a}, {"des(key=01234567", d}} {
		bs := tc.blk.BlockSize()
		// ECB, every position within a block: offset=0-(bs-1) must give a pattern for each.
		pats := byVariant(t, fmt.Sprintf("%s,offset=0-%d)", tc.step, bs-1), str)
		if len(pats) != bs {
			t.Errorf("%s: %d patterns for %d offsets", tc.step, len(pats), bs)
		}
		for off := 0; off < bs; off++ {
			pt := append(append(filler(3*bs+off, byte(off)), str...), filler(bs, 9)...)
			pt = pt[:len(pt)/bs*bs]
			ct := ecb(tc.blk, pt)
			p := pats[fmt.Sprintf("o%d_blk", off)]
			if len(p) < bs || !bytes.Contains(ct, p) {
				t.Errorf("%s: string at block offset %d: pattern %x (%d bytes) not in the ciphertext", tc.step, off, p, len(p))
			}
			for other, q := range pats {
				if other != fmt.Sprintf("o%d_blk", off) && bytes.Contains(ct, q) && len(q) > bs {
					t.Errorf("%s: pattern %s also matched at offset %d", tc.step, other, off)
				}
			}
		}
		// The string followed by zero bytes, on a block boundary: the zero form matches whole.
		short := str[:bs+3]
		pt := append(append(filler(2*bs, 1), short...), make([]byte, 2*bs-3)...)
		if p := only(t, tc.step+",pad=zero)", short); len(p) != 2*bs || !bytes.Contains(ecb(tc.blk, pt), p) {
			t.Errorf("%s: zero-padded pattern not found", tc.step)
		}
		// CBC, zero IV: the string at the very start, whatever follows.
		pt = append(append([]byte(nil), str...), filler(2*bs, 5)...)
		ct := make([]byte, len(pt))
		cipher.NewCBCEncrypter(tc.blk, make([]byte, bs)).CryptBlocks(ct, pt)
		if p := only(t, tc.step+",mode=cbc)", str); len(p) != len(str) || !bytes.HasPrefix(ct, p) {
			t.Errorf("%s: CBC pattern is not the start of the ciphertext", tc.step)
		}
	}

	// A stream cipher at a keystream position.
	pt := append(append(filler(37, 3), str...), filler(20, 4)...)
	ct := make([]byte, len(pt))
	r, _ := rc4.NewCipher(key)
	r.XORKeyStream(ct, pt)
	pats := byVariant(t, "rc4(key=0123456789abcdef,offset=30-40)", str)
	for name, p := range pats {
		if found := bytes.Contains(ct, p); found != (name == "o37") {
			t.Errorf("rc4 offset pattern %s: found=%v", name, found)
		}
	}
	if len(pats) != 11 {
		t.Errorf("rc4: %d patterns for 11 offsets", len(pats))
	}
}

func TestCipherPaddingForms(t *testing.T) {
	key := "key=hex:00000000000000000000000000000000"
	a, _ := aes.NewCipher(make([]byte, 16))
	dec := func(ct []byte) []byte {
		out := make([]byte, len(ct))
		for i := 0; i < len(ct); i += 16 {
			a.Decrypt(out[i:], ct[i:])
		}
		return out
	}
	short, exact, long := []byte("kernel32.dll"), []byte("0123456789abcdef"), []byte("CreateRemoteThreadEx")
	for _, tc := range []struct {
		in   []byte
		pad  string
		want map[string]string // variant → plaintext
	}{
		{short, "auto", map[string]string{"pkcs7": "kernel32.dll\x04\x04\x04\x04", "zero": "kernel32.dll\x00\x00\x00\x00"}},
		{short, "all", map[string]string{"pkcs7": "kernel32.dll\x04\x04\x04\x04", "zero": "kernel32.dll\x00\x00\x00\x00", "nulpkcs7": "kernel32.dll\x00\x03\x03\x03"}}, // nul is the same bytes as zero
		{short, "nulpkcs7", map[string]string{"": "kernel32.dll\x00\x03\x03\x03"}},
		{long, "auto", map[string]string{"blk": "CreateRemoteThre"}},
		{long, "all", map[string]string{"blk": "CreateRemoteThre", "pkcs7": "CreateRemoteThreadEx" + strings.Repeat("\x0c", 12), "zero": "CreateRemoteThreadEx" + strings.Repeat("\x00", 12), "nulpkcs7": "CreateRemoteThreadEx\x00" + strings.Repeat("\x0b", 11)}},
		{exact, "all", map[string]string{"blk": "0123456789abcdef", "pkcs7": "0123456789abcdef" + strings.Repeat("\x10", 16), "nul": "0123456789abcdef" + strings.Repeat("\x00", 16), "nulpkcs7": "0123456789abcdef\x00" + strings.Repeat("\x0f", 15)}}, // zero adds nothing
		{exact, "zero", map[string]string{"": "0123456789abcdef"}},
		{long, "nul", map[string]string{"": "CreateRemoteThreadEx" + strings.Repeat("\x00", 12)}},
	} {
		got := byVariant(t, "aes("+key+",pad="+tc.pad+")", tc.in)
		if len(got) != len(tc.want) {
			t.Errorf("%q pad=%s: %d patterns, want %d", tc.in, tc.pad, len(got), len(tc.want))
		}
		for name, plain := range tc.want {
			if p := string(dec(got[name])); p != plain {
				t.Errorf("%q pad=%s variant %q decrypts to %q, want %q", tc.in, tc.pad, name, p, plain)
			}
		}
	}

	// Shorter than a block with nothing to pad: a note, not an error and not a pattern.
	pl, err := Resolve("aes(pad=none)")
	if err != nil {
		t.Fatal(err)
	}
	outs, ds := pl.Run(short)
	if len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
		t.Errorf("short string, pad=none: %d patterns, diagnostics %+v", len(outs), ds)
	}
}

func TestCipherKeySets(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	count := func(step string) int { return len(byVariant(t, step, in)) }
	for step, want := range map[string]int{
		"aes(pad=none)": 3, "aes(pad=none,bits=128)": 1, "aes(keys=ff,pad=none)": 3,
		"aes(keys=seq,pad=none,bits=256)": 4, "aes(keys=ascii,pad=none,bits=192)": 5,
		"rc4": 1, "rc4(keys=default)": 11, "chacha20(keys=default)": 11, "xxtea(keys=default)": 11,
		"des3": 1, "des3(keys=default,pad=none)": 16, // null, ff and four keys that repeat every 16 bytes are the same Triple DES key at 16 and 24 bytes
		"chacha20(keys=all)":   11,
		"aes(secret,pad=none)": 3, "aes(secret,pad=none,bits=192)": 1, // a text key is filled with zero bytes to each key size, or to the one bits= names
		"aes(key=0123456789abcdef,pad=none)": 1, "aes(key=0123456789abcdef,pad=none,bits=256)": 1, // a key of one of the sizes is that key; with bits= it is filled to the size asked for
		"des3(secret,pad=none)": 2,
	} {
		if got := count(step); got != want {
			t.Errorf("%s: %d patterns, want %d", step, got, want)
		}
	}
	// The same key bytes are never tried twice, and every key of a set has its own tag.
	if m := byVariant(t, "des(keys=ascii,pad=none)", in); len(m) != 3 { // 01234567 under three names, 12345678, abcdefgh
		t.Errorf("des ascii: %d patterns, want 3: %v", len(m), m)
	}
	// common: passwords are padded with zero bytes to each key size; the AES example keys only go to AES.
	m := byVariant(t, "aes(keys=common,pad=none)", in)
	for _, n := range []int{16, 24, 32} {
		a, _ := aes.NewCipher(append([]byte("password"), make([]byte, n-8)...))
		want := make([]byte, 16)
		a.Encrypt(want, in)
		if tag := fmt.Sprintf("password_%d", n*8); !bytes.Equal(m[tag], want) {
			t.Errorf("aes common: %s gives %x, want %x", tag, m[tag], want)
		}
	}
	if m["password"] != nil || m["yellowsub"] == nil || m["yellowsub_192"] != nil {
		t.Errorf("aes common: a password has a size in its tag, a published key of one size has none: %v", m)
	}
	// A key goes to the steps it names (the AES example keys to aes, the filler constants to rc4 and xorkey), or to every step.
	keysFor := func(step string) (n int) {
		for _, c := range transform.CommonKeys {
			if c.For(step) {
				n++
			}
		}
		return n
	}
	// Of the keys for AES, five have an AES key size and are tried at it; the rest are text, tried at all three.
	if len(m) != 3*keysFor("aes")-2*5 || m["sp800a256"] == nil || m["deadbeef"] != nil {
		t.Errorf("aes common: %d patterns for %d keys", len(m), keysFor("aes"))
	}
	if m := byVariant(t, "aes(keys=common,pad=none,bits=192)", in); len(m) != keysFor("aes")-4 || m["sp800a192"] == nil || m["yellowsub"] != nil || m["password"] == nil {
		t.Errorf("aes common at 192 bits: %d patterns, want the text keys and the one published 192-bit key: %v", len(m), m)
	}
	if m := byVariant(t, "tea(keys=common,pad=none)", in); len(m) != keysFor("tea") || keysFor("tea") != keysFor("aes")-3 {
		t.Errorf("tea common: %d patterns, want %d", len(m), keysFor("tea"))
	}
	if m := byVariant(t, "rc4(keys=common)", in); len(m) != keysFor("rc4") || keysFor("rc4") != keysFor("tea")+3 {
		t.Errorf("rc4 common: %d patterns, want %d", len(m), keysFor("rc4"))
	}
	// A 3DES key whose halves are equal is single DES.
	if x, y := only(t, "des3(key=hex:0123456789abcdef0123456789abcdef,pad=none)", in), only(t, "des(key=hex:0123456789abcdef,pad=none)", in); !bytes.Equal(x, y) {
		t.Errorf("des3 with equal halves %x differs from des %x", x, y)
	}

	for _, bad := range []string{
		"aes(key=hex:" + strings.Repeat("00", 33) + ")", "des(key=123456789)", "chacha20(key=hex:" + strings.Repeat("00", 33) + ")",
		"aes(key=x,keys=null)", "aes(keys=nope)", "aes(keys=file)", "aes(mode=cbc,offset=1)", "aes(mode=cbc,offset=0-3)", "aes(offset=16)", "des(offset=8)",
		"aes(key=hex:zz)", "rc4(drop=-1)", "aes(bits=512)", "aes(key=)", `aes(key="")`, "aes(key=hex:" + strings.Repeat("00", 24) + ",bits=128)",
		"chacha20(key=0123456789abcdef)", "salsa20(key=0123456789abcdef)", "salsa20(keys=common)",
	} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
}

func TestKeysFile(t *testing.T) {
	defer func() { testFileKeys = nil }()
	keys, err := transform.ReadKeys(strings.NewReader("# comment\n\nhunter2\r\nhex:00112233445566778899aabbccddeeff\nhex: de ad be ef\n" + strings.Repeat("x", 40) + "\n"))
	if err != nil || len(keys) != 4 || string(keys[0].Bytes) != "hunter2" || keys[0].Tag != "f3" || len(keys[1].Bytes) != 16 || keys[2].Tag != "f5" {
		t.Fatalf("ReadKeys: %v %+v", err, keys)
	}
	for _, bad := range []string{"", "# only a comment\n", "hex:0g\n"} {
		if _, err := transform.ReadKeys(strings.NewReader(bad)); err == nil {
			t.Errorf("ReadKeys(%q) gave no error", bad)
		}
	}
	testFileKeys = keys
	in := []byte("0123456789abcdef")
	// keys=file: only the file's keys that fit. AES takes the first three (hunter2 and deadbeef padded to each key size, the 16-byte key as it is); the 40-byte key fits nothing fixed.
	if m := byVariant(t, "aes(keys=file,pad=none)", in); len(m) != 7 || m["f3_128"] == nil || m["f3_256"] == nil || m["f4"] == nil || m["f5_192"] == nil {
		t.Errorf("aes keys=file: %v", m)
	}
	if m := byVariant(t, "rc4(keys=file)", in); len(m) != 4 {
		t.Errorf("rc4 keys=file: %d patterns, want 4", len(m))
	}
	// A key set also tries the file's keys; an explicit key does not.
	if m := byVariant(t, "des(pad=none)", in); len(m) != 3 || m["null"] == nil || m["f3"] == nil || m["f5"] == nil {
		t.Errorf("des with a keys file: %v", m)
	}
	if m := byVariant(t, "des(key=12345678,pad=none)", in); len(m) != 1 {
		t.Errorf("des with key=: %d patterns", len(m))
	}
	r, _ := rc4.NewCipher([]byte("hunter2"))
	want := make([]byte, len(in))
	r.XORKeyStream(want, in)
	if got := byVariant(t, "rc4(keys=file)", in)["f3"]; !bytes.Equal(got, want) {
		t.Errorf("rc4 with the file key hunter2 = %x, want %x", got, want)
	}
}

// Every cipher key has a tag that is a valid identifier fragment and unique within its set.
func TestCipherKeyTags(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range transform.CommonKeys {
		if seen[c.Tag] || !regexp.MustCompile(`^[a-z][a-z0-9]{1,11}$`).MatchString(c.Tag) {
			t.Errorf("common key tag %q is repeated or not an identifier", c.Tag)
		}
		seen[c.Tag] = true
		if c.Source == "" {
			t.Errorf("common key %q has no source", c.Tag)
		}
		if _, err := transform.ParseKey(c.Key); err != nil {
			t.Errorf("common key %q: %v", c.Tag, err)
		}
	}
}

// The set crypto is ciphers only; the repeating XOR under its keys is in decoded, with the
// other byte-wise XOR.
func TestCryptoSet(t *testing.T) {
	ps, err := sets.Expand("crypto")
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
		ids[pl.Steps[0].T.ID] = true
		if pl.Steps[0].T.Family != "crypto" {
			t.Errorf("set crypto holds %s, which is not a cipher (family %s)", text, pl.Steps[0].T.Family)
		}
		outs, _ := pl.Run([]byte("kernel32.dll"))
		total += len(outs)
	}
	for _, id := range []string{"rc4", "chacha20", "salsa20", "aes", "des", "des3", "blowfish", "tea", "xtea", "xxtea"} {
		if !ids[id] {
			t.Errorf("set crypto has no %s pipeline", id)
		}
		tr, _ := transform.Get(id)
		if tr == nil || tr.Limits == "" || tr.Align == transform.AlignAny || len(tr.Refs) == 0 || len(tr.Examples) == 0 {
			t.Errorf("%s: needs Limits, an Align other than any, Refs and Examples", id)
		}
	}
	t.Logf("set crypto: %d pipelines, %d patterns for one 12-byte input before dedupe", len(ps), total)
	if total > 1500 {
		t.Errorf("set crypto gives %d patterns for one input: over the default budget once the string is long", total)
	}
}

// Every cipher pattern says where it can match, and the text is true to the form.
func TestCipherPatternLimits(t *testing.T) {
	limits := func(step, in string) map[string]string {
		pl, err := Resolve(step)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		outs, _ := pl.Run([]byte(in))
		m := map[string]string{}
		for _, o := range outs {
			m[strings.TrimPrefix(strings.TrimPrefix(o.Variant, "null"), "_")] = o.Limit // the key tag is not the point here
		}
		return m
	}
	long := "VirtualAllocExNumaKernel32" // 26 bytes
	for _, tc := range []struct{ step, in, variant, want string }{
		{"aes(bits=128)", long, "blk", "only on a 16-byte block boundary of the plaintext"},
		{"aes(bits=128)", "kernel32.dll", "pkcs7", "only on a 16-byte block boundary of the plaintext, and only as the end of the plaintext with PKCS#7 padding"},
		{"aes(bits=128)", "kernel32.dll", "zero", "only on a 16-byte block boundary of the plaintext, and only when zero bytes follow it to the end of the block"},
		{"aes(bits=128,mode=cbc)", long, "blk", "only at the very start of the plaintext, with a zero IV"},
		{"des(mode=cbc,pad=nul)", long, "", "only at the very start of the plaintext, with a zero IV, and only when a zero byte and zeros to the end of the block follow it"},
		{"des(offset=3)", long, "blk", "only at position 3 of a 8-byte block; its first 5 bytes are not matched"},
		{"rc4", long, "", "only at the start of the encrypted data"},
		{"rc4(offset=5)", long, "", "only at position 5 of the encrypted data"},
		{"rc4(drop=768)", long, "", "only at the start of the encrypted data, with the first 768 keystream bytes skipped"},
		{"rc4(drop=768,offset=5)", long, "", "only at position 5 of the encrypted data, with the first 768 keystream bytes skipped"},
		{"chacha20(counter=1)", long, "", "only at the start of the encrypted data, with the first 64 keystream bytes skipped"},
		{"xxtea", long, "", "only as the entire plaintext"},
		{"aes(bits=128) | base64", long, "blk", "only on a 16-byte block boundary of the plaintext"}, // a later step keeps it
	} {
		if got := limits(tc.step, tc.in)[tc.variant]; got != tc.want {
			t.Errorf("%s on %q, variant %q: limit %q, want %q", tc.step, tc.in, tc.variant, got, tc.want)
		}
	}
	// With pad=auto a position that leaves no whole block gets no pattern: the padded forms
	// would claim a match the offset cannot give. 26 bytes leave a whole AES block at offsets 0 and 6-15.
	m := limits("aes(bits=128,offset=0-15)", long)
	if len(m) != 11 {
		t.Errorf("aes offsets over a 26-byte string: %d patterns, want 11: %v", len(m), m)
	}
	for name := range m {
		if !strings.HasSuffix(name, "_blk") {
			t.Errorf("aes offsets: unexpected padded form %s", name)
		}
	}
	// Stream ciphers skip strings too short to be worth a pattern.
	pl, _ := Resolve("rc4")
	if outs, ds := pl.Run([]byte("ab")); len(outs) != 0 || len(ds) != 1 || ds[0].Severity != "info" {
		t.Errorf("rc4 on a 2-byte string: %d patterns, %+v", len(outs), ds)
	}
}

func TestKeysFileOddities(t *testing.T) {
	keys, err := transform.ReadKeys(strings.NewReader("\ufeffpassword\nsecret \n"))
	if err != nil || len(keys) != 2 || string(keys[0].Bytes) != "password" || string(keys[1].Bytes) != "secret " {
		t.Errorf("byte-order mark or trailing space mishandled: %v %q", err, keys)
	}
	if _, err := transform.ReadKeys(strings.NewReader(strings.Repeat("x", 2<<20))); err == nil || !strings.Contains(err.Error(), "one key per line") {
		t.Errorf("over-long line: %v", err)
	}
}

func TestDecodedSetHasRepeatingXOR(t *testing.T) {
	ps, err := sets.Expand("decoded")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, p := range ps {
		have[p] = true
	}
	for _, want := range []string{"xorkey(keys=common)", "xorkey(keys=seq)"} {
		if !have[want] {
			t.Errorf("set decoded lacks %s", want)
		}
	}
}
