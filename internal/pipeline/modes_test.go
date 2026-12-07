package pipeline

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

// The modes against the example vectors of NIST SP 800-38A, Appendix F, for AES-128: the
// key 2b7e…, the IV 00 01 02 … 0f (the counter block f0 f1 … ff in CTR), and the first two
// blocks of the plaintext. That IV is the counting sequence seq0, and the key is in the
// common set.
func TestModePublishedVectors(t *testing.T) {
	const key = "key=hex:2b7e151628aed2a6abf7158809cf4f3c"
	const seq, ctr = "iv=hex:000102030405060708090a0b0c0d0e0f", "iv=hex:f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
	plain := "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
	for _, v := range []struct{ source, step, in, want string }{
		{"F.2.1 CBC-AES128", "aes(mode=cbc,pad=none," + seq + "," + key + ")", plain, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"},
		{"F.3.7 CFB8-AES128", "aes(mode=cfb8," + seq + "," + key + ")", plain[:36], "3b79424c9c0dd436bace9e0ed4586a4f32b9"},
		{"F.3.13 CFB128-AES128", "aes(mode=cfb," + seq + "," + key + ")", plain, "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b"},
		{"F.4.1 OFB-AES128", "aes(mode=ofb," + seq + "," + key + ")", plain, "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed825"},
		{"F.5.1 CTR-AES128", "aes(mode=ctr," + ctr + "," + key + ")", plain, "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"},
		{"F.5.1 CTR-AES128, second block by its position", "aes(mode=ctr,offset=16," + ctr + "," + key + ")", plain[32:], "9806f66b7970fdff8617187bb9fffdff"},
		{"F.4.1 OFB-AES128, second block by its position", "aes(mode=ofb,offset=16," + seq + "," + key + ")", plain[32:], "7789508d16918f03f53c52dac54ed825"},
	} {
		if got := hex.EncodeToString(only(t, v.step, unhex(t, v.in))); got != v.want {
			t.Errorf("SP 800-38A %s: %s = %s, want %s", v.source, v.step, got, v.want)
		}
	}
	// The same through the sets: the key by its tag, the IV as seq0.
	m := byVariant(t, "aes(keys=common,mode=cbc,pad=none,iv=seq)", unhex(t, plain))
	if got := hex.EncodeToString(m["sp800a128_ivseq0"]); got != "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2" {
		t.Errorf("aes(keys=common,mode=cbc,iv=seq) sp800a128_ivseq0 = %s, want F.2.1 (variants %v)", got, names(m))
	}
}

// Every mode OpenSSL has, under a zero IV, the key as the IV, and a typed-in IV, over
// strings shorter and longer than a block.
func TestModesAgainstOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	key := unhex(t, "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
	type c struct {
		id, name   string // the name without its mode
		keyLen, bs int
		modes      string
		extra      []string
	}
	ciphers := []c{
		{"aes", "-aes-128", 16, 16, "cbc ctr ofb cfb cfb8", nil}, {"aes", "-aes-192", 24, 16, "cbc ctr ofb cfb cfb8", nil}, {"aes", "-aes-256", 32, 16, "cbc ctr ofb cfb cfb8", nil},
		{"des", "-des", 8, 8, "cbc ofb cfb cfb8", legacy},
		{"des3", "-des-ede3", 24, 8, "cbc ofb cfb cfb8", nil}, {"des3", "-des-ede", 16, 8, "cbc ofb cfb", nil},
		{"blowfish", "-bf", 16, 8, "cbc ofb cfb", legacy},
	}
	inputs := [][]byte{[]byte("kernel32.dll"), []byte("CreateRemoteThreadEx"), []byte("0123456789abcdef"), bytes.Repeat([]byte("VirtualAllocEx\x00"), 5)}
	compared := 0
	for _, ci := range ciphers {
		k := key[:ci.keyLen]
		typed := []byte("0123456789abcdef")[:ci.bs]
		for _, mode := range strings.Fields(ci.modes) {
			for _, iv := range []struct {
				param string
				bytes []byte
			}{{"", make([]byte, ci.bs)}, {",iv=key", k[:ci.bs]}, {",iv=" + string(typed), typed}} {
				args := append([]string{ci.name + "-" + mode, "-K", hex.EncodeToString(k), "-iv", hex.EncodeToString(iv.bytes)}, ci.extra...)
				if _, ok := openssl(t, []byte("probe"), args...); !ok {
					t.Logf("openssl has no %s-%s here, not compared", ci.name, mode)
					break
				}
				for _, in := range inputs {
					step := fmt.Sprintf("%s(mode=%s%s,key=hex:%x", ci.id, mode, iv.param, k)
					if mode == "cbc" {
						step += ",pad=pkcs7"
					}
					want, _ := openssl(t, in, args...)
					if got := only(t, step+")", in); !bytes.Equal(got, want) {
						t.Errorf("%s) on %q = %x, openssl %s gives %x", step, in, got, args[0], want)
					}
					compared++
				}
				if mode != "ctr" && mode != "ofb" {
					continue
				}
				// A string inside a longer plaintext, by its position.
				long := bytes.Repeat([]byte("\x00filler\x01"), 40)
				at := 3*ci.bs + 5
				copy(long[at:], "VirtualProtectEx")
				want, _ := openssl(t, long, args...)
				step := fmt.Sprintf("%s(mode=%s%s,offset=%d,key=hex:%x)", ci.id, mode, iv.param, at, k)
				if got := only(t, step, []byte("VirtualProtectEx")); !bytes.Equal(got, want[at:at+16]) {
					t.Errorf("%s = %x, openssl %s has %x at %d", step, got, args[0], want[at:at+16], at)
				}
				compared++
			}
		}
	}
	t.Logf("%d ciphertexts compared with openssl", compared)
	if compared < 150 {
		t.Errorf("only %d comparisons ran", compared)
	}

	// EVP_BytesToKey gives its IV in every mode that takes one.
	for _, mode := range []string{"ctr", "ofb", "cfb", "cfb8"} {
		in := []byte("CreateRemoteThreadEx|VirtualAllocEx")
		want, ok := openssl(t, in, "-aes-256-"+mode, "-nosalt", "-md", "sha256", "-k", "password")
		if !ok {
			t.Errorf("openssl -aes-256-%s -nosalt does not run", mode)
			continue
		}
		step := "aes(mode=" + mode + ",bits=256,kdf=evp,key=password)"
		if got := byVariant(t, step, in)["evpsha256"]; !bytes.Equal(got, want) {
			t.Errorf("%s evpsha256 = %x, openssl enc -nosalt -k gives %x", step, got, want)
		}
	}
}

// A little-endian counter: the keystream is the ECB encryption, by openssl, of the blocks
// 00 00 …, 01 00 …, 02 00 ….
func TestCTRLittleEndianCounter(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	key := "000102030405060708090a0b0c0d0e0f"
	counters := make([]byte, 3*16)
	counters[16], counters[32] = 1, 2
	stream, ok := openssl(t, counters, "-aes-128-ecb", "-nopad", "-K", key)
	if !ok {
		t.Fatal("openssl -aes-128-ecb does not run")
	}
	in := bytes.Repeat([]byte("VirtualAllocEx\x00"), 3)
	want := make([]byte, len(in))
	for i := range in {
		want[i] = in[i] ^ stream[i]
	}
	little := only(t, "aes(mode=ctr,counter=little,key=hex:"+key+")", in)
	big := only(t, "aes(mode=ctr,key=hex:"+key+")", in)
	if !bytes.Equal(little, want) {
		t.Errorf("counter=little = %x, want %x", little, want)
	}
	if !bytes.Equal(little[:16], big[:16]) || bytes.Equal(little[16:32], big[16:32]) {
		t.Errorf("the two counters must agree on the first block only: little %x, big %x", little, big)
	}
}

func TestModeIVChoices(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00CreateFileW\x00\x00\x00\x00\x00")
	for step, want := range map[string]int{
		"aes(mode=cbc,bits=128,pad=none)":                1,
		"aes(mode=cbc,bits=128,pad=none,iv=key)":         1,
		"aes(mode=cbc,bits=128,pad=none,iv=seq)":         4,
		"aes(mode=cbc,bits=128,pad=none,iv=ascii)":       5,
		"aes(mode=cbc,bits=128,pad=none,iv=all)":         10, // the all-zero key as the IV is the zero IV
		"aes(mode=cbc,pad=none,iv=all,key=abc,bits=128)": 11,
		"aes(mode=cbc,pad=none,iv=key,keys=seq)":         12,
		"des(mode=cbc,pad=none,iv=all,key=abcdefgh)":     8, // the key is the IV alpha, and at 8 bytes hexlc, hexuc and dig0 are all 01234567
		"aes(mode=ctr,bits=128,keys=seq)":                4,
		"aes(mode=ofb,bits=128,keys=seq,offset=0-3)":     16,
		"aes(mode=cfb8,iv=all,key=abc,bits=128)":         11,
		"tea(mode=ctr,keys=default)":                     11,
		"xtea(mode=cfb,keys=default,endian=big)":         11,
		"blowfish(mode=ofb,keys=default,iv=key)":         11,
	} {
		if got := len(byVariant(t, step, in)); got != want {
			t.Errorf("%s: %d patterns, want %d", step, got, want)
		}
	}
	// Inside the first block the three stream-like modes are one pattern, and it is the
	// string XORed with the encryption of the IV.
	short := []byte("kernel32.dll")
	ctr, ofb, cfb := only(t, "aes(mode=ctr,bits=128)", short), only(t, "aes(mode=ofb,bits=128)", short), only(t, "aes(mode=cfb,bits=128)", short)
	e0 := only(t, "aes(bits=128,pad=none)", make([]byte, 16))
	for i := range short {
		if ctr[i] != short[i]^e0[i] {
			t.Fatalf("ctr under a zero IV = %x, want the string XOR %x", ctr, e0)
		}
	}
	if !bytes.Equal(ctr, ofb) || !bytes.Equal(ctr, cfb) {
		t.Errorf("first block: ctr %x, ofb %x, cfb %x", ctr, ofb, cfb)
	}
	long := in
	if ctr, ofb, cfb := only(t, "aes(mode=ctr,bits=128)", long), only(t, "aes(mode=ofb,bits=128)", long), only(t, "aes(mode=cfb,bits=128)", long); bytes.Equal(ctr, ofb) || bytes.Equal(ctr, cfb) || bytes.Equal(ofb, cfb) {
		t.Errorf("past the first block the modes differ: ctr %x, ofb %x, cfb %x", ctr, ofb, cfb)
	}
	// The key as the IV is the first block of the key; names say which IV.
	m := byVariant(t, "aes(mode=cbc,pad=none,iv=all,key=hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f)", in)
	if m[""] == nil || m["ivkey"] == nil || m["ivseq1"] == nil || m["ivhexlc"] == nil || m["ivseq0"] != nil {
		t.Errorf("iv=all under a counting key: %v", names(m)) // its first block is seq0, tried once, as the key
	}
	if got, want := m["ivkey"], only(t, "aes(mode=cbc,pad=none,iv=hex:000102030405060708090a0b0c0d0e0f,key=hex:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f)", in); !bytes.Equal(got, want) {
		t.Errorf("iv=key = %x, want %x", got, want)
	}
	if len(byVariant(t, "aes(mode=ctr,bits=128)", []byte("abc"))) != 0 {
		t.Error("a 3-byte string in CTR gave a pattern")
	}

	for _, bad := range []string{
		"aes(iv=key)", "aes(mode=ecb,iv=seq)", "aes(mode=cbc,iv=hex:0011)", "aes(mode=cbc,iv=short)", "des(mode=cbc,iv=0123456789abcdef)",
		"aes(mode=cbc,offset=1)", "aes(mode=cfb,offset=0-3)", "aes(mode=cfb8,offset=16)", "aes(offset=16)", "aes(offset=0-16)", "des(offset=8)",
		"aes(mode=ctr,pad=pkcs7)", "aes(mode=cfb,pad=none)", "aes(counter=little)", "aes(mode=ofb,counter=little)", "aes(mode=gcm)", "aes(mode=ctr,offset=65536)",
	} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
	for _, good := range []string{"aes(mode=ctr,offset=65535)", "aes(mode=ofb,offset=100-131)", "des(mode=cbc,iv=01234567)", "aes(mode=cbc,iv=zero)", "aes(offset=0-15)"} {
		if _, err := Resolve(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

// The comment of a pattern says where it matches and under which IV.
func TestModePatternLimits(t *testing.T) {
	limit := func(step, variant string, in string) string {
		t.Helper()
		pl, err := Resolve(step)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		outs, _ := pl.Run([]byte(in))
		for _, o := range outs {
			if o.Variant == variant {
				return o.Limit
			}
		}
		t.Fatalf("%s: no variant %s", step, variant)
		return ""
	}
	for _, tc := range []struct{ step, variant, in, want, not string }{
		{"aes(mode=cbc,bits=128,pad=none,iv=key,keys=seq)", "seq0_ivkey", "kernel32.dll\x00\x00\x00\x00", "very start of the plaintext, with the key as the IV", "zero IV"},
		{"aes(mode=cbc,bits=256,pad=none,iv=key,keys=seq)", "seq0_ivkey", "kernel32.dll\x00\x00\x00\x00", "with the first 16 bytes of the key as the IV", "zero IV"},
		{"aes(mode=cbc,bits=128,pad=none,iv=seq)", "null_ivseq0", "kernel32.dll\x00\x00\x00\x00", "with the IV 000102030405060708090a0b0c0d0e0f", "zero IV"},
		{"aes(mode=ctr,bits=128)", "null", "kernel32.dll", "very start of the plaintext, with a zero IV; inside the first block CTR, OFB and CFB give the same bytes", "position"},
		{"aes(mode=ctr,bits=128)", "null", "CreateRemoteThreadEx", "very start of the plaintext, with a zero IV", "the same bytes"},
		{"aes(mode=ofb,bits=128,offset=40)", "null", "kernel32.dll", "only at position 40 of the plaintext, with a zero IV", "the same bytes"},
		{"aes(mode=cfb8,bits=128)", "null", "kernel32.dll", "very start of the plaintext, with a zero IV", "the same bytes"},
		{"aes(mode=ctr,bits=256,kdf=evp,key=abc)", "evpmd5", "kernel32.dll", "the IV OpenSSL derives", "zero IV"},
	} {
		if l := limit(tc.step, tc.variant, tc.in); !strings.Contains(l, tc.want) || strings.Contains(l, tc.not) {
			t.Errorf("%s %s: %q, want %q and not %q", tc.step, tc.variant, l, tc.want, tc.not)
		}
	}
}

func TestIVSet(t *testing.T) {
	ps, err := sets.Expand("iv")
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]bool{}
	total := 0
	for _, text := range ps {
		pl, err := Resolve(text)
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		if !strings.Contains(text, "mode=") || strings.Contains(text, "kdf=") || (strings.Contains(text, "mode=cbc") && !strings.Contains(text, "iv=")) {
			t.Errorf("%s: the set iv is the modes and IVs the set crypto leaves out", text)
		}
		modes[pl.Steps[0].T.ID+" "+pl.Steps[0].Params.Str("mode")] = true
		outs, _ := pl.Run([]byte("kernel32.dll"))
		total += len(outs)
	}
	for _, id := range []string{"aes", "des", "des3", "blowfish"} {
		for _, mode := range []string{"cbc", "ctr", "ofb", "cfb", "cfb8"} {
			if !modes[id+" "+mode] {
				t.Errorf("set iv has no %s pipeline in %s", id, mode)
			}
		}
	}
	t.Logf("set iv: %d pipelines, %d patterns for one 12-byte input before dedupe", len(ps), total)
	if total > 2000 {
		t.Errorf("set iv gives %d patterns for one input: over the default budget", total)
	}
	crypto, _ := sets.Expand("crypto")
	for _, text := range crypto {
		if strings.Contains(text, "iv=") || strings.Contains(text, "mode=ctr") {
			t.Errorf("set crypto has %s", text)
		}
	}
}
