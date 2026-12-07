package pipeline

import (
	"bytes"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Each shape is the cipher under the key bytes the slip leaves, spelled out here by hand
// from the ASCII table.
func TestKeyShapeDefinitions(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	for _, tc := range []struct{ shaped, variant, raw string }{
		// "password" as a wide string, without and with its terminating zero character.
		{"rc4(key=password,shape=utf16)", "u16", "rc4(key=hex:700061007300730077006f0072006400)"},
		{"rc4(key=password,shape=utf16nul)", "u16z", "rc4(key=hex:700061007300730077006f00720064000000)"},
		{"aes(key=password,shape=utf16,pad=none)", "u16", "aes(key=hex:700061007300730077006f0072006400,pad=none)"},                     // exactly an AES-128 key
		{"aes(key=password,shape=utf16nul,pad=none)", "u16z", "aes(key=hex:700061007300730077006f00720064000000000000000000,pad=none)"}, // 18 bytes, so AES-192
		{"aes(key=pässword,shape=utf16,pad=none)", "u16", "aes(key=hex:7000e4007300730077006f0072006400,pad=none)"},                     // U+00E4, not its two UTF-8 bytes
		// sizeof("password") is 9.
		{"rc4(key=password,shape=nul)", "z", "rc4(key=hex:70617373776f726400)"},
		{`aes(key="YELLOW SUBMARINE",shape=nul,pad=none)`, "z", "aes(key=hex:59454c4c4f57205355424d4152494e450000000000000000,pad=none)"}, // 17 bytes, so AES-192
		// sizeof(char *) is 4 or 8.
		{"rc4(key=password1,shape=ptr)", "ptr4", "rc4(key=pass)"},
		{"rc4(key=password1,shape=ptr)", "ptr8", "rc4(key=password)"},
		{"rc4(key=key,shape=ptr)", "ptr4", "rc4(key=hex:6b657900)"}, // three letters and the terminating zero
		{"des(key=123456789,shape=ptr,pad=none)", "ptr8", "des(key=12345678,pad=none)"},
		{"aes(key=password,shape=ptr,pad=none)", "ptr4", "aes(key=pass,bits=128,pad=none)"},
		// key[i] = text[i % length], and a buffer filled with spaces.
		{"aes(key=secret,shape=repeat,pad=none)", "rpt_128", "aes(key=secretsecretsecr,pad=none)"},
		{"aes(key=secret,shape=repeat,pad=none)", "rpt_192", "aes(key=secretsecretsecretsecret,pad=none)"},
		{"aes(key=secret,shape=repeat,pad=none)", "rpt_256", "aes(key=secretsecretsecretsecretsecretse,pad=none)"},
		{"aes(key=secret,shape=space,pad=none)", "sp_128", "aes(key=hex:73656372657420202020202020202020,pad=none)"},
		{"aes(key=secret,shape=space,pad=none)", "sp_256", "aes(key=hex:7365637265742020202020202020202020202020202020202020202020202020,pad=none)"},
		{"des(key=secret,shape=space,pad=none)", "sp", "des(key=hex:7365637265742020,pad=none)"},
		{"des(key=abc,shape=repeat,pad=none)", "rpt", "des(key=abcabcab,pad=none)"},
		{"rc4(key=secret,shape=space)", "sp", "rc4(key=hex:73656372657420202020202020202020)"},
		{"chacha20(key=secret,shape=repeat)", "rpt", "chacha20(key=secretsecretsecretsecretsecretse)"},
		// The shaped password is what a derivation hashes.
		{"rc4(key=password,kdf=md5,shape=utf16)", "u16_md5", "rc4(key=hex:700061007300730077006f0072006400,kdf=md5)"},
		{"aes(key=password,kdf=capi,shape=utf16,bits=256,pad=none)", "u16_capisha1", "aes(key=hex:700061007300730077006f0072006400,kdf=capi,bits=256,pad=none)"},
		{"aes(key=password,kdf=sha256,shape=nul,pad=none)", "z_sha256_256", "aes(key=hex:70617373776f726400,kdf=sha256,pad=none)"},
		{"aes(key=password,kdf=md5,shape=ptr,pad=none)", "ptr4_md5_128", "aes(key=pass,kdf=md5,pad=none)"},
	} {
		m := byVariant(t, tc.shaped, in)
		want := byVariant(t, tc.raw, in)
		rawVariant := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(tc.variant, "u16z"), "u16"), "ptr4"), "z")
		rawVariant = strings.TrimPrefix(rawVariant, "_")
		if strings.HasPrefix(tc.variant, "rpt") || strings.HasPrefix(tc.variant, "sp") {
			rawVariant = ""
		}
		w, ok := want[rawVariant]
		if !ok && len(want) == 1 {
			for _, v := range want {
				w = v
			}
		}
		if got := m[tc.variant]; got == nil || !bytes.Equal(got, w) {
			t.Errorf("%s %s = %x, want %x as %s gives (variants %v, raw %v)", tc.shaped, tc.variant, got, w, tc.raw, names(m), names(want))
		}
	}
}

// The shapes against tools that know nothing of this code: iconv writes the password as
// UTF-16LE, openssl dgst hashes it, and openssl enc encrypts under the result.
func TestKeyShapesAgainstOpenSSL(t *testing.T) {
	for _, tool := range []string{"openssl", "iconv"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	pipe := func(in []byte, name string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Stdin = bytes.NewReader(in)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v", name, args, err)
		}
		return out
	}
	in := []byte("CreateRemoteThreadEx|VirtualAllocEx")
	pad := func(b []byte, n int) string { return hex.EncodeToString(append(b, make([]byte, n-len(b))...)) }
	compared := 0
	for _, pw := range []string{"password", "admin", "hunter2", "pässword"} {
		wide := pipe([]byte(pw), "iconv", "-f", "UTF-8", "-t", "UTF-16LE")
		// The wide password as the key itself: 32 bytes hold every one of these.
		want, ok := openssl(t, in, "-aes-256-ecb", "-K", pad(wide, 32))
		if !ok {
			t.Fatal("openssl enc -aes-256-ecb does not run")
		}
		m := byVariant(t, "aes(key="+pw+",shape=utf16,bits=256,pad=pkcs7)", in)
		if len(wide) < 32 && !bytes.Equal(m["u16"], want) {
			t.Errorf("aes(key=%s,shape=utf16,bits=256) = %x, openssl under the iconv bytes gives %x", pw, m["u16"], want)
		}
		compared++
		// The digest of the wide password, and of the password with its terminating zero.
		for _, shaped := range []struct {
			shape, tag string
			bytes      []byte
		}{{"utf16", "u16", wide}, {"utf16nul", "u16z", append(append([]byte(nil), wide...), 0, 0)}, {"nul", "z", append([]byte(pw), 0)}} {
			for _, md := range []struct {
				name string
				bits string
				n    int
			}{{"md5", "128", 16}, {"sha1", "128", 16}, {"sha256", "256", 32}} {
				key := pipe(shaped.bytes, "openssl", "dgst", "-"+md.name, "-binary")[:md.n]
				want, _ := openssl(t, in, "-aes-"+md.bits+"-cbc", "-K", hex.EncodeToString(key), "-iv", strings.Repeat("0", 32))
				step := "aes(key=" + pw + ",kdf=" + md.name + ",shape=" + shaped.shape + ",bits=" + md.bits + ",mode=cbc,pad=pkcs7)"
				if got := byVariant(t, step, in)[shaped.tag+"_"+md.name]; !bytes.Equal(got, want) {
					t.Errorf("%s = %x, openssl under openssl dgst -%s of the %s bytes gives %x", step, got, md.name, shaped.shape, want)
				}
				compared++
			}
		}
	}
	// A key filled with spaces, and one filled with the password over again.
	for _, tc := range []struct{ step, variant, cipher, key string }{
		{"aes(key=letmein,shape=space,pad=pkcs7)", "sp_128", "-aes-128-ecb", hex.EncodeToString([]byte("letmein         "))},
		{"aes(key=letmein,shape=space,pad=pkcs7)", "sp_256", "-aes-256-ecb", hex.EncodeToString([]byte("letmein                         "))},
		{"aes(key=letmein,shape=repeat,pad=pkcs7)", "rpt_128", "-aes-128-ecb", hex.EncodeToString([]byte("letmeinletmeinle"))},
		{"aes(key=letmein,shape=repeat,pad=pkcs7)", "rpt_192", "-aes-192-ecb", hex.EncodeToString([]byte("letmeinletmeinletmeinlet"))},
		{"des3(key=letmein,shape=repeat,pad=pkcs7)", "rpt_192", "-des-ede3", hex.EncodeToString([]byte("letmeinletmeinletmeinlet"))},
	} {
		want, ok := openssl(t, in, tc.cipher, "-K", tc.key)
		if !ok {
			t.Fatalf("openssl enc %s does not run", tc.cipher)
		}
		if got := byVariant(t, tc.step, in)[tc.variant]; !bytes.Equal(got, want) {
			t.Errorf("%s %s = %x, openssl %s -K %s gives %x", tc.step, tc.variant, got, tc.cipher, tc.key, want)
		}
		compared++
	}
	t.Logf("%d ciphertexts compared with openssl", compared)
}

// keys=rand is the key a program fills from rand() without seeding it. The bytes are the
// low bytes of the published sequences (see TestRandWithoutSrand in the transform
// package): 41, 18467, 6334, … and 1804289383, 846930886, 1681692777, …
func TestRandKeys(t *testing.T) {
	const msvc, glibc = "2923be84e16cd6ae529049f1f1bbe9eb", "67c6697351ff4aec29cdbaabf2fbe346"
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	for _, tc := range []struct{ step, variant, raw string }{
		{"rc4(keys=rand)", "msvc", "rc4(key=hex:" + msvc + ")"},
		{"rc4(keys=rand)", "glibc", "rc4(key=hex:" + glibc + ")"},
		{"aes(keys=rand,bits=128,pad=none)", "msvc", "aes(key=hex:" + msvc + ",pad=none)"},
		{"aes(keys=rand,pad=none)", "glibc_128", "aes(key=hex:" + glibc + ",pad=none)"},
		{"des(keys=rand,pad=none)", "msvc", "des(key=hex:" + msvc[:16] + ",pad=none)"},
		{"tea(keys=rand,pad=none)", "glibc", "tea(key=hex:" + glibc + ",pad=none)"},
		{"xorkey(keys=rand)", "msvc_32_p0", "xorkey(key=hex:" + msvc[:8] + ")"},
		{"xorkey(keys=rand)", "glibc_64_p0", "xorkey(key=hex:" + glibc[:16] + ")"},
	} {
		want := byVariant(t, tc.raw, in)
		w := want[""]
		if w == nil {
			w = want["p0"]
		}
		if got := byVariant(t, tc.step, in)[tc.variant]; got == nil || !bytes.Equal(got, w) {
			t.Errorf("%s %s = %x, want %x as %s gives (%v)", tc.step, tc.variant, got, w, tc.raw, names(want))
		}
	}
	// 2 keys at each size; in neither default nor all.
	for step, want := range map[string]int{"rc4(keys=rand)": 2, "aes(keys=rand,pad=none)": 6, "chacha20(keys=rand)": 2, "des3(keys=rand,pad=none)": 4, "xxtea(keys=rand)": 2} {
		if got := len(byVariant(t, step, in)); got != want {
			t.Errorf("%s: %d patterns, want %d", step, got, want)
		}
	}
	for _, step := range []string{"rc4(keys=all)", "rc4(keys=default)", "xorkey(keys=all)"} {
		for name := range byVariant(t, step, in) {
			if strings.Contains(name, "msvc") || strings.Contains(name, "glibc") {
				t.Errorf("%s has the rand() key %s", step, name)
			}
		}
	}
}

func TestKeyShapeKeySets(t *testing.T) {
	in := []byte("kernel32.dll\x00\x00\x00\x00")
	has := func(step string, want []string, not []string) {
		t.Helper()
		m := byVariant(t, step, in)
		for _, w := range want {
			if m[w] == nil {
				t.Errorf("%s: no %s in %v", step, w, names(m))
			}
		}
		for _, n := range not {
			if m[n] != nil {
				t.Errorf("%s: has %s", step, n)
			}
		}
	}
	// The keys as they are stay with the step without shape. A terminating zero in a key
	// that is zero-filled anyway, and a pointer-sized cut of a key no longer than that, are
	// the key as it is and give no pattern.
	has("aes(key=password,shape=all,pad=none)", []string{"u16", "u16z", "ptr4", "rpt_128", "sp_128", "rpt_192", "sp_192", "rpt_256", "sp_256"}, []string{"", "z", "ptr8"})
	if n := len(byVariant(t, "aes(key=password,shape=all,pad=none)", in)); n != 9 {
		t.Errorf("aes(key=password,shape=all): %d patterns, want 9", n)
	}
	// RC4 uses a key at its own length: the zero counts, and repeating changes nothing.
	has("rc4(key=password,shape=all)", []string{"u16", "u16z", "z", "ptr4", "sp"}, []string{"", "rpt", "ptr8"})
	has("rc4(key=test,shape=all)", []string{"u16", "u16z", "z", "sp"}, []string{"ptr4", "ptr8"})
	// The text keys of the sets: the passwords of common, the typed-in text of ascii.
	has("rc4(keys=common,shape=utf16)", []string{"password_u16", "changeme_u16"}, []string{"hexlc_u16", "deadbeef_u16", "yellowsub_u16", "password"})
	has("rc4(keys=ascii,shape=ptr)", []string{"hexlc_ptr4", "hexlc_ptr8", "alpha_ptr8"}, []string{"password_ptr4"})
	has("rc4(keys=all,shape=ptr)", []string{"hexlc_ptr4", "password_ptr4"}, nil)
	has("aes(keys=ascii,shape=utf16,pad=none)", []string{"hexlc_u16"}, []string{"alpha_u16"}) // 52 bytes are no AES key
	has("aes(keys=common,shape=space,bits=128,pad=none)", []string{"password_sp", "admin_sp"}, []string{"password_sp_128"})
	// With kdf the passwords are those of the derivation, the empty one too where a shape changes it.
	has("rc4(keys=common,kdf=md5,shape=all)", []string{"empty_z_md5", "empty_u16z_md5", "password_u16_md5", "password_ptr4_md5", "key_z_md5"}, []string{"empty_u16_md5", "empty_md5", "password_md5", "hexlc_u16_md5", "key_ptr4_md5"}) // "key" and its zero are the 4 bytes of a pointer: one pattern
	has("aes(key=abc,shape=space,bits=256,pad=none)", []string{"sp"}, nil)

	defer func() { testFileKeys = nil }()
	testFileKeys, _ = transform.ReadKeys(strings.NewReader("hunter2\n"))
	has("rc4(keys=file,shape=all)", []string{"f1_u16", "f1_z", "f1_ptr4", "f1_sp"}, []string{"f1"})
	has("rc4(shape=utf16)", []string{"f1_u16"}, []string{"null"})
	has("rc4(keys=file,kdf=sha1,shape=utf16)", []string{"f1_u16_sha1"}, []string{"f1_sha1"})
	testFileKeys = nil

	for _, bad := range []string{
		"aes(shape=nope)", "rc4(shape=all)", "rc4(keys=seq,shape=all)", "rc4(keys=null,shape=utf16)", "rc4(keys=rand,shape=utf16)", "rc4(keys=file,shape=all)",
		"rc4(key=abc,shape=repeat)", "blowfish(key=abc,shape=repeat)", "aes(key=password,shape=nul)", "aes(key=abc,kdf=md5,shape=space)", "aes(key=abc,kdf=md5,shape=repeat)",
		"aes(key=abc,keys=common,shape=utf16)", "xorkey(keys=common,shape=utf16)", "des(key=password,shape=utf16)", "rc4(kdf=md5,shape=utf16)",
	} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s resolved, want an error", bad)
		}
	}
}

func TestKeyshapeSet(t *testing.T) {
	ps, err := sets.Expand("keyshape")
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
		if !strings.Contains(text, "shape=") && !strings.Contains(text, "keys=rand") {
			t.Errorf("%s: a pipeline of the set keyshape with neither a shape nor the rand() keys", text)
		}
		ids[pl.Steps[0].T.ID] = true
		outs, _ := pl.Run([]byte("kernel32.dll"))
		total += len(outs)
	}
	for _, id := range []string{"rc4", "aes", "des", "des3", "blowfish", "chacha20", "salsa20", "tea", "xtea", "xxtea", "xorkey"} {
		if !ids[id] {
			t.Errorf("set keyshape has no %s pipeline", id)
		}
	}
	t.Logf("set keyshape: %d pipelines, %d patterns for one 12-byte input before dedupe", len(ps), total)
	if total > 1800 {
		t.Errorf("set keyshape gives %d patterns for one input: over the default budget", total)
	}
	// None of it is in the sets that were there before, which keep their size.
	for _, name := range []string{"crypto", "kdf", "iv"} {
		old, _ := sets.Expand(name)
		for _, text := range old {
			if strings.Contains(text, "shape=") || strings.Contains(text, "keys=rand") {
				t.Errorf("set %s has %s", name, text)
			}
		}
	}
}
