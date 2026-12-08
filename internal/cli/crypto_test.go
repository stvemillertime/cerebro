package cli

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

func TestCryptoListDescribe(t *testing.T) {
	t.Parallel()
	if _, out, _ := run("", "list"); !strings.Contains(out, "KEY SETS") || !strings.Contains(out, "yellowsub   YELLOW SUBMARINE") || !strings.Contains(out, `pycrypto    This is a key123                   https://github.com/pycrypto/pycrypto/blob/master/README (IV "This is an IV456", with iv=all)`) || !strings.Contains(out, "seq0: 00 01 02") || !strings.Contains(out, "crypto") {
		t.Errorf("list does not show the key sets, the common keys and the crypto set")
	}
	if _, out, _ := run("", "list"); !strings.Contains(out, "KEY DERIVATIONS") || !strings.Contains(out, "  capi       Windows CryptDeriveKey") || !strings.Contains(out, "(password, p123456, ") || !strings.Contains(out, "\n  kdf ") {
		t.Errorf("list does not show the key derivations, their passwords and the kdf set")
	}
	if _, out, _ := run("", "list", "--json"); !strings.Contains(out, `"keySets"`) || !strings.Contains(out, `"commonKeys"`) || !strings.Contains(out, `"keyDerivations"`) {
		t.Errorf("list --json has no keySets / commonKeys / keyDerivations")
	}
	if _, out, _ := run("", "list"); !strings.Contains(out, "\nIVS (") || !strings.Contains(out, "  key        The key over again") || !strings.Contains(out, "\n  iv ") {
		t.Errorf("list does not show the IVs and the iv set")
	}
	if _, out, _ := run("", "list", "--json"); !strings.Contains(out, `"ivs"`) {
		t.Errorf("list --json has no ivs")
	}
	if _, out, _ := run("", "list"); !strings.Contains(out, "\nKEY SHAPES (") || !strings.Contains(out, "  utf16      The text as UTF-16LE") || !strings.Contains(out, "\n  keyshape ") || !strings.Contains(out, "  rand       Keys filled from the C library's rand()") {
		t.Errorf("list does not show the key shapes, the rand key set and the keyshape set")
	}
	if _, out, _ := run("", "list", "--json"); !strings.Contains(out, `"keyShapes"`) {
		t.Errorf("list --json has no keyShapes")
	}
	if code, out, _ := run("", "estimate", "-s", "CreateRemoteThreadExCreateRemoteThreadEx", "--set", "keyshape", "--format", "json"); code != 0 || !strings.Contains(out, `"withinBudget": true`) {
		t.Errorf("set keyshape over one input is over the default budget:\n%s", out)
	}
	if _, out, _ := run("", "describe", "rc4"); !strings.Contains(out, "shape") || !strings.Contains(out, "sizeof(pointer)") {
		t.Errorf("describe rc4 does not show the shape parameter:\n%s", out)
	}
	if code, out, _ := run("", "estimate", "-s", "CreateRemoteThreadExCreateRemoteThreadEx", "--set", "iv", "--format", "json"); code != 0 || !strings.Contains(out, `"withinBudget": true`) {
		t.Errorf("set iv over one input is over the default budget:\n%s", out)
	}
	if _, out, _ := run("", "describe", "aes"); !strings.Contains(out, "CTR, OFB: the string at the given position of the plaintext") || !strings.Contains(out, "cfb8") {
		t.Errorf("describe aes does not state the limits of the modes:\n%s", out)
	}
	// A rule from a derived key cites the derivation, and one input of the set kdf stays inside the default budget.
	if _, out, _ := run("", "gen", "-s", "kernel32.dll", "-t", "aes(keys=common,kdf=capi)", "--validate", "none", "-q"); !strings.Contains(out, "nf-wincrypt-cryptderivekey") || !strings.Contains(out, "_password_capisha1_256_") {
		t.Errorf("aes(keys=common,kdf=capi): no reference to CryptDeriveKey or no derived key in the identifiers:\n%.2000s", out)
	}
	if code, out, _ := run("", "estimate", "-s", "CreateRemoteThreadExCreateRemoteThreadEx", "--set", "kdf", "--format", "json"); code != 0 || !strings.Contains(out, `"withinBudget": true`) {
		t.Errorf("set kdf over one input is over the default budget:\n%s", out)
	}
	for id, want := range map[string]string{"aes": "starts on a 16-byte block boundary", "des": "starts on a 8-byte block boundary", "rc4": "position of the keystream",
		"chacha20": "position of the keystream", "xxtea": "entire plaintext"} {
		if code, out, _ := run("", "describe", id); code != 0 || !strings.Contains(out, "Limit: ") || !strings.Contains(out, want) || !strings.Contains(out, "Reference: http") {
			t.Errorf("describe %s does not state its limit (%q) and references:\n%s", id, want, out)
		}
		if _, out, _ := run("", "describe", id, "--json"); !strings.Contains(out, `"limits"`) {
			t.Errorf("describe %s --json has no limits", id)
		}
	}
	// The limit is also on every pattern of the rule file.
	_, out, _ := run("", "gen", "-s", "kernel32.dll", "-t", "aes,rc4", "--validate", "none", "-q")
	if !strings.Contains(out, "(only on a 16-byte block boundary of the plaintext, and only as the end of the plaintext with PKCS#7 padding)") || !strings.Contains(out, "(only at the start of the encrypted data)") {
		t.Errorf("rule comments do not state the limits:\n%s", out)
	}
	// One input stays inside the default budget.
	if code, out, _ := run("", "estimate", "-s", "CreateRemoteThreadExCreateRemoteThreadEx", "--set", "crypto", "--format", "json"); code != 0 || !strings.Contains(out, `"withinBudget": true`) {
		t.Errorf("set crypto over one input is over the default budget:\n%s", out)
	}
}

func TestKeysFileFlag(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys.txt")
	if err := os.WriteFile(keys, []byte("# keys seen in the samples\nhunter2\nhex:000102030405060708090a0b0c0d0e0f\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gen := func(args ...string) (int, report) {
		code, out, _ := run("", append([]string{"gen", "-s", "kernel32.dll", "--validate", "none", "--format", "json", "-q"}, args...)...)
		return code, parse(t, out)
	}
	code, r := gen("-t", "rc4(keys=file)", "--keys-file", keys)
	if code != 0 || len(r.Patterns) != 2 || !strings.HasSuffix(r.Patterns[0].ID, "_f2") || !strings.HasSuffix(r.Patterns[1].ID, "_f3") {
		t.Errorf("rc4(keys=file): exit %d, patterns %+v", code, r.Patterns)
	}
	if code, r := gen("-t", "rc4,des(pad=pkcs7)", "--keys-file", keys); code != 0 || len(r.Patterns) != 5 { // null + two; null + hunter2 (the 16-byte key is too long for DES)
		t.Errorf("key set plus keys file: exit %d, %d patterns", code, len(r.Patterns))
	}
	// The keys of one run do not leak into the next.
	if code, r := gen("-t", "rc4"); code != 0 || len(r.Patterns) != 1 {
		t.Errorf("after a run with --keys-file: exit %d, %d patterns", code, len(r.Patterns))
	}
	if code, r := gen("-t", "rc4(keys=file)"); code != ExitInvalid || len(r.Diagnostics) == 0 || !strings.Contains(r.Diagnostics[0].Message, "--keys-file") {
		t.Errorf("keys=file with no file: exit %d %+v", code, r.Diagnostics)
	}
	if code, _, e := run("", "gen", "-s", "x", "-t", "rc4", "--keys-file", filepath.Join(dir, "missing")); code != ExitInvalid || !strings.Contains(e, "--keys-file") {
		t.Errorf("missing keys file: exit %d %s", code, e)
	}
	if err := os.WriteFile(keys, []byte("hex:xyz\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, e := run("", "gen", "-s", "x", "-t", "rc4", "--keys-file", keys); code != ExitInvalid || !strings.Contains(e, "line 1") {
		t.Errorf("bad keys file: exit %d %s", code, e)
	}
}

// Files encrypted by OpenSSL, scanned with YARA-X: the rules match where describe says
// they do and nowhere else.
func TestCryptoRulesAgainstOpenSSLOutput(t *testing.T) {
	t.Parallel()
	needEngine(t)
	needTool(t, "openssl")
	eng, _ := validate.Find("")
	dir := t.TempDir()
	files := filepath.Join(dir, "files")
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	str := "CreateRemoteThreadEx|VirtualAllocEx" // 35 bytes
	zeros := func(n int) string { return strings.Repeat("0", n) }
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	enc := func(name string, plain []byte, args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", append([]string{"enc", "-e"}, args...)...)
		cmd.Stdin = bytes.NewReader(plain)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("openssl %v: %v", args, err)
		}
		if err := os.WriteFile(filepath.Join(files, name), append(append([]byte("HEADER.."), out...), "..TRAILER"...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	config := []byte(str + "\x00C:\\Windows\\System32\\cmd.exe\x00https://example.invalid/gate.php\x00")
	inside := append([]byte("0123456789abcdef0123456789abcdef"), config...) // the string at byte 32: on a block boundary for AES and DES
	off5 := append([]byte("12345"), config...)
	enc("aes128-ecb-null-boundary", inside, "-aes-128-ecb", "-K", zeros(32))
	enc("aes256-ecb-seq-boundary", inside, "-aes-256-ecb", "-K", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	enc("aes128-cbc-null-start", config, "-aes-128-cbc", "-K", zeros(32), "-iv", zeros(32))
	enc("aes128-ecb-password-whole", []byte(str), "-aes-128-ecb", "-K", "70617373776f72640000000000000000") // "password", zero-padded
	enc("des-ecb-ascii-boundary", inside, append([]string{"-des-ecb", "-K", "3132333435363738"}, legacy...)...)
	enc("des3-cbc-null-start", config, "-des-ede3-cbc", "-K", zeros(48), "-iv", zeros(16))
	enc("bf-ecb-hexlc-boundary", inside, append([]string{"-bf-ecb", "-K", "30313233343536373839616263646566"}, legacy...)...)
	enc("rc4-yellow-start", config, append([]string{"-rc4", "-K", "59454c4c4f57205355424d4152494e45"}, legacy...)...)
	enc("chacha20-null-start", config, "-chacha20", "-K", zeros(64), "-iv", zeros(32))
	enc("chacha20-null-counter1", config, "-chacha20", "-K", zeros(64), "-iv", "01"+zeros(30))
	enc("aes128-ecb-null-offset5", off5, "-aes-128-ecb", "-K", zeros(32))
	// These must not match: a key outside the sets, a non-zero IV, CBC away from the start, a stream cipher away from the start.
	enc("no-aes-otherkey", inside, "-aes-128-ecb", "-K", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	enc("no-aes-cbc-iv", config, "-aes-128-cbc", "-K", zeros(32), "-iv", "01"+zeros(30))
	enc("no-aes-cbc-inside", inside, "-aes-128-cbc", "-K", zeros(32), "-iv", zeros(32))
	enc("no-chacha20-inside", inside, "-chacha20", "-K", zeros(64), "-iv", zeros(32))
	enc("no-chacha20-nonce", config, "-chacha20", "-K", zeros(64), "-iv", zeros(30)+"01")

	scan := func(args ...string) map[string]bool {
		t.Helper()
		rules := filepath.Join(dir, "r.yar")
		if code, _, e := run("", append([]string{"gen", "-s", str, "-o", rules, "-q", "--max-patterns", "0"}, args...)...); code != 0 {
			t.Fatalf("gen %v: exit %d %s", args, code, e)
		}
		out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, files).Output()
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		hit := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				hit[filepath.Base(f[1])] = true
			}
		}
		return hit
	}
	hit := scan("--set", "crypto")
	entries, _ := os.ReadDir(files)
	for _, e := range entries {
		want := !strings.HasPrefix(e.Name(), "no-") && e.Name() != "aes128-ecb-null-offset5"
		if hit[e.Name()] != want {
			t.Errorf("set crypto: %s matched=%v, want %v", e.Name(), hit[e.Name()], want)
		}
	}
	// The string 5 bytes into a block needs the offset range, which gives up its first 11 bytes:
	// a string has to be at least 27 bytes long for a whole AES block to be left.
	if hit := scan("-t", "aes(offset=0-15,pad=all)"); !hit["aes128-ecb-null-offset5"] || !hit["aes128-ecb-null-boundary"] || hit["no-aes-otherkey"] {
		t.Errorf("aes(offset=0-15): %v", hit)
	}
	// Keys derived from a password, as `openssl enc -nosalt -k` derives them: the set kdf finds
	// the common passwords, in CBC under the IV of the same derivation, and nothing salted.
	_ = os.RemoveAll(files)
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	enc("aes256-cbc-evpmd5-start", config, "-aes-256-cbc", "-nosalt", "-md", "md5", "-k", "password")
	enc("aes256-cbc-evpsha256-start", config, "-aes-256-cbc", "-nosalt", "-md", "sha256", "-k", "123456")
	enc("aes128-ecb-evpsha256-boundary", inside, "-aes-128-ecb", "-nosalt", "-md", "sha256", "-k", "admin")
	enc("aes192-ecb-evpmd5-empty", inside, "-aes-192-ecb", "-nosalt", "-md", "md5", "-k", "")
	enc("des3-cbc-evpmd5-start", config, "-des-ede3-cbc", "-nosalt", "-md", "md5", "-k", "letmein")
	enc("rc4-evpsha256-start", config, append([]string{"-rc4", "-nosalt", "-md", "sha256", "-k", "qwerty"}, legacy...)...)
	enc("aes128-ecb-md5-boundary", inside, "-aes-128-ecb", "-K", "5f4dcc3b5aa765d61d8327deb882cf99") // MD5("password"), as `openssl dgst -md5` gives it
	enc("no-aes-otherpassword", inside, "-aes-128-ecb", "-nosalt", "-md", "sha256", "-k", "correct horse battery staple")
	enc("no-aes-salted", config, "-aes-256-cbc", "-S", "0102030405060708", "-md", "md5", "-k", "password")
	enc("no-aes-pbkdf2", config, "-aes-256-cbc", "-nosalt", "-pbkdf2", "-k", "password")
	enc("no-aes-cbc-inside", inside, "-aes-256-cbc", "-nosalt", "-md", "md5", "-k", "password")
	hit = scan("--set", "kdf")
	entries, _ = os.ReadDir(files)
	for _, e := range entries {
		if want := !strings.HasPrefix(e.Name(), "no-"); hit[e.Name()] != want {
			t.Errorf("set kdf: %s matched=%v, want %v", e.Name(), hit[e.Name()], want)
		}
	}
	// The caller's own password, through every derivation; the set crypto has no derived key.
	if hit := scan("-t", "aes(key=correct horse battery staple,kdf=all)"); !hit["no-aes-otherpassword"] || len(hit) != 1 {
		t.Errorf("aes(key=…,kdf=all): %v", hit)
	}
	if hit := scan("--set", "crypto"); len(hit) != 0 {
		t.Errorf("set crypto on files under derived keys: %v", hit)
	}
	// Modes and IVs: the set iv finds CBC under the key as the IV and under a counting IV with
	// a counting key, and CTR, OFB, CFB and CFB8 under a zero IV, each at the start only.
	_ = os.RemoveAll(files)
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	seq0, seq1 := "000102030405060708090a0b0c0d0e0f1011121314151617", "0102030405060708"
	hexlc := hex.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	enc("aes128-cbc-seq0-ivkey", config, "-aes-128-cbc", "-K", seq0[:32], "-iv", seq0[:32])
	enc("aes256-cbc-hexlc-ivkey", config, "-aes-256-cbc", "-K", hexlc, "-iv", hexlc[:32])
	enc("aes128-cbc-password-ivkey", config, "-aes-128-cbc", "-K", "70617373776f72640000000000000000", "-iv", "70617373776f72640000000000000000")
	enc("des3-cbc-seq0-ivseq1", config, "-des-ede3-cbc", "-K", seq0, "-iv", seq1)
	enc("aes128-cbc-hexlc-ivdig1", config, "-aes-128-cbc", "-K", hexlc[:32], "-iv", hex.EncodeToString([]byte("1234567890123456")))
	enc("aes128-ctr-null-start", config, "-aes-128-ctr", "-K", zeros(32), "-iv", zeros(32))
	enc("aes256-ofb-hexlc-start", config, "-aes-256-ofb", "-K", hexlc, "-iv", zeros(32))
	enc("aes192-cfb-null-start", config, "-aes-192-cfb", "-K", zeros(48), "-iv", zeros(32))
	enc("aes128-cfb8-yellow-start", config, "-aes-128-cfb8", "-K", "59454c4c4f57205355424d4152494e45", "-iv", zeros(32))
	enc("des3-ofb-seq0-start", config, "-des-ede3-ofb", "-K", seq0, "-iv", zeros(16))
	enc("bf-cfb-hexlc-start", config, append([]string{"-bf-cfb", "-K", hexlc[:32], "-iv", zeros(16)}, legacy...)...)
	enc("no-aes-ctr-inside", inside, "-aes-128-ctr", "-K", zeros(32), "-iv", zeros(32))
	enc("no-aes-ctr-iv", config, "-aes-128-ctr", "-K", zeros(32), "-iv", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	enc("no-aes-cbc-otheriv", config, "-aes-128-cbc", "-K", seq0[:32], "-iv", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	enc("no-aes-cfb-inside", inside, "-aes-128-cfb", "-K", zeros(32), "-iv", zeros(32))
	hit = scan("--set", "iv")
	entries, _ = os.ReadDir(files)
	for _, e := range entries {
		if want := !strings.HasPrefix(e.Name(), "no-"); hit[e.Name()] != want {
			t.Errorf("set iv: %s matched=%v, want %v", e.Name(), hit[e.Name()], want)
		}
	}
	// CTR with a fixed IV is a stream cipher: the string 32 bytes in is found by its position, and a known IV by iv=.
	if hit := scan("-t", "aes(mode=ctr,offset=32)"); !hit["no-aes-ctr-inside"] || len(hit) != 1 {
		t.Errorf("aes(mode=ctr,offset=32): %v", hit)
	}
	if hit := scan("-t", "aes(mode=ctr,iv=hex:a1b2c3d4e5f60718293a4b5c6d7e8f90)"); !hit["no-aes-ctr-iv"] || len(hit) != 1 {
		t.Errorf("aes(mode=ctr,iv=hex:…): %v", hit)
	}
	if hit := scan("--set", "crypto"); len(hit) != 0 {
		t.Errorf("set crypto on files in other modes and under other IVs: %v", hit)
	}
	// Key shapes: the set keyshape finds a wide password, one filled with spaces or with
	// itself, a pointer-sized RC4 key, a password hashed as UTF-16 and a key from rand();
	// the same password zero-filled is the set crypto's, not this one's.
	_ = os.RemoveAll(files)
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	hexOf := func(s string) string { return hex.EncodeToString([]byte(s)) }
	enc("aes128-ecb-password-utf16", inside, "-aes-128-ecb", "-K", "700061007300730077006f0072006400")
	enc("aes256-cbc-admin-space", config, "-aes-256-cbc", "-K", hexOf("admin                           "), "-iv", zeros(32))
	enc("aes192-ecb-letmein-repeat", inside, "-aes-192-ecb", "-K", hexOf("letmeinletmeinletmeinlet"))
	enc("des3-ecb-hexlc-ptr8", inside, "-des-ede", "-K", hexOf("01234567")+zeros(16))             // sizeof(char *) bytes of "0123456789abcdef"
	enc("aes128-ecb-md5-utf16", inside, "-aes-128-ecb", "-K", "b081dbe85e1ec3ffc3d4e7d0227400cd") // MD5 of "password" in UTF-16LE
	enc("aes128-ecb-rand-msvc", inside, "-aes-128-ecb", "-K", "2923be84e16cd6ae529049f1f1bbe9eb")
	enc("aes256-cbc-rand-glibc", config, "-aes-256-cbc", "-K", "67c6697351ff4aec29cdbaabf2fbe3467cc254f81be8e78d765a2e63339fc99a", "-iv", zeros(32))
	enc("no-aes-password-zerofill", inside, "-aes-128-ecb", "-K", "70617373776f72640000000000000000")
	enc("no-aes-otherkey", inside, "-aes-128-ecb", "-K", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	hit = scan("--set", "keyshape")
	entries, _ = os.ReadDir(files)
	for _, e := range entries {
		if want := !strings.HasPrefix(e.Name(), "no-"); hit[e.Name()] != want {
			t.Errorf("set keyshape: %s matched=%v, want %v", e.Name(), hit[e.Name()], want)
		}
	}
	if hit := scan("--set", "crypto"); len(hit) != 1 || !hit["no-aes-password-zerofill"] {
		t.Errorf("set crypto on files under shaped keys: %v", hit)
	}
	// A key the sets do not have, given by the caller.
	_ = os.RemoveAll(files)
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	enc("no-aes-otherkey", inside, "-aes-128-ecb", "-K", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	if hit := scan("-t", "aes(key=hex:a1b2c3d4e5f60718293a4b5c6d7e8f90)"); !hit["no-aes-otherkey"] || len(hit) != 1 {
		t.Errorf("aes(key=…): %v", hit)
	}
}

// The alphabets from malware reports are listed apart from the generic ones, with family
// and report; list shows no keys or sets of malware families; and --keys-file feeds
// xorkey(keys=file).
func TestAlphabetListAndXorKeysFile(t *testing.T) {
	t.Parallel()
	_, out, _ := run("", "list")
	generic, family, ok := strings.Cut(out, "BASE64 ALPHABETS FROM MALWARE REPORTS")
	if !ok || strings.Contains(generic, "lowzero") || !strings.Contains(family, "lowzero    LOWZERO (TA413)") || !strings.Contains(family, "recordedfuture.com") {
		t.Errorf("list does not show the alphabets from reports under their own heading")
	}
	for _, gone := range []string{"families", "FAMILY", "quarterrig", "EIZ4EG2K8R", "bloodalchemy", "sqcsvc"} {
		if strings.Contains(out, gone) {
			t.Errorf("list still shows %q", gone)
		}
	}
	for _, want := range []string{"deadbeef    hex:deadbeef", "cafebabe    hex:cafebabe"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks the common key %q", want)
		}
	}
	if _, js, _ := run("", "list", "--json"); strings.Contains(js, `"familyKeys"`) || !strings.Contains(js, `"family": "LOWZERO (TA413)"`) {
		t.Error("list --json has familyKeys, or no family on the alphabets")
	}
	for _, gone := range [][]string{{"describe", "bloodalchemy"}, {"gen", "-s", "VirtualAlloc", "--set", "families", "--validate", "none"}, {"gen", "-s", "VirtualAlloc", "-t", "rc4(keys=families)", "--validate", "none"}} {
		if code, _, _ := run("", gone...); code == 0 {
			t.Errorf("%v succeeded", gone)
		}
	}
	if code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=common)", "--validate", "none"); code != 0 || !strings.Contains(out, "deadbeef") {
		t.Errorf("xorkey(keys=common): exit %d, or no pattern for the key deadbeef", code)
	}
	// A rule that uses a family alphabet cites its report.
	if _, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "base64(alphabet=lowzero)", "--validate", "none"); !strings.Contains(out, "recordedfuture.com") {
		t.Errorf("a rule under the lowzero alphabet does not cite its report:\n%s", out)
	}
	keys := filepath.Join(t.TempDir(), "keys.txt")
	if err := os.WriteFile(keys, []byte("s3cr3t\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=file)", "--keys-file", keys, "--validate", "none", "--format", "json")
	if code != 0 || len(parse(t, out).Patterns) != 6 {
		t.Errorf("xorkey(keys=file) with a 6-byte key: exit %d, want 6 patterns:\n%.300s", code, out)
	}
	if code, _, _ := run("", "gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=file)", "--validate", "none"); code == 0 {
		t.Error("xorkey(keys=file) without --keys-file succeeded")
	}
}
