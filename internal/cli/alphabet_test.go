package cli

import (
	"strings"
	"testing"
)

// The alphabets from malware reports are listed apart from the generic ones, with family
// and report; list shows no keys or sets of malware families.
func TestAlphabetListAndXorKeys(t *testing.T) {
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
	for _, gone := range [][]string{{"describe", "bloodalchemy"}, {"gen", "-s", "VirtualAlloc", "--set", "families", "--validate", "none"}, {"gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=families)", "--validate", "none"}} {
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
}

// Real ciphers are gone: no cipher steps but RC4 under a key that is given, no sets of
// them, no --keys-file, and list shows no key derivations, shapes or IVs. Repeating XOR
// under the common keys stays.
func TestNoCiphers(t *testing.T) {
	t.Parallel()
	for _, gone := range [][]string{
		{"describe", "aes"}, {"describe", "chacha20"}, {"describe", "xxtea"},
		// rc4 takes one key, given: no key sets, derivations, shapes or drop, as the removed step had.
		{"gen", "-s", "VirtualAlloc", "-t", "rc4", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "-t", "rc4(keys=common)", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "-t", "rc4(key=Key,kdf=md5)", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "-t", "rc4(key=Key,shape=repeat)", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "--set", "encrypted", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "--set", "crypto", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=file)", "--validate", "none"},
		{"gen", "-s", "VirtualAlloc", "-t", "xorkey(keys=common)", "--keys-file", "keys.txt", "--validate", "none"},
	} {
		if code, _, _ := run("", gone...); code == 0 {
			t.Errorf("%v succeeded", gone)
		}
	}
	_, out, _ := run("", "list")
	for _, gone := range []string{"KEY DERIVATIONS", "KEY SHAPES", "\nIVS", "\n  crypto ", "\n  encrypted ", "This is a key123"} {
		if strings.Contains(out, gone) {
			t.Errorf("list still shows %q", gone)
		}
	}
	if _, js, _ := run("", "list", "--json"); strings.Contains(js, `"keyDerivations"`) || strings.Contains(js, `"ivs"`) || !strings.Contains(js, `"commonKeys"`) {
		t.Error("list --json still has the cipher sections, or lost the common keys")
	}
}
