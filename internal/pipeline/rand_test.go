package pipeline

import (
	"bytes"
	"strings"
	"testing"
)

// xorkey(keys=rand) is the key a program fills from rand() without seeding it. The bytes are
// the low bytes of the published sequences (see TestRandWithoutSrand in the transform
// package): 41, 18467, 6334, … and 1804289383, 846930886, 1681692777, …
func TestRandKeys(t *testing.T) {
	const msvc, glibc = "2923be84e16cd6ae529049f1f1bbe9eb", "67c6697351ff4aec29cdbaabf2fbe346"
	in := []byte("kernel32.dll")
	for _, tc := range []struct{ variant, raw string }{
		{"msvc_32_p0", "xorkey(key=hex:" + msvc[:8] + ",phase=first)"},
		{"glibc_64_p0", "xorkey(key=hex:" + glibc[:16] + ",phase=first)"},
		{"msvc_128_p0", "xorkey(key=hex:" + msvc + ",phase=first)"},
	} {
		if got, want := byVariant(t, "xorkey(keys=rand)", in)[tc.variant], only(t, tc.raw, in); got == nil || !bytes.Equal(got, want) {
			t.Errorf("xorkey(keys=rand) %s = %x, want %x as %s gives", tc.variant, got, want, tc.raw)
		}
	}
	// 2 keys at each of 4, 8 and 16 bytes; in neither default nor all.
	if got := len(byVariant(t, "xorkey(keys=rand,phase=first)", in)); got != 6 {
		t.Errorf("xorkey(keys=rand,phase=first): %d patterns, want 6", got)
	}
	for _, step := range []string{"xorkey(keys=all)", "xorkey(keys=default)"} {
		for name := range byVariant(t, step, in) {
			if strings.Contains(name, "msvc") || strings.Contains(name, "glibc") {
				t.Errorf("%s has the rand() key %s", step, name)
			}
		}
	}
}
