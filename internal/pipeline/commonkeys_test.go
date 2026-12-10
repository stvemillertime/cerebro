package pipeline

import (
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// The common keys hold the hexspeak constants and no password or placeholder word: no
// malware report shows one used as a repeating-XOR key.
func TestCommonKeysAreHexspeakNotPasswords(t *testing.T) {
	have := map[string]bool{}
	for _, c := range transform.CommonKeys {
		have[c.Key] = true
	}
	for _, k := range []string{"deadbeef", "cafebabe", "baadf00d", "feedface", "facefeed", "deadc0de", "8badf00d", "cafed00d", "deaddead", "defec8ed", "fee1dead", "1badb002", "abadbabe"} {
		if !have["hex:"+k] {
			t.Errorf("the common keys lack hex:%s", k)
		}
	}
	for _, p := range []string{"password", "123456", "12345678", "qwerty", "admin", "letmein", "Aa123456", "Pass@123", "admin123", "secret", "key", "test", "changeme"} {
		if have[p] {
			t.Errorf("the common keys still hold the password %q", p)
		}
	}
}
