package pipeline

import (
	"testing"

	"github.com/stvemillertime/cerebro/internal/transform"
)

// The common keys hold the top ten of the SecLists list of the most used passwords of 2025.
func TestCommonPasswordsHoldTheTopTen(t *testing.T) {
	have := map[string]bool{}
	for _, c := range transform.CommonKeys {
		have[c.Key] = true
	}
	for _, p := range []string{"123456", "admin", "12345678", "123456789", "12345", "password", "Aa123456", "1234567890", "Pass@123", "admin123"} {
		if !have[p] {
			t.Errorf("the common keys lack %q", p)
		}
	}
}
