package cli

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/validate"
)

// A hash rule for several names counts its 4-byte values two at a time from two names
// under one algorithm: a file that holds two names' values under one algorithm matches,
// and one that holds them under two algorithms, or one name's value for two libraries,
// does not. An 8-byte value matches alone.
func TestHashRuleWantsOneAlgorithm(t *testing.T) {
	t.Parallel()
	needEngine(t)
	eng, _ := validate.Find("")
	dir := t.TempDir()
	rules := filepath.Join(dir, "r.yar")
	_, out, errOut := run("", "gen", "-s", "LoadLibraryA", "-s", "VirtualAlloc", "--set", "hash", "--validate", "none", "--format", "json")
	r := parse(t, out)
	if r.ExitCode != ExitOK || len(r.Rules) != 1 {
		t.Fatalf("exit %d, %d rule(s): %s", r.ExitCode, len(r.Rules), errOut)
	}
	if err := os.WriteFile(rules, []byte(r.Yar), 0o600); err != nil {
		t.Fatal(err)
	}
	value := map[string][]byte{}
	for _, p := range r.Patterns {
		var b []byte
		var err error
		if strings.HasPrefix(p.Rendered, `"`) { // bytes that read as text are written as text
			var v string
			v, err = strconv.Unquote(p.Rendered)
			b = []byte(v)
		} else {
			b, err = hex.DecodeString(strings.ReplaceAll(strings.Trim(p.Rendered, "{} "), " ", ""))
		}
		if err != nil {
			t.Fatalf("%s: %s", p.ID, p.Rendered)
		}
		value[p.ID] = b
	}
	cases := []struct {
		name  string
		ids   []string
		match bool
	}{
		{"one algorithm", []string{"$LoadLibraryA_hash_ror13", "$VirtualAlloc_hash_ror13"}, true},
		{"one algorithm, upper case", []string{"$LoadLibraryA_hash_crc32_upper", "$VirtualAlloc_hash_crc32_upper"}, true},
		{"block_api, one library", []string{"$LoadLibraryA_hash_blockapi_common_kernel32", "$VirtualAlloc_hash_blockapi_common_kernel32"}, true},
		{"two algorithms", []string{"$LoadLibraryA_hash_ror13", "$VirtualAlloc_hash_djb2"}, false},
		{"one name, two algorithms", []string{"$LoadLibraryA_hash_ror13", "$LoadLibraryA_hash_djb2"}, false},
		{"one name, two libraries", []string{"$LoadLibraryA_hash_blockapi_common_kernel32", "$LoadLibraryA_hash_blockapi_common_ntdll"}, false},
		{"one value", []string{"$VirtualAlloc_hash_ror13"}, false},
		{"8 bytes alone", []string{"$VirtualAlloc_hash_fnv64"}, true},
	}
	for i, c := range cases {
		var data []byte
		for _, id := range c.ids {
			v, ok := value[id]
			if !ok {
				t.Fatalf("%s: no pattern %s", c.name, id)
			}
			data = append(append(data, "\x90\x90\x90\x90"...), v...)
		}
		sample := filepath.Join(dir, "s"+string(rune('a'+i)))
		if err := os.WriteFile(sample, append(data, "\x90\x90\x90\x90"...), 0o600); err != nil {
			t.Fatal(err)
		}
		hit, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, sample).Output()
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		if got := len(strings.TrimSpace(string(hit))) > 0; got != c.match {
			t.Errorf("%s: matched %v, want %v", c.name, got, c.match)
		}
	}
}
