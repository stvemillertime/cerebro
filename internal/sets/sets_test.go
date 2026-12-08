package sets

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/pipeline"
)

// utf16be on its own matches ordinary UTF-16LE text, and halves matches adjacent names
// that share an ending: neither belongs in the default set.
func TestNoisyRearrangements(t *testing.T) {
	in := func(set, pipeline string) bool {
		ps, err := Expand(set)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			if p == pipeline {
				return true
			}
		}
		return false
	}
	for _, s := range all {
		if in(s.Name, "utf16be") {
			t.Errorf("set %s holds utf16be on its own", s.Name)
		}
	}
	if in("default", "halves") || !in("rearrange", "halves") {
		t.Error("halves belongs in rearrange and not in default")
	}
	if !in("decoded", "xor(1-255)") {
		t.Error("decoded lacks plain single-byte XOR")
	}
}

// The set all holds every pipeline of every other set, and each only once.
func TestAllSet(t *testing.T) {
	ps, err := Expand("all")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	canonical := map[string]string{}
	for _, p := range ps {
		if have[p] {
			t.Errorf("all holds %s twice", p)
		}
		have[p] = true
		// Two spellings of one pipeline are one pipeline: stack_x64(store) is stack_x64(store,size=1).
		pl, err := pipeline.Resolve(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if q, dup := canonical[pl.Text]; dup {
			t.Errorf("all holds %s twice, as %s and %s", pl.Text, q, p)
		}
		canonical[pl.Text] = p
	}
	for _, s := range all {
		for _, p := range s.Pipelines {
			if !have[p] {
				t.Errorf("all lacks %s of set %s", p, s.Name)
			}
		}
	}
}

// The set encrypted is every cipher under every key form cerebro has, in every mode and
// under every IV: one name for "this string, encrypted". It holds no XOR.
func TestEncryptedSet(t *testing.T) {
	ps, err := Expand("encrypted")
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, p := range ps {
		if have[p] {
			t.Errorf("encrypted holds %s twice", p)
		}
		have[p] = true
		if strings.HasPrefix(p, "xor") {
			t.Errorf("encrypted holds XOR: %s", p)
		}
		if _, err := pipeline.Resolve(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	keys := []string{"keys=all", "keys=rand", "keys=all,shape=all", "keys=common,kdf=all", "keys=common,kdf=all,shape=all"}
	for _, k := range keys {
		for _, want := range []string{
			"rc4(" + k + ")", "chacha20(" + k + ")", "chacha20(" + k + ",counter=1)", "salsa20(" + k + ")",
			"aes(" + k + ")", "aes(" + k + ",mode=cbc,iv=all)", "aes(" + k + ",mode=ctr,iv=all)", "aes(" + k + ",mode=cfb8,iv=all)",
			"blowfish(" + k + ",mode=ofb,iv=all)", "des3(" + k + ",mode=cfb,iv=all)",
			"tea(" + k + ",mode=cbc,iv=all,endian=big)", "xtea(" + k + ",mode=ctr,iv=all)",
			"xxtea(" + k + ",endian=big,length=true)",
		} {
			if !have[want] {
				t.Errorf("encrypted lacks %s", want)
			}
		}
	}
}
