package pipeline

import (
	"testing"

	"github.com/stvemillertime/cerebro/internal/sets"
)

// byVariant runs one pipeline and returns its patterns by variant name.
func byVariant(t *testing.T, step string, in []byte) map[string][]byte {
	t.Helper()
	pl, err := Resolve(step)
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
