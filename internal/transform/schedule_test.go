package transform_test

import (
	"bytes"
	"testing"

	"github.com/stvemillertime/cerebro/internal/pipeline"
	"github.com/stvemillertime/cerebro/internal/sets"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// A Blowfish key schedule is 521 block encryptions, and the same few hundred keys are
// tried on every input, in every mode: each is scheduled once, not once for every input
// and pipeline. The ciphertexts are the same either way.
func TestBlowfishKeysAreScheduledOnce(t *testing.T) {
	names, err := sets.Expand("crypto,iv,keyshape")
	if err != nil {
		t.Fatal(err)
	}
	var pls []*pipeline.Pipeline
	for _, n := range names {
		if pl, err := pipeline.Resolve(n); err != nil {
			t.Fatal(err)
		} else if pl.Family == "blowfish" || bytes.HasPrefix([]byte(pl.Text), []byte("blowfish")) {
			pls = append(pls, pl)
		}
	}
	if len(pls) < 10 {
		t.Fatalf("%d Blowfish pipelines in the sets", len(pls))
	}
	run := func(input string) (built int64, outs [][]byte) {
		before := transform.BlowfishBuilt()
		for _, pl := range pls {
			os, _ := pl.Run([]byte(input))
			for _, o := range os {
				outs = append(outs, o.Pattern.Value)
			}
		}
		return transform.BlowfishBuilt() - before, outs
	}
	first, a := run("CreateRemoteThread")
	if again, b := run("CreateRemoteThread"); again != 0 || len(a) != len(b) {
		t.Errorf("the same input again: %d key schedules built (the first time %d), %d patterns for %d", again, first, len(b), len(a))
	} else {
		for i := range a {
			if !bytes.Equal(a[i], b[i]) {
				t.Fatalf("pattern %d differs the second time", i)
			}
		}
	}
	if next, _ := run("VirtualAllocEx"); next != 0 {
		t.Errorf("another input: %d key schedules built for keys that were scheduled already", next)
	}
	if len(a) < 300 || first > int64(len(a))/2 { // none, when another test has scheduled them
		t.Errorf("%d key schedules built for %d patterns", first, len(a))
	}
}
