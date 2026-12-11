package pipeline

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

// The rising-key schemes take a range of steps. The expected bytes are from a few lines of
// Python written apart from the transforms: byte i of "/bin/busybox" under key k moved on
// by i times the step.
func TestRollingStepRange(t *testing.T) {
	in := []byte("/bin/busybox")
	for _, c := range []struct{ step, name, want string }{
		{"xorinc(k=0x22,step=0x8f-0x91)", "step90", "0dd02bbc4d90f761db50ad2a"},
		{"xorinc(k=0xa0-0xa8,step=0x90-0x91)", "ka5_step90", "8a57ac3bca1770e65cd72aad"},
		{"xordec(k=0x22,step=1-255)", "step90", "0df06b1ccd30b741db70ed8a"},
		{"addinc(k=7,step=16-18)", "step11", "367a92a87abee2f10802203a"},
		{"subinc(k=7,step=16-18)", "step11", "284a4034e40608f5eac2beb6"},
	} {
		pl, err := Resolve(c.step)
		if err != nil {
			t.Fatalf("%s: %v", c.step, err)
		}
		outs, ds := pl.Run(in)
		if len(ds) != 0 {
			t.Errorf("%s: %v", c.step, ds)
		}
		want, _ := hex.DecodeString(c.want)
		found := false
		for _, o := range outs {
			if o.Variant == c.name {
				found = true
				if !bytes.Equal(o.Pattern.Value, want) {
					t.Errorf("%s, variant %s: %x, want %x", c.step, c.name, o.Pattern.Value, want)
				}
			}
		}
		if !found {
			t.Errorf("%s: no variant %s", c.step, c.name)
		}
	}
	// One pattern for each key and step.
	if n := len(values(t, "xorinc(k=1-4,step=1-10)", in)); n != 40 {
		t.Errorf("4 keys and 10 steps: %d patterns, want 40", n)
	}
	// A single step is what it was: the variants are named by the key alone.
	pl, _ := Resolve("xorinc(k=1-2,step=3)")
	outs, _ := pl.Run(in)
	if len(outs) != 2 || outs[0].Variant != "k01" || outs[1].Variant != "k02" || pl.Ident != "xorinc1_2_step3" {
		t.Errorf("a single step: %d patterns, %s", len(outs), pl.Ident)
	}
	// The step does nothing to a string of one byte, which is one pattern under all of
	// them; from two bytes on every step gives its own.
	if n := len(values(t, "xorinc(k=5,step=1-255)", []byte("A"))); n != 1 {
		t.Errorf("one byte under every step: %d patterns, want 1", n)
	}
	if n := len(values(t, "addinc(k=5,step=1-255)", []byte("AB"))); n != 255 {
		t.Errorf("two bytes under every step: %d patterns, want 255", n)
	}
	for _, bad := range []string{"xorinc(k=1,step=0)", "xorinc(k=1,step=0-4)", "xorinc(k=1,step=200-300)", "xorinc(k=1,step=9-3)"} {
		if _, err := Resolve(bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// With half the keys under the xor modifier, every key and every step is covered: for any
// of them one pattern is the encoded string under a single-byte XOR.
func TestRollingStepRangeCoversEveryKey(t *testing.T) {
	in := []byte("/bin/busybox")
	for id, f := range map[string]func(b byte, k int) byte{
		"xorinc": func(b byte, k int) byte { return b ^ byte(k) },
		"addinc": func(b byte, k int) byte { return b + byte(k) },
	} {
		vs := values(t, id+"(k=0-127,step=0x8e-0x92)", in)
		for _, key := range []int{0x00, 0x22, 0x7f, 0x80, 0xa5, 0xff} {
			for _, step := range []int{0x8e, 0x90, 0x92} {
				enc := make([]byte, len(in))
				for i, c := range in {
					enc[i] = f(c, key+i*step)
				}
				found := false
				for _, v := range vs {
					same := true
					for i := range v {
						same = same && v[i]^enc[i] == v[0]^enc[0]
					}
					found = found || same
				}
				if !found {
					t.Errorf("%s: no pattern is %s under one XOR key", id, fmt.Sprintf("key %#x step %#x", key, step))
				}
			}
		}
	}
}
