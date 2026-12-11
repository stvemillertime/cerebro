package pipeline

import (
	"math/bits"
	"testing"
)

// A loop that rotates each byte right and then subtracts a key undoes "add, then rotate
// left". No transform of its own is needed for it: the steps chain. Adding 128 is XOR
// 0x80, and a rotation carries that bit to another place, so half the add keys under the
// xor modifier cover them all. The expected bytes are worked out here from the definition,
// apart from the transforms.
func TestAddThenRotateCoversEveryKey(t *testing.T) {
	in := []byte("/bin/busybox")
	vs := values(t, "add(1-127) | rol(1-7)", in)
	if len(vs) != 127*7 {
		t.Errorf("%d patterns, want %d", len(vs), 127*7)
	}
	for key := 1; key < 256; key++ {
		if key == 128 {
			continue // XOR 0x80 and a rotation: what rol(1-7) | xor(0-255) is
		}
		for n := 1; n < 8; n++ {
			enc := make([]byte, len(in))
			for i, c := range in {
				enc[i] = bits.RotateLeft8(c+byte(key), n)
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
				t.Fatalf("add %d then rol %d: no pattern is it under one XOR key", key, n)
			}
		}
	}
	// One known answer by hand: '/' is 0x2f; plus 3 is 0x32 = 0011 0010; rotated left by
	// 3 it is 1001 0001 = 0x91.
	if got := values(t, "add(3) | rol(3)", []byte("/"))[0]; len(got) != 1 || got[0] != 0x91 {
		t.Errorf("add(3) | rol(3) of '/' = %x, want 91", got)
	}
}
