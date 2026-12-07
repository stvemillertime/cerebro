package transform

import "testing"

// The first values rand() returns in a program that never calls srand(), as they are
// published: for the Microsoft C runtime the sequence every unseeded Windows program
// prints (41, 18467, 6334, …), for glibc the one in Peter Selinger's description of the
// generator and in countless forum posts (1804289383, 846930886, …). Neither list was
// produced by the code under test.
func TestRandWithoutSrand(t *testing.T) {
	for _, tc := range []struct {
		name string
		rand func() uint32
		want []uint32
	}{
		{"msvc", msvcRand(), []uint32{41, 18467, 6334, 26500, 19169, 15724, 11478, 29358, 26962, 24464, 5705, 28145, 23281, 16827, 9961, 491}},
		{"glibc", glibcRand(), []uint32{1804289383, 846930886, 1681692777, 1714636915, 1957747793, 424238335, 719885386, 1649760492, 596516649, 1189641421,
			1025202362, 1350490027, 783368690, 1102520059, 2044897763, 1967513926}},
	} {
		for i, want := range tc.want {
			if got := tc.rand(); got != want {
				t.Errorf("%s rand() call %d = %d, want %d", tc.name, i+1, got, want)
			}
		}
	}
}
