package transform

// Keys from rand() with no srand(). A C program that never seeds the generator gets the
// sequence of seed 1 on every run, so a key filled from it is as fixed as a typed-in one.
// Both generators are written here from their published definitions:
// https://learn.microsoft.com/en-us/cpp/c-runtime-library/reference/rand for the Microsoft
// C runtime and https://www.mathstat.dal.ca/~selinger/random/ for the GNU C library.

// msvcRand is rand() of the Microsoft C runtime, seeded with 1: a linear congruential
// generator that returns bits 16 to 30 of its state.
func msvcRand() func() uint32 {
	state := uint32(1)
	return func() uint32 {
		state = state*214013 + 2531011
		return state >> 16 & 0x7fff
	}
}

// glibcRand is rand() and random() of the GNU C library, seeded with 1: the additive
// feedback generator r[i] = r[i-3] + r[i-31], filled at the start by the Lehmer generator
// 16807 mod 2^31-1, its first 310 values thrown away, the lowest bit of each dropped.
func glibcRand() func() uint32 {
	r := make([]uint32, 34, 512)
	r[0] = 1
	for i := 1; i < 31; i++ {
		r[i] = uint32(16807 * uint64(r[i-1]) % 2147483647)
	}
	for i := 31; i < 34; i++ {
		r[i] = r[i-31]
	}
	next := func() uint32 {
		v := r[len(r)-31] + r[len(r)-3]
		r = append(r, v)
		return v
	}
	for i := 34; i < 344; i++ {
		next()
	}
	return func() uint32 { return next() >> 1 }
}

// randBytes fills a key as key[i] = rand() % 256 does.
func randBytes(rand func() uint32, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(rand())
	}
	return out
}
