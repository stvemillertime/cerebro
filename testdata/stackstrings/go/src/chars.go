// Package chars builds "kernel32.dll" on the stack one byte at a time, as the C fixture
// ../../src/chars.c does. The Go compiler has its own instruction choices: on MIPS64 it
// loads every immediate with daddiu.
package chars

//go:noinline
func sink(b *[16]byte) byte { return b[0] }

// Build stores the string into a local array.
func Build() byte {
	var b [16]byte
	b[0] = 'k'
	b[1] = 'e'
	b[2] = 'r'
	b[3] = 'n'
	b[4] = 'e'
	b[5] = 'l'
	b[6] = '3'
	b[7] = '2'
	b[8] = '.'
	b[9] = 'd'
	b[10] = 'l'
	b[11] = 'l'
	b[12] = 0
	return sink(&b)
}
