// Package long builds a 31-byte string on the stack one byte at a time. Where the Go
// compiler merges adjacent byte stores (amd64, arm64), 31 bytes come out as stores of 1,
// 2, 4, 8, 8 and 8 bytes; on arm64 the first two of eight share one stp.
package long

//go:noinline
func sink(b *[32]byte) byte { return b[0] }

// Build stores "/usr/local/share/example/config" into a local array.
func Build() byte {
	var b [32]byte
	b[0] = '/'
	b[1] = 'u'
	b[2] = 's'
	b[3] = 'r'
	b[4] = '/'
	b[5] = 'l'
	b[6] = 'o'
	b[7] = 'c'
	b[8] = 'a'
	b[9] = 'l'
	b[10] = '/'
	b[11] = 's'
	b[12] = 'h'
	b[13] = 'a'
	b[14] = 'r'
	b[15] = 'e'
	b[16] = '/'
	b[17] = 'e'
	b[18] = 'x'
	b[19] = 'a'
	b[20] = 'm'
	b[21] = 'p'
	b[22] = 'l'
	b[23] = 'e'
	b[24] = '/'
	b[25] = 'c'
	b[26] = 'o'
	b[27] = 'n'
	b[28] = 'f'
	b[29] = 'i'
	b[30] = 'g'
	return sink(&b)
}
