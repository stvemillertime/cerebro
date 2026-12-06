package transform

// Compressed strings: what a string looks like inside compressed data when the compressor
// wrote it out as literals. Only formats that change the bytes of a literal run need a
// pattern. LZ4, Snappy, LZO and the stored blocks of DEFLATE copy literals as they are, so
// the plain string already matches inside them.

const literalsOnly = "A compressor writes a string as literals only where it found nothing to copy: the pattern is lost when three or more bytes of the string occurred earlier in the data, " +
	"as they have for all but the first of a group of similar strings, and for most UTF-16 text, where every second byte is zero."

// fixedHuffman returns the fixed-Huffman literal codes of DEFLATE for the input, one bit
// per element, in the order they enter the stream (RFC 1951, section 3.2.6).
func fixedHuffman(in []byte) []byte {
	var bits []byte
	for _, b := range in {
		code, n := 0x30+int(b), 8
		if b >= 144 {
			code, n = 0x190+int(b)-144, 9
		}
		for j := n - 1; j >= 0; j-- { // a Huffman code goes in most significant bit first
			bits = append(bits, byte(code>>j&1))
		}
	}
	return bits
}

// packBits returns the whole bytes that the bits fully determine when they start `offset`
// bits into a byte, each byte filled from its least significant bit (RFC 1951, section 3.1.1).
func packBits(bits []byte, offset int) []byte {
	from, to := (offset+7)/8, (offset+len(bits))/8
	var out []byte
	for i := from; i < to; i++ {
		var v byte
		for j := 0; j < 8; j++ {
			v |= bits[i*8+j-offset] << j
		}
		out = append(out, v)
	}
	return out
}

func init() {
	comp := func(t *Transform) *Transform { t.Family, t.Kind, t.CaseSensitive = "compress", Bytes, true; return t }
	register(
		comp(&Transform{ID: "deflatefixed", Label: "DEFLATE literals, fixed Huffman codes", MinLen: 3, Refs: []string{refDeflate},
			Desc: "The string as literal codes of a DEFLATE block with fixed Huffman codes (zlib, gzip, zip, PNG): 8 bits for a byte below 144, 9 bits above, packed into bytes. " +
				"A literal can start at any bit of a byte, so there is one pattern for each of the 8 bit positions, each holding only the bytes the string fully determines. " +
				"Compressors that copy literals unchanged (LZ4, Snappy, LZO, stored DEFLATE blocks) need no pattern: the plain string matches inside their output.",
			Limits:   "Matches only in a block with fixed Huffman codes, which is what a compressor writes for short data; longer data usually gets codes built for it, and those give no fixed pattern. " + literalsOnly,
			Params:   []ParamSpec{{Name: "bit", Type: "range", Desc: "Bit of a byte the first code starts at, 0-7, or a range (one pattern each)", Default: Range{0, 7}, Bounded: true, Min: 0, Max: 7}},
			Examples: []Example{{"deflatefixed(bit=3)", "kernel32.dll", "N-\xcaK\xcd16\xd2K\xc9\xc9"}, {"deflatefixed(bit=3)", "caf\xe9 \xff!", "NL{\xa9\xf0_"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				bits := fixedHuffman(in)
				var out []Variant
				for _, o := range p.Expand("bit") {
					if b := packBits(bits, o.V); len(b) >= 2 {
						out = append(out, Variant{Bytes: b, Name: o.Name})
					}
				}
				if len(out) == 0 {
					return nil, SkipError("too short to fill two whole bytes of the compressed stream, skipped")
				}
				return out, nil
			}}),
	)
}

const refDeflate = "https://www.rfc-editor.org/rfc/rfc1951"
