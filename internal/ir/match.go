package ir

// FindHex returns the first offset in data at which the hex tokens match, or -1. It follows
// YARA-X's meaning for masked bytes, jumps and alternations, so tests can check a pattern
// against sample bytes without the engine installed.
func FindHex(tokens []HexToken, data []byte) int {
	for start := 0; start <= len(data); start++ {
		if matchHex(tokens, data, start, func(int) bool { return true }) {
			return start
		}
	}
	return -1
}

// matchHex matches tokens at pos and calls rest with each position a match can end at,
// stopping at the first one rest accepts.
func matchHex(tokens []HexToken, data []byte, pos int, rest func(int) bool) bool {
	if len(tokens) == 0 {
		return rest(pos)
	}
	t, tail := tokens[0], tokens[1:]
	next := func(p int) bool { return matchHex(tail, data, p, rest) }
	switch t.T {
	case TByte:
		return pos < len(data) && data[pos] == t.V && next(pos+1)
	case TMasked:
		return pos < len(data) && data[pos]&t.Mask == t.V&t.Mask && next(pos+1)
	case TJump:
		hi := t.Max
		if hi < 0 || pos+hi > len(data) {
			hi = len(data) - pos
		}
		for n := t.Min; n <= hi; n++ {
			if next(pos + n) {
				return true
			}
		}
	case TAlt:
		for _, o := range t.Options {
			if matchHex(o, data, pos, next) {
				return true
			}
		}
	}
	return false
}
