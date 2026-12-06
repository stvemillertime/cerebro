package ir

// FindHex returns the first offset in data at which the hex tokens match, or -1. It follows
// YARA-X's meaning for masked bytes, jumps and alternations, so tests can check a pattern
// against sample bytes without the engine installed.
//
// It first tries each length of each jump in turn, which is quick for nearly every pattern
// and takes time exponential in the number of jumps for a few (Dalvik code with wide gaps:
// what follows a jump there matches almost anywhere). Past a number of steps it gives
// that up and advances every offset together instead.
func FindHex(tokens []HexToken, data []byte) int {
	m := matcher{data: data, steps: 1 << 16}
	for start := 0; start <= len(data) && m.steps > 0; start++ {
		if m.match(tokens, start, func(int) bool { return true }) {
			return start
		}
	}
	if m.steps > 0 {
		return -1
	}
	return findByReach(tokens, data)
}

func findByReach(tokens []HexToken, data []byte) int {
	from := make([]int, len(data)+1)
	for p := range from {
		from[p] = p
	}
	first := -1
	for _, start := range reach(tokens, data, from) {
		if start >= 0 && (first < 0 || start < first) {
			first = start
		}
	}
	return first
}

type matcher struct {
	data  []byte
	steps int // how many more tokens may be tried; at 0 every match fails and the answer is void
}

// match matches tokens at pos and calls rest with each position a match can end at,
// stopping at the first one rest accepts.
func (m *matcher) match(tokens []HexToken, pos int, rest func(int) bool) bool {
	if m.steps <= 0 {
		return false
	}
	m.steps--
	if len(tokens) == 0 {
		return rest(pos)
	}
	data := m.data
	t, tail := tokens[0], tokens[1:]
	next := func(p int) bool { return m.match(tail, p, rest) }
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
			if m.match(o, pos, next) {
				return true
			}
		}
	}
	return false
}

// reach takes, for each position in data, the first offset from which a match so far gets
// there (-1: none does), and returns the same after the tokens, or nil when no match
// survives them: one pass over data for each token, however many jumps there are.
func reach(tokens []HexToken, data []byte, from []int) []int {
	n := len(data)
	for _, t := range tokens {
		to := make([]int, n+1)
		for p := range to {
			to[p] = -1
		}
		live := false
		arrive := func(p, start int) {
			if to[p] < 0 || start < to[p] {
				to[p], live = start, true
			}
		}
		switch t.T {
		case TByte, TMasked:
			mask := t.Mask
			if t.T == TByte {
				mask = 0xff
			}
			for p := 0; p < n; p++ {
				if from[p] >= 0 && data[p]&mask == t.V&mask {
					arrive(p+1, from[p])
				}
			}
		case TJump:
			for p := 0; p+t.Min <= n; p++ {
				if from[p] < 0 {
					continue
				}
				hi := n
				if t.Max >= 0 && p+t.Max < n {
					hi = p + t.Max
				}
				for q := p + t.Min; q <= hi; q++ {
					arrive(q, from[p])
				}
			}
		case TAlt:
			for _, o := range t.Options {
				for p, start := range reach(o, data, from) {
					if start >= 0 {
						arrive(p, start)
					}
				}
			}
		}
		if !live {
			return nil
		}
		from = to
	}
	return from
}
