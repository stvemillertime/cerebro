package arch

import (
	"fmt"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

// Options selects a stack-string form and its variations.
type Options struct {
	Form   string // store | load | push | mixed | windowed | callover
	Size   int    // chunk size for store and load
	Base   string // any | bp | sp, on architectures that distinguish them
	GapMin int    // bytes of unrelated code allowed between chunks, and between a load and its store
	GapMax int
	Rev    bool // chunks are written last first
	Nul    int  // NUL terminator bytes that are part of the string as built
}

// Result is one pattern and the concrete bytes it must match.
type Result struct {
	Tokens  []ir.HexToken
	Samples [][]byte
}

// SkipError says an input can't take a form (usually: too short). It is not a failure.
type SkipError string

func (e SkipError) Error() string { return string(e) }

// value reads a chunk as the number the processor stores for it. Only the first nk bytes
// are known; known marks their bits.
func (a *Arch) value(c []byte, nk int) (val, known uint64) {
	for i, b := range c {
		sh := uint(8 * i)
		if a.DataBE {
			sh = uint(8 * (len(c) - 1 - i))
		}
		val |= uint64(b) << sh
		if i < nk {
			known |= 0xff << sh
		}
	}
	if len(c) < 8 {
		known |= ^uint64(0) << uint(8*len(c)) // bits above the chunk are zero extension
	}
	return val, known
}

// op encodes moving one chunk to the stack. kind is "store" (immediate to memory), "load"
// (immediate to register, register to memory) or "" for whichever the architecture has.
// o supplies the base register and the gap. reuse makes the load optional: a compiler that already has the value in a register, or
// has a zero register, emits only the store.
func (a *Arch) op(kind string, c []byte, o Options, off uint64, reuse bool) (piece, error) {
	base := o.Base
	val, known := a.value(c, len(c))
	if s := a.Store[len(c)]; s != nil && kind != "load" {
		return a.seq(s, val, known, base, off)
	}
	load, save := a.Load[len(c)], a.Save[len(c)]
	if load == nil || save == nil || kind == "store" {
		return piece{}, fmt.Errorf("%s has no %d-byte %s form", a.ID, len(c), kind)
	}
	l, err := a.seq(load, val, known, base, off)
	if err != nil {
		return l, err
	}
	// The store is split after its first part (on x86, the opcode) so that an optional
	// load can be written as one flat alternation in front of what every case shares.
	head, err := a.seq(save[:1], 0, 0, base, off)
	if err != nil {
		return head, err
	}
	tail, err := a.seq(save[1:], 0, 0, base, off)
	if err != nil {
		return tail, err
	}
	both := join([]piece{l, head}, o) // the gap also applies between the load and its store
	if reuse {
		with, without := flat(both.tokens, maxFlat), flat(head.tokens, maxFlat)
		if with != nil && without != nil {
			both.tokens = factor(append(with, without...))
		} else {
			both.tokens = alternation([][]ir.HexToken{both.tokens, head.tokens})
		}
		both.asm[1] = head.asm[1]
	}
	both.add(tail)
	return both, nil
}

// maxFlat caps how many alternatives an optional load is spelled out into.
const maxFlat = 48

func zero(c []byte) bool {
	for _, b := range c {
		if b != 0 {
			return false
		}
	}
	return true
}

type chunk struct {
	bytes []byte
	off   int
}

// fixedChunks cuts data into whole chunks. A string shorter than one chunk is completed
// with NULs when it is at most two bytes short ("cmd" as one dword with its terminator).
func fixedChunks(data []byte, size int) ([]chunk, error) {
	if len(data) < size && size-len(data) <= 2 {
		data = append(append([]byte(nil), data...), make([]byte, size-len(data))...)
	}
	var out []chunk
	for i := 0; i+size <= len(data); i += size {
		out = append(out, chunk{data[i : i+size], i})
	}
	if len(out) == 0 {
		return nil, SkipError(fmt.Sprintf("needs at least %d bytes for %d-byte chunks, skipped", size-2, size))
	}
	return out, nil
}

func jump(o Options) (ir.HexToken, bool) {
	return ir.HexToken{T: ir.TJump, Min: o.GapMin, Max: o.GapMax}, o.GapMax > 0
}

// join strings pieces together with the gap between them and builds the two samples: the
// first with the shortest gap, the second with the longest.
func join(pieces []piece, o Options) piece {
	var out piece
	j, gap := jump(o)
	for i, p := range pieces {
		if i > 0 && gap {
			out.tokens = append(out.tokens, j)
			out.asm[0] = append(out.asm[0], make([]byte, o.GapMin)...)
			out.asm[1] = append(out.asm[1], make([]byte, o.GapMax)...)
		}
		out.add(p)
	}
	return out
}

func wild(t ir.HexToken) bool { return t.T == ir.TMasked && t.Mask == 0 }

func result(p piece) *Result {
	t := p.tokens
	for len(t) > 0 && wild(t[0]) { // leading and trailing wildcards say nothing
		t = t[1:]
	}
	for len(t) > 0 && wild(t[len(t)-1]) {
		t = t[:len(t)-1]
	}
	r := &Result{Tokens: t, Samples: [][]byte{p.asm[0]}}
	if string(p.asm[1]) != string(p.asm[0]) {
		r.Samples = append(r.Samples, p.asm[1])
	}
	return r
}

const sampleFrame = 8 // stack offset of the first byte in assembled samples

// Emit builds the pattern for one input in one form.
func (a *Arch) Emit(in []byte, o Options) (*Result, error) {
	if o.Base != "" && o.Base != "any" && !a.Bases {
		return nil, fmt.Errorf("%s does not distinguish base registers: base must be any", a.ID)
	}
	if o.GapMin < 0 || o.GapMax < o.GapMin {
		return nil, fmt.Errorf("gap %d-%d is not a range", o.GapMin, o.GapMax)
	}
	has := false
	for _, f := range a.Forms() {
		has = has || f == o.Form
	}
	if !has {
		return nil, fmt.Errorf("%s has no %q form; it has: %v", a.ID, o.Form, a.Forms())
	}
	if len(in) == 0 {
		return nil, SkipError("empty input, skipped")
	}
	data := append(append([]byte(nil), in...), make([]byte, o.Nul)...)
	switch o.Form {
	case "store", "load":
		ok := false
		for _, n := range a.Sizes(o.Form) {
			ok = ok || n == o.Size
		}
		if !ok {
			return nil, fmt.Errorf("%s %s takes size %v, not %d", a.ID, o.Form, a.Sizes(o.Form), o.Size)
		}
		chunks, err := fixedChunks(data, o.Size)
		if err != nil {
			return nil, err
		}
		return a.chunked(o.Form, chunks, o)
	case "mixed":
		var chunks []chunk
		sizes := a.anySizes()
		for i := 0; i < len(data); {
			n := 0
			for _, s := range sizes {
				if s <= len(data)-i {
					n = s
					break
				}
			}
			if n == 0 {
				break // the architecture has no store small enough for the tail
			}
			chunks = append(chunks, chunk{data[i : i+n], i})
			i += n
		}
		if len(chunks) == 0 {
			return nil, SkipError(fmt.Sprintf("needs at least %d bytes, skipped", sizes[len(sizes)-1]))
		}
		return a.chunked("", chunks, o)
	case "push":
		return a.push(in, o)
	case "windowed":
		return a.windowed(data, o)
	case "callover":
		return a.callOver(data, o)
	}
	return nil, fmt.Errorf("unknown form %q", o.Form)
}

func (a *Arch) chunked(kind string, chunks []chunk, o Options) (*Result, error) {
	if o.Rev {
		for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
			chunks[i], chunks[j] = chunks[j], chunks[i]
		}
	}
	seen := map[string]bool{}
	var pieces []piece
	for _, c := range chunks {
		p, err := a.op(kind, c.bytes, o, uint64(sampleFrame+c.off), seen[string(c.bytes)] || zero(c.bytes))
		if err != nil {
			return nil, err
		}
		seen[string(c.bytes)] = true
		pieces = append(pieces, p)
	}
	return result(join(pieces, o)), nil
}

// push builds a chain of pushes, last chunk first. Without a terminator an unaligned tail
// is pushed with bytes nobody can predict, so it is left out; with one, the NULs fold into
// the tail, and a separate push of zero is added when they do not fit there.
func (a *Arch) push(in []byte, o Options) (*Result, error) {
	n := a.Push.Size
	var chunks [][]byte
	for i := 0; i < len(in); i += n {
		chunks = append(chunks, in[i:min(i+n, len(in))])
	}
	rem := len(in) % n
	tailKnown := n
	var pieces []piece
	switch {
	case o.Nul == 0 && rem > 0 && len(chunks) > 1:
		chunks = chunks[:len(chunks)-1]
	case o.Nul == 0 && rem > 0:
		tailKnown = rem
	case o.Nul > 0:
		if rem == 0 || n-rem < o.Nul {
			z, err := a.seq(a.Push.Zero, 0, ^uint64(0), "", 0)
			if err != nil {
				return nil, err
			}
			pieces = append(pieces, z)
		}
	}
	for i := len(chunks) - 1; i >= 0; i-- {
		c, nk := chunks[i], n
		if len(c) < n {
			c, nk = append(append([]byte(nil), c...), make([]byte, n-len(c))...), tailKnown
		}
		val, known := a.value(c, nk)
		p, err := a.seq(a.Push.Op, val, known, "", 0)
		if err != nil {
			return nil, err
		}
		pieces = append(pieces, p)
	}
	return result(join(pieces, o)), nil
}

// windowed is the overlapping-window form: any 4-byte window of the string moved to the
// stack, directly followed by any 1- or 2-byte window. It finds the string whatever chunk
// boundaries the compiler chose, at the price of matching reordered pieces too.
func (a *Arch) windowed(data []byte, o Options) (*Result, error) {
	const big = 4
	if len(data) <= big {
		return nil, SkipError(fmt.Sprintf("needs at least %d bytes, skipped", big+1))
	}
	windows := func(size int) ([][]ir.HexToken, error) {
		var options [][]ir.HexToken
		seen := map[string]bool{}
		for i := 0; i+size <= len(data); i++ {
			w := data[i : i+size]
			if seen[string(w)] {
				continue
			}
			seen[string(w)] = true
			p, err := a.op("", w, o, 0, false)
			if err != nil {
				return nil, err
			}
			options = append(options, p.tokens)
		}
		return options, nil
	}
	bigs, err := windows(big)
	if err != nil {
		return nil, err
	}
	var smalls [][]ir.HexToken // alternatives, each size already written compactly
	for _, size := range []int{1, 2} {
		if a.Store[size] == nil && (a.Load[size] == nil || a.Save[size] == nil) {
			continue
		}
		opts, err := windows(size)
		if err != nil {
			return nil, err
		}
		c := choice(opts, ir.MaxAlternatives/2)
		if len(c) == 1 && c[0].T == ir.TAlt {
			smalls = append(smalls, c[0].Options...) // keep one level: YARA-X counts a nested alternation's alternatives as the outer one's
		} else {
			smalls = append(smalls, c)
		}
	}
	if len(smalls) == 0 {
		return nil, fmt.Errorf("%s has no small stores for the windowed form", a.ID)
	}
	// The sample is the first window followed by the next byte.
	head, err := a.op("", data[:big], o, sampleFrame, false)
	if err != nil {
		return nil, err
	}
	tail, err := a.op("", data[big:big+1], o, sampleFrame+big, false)
	if err != nil {
		return nil, err
	}
	head.tokens, tail.tokens = choice(bigs, ir.MaxAlternatives), alternation(smalls)
	return result(join([]piece{head, tail}, o)), nil
}

// choice writes alternatives as compactly as YARA-X compiles well: shared leading and
// trailing tokens pulled out, and flat where what differs has alternations of its own.
// budget is the most alternatives it may use; YARA-X allows 255 in one alternation.
func choice(options [][]ir.HexToken, budget int) []ir.HexToken {
	nested := func(tokens []ir.HexToken) bool {
		for _, t := range tokens {
			if t.T == ir.TAlt {
				for _, o := range t.Options {
					for _, x := range o {
						if x.T == ir.TAlt {
							return true
						}
					}
				}
			}
		}
		return false
	}
	if len(options) > budget {
		options = options[:budget] // a very long string: the windows of its first part are enough
	}
	out := factor(options)
	if !nested(out) {
		return out // what differs between the options has no alternation of its own
	}
	var all [][]ir.HexToken
	for _, o := range options {
		f := flat(o, maxFlat)
		if f == nil {
			return out
		}
		if len(all)+len(f) > budget {
			break
		}
		all = append(all, f...)
	}
	return factor(all)
}

// callOver is a call or branch-and-link over the string, which sits inline in the code.
func (a *Arch) callOver(data []byte, o Options) (*Result, error) {
	c := a.Call
	p, err := a.seq(c.Op, c.Imm(len(data)), ^uint64(0), "", 0)
	if err != nil {
		return nil, err
	}
	if c.Slot > 0 {
		p.add(piece{[]ir.HexToken{{T: ir.TJump, Min: c.Slot, Max: c.Slot}}, [2][]byte{make([]byte, c.Slot), make([]byte, c.Slot)}})
	}
	body := piece{asm: [2][]byte{data, data}}
	for _, b := range data {
		body.tokens = append(body.tokens, ir.HexToken{T: ir.TByte, V: b})
	}
	p.add(body)
	if pad := (c.Align - len(data)%c.Align) % c.Align; pad > 0 {
		p.asm[0], p.asm[1] = append(p.asm[0], make([]byte, pad)...), append(p.asm[1], make([]byte, pad)...)
	}
	if c.After != nil {
		after, err := a.seq(c.After, 0, 0, "", 0)
		if err != nil {
			return nil, err
		}
		p.add(after)
	}
	return result(p), nil
}
