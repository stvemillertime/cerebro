package arch

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// Options selects a stack-string form and its variations.
type Options struct {
	Form   string // store | load | rebase | push | mixed | windowed | callover | parts
	Size   int    // chunk size for store and load
	Base   string // any | bp | sp | reg, on architectures that distinguish them
	GapMin int    // bytes of unrelated code allowed between chunks, and between a load and its store
	GapMax int
	Rev    bool // chunks are written last first
	Nul    int  // NUL terminator bytes that are part of the string as built
	// whole keeps the instructions of a split load together whatever the gap: for the
	// windowed form, whose loads are alternatives, and YARA-X does not match a jump inside
	// an alternative reliably.
	whole bool
}

// Result is one pattern and the concrete bytes it must match.
type Result struct {
	Tokens  []ir.HexToken
	Samples [][]byte
	// Left is how many bytes at the end of the input a fixed-size form left out of the
	// pattern because they do not fill a chunk, and NulLeft whether the terminator asked
	// for is among what was left out. Both are zero for a pattern that holds everything.
	Left    int
	NulLeft bool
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
// has a zero register, emits only the store. often says the chunk's value comes often
// enough in the string for a compiler that stores immediates to keep it in a register.
func (a *Arch) op(kind string, c []byte, o Options, off uint64, reuse, often bool) (piece, error) {
	base := o.Base
	val, known := a.value(c, len(c))
	if s := a.Store[len(c)]; s != nil && kind != "load" {
		st, err := a.seq(s, val, known, base, off)
		if err != nil || !often {
			return st, err
		}
		return a.viaRegister(st, c, o, off, reuse)
	}
	if kind == "store" {
		return piece{}, fmt.Errorf("%s has no %d-byte %s form", a.ID, len(c), kind)
	}
	// A gap asked for goes between a load and its store too, so the two are written apart.
	if runs := a.Runs[len(c)]; runs != nil && o.GapMax == 0 {
		return a.runs(runs, val, known, off, off == sampleFrame, reuse)
	}
	l, head, tail, err := a.loadSave(c, o, off)
	if err != nil {
		return piece{}, err
	}
	both := a.join([]piece{l, head}, o, a.Mid) // the gap also applies between the load and its store
	inner, _, _ := a.jump(o, a.Mid)
	outer, _, _ := a.jump(o, a.Lead)
	switch {
	case reuse && inner.Max > 0 && max(inner.Max-inner.Min, outer.Max-outer.Min) > maxAltJump:
		// An optional load is an alternation, which YARA-X does not match reliably next
		// to jumps with a range this wide (see safe). So only the store is spelled out,
		// and the jump in front of it is let to run over a load.
		both = piece{tokens: head.tokens, asm: [2][]byte{head.asm[0], both.asm[1]}, pre: maxLen(both.tokens) - maxLen(head.tokens)}
	case reuse:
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

// viaRegister widens an immediate store to the choice a size-optimising compiler makes for
// a value it stores three times or more: the immediate store, or the value loaded into a
// register once (mov al, 'l') and stored from there each time. seen says an earlier chunk
// has loaded it. Only with base=reg, the form for size-optimised code: the choice costs
// YARA-X thousands of atoms on x64 (9,685 for "kernel32.dll", against 17 without it).
// Without the tables for it, or next to a jump too long for YARA-X to match a choice
// reliably (see safe), the immediate store stays as it is.
func (a *Arch) viaRegister(st piece, c []byte, o Options, off uint64, seen bool) (piece, error) {
	if j, _, _ := a.jump(o, a.Lead); o.Base != "reg" || a.Load[len(c)] == nil || a.Save[len(c)] == nil || j.Max > maxAltJump || o.GapMax > 0 {
		return st, nil
	}
	l, head, tail, err := a.loadSave(c, o, off)
	if err != nil {
		return st, nil // no register route for this value
	}
	reg := head
	reg.add(tail)
	if !seen {
		l.add(reg)
		reg = l
	}
	// Written flat, or not at all: YARA-X counts the alternatives of nested alternations
	// together, and takes 255.
	imm, via := flat(st.tokens, maxVia), flat(reg.tokens, maxVia)
	if imm == nil || via == nil || len(imm)+len(via) > maxVia {
		return st, nil
	}
	return piece{tokens: factor(append(imm, via...)), asm: [2][]byte{st.asm[0], reg.asm[1]}}, nil
}

// often is how many times a chunk's value has to come in a string for viaRegister: at
// three, the load and three register stores are shorter than three immediate stores.
const often = 3

// maxVia caps the alternatives of one chunk with a register route: the addressing forms of
// the immediate store, and those of the register store times the ways to load.
const maxVia = 96

// runs encodes a chunk as a choice between the whole runs of instructions that move it.
// head says the chunk is the first of the string.
// The samples are the first run and the last one that has its load.
func (a *Arch) runs(runs []Run, val, known, off uint64, head, reuse bool) (piece, error) {
	sample := map[byte]uint64{'o': off}
	for k, v := range a.Sample {
		sample[k] = v
	}
	var out piece
	var options [][]ir.HexToken
	special := false // the table has runs of its own for the first chunk
	for _, r := range runs {
		special = special || r.Head
	}
	head = head && special
	for _, r := range runs {
		if (r.Max != 0 && val > r.Max) || (r.Again && !reuse) || (!r.Again && r.Head != head) {
			continue
		}
		var tokens []ir.HexToken
		var code []byte
		for _, tmpl := range r.Code {
			w := immWidth(tmpl)
			m := ^uint64(0)
			if w < 64 {
				m = 1<<w - 1
			}
			v, mask, imm, err := a.encode(tmpl, val&m, known&m, sample)
			if err != nil {
				return out, err
			}
			for i := range v {
				tokens = append(tokens, LooseToken(v[i], mask[i], imm[i], false, a.ascii))
			}
			code = append(code, v...)
		}
		// A partly fixed nibble is a choice of its own: spelled out, the run stays flat.
		f := flat(tokens, maxOptions)
		if f == nil {
			return out, fmt.Errorf("%s: a run needs more than %d alternatives", a.ID, maxOptions)
		}
		options = append(options, f...)
		if out.asm[0] == nil {
			out.asm[0] = code
		}
		if !r.Again {
			out.asm[1] = code
		}
	}
	if len(options) == 0 {
		return out, SkipError(fmt.Sprintf("%s has no instruction that carries the value %#x in this form, skipped", a.ID, val))
	}
	out.tokens = alternation(options)
	return out, nil
}

// plain encodes instructions that carry no part of the string: tokens and bytes.
func (a *Arch) plain(off uint64, code ...string) (piece, error) {
	sample := map[byte]uint64{'o': off}
	for k, v := range a.Sample {
		sample[k] = v
	}
	var out piece
	for _, tmpl := range code {
		v, mask, _, err := a.encode(tmpl, 0, 0, sample)
		if err != nil {
			return out, err
		}
		for i := range v {
			out.tokens = append(out.tokens, LooseToken(v[i], mask[i], 0, true, a.ascii))
		}
		out.asm[0], out.asm[1] = append(out.asm[0], v...), append(out.asm[1], v...)
	}
	return out, nil
}

// rebase builds the form of Arch.Rebase: before each chunk the copy of the base register,
// then a jump over the add that may follow it, the load, and a jump over the store. Only
// the last store is spelled out. Jumps and not choices, because a choice between stores
// after every load costs YARA-X thousands of atoms a pattern and most of its speed.
func (a *Arch) rebase(chunks []chunk, o Options) (*Result, error) {
	if o.Rev {
		slices.Reverse(chunks)
	}
	rb := a.Rebase
	stores := rb.Stores[o.Size]
	var out piece
	for i, c := range chunks {
		off := uint64(sampleFrame + c.off)
		val, known := a.value(c.bytes, len(c.bytes))
		copyBase, err := a.plain(off, rb.Copy)
		if err != nil {
			return nil, err
		}
		add, err := a.plain(off, rb.Add)
		if err != nil {
			return nil, err
		}
		load, err := a.seq(a.load(o.Size, o), val, known, o.Base, off)
		if err != nil {
			return nil, err
		}
		out.add(copyBase)
		out.tokens = append(out.tokens, ir.HexToken{T: ir.TJump, Max: len(add.asm[0])})
		out.asm[1] = append(out.asm[1], add.asm[1]...)
		out.add(load)
		var options [][]ir.HexToken
		short, long := 1<<30, 0
		for j, st := range stores {
			p, err := a.plain(off, st...)
			if err != nil {
				return nil, err
			}
			options = append(options, p.tokens)
			short, long = min(short, len(p.tokens)), max(long, len(p.tokens))
			if j == 0 {
				out.asm[0] = append(out.asm[0], p.asm[0]...)
			}
			if j == len(stores)-1 {
				out.asm[1] = append(out.asm[1], p.asm[1]...)
			}
		}
		if i == len(chunks)-1 {
			out.tokens = append(out.tokens, alternation(options)...)
			break
		}
		out.tokens = append(out.tokens, ir.HexToken{T: ir.TJump, Min: short + o.GapMin, Max: long + o.GapMax})
		out.asm[0], out.asm[1] = append(out.asm[0], make([]byte, o.GapMin)...), append(out.asm[1], make([]byte, o.GapMax)...)
	}
	return result(out)
}

// load is the load of n bytes for a pattern with o's gap: under a gap with a wide range,
// without the encodings that cannot stand beside one (see Alt.Narrow).
func (a *Arch) load(n int, o Options) Seq {
	if s := a.Load[n]; s != nil && o.GapMax-o.GapMin > a.MaxGapRange() {
		return s.wide()
	}
	return a.Load[n]
}

// loadSave encodes a chunk's load and its store. The store comes split after its first
// part (on x86, the opcode) so that an optional load can be written as one flat
// alternation in front of what every case shares.
func (a *Arch) loadSave(c []byte, o Options, off uint64) (l, head, tail piece, err error) {
	val, known := a.value(c, len(c))
	load, save := a.load(len(c), o), a.Save[len(c)]
	if load == nil || save == nil {
		return l, head, tail, fmt.Errorf("%s has no %d-byte load form", a.ID, len(c))
	}
	// A gap asked for also goes between the instructions of a split load: a scheduler
	// puts other loads between movz and its movk.
	parts, err := a.seqParts(load, val, known, o.Base, off, false)
	if err != nil {
		return
	}
	if o.GapMax > 0 && !o.whole {
		l = a.join(parts, o, nil)
	} else {
		for _, p := range parts {
			l.add(p)
		}
	}
	if head, err = a.seq(save[:1], 0, 0, o.Base, off); err != nil {
		return
	}
	tail, err = a.seq(save[1:], 0, 0, o.Base, off)
	return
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

// join strings pieces together with the gap between them and builds the two samples: the
// first with the shortest gap, the second with the longest. f is code the architecture
// always has between the pieces; the gap comes on top of it.
func (a *Arch) join(pieces []piece, o Options, f *Filler) piece {
	var out piece
	j, _, fill := a.jump(o, f)
	for i, p := range pieces {
		if j := j; i > 0 && j.Max+p.pre > 0 {
			j.Max += p.pre
			out.tokens = append(out.tokens, j)
			out.asm[0] = append(append(out.asm[0], fill[0]...), make([]byte, o.GapMin)...)
			out.asm[1] = append(append(out.asm[1], fill[1]...), make([]byte, o.GapMax)...)
		}
		out.add(p)
	}
	return out
}

// jump is the jump between two pieces: the gap the caller asked for on top of the code f
// stands for. It also returns whether there is one, and the filler code for the samples.
func (a *Arch) jump(o Options, f *Filler) (j ir.HexToken, any bool, fill [2][]byte) {
	j = ir.HexToken{T: ir.TJump, Min: o.GapMin, Max: o.GapMax}
	if f != nil {
		j.Min, j.Max = j.Min+f.Min, j.Max+f.Max
		for i, s := range f.Sample {
			b, err := hex.DecodeString(s)
			if err != nil || len(b) < f.Min || len(b) > f.Max {
				panic(fmt.Sprintf("%s: filler sample %q is not %d-%d bytes of hex", a.ID, s, f.Min, f.Max))
			}
			fill[i] = b
		}
	}
	return j, j.Max > 0, fill
}

func wild(t ir.HexToken) bool { return t.T == ir.TMasked && t.Mask == 0 }

// result finishes a pattern: it is put in a shape YARA-X matches reliably (see safe), and
// leading and trailing wildcards, which say nothing, are dropped.
func result(p piece) (*Result, error) {
	t, err := safe(p.tokens)
	if err != nil {
		return nil, err
	}
	idle := func(x ir.HexToken) bool { return wild(x) || x.T == ir.TJump } // YARA-X takes no jump at either end
	for len(t) > 0 && idle(t[0]) {
		t = t[1:]
	}
	for len(t) > 0 && idle(t[len(t)-1]) {
		t = t[:len(t)-1]
	}
	// The longest code the pattern stands for, not the shortest: a match YARA-X can't find in
	// the long encodings (disp32 for disp8) would be a silent miss.
	if len(p.asm[0]) > maxMatch || longest(t) > maxMatch {
		return nil, SkipError(fmt.Sprintf("the code for a string this long can span more than %d bytes, the longest match YARA-X finds for a pattern with jumps, skipped", maxMatch))
	}
	r := &Result{Tokens: t, Samples: [][]byte{p.asm[0]}}
	if string(p.asm[1]) != string(p.asm[0]) && len(p.asm[1]) <= maxMatch {
		r.Samples = append(r.Samples, p.asm[1])
	}
	return r, nil
}

const sampleFrame = 8 // stack offset of the first byte in assembled samples

// Emit builds the pattern for one input in one form.
func (a *Arch) Emit(in []byte, o Options) (*Result, error) {
	r, err := a.emit(in, o)
	if errors.Is(err, errTooWide) {
		return nil, a.tooWide()
	}
	if err != nil {
		return r, err
	}
	// A pattern that costs YARA-X this many atoms is tried again without the choices
	// between ASCII bytes, and the cheaper of the two is kept (see LooseToken). SPARC's
	// stores through %sp or %fp are the case: 16,384 atoms a pattern, and about 100 without.
	if n := atoms(r); n > costly {
		b := *a
		b.ascii = true
		if r2, err := b.emit(in, o); err == nil && atoms(r2) < n {
			r = r2 // the same chunks, so the same bytes left out
		}
	}
	return r, nil
}

// costly is the atom count above which a pattern is worth a second try.
const costly = 4096

func atoms(r *Result) int { return ir.Pattern{Kind: ir.Hex, Tokens: r.Tokens}.Atoms() }

func (a *Arch) emit(in []byte, o Options) (*Result, error) {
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
	case "store", "load", "rebase":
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
		var r *Result
		if o.Form == "rebase" {
			r, err = a.rebase(chunks, o)
		} else {
			r, err = a.chunked(o.Form, chunks, o)
		}
		if held := len(chunks) * o.Size; err == nil && held < len(data) {
			// Whole chunks only: what is left over is in no instruction the form models.
			r.Left, r.NulLeft = max(0, len(in)-held), o.Nul > 0
		}
		return r, err
	case "mixed":
		var chunks []chunk
		sizes := a.generalSizes()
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
	case "merged":
		return a.merged(data, o)
	case "push":
		return a.push(in, o)
	case "windowed":
		return a.windowed(data, o)
	case "callover":
		return a.callOver(data, o)
	case "parts":
		return nil, fmt.Errorf("form parts gives several patterns: see Parts")
	}
	return nil, fmt.Errorf("unknown form %q", o.Form)
}

// mergedPlan is how a compiler that merges adjacent byte stores divides n bytes: a chunk
// for each set bit of what n leaves over a multiple of the largest size, the smallest
// first, then chunks of the largest size. sizes come largest first. See Merged.
func mergedPlan(n int, sizes []int) []int {
	if len(sizes) == 0 {
		return nil
	}
	top := sizes[0]
	var plan []int
	for i := len(sizes) - 1; i > 0; i-- {
		if s := sizes[i]; n%top&s != 0 {
			plan = append(plan, s)
		}
	}
	for i := 0; i < n/top; i++ {
		plan = append(plan, top)
	}
	return plan
}

// merged builds the merged form: the chunks of mergedPlan in the string's order, each
// stored as the architecture stores a chunk of its size. Two chunks of the largest size in
// a row are stored as a pair where the architecture has such a store.
func (a *Arch) merged(data []byte, o Options) (*Result, error) {
	sizes := a.generalSizes()
	plan := mergedPlan(len(data), sizes)
	if len(plan) < 2 {
		// One chunk is the store or load form of that size, which has it already.
		return nil, SkipError(fmt.Sprintf("a string of %d bytes is one chunk, which the store and load forms cover, skipped", len(data)))
	}
	var pieces []piece
	seen := map[string]bool{}
	for i, at := 0, 0; i < len(plan); i++ {
		n := plan[i]
		c := data[at : at+n]
		off := uint64(sampleFrame + at)
		if m := a.Merged; m.Pair != nil && n == sizes[0] && i+1 < len(plan) {
			p, err := a.pair(c, data[at+n:at+2*n], o, off)
			if err != nil {
				return nil, err
			}
			pieces = append(pieces, p)
			seen[string(c)], seen[string(data[at+n:at+2*n])] = true, true
			at += 2 * n
			i++
			continue
		}
		p, err := a.op("", c, o, off, seen[string(c)] || zero(c), false)
		if err != nil {
			return nil, err
		}
		seen[string(c)] = true
		pieces = append(pieces, p)
		at += n
	}
	return result(a.join(pieces, o, a.Lead))
}

// pair encodes two chunks loaded into two registers and stored by one instruction.
func (a *Arch) pair(c1, c2 []byte, o Options, off uint64) (piece, error) {
	var loads []piece
	for _, c := range [][]byte{c1, c2} {
		val, known := a.value(c, len(c))
		l, err := a.seq(a.load(len(c), o), val, known, o.Base, off)
		if err != nil {
			return piece{}, err
		}
		loads = append(loads, l)
	}
	store, err := a.seq(a.Merged.Pair, 0, 0, o.Base, off)
	if err != nil {
		return piece{}, err
	}
	both := a.join(loads, o, a.Mid)
	return a.join([]piece{both, store}, o, a.Merged.Before), nil
}

func (a *Arch) chunked(kind string, chunks []chunk, o Options) (*Result, error) {
	if o.Rev {
		for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
			chunks[i], chunks[j] = chunks[j], chunks[i]
		}
	}
	seen, count := map[string]bool{}, map[string]int{}
	for _, c := range chunks {
		count[string(c.bytes)]++
	}
	var pieces []piece
	for _, c := range chunks {
		p, err := a.op(kind, c.bytes, o, uint64(sampleFrame+c.off), seen[string(c.bytes)] || zero(c.bytes), count[string(c.bytes)] >= often && !zero(c.bytes))
		if err != nil {
			return nil, err
		}
		seen[string(c.bytes)] = true
		pieces = append(pieces, p)
	}
	return result(a.join(pieces, o, a.Lead))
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
	return result(a.join(pieces, o, nil))
}

// windowed is the overlapping-window form: any 4-byte window of the string moved to the
// stack, directly followed by another window of it, of 1, 2 or 4 bytes. It finds the
// string whatever chunk boundaries the compiler chose, at the price of matching reordered
// pieces too.
//
// Both windows hold bytes of the string. With a terminator (nul) the windows run over it
// as well ("dll\0", "l\0"), but the store of the NULs alone is not a window: it follows
// the last dword of every string, so ".dll" and a zero byte would be every DLL name.
func (a *Arch) windowed(data []byte, o Options) (*Result, error) {
	const big = 4
	if len(data)-o.Nul <= big {
		return nil, SkipError(fmt.Sprintf("needs at least %d bytes, skipped", big+1))
	}
	windows := func(size int) ([][]ir.HexToken, error) {
		var options [][]ir.HexToken
		seen := map[string]bool{}
		for i := 0; i+size <= len(data); i++ {
			w := data[i : i+size]
			if seen[string(w)] || zero(w) {
				continue
			}
			seen[string(w)] = true
			p, err := a.op("", w, o, 0, false, false)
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
	inner, hasInner, _ := a.jump(o, a.Mid)
	var smalls [][]ir.HexToken // alternatives, each size already written compactly
	var loads, saves [][]ir.HexToken
	for _, size := range []int{1, 2, big} { // what may follow: a small window, or a second big one
		if !a.General(size) {
			continue
		}
		if a.Store[size] == nil && hasInner {
			// A load, a jump and a store per alternative would put jumps inside the
			// alternation, which YARA-X 1.25 does not match reliably between other jumps.
			// So: any of the loads, the jump, any of the stores.
			seen := map[string]bool{}
			for i := 0; i+size <= len(data); i++ {
				w := data[i : i+size]
				if seen[string(w)] || zero(w) {
					continue
				}
				seen[string(w)] = true
				kept := o
				kept.whole = true
				l, head, tail, err := a.loadSave(w, kept, 0)
				if err != nil {
					return nil, err
				}
				loads = append(loads, l.tokens)
				if len(seen) == 1 {
					saves = append(saves, append(head.tokens, tail.tokens...))
				}
			}
			continue
		}
		opts, err := windows(size)
		if err != nil {
			return nil, err
		}
		c := choice(opts, ir.MaxAlternatives/3)
		if len(c) == 1 && c[0].T == ir.TAlt {
			smalls = append(smalls, c[0].Options...) // keep one level: YARA-X counts a nested alternation's alternatives as the outer one's
		} else {
			smalls = append(smalls, c)
		}
	}
	if len(loads) > 0 {
		smalls = nil
	} else if len(smalls) == 0 {
		return nil, fmt.Errorf("%s has no small stores for the windowed form", a.ID)
	}
	// The sample is the first window that is one (not all zero bytes), followed by the
	// window after it: the next byte, or the next two or four where that byte is zero.
	at, next, size := -1, 0, 0
	for i := 0; i+big <= len(data) && at < 0; i++ {
		if zero(data[i : i+big]) {
			continue
		}
		for j := 0; j < len(data) && at < 0; j++ {
			p := (i + big + j) % len(data) // from the byte after the window on, then round to the start
			for _, n := range []int{1, 2, big} {
				if a.General(n) && p+n <= len(data) && !zero(data[p:p+n]) {
					at, next, size = i, p, n
					break
				}
			}
		}
	}
	if at < 0 {
		return nil, SkipError("no two windows with a byte other than zero, skipped")
	}
	head, err := a.op("", data[at:at+big], o, uint64(sampleFrame+at), false, false)
	if err != nil {
		return nil, err
	}
	tail, err := a.op("", data[next:next+size], o, uint64(sampleFrame+next), false, false)
	if err != nil {
		return nil, err
	}
	head.tokens, tail.tokens = choice(bigs, ir.MaxAlternatives), alternation(smalls)
	if len(loads) > 0 {
		tail.tokens = append(append(choice(loads, ir.MaxAlternatives), inner), choice(saves, ir.MaxAlternatives)...)
	}
	return result(a.join([]piece{head, tail}, o, a.Lead))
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
		p.add(piece{tokens: []ir.HexToken{{T: ir.TJump, Min: c.Slot, Max: c.Slot}}, asm: [2][]byte{make([]byte, c.Slot), make([]byte, c.Slot)}})
	}
	body := piece{asm: [2][]byte{data, data}}
	for _, b := range data {
		body.tokens = append(body.tokens, ir.HexToken{T: ir.TByte, V: b})
	}
	p.add(body)
	if pad := (c.Align - len(data)%c.Align) % c.Align; pad > 0 {
		p.asm[0], p.asm[1] = append(p.asm[0], make([]byte, pad)...), append(p.asm[1], make([]byte, pad)...)
	}
	return result(p)
}

// Group is what the parts form gives: one pattern for every different chunk of the string,
// each the instructions that load it into a register. An optimising compiler for a
// processor that has to load before it stores schedules those loads as it likes: the next
// character is loaded before the last one is stored, a character used twice is loaded
// once and early, and the halves of two split loads are woven together. No one pattern
// can say that. The parts say it together: all of them found within Span bytes of each
// other, in any order.
type Group struct {
	Parts []*Result
	Span  int // how far apart the code that builds the string can put two of its loads
	Left  int // bytes at the end of the input that no load of the sizes on offer holds
}

// partsGap is how far apart the instructions of one split load may stand in a part, when
// no wider gap is asked for: two instructions of another load in between.
const partsGap = 8

// minCarried is the least a group must hold of the string. Under that the parts are a few
// instructions of the commonest kind, found near each other in any program.
const minCarried = 6

// minFixed is the fewest fixed bytes a part may have: with fewer, YARA-X has nothing to
// search a file for, and the pattern slows every scan (Thumb's two-byte movs, SuperH's mov).
const minFixed = 3

// fixedCount is how many bytes of a pattern are fixed whatever alternative is taken.
func fixedCount(tokens []ir.HexToken) int {
	n := 0
	for _, t := range tokens {
		switch t.T {
		case ir.TByte:
			n++
		case ir.TAlt:
			least := -1
			for _, o := range t.Options {
				if c := fixedCount(o); least < 0 || c < least {
					least = c
				}
			}
			n += max(least, 0)
		}
	}
	return n
}

// partLoad is the load of an n-byte chunk in the parts form.
func (a *Arch) partLoad(n int) Seq {
	if l := a.PartLoad[n]; l != nil {
		return l
	}
	return a.Load[n]
}

// partSizes lists the chunk sizes the parts form takes: the loads of any value.
func (a *Arch) partSizes() []int {
	if len(a.Store) > 0 || a.Lead != nil || a.Mid != nil {
		return nil // immediates stored directly, or bytecode: the code keeps the string's order
	}
	var out []int
	for _, n := range []int{1, 2, 4, 8} {
		if a.Load[n] == nil || a.Save[n] == nil || !a.General(n) {
			continue
		}
		// A load with too few fixed bytes is no part: see minFixed.
		val, known := a.value([]byte("AAAAAAAA")[:n], n)
		if p, err := a.seq(a.partLoad(n), val, known, "", sampleFrame); err == nil && fixedCount(p.tokens) >= minFixed {
			out = append(out, n)
		}
	}
	return out
}

// joinAny is join for a first instruction that several values share: head, a gap, and
// any one of tails. The alternatives of a tail are written out one by one, so that the
// alternation holds no other; the samples are the first and the last tail.
func (a *Arch) joinAny(head piece, tails []piece, o Options) piece {
	out := piece{tokens: append([]ir.HexToken(nil), head.tokens...)}
	j, _, fill := a.jump(o, nil)
	pre := 0
	alt := ir.HexToken{T: ir.TAlt}
	for _, t := range tails {
		pre = max(pre, t.pre)
		alt.Options = append(alt.Options, spellOut(t.tokens)...)
	}
	if j.Max += pre; j.Max > 0 {
		out.tokens = append(out.tokens, j)
	}
	out.tokens = append(out.tokens, alt)
	first, last := tails[0], tails[len(tails)-1]
	out.asm[0] = append(append(append([]byte(nil), head.asm[0]...), append(fill[0], make([]byte, o.GapMin)...)...), first.asm[0]...)
	out.asm[1] = append(append(append([]byte(nil), head.asm[1]...), append(fill[1], make([]byte, o.GapMax)...)...), last.asm[1]...)
	return out
}

// spellOut writes a token sequence that holds alternations as the sequences it stands
// for, each with none. Past 16 of them it is left as it is.
func spellOut(tokens []ir.HexToken) [][]ir.HexToken {
	out := [][]ir.HexToken{nil}
	for _, t := range tokens {
		if t.T != ir.TAlt {
			for i := range out {
				out[i] = append(out[i], t)
			}
			continue
		}
		var next [][]ir.HexToken
		for _, seq := range out {
			for _, o := range t.Options {
				for _, tail := range spellOut(o) {
					next = append(next, append(append([]ir.HexToken(nil), seq...), tail...))
				}
			}
		}
		if len(next) > 16 {
			return [][]ir.HexToken{tokens}
		}
		out = next
	}
	return out
}

// Parts builds the parts form for one input: see Group. The string is cut into chunks of
// o.Size, and what is left over at the end into smaller ones.
func (a *Arch) Parts(in []byte, o Options) (*Group, error) {
	sizes := a.partSizes()
	if len(sizes) == 0 {
		return nil, fmt.Errorf("%s has no %q form; it has: %v", a.ID, "parts", a.Forms())
	}
	if !slices.Contains(sizes, o.Size) {
		return nil, fmt.Errorf("%s parts takes size %v, not %d", a.ID, sizes, o.Size)
	}
	if o.GapMin < 0 || o.GapMax < o.GapMin {
		return nil, fmt.Errorf("gap %d-%d is not a range", o.GapMin, o.GapMax)
	}
	if o.Rev || o.Nul != 0 || (o.Base != "" && o.Base != "any") {
		return nil, fmt.Errorf("order, nul and base do not apply to form=parts: the parts are loads, found in any order, and a terminator is stored from a zero register")
	}
	if len(in) == 0 {
		return nil, SkipError("empty input, skipped")
	}
	inner := o
	inner.GapMax = max(o.GapMax, partsGap)
	g := &Group{}
	seen := map[string]bool{}
	carried, at := 0, 0
	// With SharedHead: the part that each first instruction belongs to, and for a part
	// that several values share, its first instruction and the second of each value.
	type shared struct {
		head  piece
		tails []piece
	}
	headOf, sharing := map[string]int{}, map[int]*shared{}
	for at < len(in) {
		n := 0
		for i := len(sizes) - 1; i >= 0; i-- {
			if sizes[i] <= o.Size && sizes[i] <= len(in)-at {
				n = sizes[i]
				break
			}
		}
		if n == 0 {
			break
		}
		c := in[at : at+n]
		at += n
		val, known := a.value(c, n)
		ps, err := a.seqParts(a.partLoad(n), val, known, "", uint64(sampleFrame+at-n), true)
		if err != nil {
			return nil, err
		}
		load := a.join(ps, inner, nil)
		save, err := a.seq(a.Save[n], 0, 0, "", uint64(sampleFrame+at-n))
		if err != nil {
			return nil, err
		}
		g.Span += maxLen(load.tokens) + maxLen(save.tokens) + partsGap + o.GapMax
		if seen[string(c)] || zero(c) {
			continue // loaded once, or stored from a zero register
		}
		seen[string(c)] = true
		if a.SharedHead && len(ps) == 2 {
			key := fmt.Sprint(ps[0].tokens)
			if i, ok := headOf[key]; ok {
				sharing[i].tails = append(sharing[i].tails, ps[1])
				continue // its first instruction is that part's: one pattern for both
			}
			headOf[key], sharing[len(g.Parts)] = len(g.Parts), &shared{head: ps[0], tails: []piece{ps[1]}}
		}
		r, err := result(load)
		if err != nil {
			return nil, err
		}
		if fixedCount(r.Tokens) < minFixed {
			return nil, SkipError(fmt.Sprintf("a %d-byte load on %s has fewer than %d fixed bytes, too few to search a file for, skipped", n, a.ID, minFixed))
		}
		carried += n
		g.Parts = append(g.Parts, r)
	}
	for i, s := range sharing {
		if len(s.tails) < 2 {
			continue
		}
		r, err := result(a.joinAny(s.head, s.tails, inner))
		if err != nil {
			return nil, err
		}
		g.Parts[i] = r
	}
	g.Left = len(in) - at
	if carried < minCarried {
		return nil, SkipError(fmt.Sprintf("its loads hold %d different bytes of the string, and under %d the parts are found near each other in any code, skipped", carried, minCarried))
	}
	return g, nil
}
