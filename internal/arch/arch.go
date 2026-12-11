package arch

import (
	"fmt"
	"sort"
	"strings"
)

// Arch is the instruction table of one processor, in one byte order.
type Arch struct {
	ID     string
	Label  string
	Notes  string   // limits a reader should know, shown by `describe`
	Twin   string   // an architecture with the same tables, which gives the same patterns: only the file header tells the two apart
	Refs   []string // where the encodings are specified
	Unit   int      // code unit size in bytes: 1 (x86), 2 (Thumb) or 4
	Whole  bool     // each template is one instruction, stored as a single unit of its own length (RISC-V)
	CodeBE bool     // code units are stored most significant byte first
	DataBE bool     // multi-byte values in memory are most significant byte first
	ImmLE  bool     // a multi-byte immediate field is stored least significant byte first (x86)
	Sample map[byte]uint64

	Store map[int]Seq // store an immediate straight to the stack, by chunk size
	Load  map[int]Seq // load an immediate into a register, by chunk size
	// PartLoad is the load of a chunk size as the parts form writes it, where that is
	// tighter than Load: a part is one load and nothing else, so it must hold enough fixed
	// bytes of its own for YARA-X to search a file for (see minFixed). Load can leave an
	// opcode bit or a byte of the immediate open, because the store after it is fixed.
	PartLoad map[int]Seq
	Save     map[int]Seq // store that register to the stack, by chunk size
	Push     *PushSpec
	Call     *CallSpec
	Bases    bool // the tables distinguish frame-pointer and stack-pointer addressing
	// SharedHead says the first instruction of a two-instruction load may serve several
	// values: GCC for MIPS loads an upper half once (lui) and adds each low half to it into
	// a register of its own. The parts form then looks for the first instruction with any
	// one of those low halves near it, since only one of them has to be.
	SharedHead bool

	// Lead is code that sits between one chunk's store and the next chunk's load whatever
	// the compiler: on a bytecode machine, the pushes of the array and the index. Mid is
	// the same between a chunk's load and its store.
	Lead, Mid *Filler

	// Runs lists, by chunk size, every whole run of instructions that moves one chunk. The
	// load form then writes a chunk as one choice between these runs, where it would
	// otherwise be a choice of loads followed by a choice of stores. Both match the same
	// bytes. YARA-X scans far faster with the runs, because it takes the fixed bytes it
	// searches a file for from whole alternatives, and it spends more atoms on them
	// (testdata/yarax/README.md has the measurements).
	Runs map[int][]Run

	// Rebase adds the rebase form: see Rebase.
	Rebase *Rebase

	// Merged adds the merged form: see Merged.
	Merged *Merged

	gate gate

	ascii bool // set on the copy Emit makes for a second try: see LooseToken
}

// Merged describes how a compiler that merges adjacent byte stores lays a string out. The
// Go compiler does (cmd/compile/internal/ssa/memcombine.go): bytes stored one by one in
// the source, first byte first, come out as one store for each set bit of the length, the
// smallest first, and then 8-byte stores, each at the offset where the one before ends.
// A 13-byte string is one byte at 0, four at 1 and eight at 5. The form is offered where
// this was measured (testdata/stackstrings/go).
type Merged struct {
	// Pair, when set, is the store of two registers by one instruction (AArch64's stp):
	// two chunks of the largest size that follow each other are loaded one after the
	// other and stored by it. Before is code that may stand in front of it: the
	// instruction that forms the address when the offset is not one stp can encode.
	Pair   Seq
	Before *Filler
}

// Filler is a stretch of code the patterns skip: its length range, and real code of the
// shortest and of a longer kind (as hex) for the assembled samples.
type Filler struct {
	Min, Max int
	Sample   [2]string
}

// Run is one way to move a chunk, as the templates of its instructions in order. At most
// one of them carries the value.
type Run struct {
	Code []string
	Max  uint64 // when set, usable only for chunk values up to Max
	// Head marks a run for the chunk at the start of the string, which takes the place
	// of the others there: a store that needs no displacement.
	Head bool
	// Again marks a run without its load: usable only for a chunk whose value an earlier
	// chunk already left in the register.
	Again bool
}

// Rebase describes code that copies the base register before every chunk, as GCC does
// for SuperH when it does not optimise. The copy is the same exact bytes each time, which
// gives the pattern something fixed to be found by between loads that have little.
type Rebase struct {
	Copy string // the copy, with the registers the compiler picks
	Add  string // what follows the copy for an offset the store can't reach
	// Stores lists, by chunk size, the ways the loaded register is stored, each a run of
	// instructions, the shortest first.
	Stores map[int][][]string
}

// PushSpec describes pushing immediates onto the stack.
type PushSpec struct {
	Size int // bytes per push
	Op   Seq
	Zero Seq // push of a zero value, used for a separate NUL terminator
}

// CallSpec describes calling over inline string data, which leaves the data's address in
// the return-address register or on the stack.
type CallSpec struct {
	Op    Seq
	Imm   func(n int) uint64 // branch field for n bytes of data
	Slot  int                // bytes between the call and the data (a delay slot)
	Align int                // the data is padded to this many bytes
}

var (
	registry = map[string]*Arch{}
	order    []string
)

func register(as ...*Arch) {
	for _, a := range as {
		registry[a.ID] = a
		order = append(order, a.ID)
	}
}

// Registration order is the order rules and listings use.
func init() {
	x86Archs()
	armArchs()
	mipsArchs()
	ppcArchs()
	riscvArchs()
	sparcArchs()
	m68kArchs()
	shArchs()
	bytecodeArchs()
}

// Get returns the architecture with the given id.
func Get(id string) (*Arch, bool) { a, ok := registry[id]; return a, ok }

// All returns every architecture in registration order.
func All() []*Arch {
	out := make([]*Arch, len(order))
	for i, id := range order {
		out[i] = registry[id]
	}
	return out
}

// IDs returns every architecture id in registration order.
func IDs() []string { return append([]string(nil), order...) }

// ParseList turns "x64,arm64" or "all" into architecture ids.
func ParseList(s string) ([]string, error) {
	if s = strings.TrimSpace(s); s == "" || s == "all" {
		return IDs(), nil
	}
	var out []string
	for _, id := range strings.Split(s, ",") {
		id = strings.TrimSpace(id)
		if _, ok := registry[id]; !ok {
			return nil, fmt.Errorf("unknown architecture %q; available: %s, or all", id, strings.Join(order, ", "))
		}
		out = append(out, id)
	}
	return out, nil
}

// Forms lists the stack-string forms the architecture has.
func (a *Arch) Forms() []string {
	var out []string
	if len(a.Store) > 0 {
		out = append(out, "store")
	}
	if len(a.Load) > 0 {
		out = append(out, "load")
	}
	if a.Rebase != nil {
		out = append(out, "rebase")
	}
	if a.Push != nil {
		out = append(out, "push")
	}
	if len(a.generalSizes()) > 1 {
		out = append(out, "mixed")
		if a.General(4) && (a.General(1) || a.General(2)) {
			out = append(out, "windowed")
		}
	}
	if a.Merged != nil {
		out = append(out, "merged")
	}
	if a.Call != nil {
		out = append(out, "callover")
	}
	if len(a.partSizes()) > 0 {
		out = append(out, "parts")
	}
	return out
}

// Sizes lists the chunk sizes a form accepts; nil for forms that choose their own.
func (a *Arch) Sizes(form string) []int {
	var out []int
	switch form {
	case "store":
		for n := range a.Store {
			out = append(out, n)
		}
	case "load":
		for n := range a.Load {
			if a.Save[n] != nil {
				out = append(out, n)
			}
		}
	case "parts":
		return a.partSizes()
	case "rebase":
		if a.Rebase == nil {
			break
		}
		for n := range a.Rebase.Stores {
			if a.Load[n] != nil {
				out = append(out, n)
			}
		}
	}
	sort.Ints(out)
	return out
}

// General reports whether the architecture can move any n-byte value with immediates. A
// size that is not general only takes small values: SuperH loads a 16-bit value from an
// 8-bit immediate when it fits, which is enough for a UTF-16 character and not for text.
func (a *Arch) General(n int) bool {
	if a.Store[n] != nil {
		return true
	}
	if a.Load[n] == nil || a.Save[n] == nil {
		return false
	}
	for _, part := range a.Load[n] {
		bounded := true
		for _, alt := range part.Alts {
			bounded = bounded && alt.Max != 0
		}
		if bounded {
			return false
		}
	}
	return true
}

// generalSizes lists every chunk size the architecture can move by either route whatever
// the value, largest first.
func (a *Arch) generalSizes() []int {
	seen := map[int]bool{}
	for _, n := range []int{1, 2, 4, 8} {
		if a.General(n) {
			seen[n] = true
		}
	}
	var out []int
	for n := range seen {
		out = append(out, n)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}
