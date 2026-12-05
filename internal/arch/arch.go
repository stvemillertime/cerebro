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
	Notes  string // limits a reader should know, shown by `describe`
	Unit   int    // code unit size in bytes: 1 (x86), 2 (Thumb) or 4
	CodeBE bool   // code units are stored most significant byte first
	DataBE bool   // multi-byte values in memory are most significant byte first
	ImmLE  bool   // a multi-byte immediate field is stored least significant byte first (x86)
	Sample map[byte]uint64

	Store map[int]Seq // store an immediate straight to the stack, by chunk size
	Load  map[int]Seq // load an immediate into a register, by chunk size
	Save  map[int]Seq // store that register to the stack, by chunk size
	Push  *PushSpec
	Call  *CallSpec
	Bases bool // the tables distinguish frame-pointer and stack-pointer addressing

	gate gate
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
	After Seq                // what follows the data (x86: pop reg)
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
	if a.Push != nil {
		out = append(out, "push")
	}
	out = append(out, "mixed", "windowed")
	if a.Call != nil {
		out = append(out, "callover")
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
	}
	sort.Ints(out)
	return out
}

// anySizes lists every chunk size the architecture can move by either route, largest first.
func (a *Arch) anySizes() []int {
	seen := map[int]bool{}
	for n := range a.Store {
		seen[n] = true
	}
	for _, n := range a.Sizes("load") {
		seen[n] = true
	}
	var out []int
	for n := range seen {
		out = append(out, n)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(out)))
	return out
}
