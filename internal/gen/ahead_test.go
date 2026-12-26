package gen

import (
	"reflect"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stvemillertime/cerebro/internal/arch"
	"github.com/stvemillertime/cerebro/internal/diag"
)

// Each job here ends only once the one after it has begun, so the results come at all only
// if jobs run side by side, and the later of two always ends first.
func TestAheadRunsSideBySideAndKeepsTheOrder(t *testing.T) {
	t.Parallel()
	const jobs = 20
	begun := make([]chan struct{}, jobs+1)
	for i := range begun {
		begun[i] = make(chan struct{})
	}
	close(begun[jobs])
	keys := func(yield func(int) bool) {
		for i := range jobs {
			if !yield(i) {
				return
			}
		}
	}
	next, stop := ahead(3, keys, func(i int) int {
		close(begun[i])
		select {
		case <-begun[i+1]:
			return i
		case <-time.After(10 * time.Second):
			return -1
		}
	})
	defer stop()
	for want := range jobs {
		if got := next(); got != want {
			t.Fatalf("result %d is %d: -1 is a job that ran alone", want, got)
		}
	}
}

// What is made ahead is held in memory: no more jobs are begun than were asked for, and
// none after stop.
func TestAheadIsBounded(t *testing.T) {
	t.Parallel()
	var begun atomic.Int32
	forever := func(yield func(int) bool) {
		for i := 0; yield(i); i++ {
		}
	}
	next, stop := ahead(4, forever, func(i int) int { begun.Add(1); return i })
	next()
	time.Sleep(50 * time.Millisecond)
	if n := begun.Load(); n > 4 {
		t.Errorf("%d jobs begun with 1 result taken, want at most 4", n)
	}
	stop()
	time.Sleep(50 * time.Millisecond)
	n := begun.Load()
	time.Sleep(50 * time.Millisecond)
	if m := begun.Load(); m != n {
		t.Errorf("%d jobs begun after stop", m-n)
	}
}

// The number of processors changes how long a run takes and nothing it says or makes, in
// what order, for any grouping. Not parallel: it sets the number for the whole process.
func TestProcessorsDoNotChangeTheRun(t *testing.T) {
	var pls []string
	for _, id := range arch.IDs() {
		// Forms that warn, that some inputs are too short for, that make groups, and that
		// repeat each other's patterns, between steps that no architecture has.
		pls = append(pls, "stack_"+id+"(mixed)", "xorb(1-3) | stack_"+id+"(store,nul=1)", "stack_"+id+"(parts)", "reverse", "utf16le | stack_"+id+"(mixed)")
	}
	in := append(inputs("VirtualAlloc", "ab"), Input{Name: "again", Value: []byte("VirtualAlloc")})
	for _, g := range Groupings {
		run := func(procs int) (said []diag.Diagnostic, files []*File) {
			defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(procs))
			Stream(Options{Inputs: in, Pipelines: pls, Grouping: g, MaxAtoms: 50000},
				func(d diag.Diagnostic) { said = append(said, d) }, func(f *File) bool { files = append(files, f); return true })
			return said, files
		}
		said, files := run(1)
		if len(files) < 2 || len(said) == 0 {
			t.Fatalf("%v: %d files, %d diagnostics: the run is too small to show anything", g, len(files), len(said))
		}
		for _, procs := range []int{2, 8} {
			said2, files2 := run(procs)
			if !reflect.DeepEqual(said, said2) {
				t.Errorf("%v: other diagnostics on %d processors", g, procs)
			}
			if !reflect.DeepEqual(files, files2) {
				t.Errorf("%v: other files on %d processors (%d and %d)", g, procs, len(files), len(files2))
			}
		}
	}
}
