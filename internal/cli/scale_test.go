package cli

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// One pipeline can make millions of patterns from one input. Over the budget, the run
// stops instead of building every one of them to count them: this run took 7 seconds and
// allocated 10 GB. What it still allocates is the step's own work, 1.9 million ciphertexts.
func TestBudgetStopsARunawayPipeline(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	code, out, errOut := run("", "gen", "-s", "VirtualAlloc", "-t", "rc4(keys=all,offset=0-65535)", "--validate", "none")
	runtime.ReadMemStats(&after)
	if code != ExitInvalid || out != "" || strings.Count(errOut, "error[") != 1 || !strings.Contains(errOut, "error[budget/exceeded]") || !strings.Contains(errOut, "budget of 2000") {
		t.Errorf("exit %d, out %q, stderr %q", code, out, errOut)
	}
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 2500 {
		t.Errorf("the run allocated %d MB before it said it was over the budget", mb)
	}
}

// heapPeak runs f and gives the most the heap held while it ran, over what it held before.
func heapPeak(f func()) (mb int64) {
	var before runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	stop, peak := make(chan struct{}), make(chan uint64)
	go func() {
		var m runtime.MemStats
		most := before.HeapAlloc
		for {
			select {
			case <-stop:
				peak <- most
				return
			case <-time.After(5 * time.Millisecond): // reading stops every goroutine: not in a tight loop
				runtime.ReadMemStats(&m)
				most = max(most, m.HeapAlloc)
			}
		}
	}()
	f()
	close(stop)
	return int64(<-peak-before.HeapAlloc) >> 20
}

// estimate counts and keeps no patterns: over the inputs of a list it holds little more
// than one input takes (this run held 1 GB).
func TestEstimateKeepsNoPatterns(t *testing.T) {
	var code int
	var out string
	mb := heapPeak(func() {
		code, out, _ = run("", "estimate", "--list", "windows_pipe_functions", "--set", "default,tight", "--arch", "x64", "--format", "json")
	})
	if code != ExitOK || !strings.Contains(out, `"withinBudget": false`) {
		t.Fatalf("exit %d: %s", code, out)
	}
	if mb > 100 {
		t.Errorf("estimate held %d MB", mb)
	}
}
