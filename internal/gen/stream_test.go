package gen

import (
	"fmt"
	"runtime"
	"slices"
	"testing"
	"weak"

	"github.com/stvemillertime/cerebro/internal/diag"
)

// follow records every pattern a run makes, without keeping it alive, and says how many
// of them are still held by something.
type follow struct{ made []weak.Pointer[Pattern] }

func (f *follow) start(t *testing.T) {
	PatternHook = func(p *Pattern) { f.made = append(f.made, weak.Make(p)) }
	t.Cleanup(func() { PatternHook = nil })
}

func (f *follow) alive() int {
	runtime.GC()
	n := 0
	for _, w := range f.made {
		if w.Value() != nil {
			n++
		}
	}
	return n
}

func names(n int) []Input {
	var vals []string
	for i := range n {
		vals = append(vals, fmt.Sprintf("Function%04dEx", i))
	}
	return inputs(vals...)
}

// A run hands its rules over a file at a time and lets go of each file once it has been
// handed over, so that it holds about one file of patterns, whatever the size of the run.
func TestStreamLetsGoOfEachFile(t *testing.T) {
	for _, grouping := range Groupings {
		t.Run(grouping, func(t *testing.T) {
			o := Options{Inputs: names(300), Pipelines: []string{"xor(33-255)", "reverse | xor(33-255)"}, Grouping: grouping, Name: "big", Date: "2026-01-01", MaxAtoms: 2000}
			var f follow
			f.start(t)
			files, most, largest := 0, 0, 0
			Stream(o, func(diag.Diagnostic) {}, func(file *File) bool {
				files++
				n := 0
				for _, r := range file.Rules {
					n += len(r.Patterns)
				}
				largest = max(largest, n)
				most = max(most, f.alive())
				return true // and the file is not kept
			})
			if files < 20 {
				t.Fatalf("%d files: the test needs a run divided into many", files)
			}
			// What is held when a file is handed over: that file, and the rules being filled.
			if bound := 3*largest + 8; most > bound {
				t.Errorf("a run held %d patterns at once, of %d made in %d files of at most %d: it keeps what it has handed over", most, len(f.made), files, largest)
			}
			if left := f.alive(); left != 0 {
				t.Errorf("%d patterns are still held after the run", left)
			}
		})
	}
}

// What a run hands over is what Generate gives: the same rules, in the same files.
func TestStreamGivesWhatGenerateGives(t *testing.T) {
	o := Options{Inputs: inputs("kernel32.dll", "VirtualAlloc", "CreateProcessA", "LoadLibraryA", "WinExec1"),
		Pipelines: []string{"xor(33-255)", "reverse", "add(1-9)", "base64"}, Grouping: Combined, Name: "big", Date: "2026-01-01", MaxAtoms: 600}
	res := Generate(o)
	var got [][]string
	Stream(o, func(diag.Diagnostic) {}, func(f *File) bool {
		var rules []string
		for _, r := range f.Rules {
			rules = append(rules, r.Name+":"+fmt.Sprint(r.IDs))
		}
		got = append(got, rules)
		return true
	})
	var want [][]string
	for _, f := range res.Files {
		var rules []string
		for _, r := range f.Rules {
			rules = append(rules, r.Name+":"+fmt.Sprint(r.IDs))
		}
		want = append(want, rules)
	}
	if len(want) < 3 || !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("streamed %v\nGenerate %v", got, want)
	}
}

// A run that is told to stop stops there: it makes no more patterns and hands over no more files.
func TestStreamStopsWhenTold(t *testing.T) {
	o := Options{Inputs: names(200), Pipelines: []string{"xor(33-255)", "reverse"}, Grouping: Combined, Name: "big", MaxAtoms: 2000}
	var f follow
	f.start(t)
	files := 0
	Stream(o, func(diag.Diagnostic) {}, func(*File) bool { files++; return false })
	if files != 1 || len(f.made) > 40 {
		t.Errorf("told to stop at the first file, the run handed over %d and made %d patterns", files, len(f.made))
	}
}

// The same pattern made twice is one, even when the first is in a part of a divided rule
// that has been handed over already.
func TestStreamDedupesAcrossParts(t *testing.T) {
	vals := names(60)
	vals = append(vals, vals[0], vals[1], vals[59]) // the same inputs again, long after their first patterns left
	o := Options{Inputs: vals, Pipelines: []string{"xor(33-255)", "reverse"}, Grouping: Combined, Name: "big", MaxAtoms: 2000}
	n, ids := 0, map[string]bool{}
	Stream(o, func(diag.Diagnostic) {}, func(f *File) bool {
		for _, r := range f.Rules {
			n += len(r.Patterns)
			for _, id := range r.IDs {
				if ids[r.Name+id] {
					t.Errorf("%s %s twice", r.Name, id)
				}
				ids[r.Name+id] = true
			}
		}
		return true
	})
	if n != 120 {
		t.Errorf("%d patterns, want 120: the inputs given twice make no more", n)
	}
}
