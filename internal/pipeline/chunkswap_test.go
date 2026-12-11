package pipeline

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// chunkValues runs one pipeline and gives its values, and the notes it made.
func chunkValues(t *testing.T, text string, in []byte) (vs [][]byte, notes []string) {
	t.Helper()
	pl, err := Resolve(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	outs, ds := pl.Run(in)
	for _, d := range ds {
		notes = append(notes, d.Code+": "+d.Message)
	}
	for _, o := range outs {
		vs = append(vs, o.Pattern.Value)
	}
	return vs, notes
}

// swapByIndex is a chunk swap worked one byte at a time: the byte at i comes from the
// mirrored place in its chunk, and a short last chunk stays as it is.
func swapByIndex(in []byte, n int) []byte {
	out := make([]byte, len(in))
	for i := range in {
		if base := i - i%n; base+n <= len(in) {
			out[i] = in[base+n-1-i%n]
		} else {
			out[i] = in[i]
		}
	}
	return out
}

// pairsByIndex is %uXXXX with two bytes to a unit, low byte first, as unescape() reads a
// heap spray; an odd last byte is %XX.
func pairsByIndex(in []byte, _ int) []byte {
	var sb strings.Builder
	for i := 0; i+1 < len(in); i += 2 {
		fmt.Fprintf(&sb, "%%u%02X%02X", in[i+1], in[i])
	}
	if len(in)%2 == 1 {
		fmt.Fprintf(&sb, "%%%02X", in[len(in)-1])
	}
	return []byte(sb.String())
}

func anyIn(data []byte, vs [][]byte) bool {
	for _, v := range vs {
		if bytes.Contains(data, v) {
			return true
		}
	}
	return false
}

// A string inside swapped data starts wherever it happens to fall in a chunk, and shares
// its first and last chunks with its neighbours. Whatever stands before and after it, and
// wherever it starts, one of the patterns is in the data.
func TestChunkSwapsAtAnyOffset(t *testing.T) {
	// least is the bytes of the string a position's pattern must hold (see
	// transform.minChunked): 6 for the swaps, two pairs for %u.
	cases := []struct {
		id       string
		n, least int
		encode   func([]byte, int) []byte
	}{
		{"flipflop", 2, 6, swapByIndex}, {"swap4", 4, 6, swapByIndex}, {"swap8", 8, 6, swapByIndex}, {"percentu(unit=pair)", 2, 4, pairsByIndex},
	}
	for _, c := range cases {
		for _, s := range []string{"/proc/self/exe", "/bin/busybox", "VirtualAllocExNuma", "kernel32.dll\x00", "/dev/watchdog"} {
			vs, notes := chunkValues(t, c.id, []byte(s))
			// The position that leaves the least of the string in whole chunks is the one
			// where it starts on the second byte of a chunk.
			everywhere := (len(s)-c.n+1)/c.n*c.n >= c.least
			if everywhere != (len(vs) == c.n && len(notes) == 0) {
				t.Errorf("%s of %q: %d patterns and notes %q; a pattern at each of the %d positions: %v", c.id, s, len(vs), notes, c.n, everywhere)
			}
			for prefix := 0; prefix < 3*c.n; prefix++ {
				for _, tail := range []string{"", "\x00", "\x00\x00more", "and the rest of it"} {
					buf := append(append(bytes.Repeat([]byte{0x41, 0x90, 0x00}, prefix)[:prefix], s...), tail...)
					found := anyIn(c.encode(buf, c.n), vs)
					// A string with a pattern at each position is always found. A shorter
					// one is found where the position has a pattern, and a note names
					// the others.
					if everywhere && !found {
						t.Errorf("%s: %q after %d bytes and before %q is not found", c.id, s, prefix, tail)
					}
					if !found && len(notes) == 0 {
						t.Errorf("%s: %q after %d bytes is not found, and no note says a position has no pattern", c.id, s, prefix)
					}
				}
			}
		}
	}
}

// The same against buffers swapped by Python (bytes sliced into chunks and reversed, not
// this package's code), with the string off the chunk boundary and data after it.
func TestChunkSwapsAgainstPython(t *testing.T) {
	for _, c := range []struct{ id, input, data string }{
		// sw(b'AAAA/proc/self/exe\x00\x00more', 4): the last chunk of the string is shared.
		{"swap4", "/proc/self/exe", "414141416f72702f65732f63652f666c0000657865726f6d"},
		// sw(b'A/bin/busybox\x00x', 2): the string starts in the middle of a pair.
		{"flipflop", "/bin/busybox", "2f4169622f6e756279736f62007878"},
		// sw(b'\x01\x02\x03/proc/self/exe\x00tail!', 8)
		{"swap8", "/proc/self/exe", "636f72702f03020178652f666c65732f65007461696c21"},
		// '%u2F90%u6962…': b'\x90/bin/busybox\x00', two bytes to a %u, low byte first.
		{"percentu(unit=pair)", "/bin/busybox", hex.EncodeToString([]byte("%u2F90%u6962%u2F6E%u7562%u7973%u6F62%u0078"))},
	} {
		data, err := hex.DecodeString(c.data)
		if err != nil {
			t.Fatal(err)
		}
		vs, _ := chunkValues(t, c.id, []byte(c.input))
		if !anyIn(data, vs) {
			t.Errorf("%s: no pattern of %q is in %q", c.id, c.input, data)
		}
		// The string rearranged on its own is what these wrote before, and is not there.
		whole, _ := chunkValues(t, strings.Replace(c.id+"(mode=whole)", ")(", ",", 1), []byte(c.input))
		if len(whole) != 1 || anyIn(data, whole) {
			t.Errorf("%s(mode=whole): %q, want one value that is not in the data", c.id, whole)
		}
	}
}

// mode=whole is the string rearranged as if it were all of the data: what these wrote
// before, with the limit said. A position that holds too little of the string has no
// pattern and is named; a string too short at every position is written on its own.
func TestChunkSwapModes(t *testing.T) {
	for text, want := range map[string]string{
		"flipflop(mode=whole)": "eknrle23d.ll", "swap4(mode=whole)": "nrek23lelld.", "swap8(mode=whole)": "23lenrek.dll",
		"swap8(mode=whole,tail=reverse)": "23lenreklld.", "percentu(unit=pair,mode=whole)": "%u656B%u6E72%u6C65%u3233%u642E%u6C6C",
	} {
		vs, _ := chunkValues(t, text, []byte("kernel32.dll"))
		if len(vs) != 1 || string(vs[0]) != want {
			t.Errorf("%s = %q, want %q", text, vs, want)
		}
		pl, _ := Resolve(text)
		if outs, _ := pl.Run([]byte("kernel32.dll")); len(outs) != 1 || !strings.Contains(outs[0].Limit, "only where the string starts") {
			t.Errorf("%s: the limit of a string rearranged on its own must be said, got %+v", text, outs)
		}
	}
	// Offsets of a 12-byte string in 8-byte chunks: it fills a whole chunk at five of the
	// eight positions.
	vs, notes := chunkValues(t, "swap8", []byte("kernel32.dll"))
	if len(vs) != 5 || len(notes) != 1 || !strings.Contains(notes[0], "pipeline/limit") || !strings.Contains(notes[0], "o1, o2, o3") {
		t.Errorf("swap8 of 12 bytes: %q, notes %q", vs, notes)
	}
	// A position's pattern holds at least 6 bytes of the string: "/proc/self" in 4-byte
	// chunks has 8 at three positions and 4 at the fourth.
	vs, notes = chunkValues(t, "swap4", []byte("/proc/self"))
	if len(vs) != 3 || len(notes) != 1 || !strings.Contains(notes[0], "(o1)") {
		t.Errorf("swap4 of /proc/self: %q, notes %q", vs, notes)
	}
	// A string too short for a pattern at any position is written on its own, as it was
	// before, and says where that is found: four 4-byte pieces of a 7-byte name ("exe.")
	// would match unrelated files.
	for _, c := range []struct{ text, in, want string }{{"swap4", "cmd.exe", ".dmcexe"}, {"flipflop", "cmd.e", "mc.de"}, {"percentu(unit=pair)", "Hi!", "%u6948%21"}} {
		pl, err := Resolve(c.text)
		if err != nil {
			t.Fatal(err)
		}
		outs, ds := pl.Run([]byte(c.in))
		if len(outs) != 1 || len(ds) != 0 || string(outs[0].Pattern.Value) != c.want || outs[0].Variant != "whole" || !strings.Contains(outs[0].Limit, "too short") {
			t.Errorf("%s of %q: %+v, %v; want %q on its own with the limit said", c.text, c.in, outs, ds, c.want)
		}
	}
	// tail=reverse says what became of the short last chunk of a string on its own, and so
	// asks for that form, as it did before there was a mode.
	if vs, notes := chunkValues(t, "swap4(tail=reverse)", []byte("VirtualAllocEx")); len(vs) != 1 || string(vs[0]) != "triVAlaucollxE" || len(notes) != 0 {
		t.Errorf("swap4(tail=reverse): %q, notes %q", vs, notes)
	}
}
