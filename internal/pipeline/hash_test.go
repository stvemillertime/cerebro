package pipeline

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/hash"
	"github.com/stvemillertime/cerebro/internal/ir"
	"github.com/stvemillertime/cerebro/internal/sets"
)

const hashDBText = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func le32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
func le64(v uint64) []byte { return binary.LittleEndian.AppendUint64(nil, v) }

// The hash step writes the value as the bytes a compiler stores, and its parameters
// change what is hashed the way the published variants do. Each value here is one somebody
// else publishes: the comment says who.
func TestHashStep(t *testing.T) {
	for _, c := range []struct {
		step, in string
		want     []byte
	}{
		{"hash(ror13)", "LoadLibraryA", le32(0xec0e4e8e)},
		{"hash(ror13,endian=big)", "LoadLibraryA", []byte{0xec, 0x0e, 0x4e, 0x8e}},
		// HashDB: djb2_vohuk lower-cases, djb2_nokoyawa upper-cases, add_65599 is sdbm over lower case.
		{"hash(djb2,case=lower)", hashDBText, le32(0x4bfeb690)},
		{"hash(djb2,case=upper)", hashDBText, le32(0xe20fd810)},
		{"hash(sdbm,case=lower)", hashDBText, le32(0x93d80d1f)},
		// HashDB fnv1_xor67f: FNV-1a with 0x67f XORed into the result.
		{"hash(fnv1a,xor=0x67f)", hashDBText, le32(0x9b2bc831)},
		{"hash(fnv1a,seed=0x268c190a)", hashDBText, le32(0xb1d15981)},
		{"hash(murmur3,seed=0xdeadc0de)", hashDBText, le32(0x628cbc19)},
		{"hash(adler32,seed=666)", hashDBText, le32(0x2bf817a5)},
		{"hash(fnv64a)", hashDBText, le64(0xc35365f271d8c80e)},
		{"hash(fnv64a,endian=big)", hashDBText, []byte{0xc3, 0x53, 0x65, 0xf2, 0x71, 0xd8, 0xc8, 0x0e}},
		{"hash(djb2,seed=0)", hashDBText, le32(0x2ca6478b)}, // HashDB mult21_add
		// Metasploit, block_api: the constants of its own source.
		{"hash(blockapi,module=kernel32.dll)", "LoadLibraryA", le32(0x0726774c)},
		{"hash(blockapi,module=ws2_32.dll)", "WSAStartup", le32(0x006b8029)},
		// The module half of block_api is ROR13 over the upper-case wide name with its terminator.
		{"hash(ror13,case=upper,wide=true,nul=true)", "kernel32.dll", nil},
		// SUNBURST, from the list FireEye publishes with its countermeasures.
		{"hash(fnv64a,case=lower,xor=6605813339339102567)", "apimonitor-x64", le64(2597124982561782591)},
		{"hash(fnv64a,case=lower,xor=6605813339339102567)", "Wireshark", le64(17574002783607647274)},
		{"hash(fnv64a,case=lower,xor=6605813339339102567)", "dnSpy", le64(13825071784440082496)},
	} {
		if strings.Contains(c.step, "nul=true") {
			// ROR13 of "LoadLibraryA\0", which block_api adds to the module hash, is what is left.
			ror13, _ := hash.Get("ror13")
			c.want = le32(0x0726774c - uint32(ror13.Sum([]byte("LoadLibraryA\x00"), 0)))
		}
		if got := only(t, c.step, []byte(c.in)); !bytes.Equal(got, c.want) {
			t.Errorf("%s of %q: % x, want % x", c.step, c.in, got, c.want)
		}
	}
	// Every other name of FireEye's list is covered by the hash package's own check of the
	// algorithm; here the whole chain once more with a case that only lower-casing fixes.
	if a, b := only(t, "hash(fnv64a,case=lower)", []byte("ABC")), only(t, "hash(fnv64a)", []byte("abc")); !bytes.Equal(a, b) {
		t.Error("case=lower does not lower-case")
	}
}

// The seeded variants of the families set. poly31: the seven constants in Paul Newton's
// write-up of the ClickFix loader, the first also in eSentire's of Amatera Stealer. djb2:
// TEST_1 of the HashDB file named, the hash of hashDBText.
func TestSeededHashes(t *testing.T) {
	fam := setPipelines(t, "families")
	check := func(step, in string, want uint32) {
		t.Helper()
		if got := only(t, step, []byte(in)); !bytes.Equal(got, le32(want)) {
			t.Errorf("%s of %q: % x, want %08x", step, in, got, want)
		}
		found := false
		for _, f := range fam {
			found = found || f == step
		}
		if !found {
			t.Errorf("the families set lacks %s", step)
		}
	}
	for name, want := range map[string]uint32{"LoadLibraryA": 0x350cd94e, "GetProcAddress": 0x13f0e1aa, "VirtualAlloc": 0x91a71a6c, "VirtualProtect": 0xe8315c46,
		"VirtualFree": 0x1d7b5c55, "ExitProcess": 0x68dd2bef, "GetModuleHandleA": 0x3dd7d219} {
		check("hash(poly31,case=or20,seed=0x6c6c6a62)", name, want)
	}
	check("hash(djb2,case=lower,seed=0x624)", hashDBText, 0xd87d4bef) // djb2_lowercase
	check("hash(djb2,case=upper,seed=5385)", hashDBText, 0x9f3e2714)  // djb2_seed5385_upper
	check("hash(djb2,case=upper,seed=3698)", hashDBText, 0xb4337a3d)  // DJB2_Upper_3698
	check("hash(djb2,case=upper,seed=4919)", hashDBText, 0x07ab31c2)  // djb2_uppercase
	check("hash(djb2,case=upper,seed=8952)", hashDBText, 0xdd4de543)  // mul21_add_seed_8952 (PikaBot)
	check("hash(djb2,seed=0x170f)", hashDBText, 0xfc5a46da)           // mult21_add_170f
	sunburst := "hash(fnv64a,case=lower,xor=6605813339339102567)"
	found := false
	for _, f := range fam {
		found = found || f == sunburst
	}
	if !found {
		t.Errorf("the families set lacks %s", sunburst)
	}
	// case=or20 is the loader's own "| 0x20", which is not lower-casing: it changes an underscore.
	if a, b := only(t, "hash(poly31,case=or20)", []byte("_wcsicmp")), only(t, "hash(poly31,case=lower)", []byte("_wcsicmp")); bytes.Equal(a, b) {
		t.Error("case=or20 treats an underscore as case=lower does")
	}
}

// API hashing is opt-in: only the hash set and the families set (and all, which is every
// set together) hold a hash step, and a
// seed or a final XOR, which come from samples, only in families. No set holds imm_x86:
// the bare value already matches inside an instruction, and two patterns for one value
// would let a single constant satisfy --condition 2.
func TestHashSetsAreOptIn(t *testing.T) {
	n := map[string]int{}
	for _, s := range sets.All() {
		if s.Name == "all" { // every other set together, the opt-in ones included
			continue
		}
		for _, p := range s.Pipelines {
			pl, err := Resolve(p)
			if err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			for _, st := range pl.Steps {
				if st.T.ID == "imm_x86" {
					t.Errorf("set %s holds %s", s.Name, p)
				}
				if st.T.ID != "hash" {
					continue
				}
				n[s.Name]++
				seeded := st.Params.Str("seed") != "" || st.Params.Str("xor") != ""
				if s.Name != "hash" && s.Name != "families" || seeded != (s.Name == "families") {
					t.Errorf("set %s holds %s", s.Name, p)
				}
			}
		}
	}
	if n["hash"] == 0 || n["families"] == 0 || len(n) != 2 {
		t.Errorf("hash steps by set: %v", n)
	}
	// Every algorithm is in the hash set.
	have := strings.Join(setPipelines(t, "hash"), "\n") + "\n"
	for _, a := range hash.All() {
		want := "hash(" + a.ID + ")\n"
		if !strings.Contains(have, want) {
			t.Errorf("the hash set lacks %s", strings.TrimSpace(want))
		}
	}
	if !strings.Contains(have, "hash(blockapi,module=common)\n") {
		t.Error("the hash set lacks block_api")
	}
}

func TestHashStepErrors(t *testing.T) {
	for step, want := range map[string]string{
		"hash":                                  "requires parameter alg",
		"hash(md5)":                             "alg must be one of",
		"hash(crc32,seed=1)":                    "no starting value",
		"hash(ror13,seed=010)":                  "seed must be a number", // not octal 8, and not a guess at decimal 10
		"hash(ror13,xor=1_0)":                   "xor must be a number",
		"hash(fnv64a,seed=0x10000000000000000)": "64 bits",
		"hash(blockapi,module=é.dll)":           "plain ASCII",
		"hash(blockapi,module=a,nul=true)":      "does not apply to alg=blockapi",
		"hash(ror13,seed=banana)":               "seed must be a number",
		"hash(ror13,seed=0x1ffffffff)":          "32 bits",
		"hash(ror13,xor=0x1ffffffff)":           "32 bits",
		"hash(ror13,module=kernel32.dll)":       "only with alg=blockapi",
		"hash(blockapi)":                        "needs module",
		"hash(blockapi,module=a,seed=1)":        "does not apply to alg=blockapi",
		"hash(blockapi,module=a,wide=true)":     "does not apply to alg=blockapi",
		"hash(ror13) | nocase":                  "nocase",
	} {
		if _, err := Resolve(step); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error with %q", step, err, want)
		}
	}
	// module=common: one pattern per library, named for it.
	m := byVariant(t, "hash(blockapi,module=common)", []byte("LoadLibraryA"))
	if len(m) != len(hash.Modules) || !bytes.Equal(m["kernel32"], le32(0x0726774c)) {
		t.Errorf("module=common: %d patterns, kernel32 % x", len(m), m["kernel32"])
	}
}

// imm_x86 wraps the value in the instructions that carry a constant: one pattern, which
// must match each form and nothing that only holds the bytes.
func TestImmediateEmitter(t *testing.T) {
	pl, outs, ds := runOne(t, "hash(ror13) | imm_x86", "LoadLibraryA")
	if len(ds) > 0 || len(outs) != 1 || outs[0].Pattern.Kind != ir.Hex || pl.Family != "hash" {
		t.Fatalf("%d outputs, %v, family %s", len(outs), ds, pl.Family)
	}
	got, err := outs[0].Pattern.Render()
	want := "{ (68 | b8 | b9 | ba | bb | bc | bd | be | bf | 3d | 81 f8 | 81 f9 | 81 fa | 81 fb | 81 fc | 81 fd | 81 fe | 81 ff) 8e 4e 0e ec }"
	if err != nil || got != want {
		t.Errorf("got %s (%v)\nwant %s", got, err, want)
	}
	imm := []byte{0x8e, 0x4e, 0x0e, 0xec}
	tok := outs[0].Pattern.Tokens
	for _, pre := range [][]byte{{0x68}, {0xb8}, {0xbf}, {0x41, 0xba}, {0x3d}, {0x81, 0xf9}, {0x41, 0x81, 0xff}} {
		if ir.FindHex(tok, append(append([]byte{0x90}, pre...), imm...)) < 0 {
			t.Errorf("% x before the value is not matched", pre)
		}
	}
	for _, pre := range [][]byte{{}, {0x00}, {0xb0}, {0x81, 0xf0}, {0x05}} {
		if ir.FindHex(tok, append(append([]byte{0x90, 0x90}, pre...), imm...)) >= 0 {
			t.Errorf("% x before the value is matched", pre)
		}
	}
	if len(outs[0].Samples) < 4 {
		t.Errorf("%d samples, want one for each kind of instruction", len(outs[0].Samples))
	}
	for _, s := range outs[0].Samples {
		if ir.FindHex(tok, s) < 0 {
			t.Errorf("sample % x is not matched", s)
		}
	}
	// A 64-bit value is the operand of mov r64, imm64.
	_, outs, ds = runOne(t, "hash(fnv64a) | imm_x86", "LoadLibraryA")
	if len(ds) > 0 || len(outs) != 1 {
		t.Fatalf("64-bit: %d outputs, %v", len(outs), ds)
	}
	v := only(t, "hash(fnv64a)", []byte("LoadLibraryA"))
	if ir.FindHex(outs[0].Pattern.Tokens, append([]byte{0x48, 0xb8}, v...)) < 0 || ir.FindHex(outs[0].Pattern.Tokens, append([]byte{0x49, 0xbb}, v...)) < 0 ||
		ir.FindHex(outs[0].Pattern.Tokens, append([]byte{0xb8}, v...)) >= 0 {
		t.Error("64-bit: want mov r64, imm64 with its REX.W prefix and nothing else")
	}
	// Anything that is not a 4- or 8-byte value is skipped with a note.
	_, outs, ds = runOne(t, "imm_x86", "abc")
	if len(outs) != 0 || len(ds) != 1 || ds[0].Severity != diag.Info || !strings.Contains(ds[0].Message, "skipped") {
		t.Errorf("3 bytes: %d outputs, %v", len(outs), ds)
	}
	// The immediate of a string's first four bytes is not a hash, but the step does not care.
	if _, outs, _ = runOne(t, "imm_x86", "cmd\x00"); len(outs) != 1 {
		t.Error("a 4-byte input gives no pattern")
	}
}
