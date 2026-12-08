package hash

import (
	"hash/adler32"
	"hash/crc32"
	"hash/fnv"
	"strings"
	"testing"
)

// hashDBText is the string whose hash every algorithm file of OALabs HashDB records as TEST_1.
const hashDBText = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func sum(t *testing.T, id string, data string, seed ...uint64) uint64 {
	t.Helper()
	a, ok := Get(id)
	if !ok {
		t.Fatalf("no algorithm %s", id)
	}
	s := a.Seed
	if len(seed) > 0 {
		s = seed[0]
	}
	return a.Sum([]byte(data), s)
}

// The algorithms the Go standard library has, against it, over awkward inputs.
func TestAgainstStandardLibrary(t *testing.T) {
	for _, in := range []string{"", "a", "LoadLibraryA", hashDBText, "\x00\xff\x80 bytes", string(make([]byte, 6000))} {
		f32, f32a, f64, f64a := fnv.New32(), fnv.New32a(), fnv.New64(), fnv.New64a()
		f32.Write([]byte(in))
		f32a.Write([]byte(in))
		f64.Write([]byte(in))
		f64a.Write([]byte(in))
		for id, want := range map[string]uint64{
			"fnv1": uint64(f32.Sum32()), "fnv1a": uint64(f32a.Sum32()), "fnv64": f64.Sum64(), "fnv64a": f64a.Sum64(),
			"crc32":   uint64(crc32.ChecksumIEEE([]byte(in))),
			"crc32c":  uint64(crc32.Checksum([]byte(in), crc32.MakeTable(crc32.Castagnoli))),
			"adler32": uint64(adler32.Checksum([]byte(in))),
		} {
			if got := sum(t, id, in); got != want {
				t.Errorf("%s(%q) = %#x, want %#x", id, in, got, want)
			}
		}
	}
}

// Values other people publish. HashDB: TEST_1 of the named algorithm file, the hash of
// hashDBText. The rest are the check values of the algorithm's own documentation, or were
// computed with Python (zlib, and loops written from the definitions).
func TestPublishedValues(t *testing.T) {
	for _, c := range []struct {
		id, in string
		seed   int64 // -1: the algorithm's own
		want   uint64
		source string
	}{
		{"ror13", hashDBText, -1, 0xaba51d74, "HashDB ror13_add"},
		{"ror13", "LoadLibraryA", -1, 0xec0e4e8e, "the LoadLibraryA constant of ROR13 shellcode"},
		{"ror13", "GetProcAddress", -1, 0x7c0dfcaa, "the GetProcAddress constant of ROR13 shellcode"},
		{"rol7xor", hashDBText, -1, 0xa99c4226, "HashDB rol7_xor"},
		{"djb2", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz0123456789", -1, 0x4bfeb690, "HashDB djb2_vohuk_ransomware_dec_2022 (lower case)"},
		{"djb2", "ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", -1, 0xe20fd810, "HashDB djb2_nokoyawa (upper case)"},
		{"djb2", hashDBText, 0, 0x2ca6478b, "HashDB mult21_add (seed 0)"},
		{"djb2", hashDBText, 0x170f, 0xfc5a46da, "HashDB mult21_add_170f"},
		{"djb2xor", hashDBText, -1, 0x67c5b304, "Python loop"},
		{"sdbm", hashDBText, -1, 0xbd17a51f, "HashDB sdbm_65599_x64, low 32 bits"},
		{"sdbm", "abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz0123456789", -1, 0x93d80d1f, "HashDB add_65599 (lower case)"},
		{"fnv1", hashDBText, -1, 0x06ed2ff8, "HashDB fnv1"},
		{"fnv1a", hashDBText, -1, 0x9b2bce4e, "HashDB fnv1a"},
		{"fnv1a", hashDBText, 0x268c190a, 0xb1d15981, "HashDB lumma_fnv1a (offset basis 0x268c190a)"},
		{"fnv64", hashDBText, -1, 0x93466e18b44cc858, "HashDB fnv1_64"},
		{"fnv64a", hashDBText, -1, 0xc35365f271d8c80e, "HashDB fnv1a_64"},
		{"crc32", hashDBText, -1, 0x1fc2e6d2, "HashDB crc32"},
		{"crc32", "123456789", -1, 0xcbf43926, "CRC-32 check value"},
		{"crc32c", "123456789", -1, 0xe3069283, "CRC-32C check value (RFC 3720)"},
		{"joaat", hashDBText, -1, 0xf1f9a0f2, "HashDB brc4_joaat"},
		{"joaat", "a", -1, 0xca2e9442, "Bob Jenkins's one_at_a_time, as Wikipedia lists it"},
		{"joaat", "The quick brown fox jumps over the lazy dog", -1, 0x519e91f5, "the same"},
		{"adler32", "Wikipedia", -1, 0x11e60398, "the worked example of the Adler-32 article"},
		{"adler32", hashDBText, 666, 0x2bf817a5, "HashDB adler32_666"},
		{"murmur3", "test", -1, 0xba6bd213, "Python loop from MurmurHash3_x86_32"},
		{"murmur3", "", -1, 0, "the same: no input"},
		{"murmur3", "", 1, 0x514e28b7, "the same: no input, seed 1"},
		{"murmur3", "a", -1, 0x3c2569b2, "the same: a one-byte tail"},
		{"murmur3", "hello", -1, 0x248bfa47, "the same"},
		{"adler32", "LoadLibraryA", 0x12345678, 0x3d855b0e, "Python zlib.adler32 with a start value"},
		{"adler32", "LoadLibraryA", 0xfff5fff3, 0x1d910498, "the same, both halves above the modulus"},
		{"murmur3", "The quick brown fox jumps over the lazy dog", 0x9747b28c, 0x2fa826cd, "the same"},
		{"murmur3", hashDBText, 0x4cdc03, 0x991f78b3, "HashDB murmur3_4CDC03"},
		{"murmur3", hashDBText, 0x93fb64, 0x2113849f, "HashDB murmur3_93FB64"},
		{"murmur3", hashDBText, 0xdeadc0de, 0x628cbc19, "HashDB paradise_murmurhash3"},
		{"poly31", "hello", -1, 99162322, `Java's "hello".hashCode()`},
		{"poly31", "virtualalloc", 0x6c6c6a62, 0x91a71a6c, "eSentire, Amatera Stealer loader"},
	} {
		var got uint64
		if c.seed < 0 {
			got = sum(t, c.id, c.in)
		} else {
			got = sum(t, c.id, c.in, uint64(c.seed))
		}
		if got != c.want {
			t.Errorf("%s(%q) = %#x, want %#x (%s)", c.id, c.in, got, c.want, c.source)
		}
	}
}

// The hash of Metasploit's block_api, against the constants in Metasploit's own source
// (hash.py and the block_*.asm files).
func TestBlockAPI(t *testing.T) {
	for _, c := range []struct {
		module, function string
		want             uint32
	}{
		{"kernel32.dll", "LoadLibraryA", 0x0726774C}, {"ws2_32.dll", "WSAStartup", 0x006B8029}, {"wininet.dll", "InternetOpenA", 0xA779563A},
		{"kernel32.dll", "VirtualAlloc", 0xE553A458}, {"kernel32.dll", "ExitProcess", 0x56A2B5F0}, {"ntdll.dll", "RtlExitUserThread", 0x6F721347},
		{"advapi32.dll", "RevertToSelf", 0x23E38427}, {"ws2_32.dll", "connect", 0x6174A599}, {"KERNEL32.DLL", "WinExec", 0x876F8B31},
	} {
		if got := BlockAPI(c.module, []byte(c.function)); got != c.want {
			t.Errorf("blockapi(%s, %s) = %#08x, want %#08x", c.module, c.function, got, c.want)
		}
	}
}

func TestTable(t *testing.T) {
	seen := map[string]bool{}
	for _, a := range All() {
		if seen[a.ID] || a.ID == "" || (a.Bits != 32 && a.Bits != 64) || a.Sum == nil || a.Label == "" {
			t.Errorf("algorithm %+v: needs a unique id, 32 or 64 bits, a function and a label", a.ID)
		}
		seen[a.ID] = true
		if a.Bits == 32 && a.Sum([]byte("x"), a.Seed)>>32 != 0 {
			t.Errorf("%s gives more than 32 bits", a.ID)
		}
	}
	for _, id := range []string{"ror13", "rol7xor", "djb2", "djb2xor", "sdbm", "fnv1", "fnv1a", "fnv64", "fnv64a", "crc32", "crc32c", "joaat", "adler32", "murmur3", "poly31"} {
		if !seen[id] {
			t.Errorf("no algorithm %s", id)
		}
	}
}

// An algorithm that cites a HashDB file must be the algorithm of that file with its own
// defaults: the file's TEST_1, the hash of hashDBText, is what the tool gives with its
// default seed and the name as it is. A file for a seeded or case-changing variant is
// cited where that variant is asked for, not as the source of the default.
func TestHashDBCitationsMatchDefaults(t *testing.T) {
	test1 := map[string]struct {
		value uint64
		mask  uint64 // the bits the tool keeps: sdbm_65599_x64 is the 64-bit form
	}{
		"ror13_add.py": {0xaba51d74, 0xffffffff}, "rol7_xor.py": {0xa99c4226, 0xffffffff},
		"sdbm_65599_x64.py": {0xbd17a51f, 0xffffffff}, "fnv1.py": {0x06ed2ff8, 0xffffffff},
		"fnv1a.py": {0x9b2bce4e, 0xffffffff}, "fnv1_64.py": {0x93466e18b44cc858, ^uint64(0)},
		"fnv1a_64.py": {0xc35365f271d8c80e, ^uint64(0)}, "crc32.py": {0x1fc2e6d2, 0xffffffff},
		"brc4_joaat.py": {0xf1f9a0f2, 0xffffffff},
		// Files once cited as the source of a default they do not have:
		"djb2_nokoyawa.py":  {0xe20fd810, 0xffffffff}, // hashes the name in upper case
		"adler32_666.py":    {0x2bf817a5, 0xffffffff}, // starts at 666, not 1
		"murmur3_4CDC03.py": {0x991f78b3, 0xffffffff}, // seed 0x4CDC03, not 0
	}
	for _, a := range All() {
		file, ok := strings.CutPrefix(a.Ref, hashDB)
		if !ok {
			continue
		}
		want, known := test1[file]
		if !known {
			t.Errorf("%s cites HashDB %s, whose TEST_1 this test does not record", a.ID, file)
			continue
		}
		if got := a.Sum([]byte(hashDBText), a.Seed) & want.mask; got != want.value {
			t.Errorf("%s cites HashDB %s, whose TEST_1 is %#x, but its defaults give %#x", a.ID, file, want.value, got)
		}
	}
}
