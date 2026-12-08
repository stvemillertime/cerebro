// Package hash holds the hash functions malware uses to look up API functions and to
// compare names without storing them: the name is hashed at build time and only the value
// is in the file.
package hash

import (
	"encoding/binary"
	"hash/adler32"
	"hash/crc32"
	"math/bits"
	"strings"
)

// Alg is one hash function. Sum hashes data starting from seed; Seed is the starting
// value the algorithm is defined with.
type Alg struct {
	ID     string
	Bits   int // 32 or 64: the size of the value
	Label  string
	Seed   uint64
	NoSeed bool // the algorithm has no starting value to change
	Sum    func(data []byte, seed uint64) uint64
	Ref    string
}

const hashDB = "https://github.com/OALabs/hashdb/blob/main/algorithms/"

// loop32 builds a hash that folds one byte at a time into a 32-bit value.
func loop32(step func(h uint32, c byte) uint32) func([]byte, uint64) uint64 {
	return func(data []byte, seed uint64) uint64 {
		h := uint32(seed)
		for _, c := range data {
			h = step(h, c)
		}
		return uint64(h)
	}
}

func fnv64(a bool) func([]byte, uint64) uint64 {
	const prime = 0x100000001b3
	return func(data []byte, h uint64) uint64 {
		for _, c := range data {
			if a {
				h = (h ^ uint64(c)) * prime
			} else {
				h = h*prime ^ uint64(c)
			}
		}
		return h
	}
}

func joaat(data []byte, seed uint64) uint64 {
	h := uint32(seed)
	for _, c := range data {
		h += uint32(c)
		h += h << 10
		h ^= h >> 6
	}
	h += h << 3
	h ^= h >> 11
	h += h << 15
	return uint64(h)
}

// adler starts from seed as zlib's adler32(data, seed) does: the two 16-bit sums packed
// into one value. The standard library covers the usual start of 1.
func adler(data []byte, seed uint64) uint64 {
	if seed == 1 {
		return uint64(adler32.Checksum(data))
	}
	const mod = 65521
	a, b := uint32(seed)&0xffff%mod, uint32(seed)>>16%mod
	for _, c := range data {
		a = (a + uint32(c)) % mod
		b = (b + a) % mod
	}
	return uint64(b<<16 | a)
}

// murmur3 is MurmurHash3_x86_32.
func murmur3(data []byte, seed uint64) uint64 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := uint32(seed)
	n := len(data) / 4
	for i := 0; i < n; i++ {
		k := binary.LittleEndian.Uint32(data[4*i:]) * c1
		h ^= bits.RotateLeft32(k, 15) * c2
		h = bits.RotateLeft32(h, 13)*5 + 0xe6546b64
	}
	var k uint32
	for i, c := range data[4*n:] {
		k |= uint32(c) << (8 * i)
	}
	h ^= bits.RotateLeft32(k*c1, 15) * c2 // nothing when there is no tail: k is 0
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return uint64(h)
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

var algs = []Alg{
	{ID: "ror13", Bits: 32, Label: "rotate right 13, add the byte", Ref: hashDB + "ror13_add.py",
		Sum: loop32(func(h uint32, c byte) uint32 { return bits.RotateLeft32(h, -13) + uint32(c) })},
	{ID: "rol7xor", Bits: 32, Label: "rotate left 7, XOR the byte", Ref: hashDB + "rol7_xor.py",
		Sum: loop32(func(h uint32, c byte) uint32 { return bits.RotateLeft32(h, 7) ^ uint32(c) })},
	{ID: "djb2", Bits: 32, Label: "times 33, add the byte; starts at 5381", Seed: 5381, Ref: "http://www.cse.yorku.ca/~oz/hash.html",
		Sum: loop32(func(h uint32, c byte) uint32 { return h*33 + uint32(c) })},
	{ID: "djb2xor", Bits: 32, Label: "times 33, XOR the byte; starts at 5381", Seed: 5381,
		Sum: loop32(func(h uint32, c byte) uint32 { return h*33 ^ uint32(c) })},
	{ID: "sdbm", Bits: 32, Label: "times 65599, add the byte", Ref: hashDB + "sdbm_65599_x64.py",
		Sum: loop32(func(h uint32, c byte) uint32 { return h*65599 + uint32(c) })},
	{ID: "fnv1", Bits: 32, Label: "FNV-1, 32 bits", Seed: 0x811c9dc5, Ref: hashDB + "fnv1.py",
		Sum: loop32(func(h uint32, c byte) uint32 { return h*0x01000193 ^ uint32(c) })},
	{ID: "fnv1a", Bits: 32, Label: "FNV-1a, 32 bits", Seed: 0x811c9dc5, Ref: hashDB + "fnv1a.py",
		Sum: loop32(func(h uint32, c byte) uint32 { return (h ^ uint32(c)) * 0x01000193 })},
	{ID: "fnv64", Bits: 64, Label: "FNV-1, 64 bits", Seed: 0xcbf29ce484222325, Ref: hashDB + "fnv1_64.py", Sum: fnv64(false)},
	{ID: "fnv64a", Bits: 64, Label: "FNV-1a, 64 bits", Seed: 0xcbf29ce484222325, Ref: hashDB + "fnv1a_64.py", Sum: fnv64(true)},
	{ID: "crc32", Bits: 32, Label: "CRC-32 (zlib, PNG, RtlComputeCrc32)", NoSeed: true, Ref: hashDB + "crc32.py",
		Sum: func(data []byte, _ uint64) uint64 { return uint64(crc32.ChecksumIEEE(data)) }},
	{ID: "crc32c", Bits: 32, Label: "CRC-32C (Castagnoli; the SSE4.2 crc32 instruction)", NoSeed: true,
		Sum: func(data []byte, _ uint64) uint64 { return uint64(crc32.Checksum(data, castagnoli)) }},
	{ID: "joaat", Bits: 32, Label: "Jenkins one-at-a-time", Ref: hashDB + "brc4_joaat.py", Sum: joaat},
	{ID: "adler32", Bits: 32, Label: "Adler-32; starts at 1", Seed: 1, Ref: "https://www.rfc-editor.org/rfc/rfc1950", Sum: adler},
	{ID: "murmur3", Bits: 32, Label: "MurmurHash3, 32 bits; the seed is 0 unless given", Ref: "https://github.com/aappleby/smhasher/blob/master/src/MurmurHash3.cpp", Sum: murmur3},
	{ID: "poly31", Bits: 32, Label: "times 31, add the byte (Java's String.hashCode)",
		Sum: loop32(func(h uint32, c byte) uint32 { return h*31 + uint32(c) })},
}

// All returns every algorithm, in a fixed order.
func All() []Alg { return algs }

// Get returns the algorithm with the given id.
func Get(id string) (Alg, bool) {
	for _, a := range algs {
		if a.ID == id {
			return a, true
		}
	}
	return Alg{}, false
}

// RefBlockAPI is the source of the block_api hash: Stephen Fewer's hash.py in Metasploit.
const RefBlockAPI = "https://github.com/rapid7/metasploit-framework/blob/master/external/source/shellcode/windows/x86/src/hash.py"

// Modules are the libraries whose functions shellcode and loaders resolve most.
var Modules = []string{"kernel32.dll", "ntdll.dll", "kernelbase.dll", "advapi32.dll", "user32.dll", "shell32.dll", "ole32.dll",
	"ws2_32.dll", "wininet.dll", "winhttp.dll", "crypt32.dll", "msvcrt.dll"}

// BlockAPI is the hash of the block_api stub of Metasploit, which Cobalt Strike uses too:
// ROR13 over the module name in upper case as UTF-16LE with its terminator, plus ROR13
// over the function name with its terminator. The module name must be ASCII.
func BlockAPI(module string, function []byte) uint32 {
	ror13, _ := Get("ror13")
	var wide []byte
	for _, c := range []byte(strings.ToUpper(module) + "\x00") {
		wide = append(wide, c, 0)
	}
	return uint32(ror13.Sum(wide, 0) + ror13.Sum(append(append([]byte(nil), function...), 0), 0))
}
