package transform

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/stvemillertime/cerebro/internal/hash"
	"github.com/stvemillertime/cerebro/internal/ir"
)

// API hashing: code that looks a function up by the hash of its name holds the hash and
// not the name. The hash step turns a name into that value; imm_x86 wraps a value in the
// instructions that carry it. Both are opt-in: only the hash set uses the hash step, with
// the seeds that public sources give, and no set uses imm_x86.

const (
	refHashDB     = "https://github.com/OALabs/hashdb"
	refDynamicAPI = "https://attack.mitre.org/techniques/T1027/007/"
)

var hashNumberRe = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|0|[1-9][0-9]*)$`)

// hashNumber reads a seed or XOR value, which may need all 64 bits. Decimal or 0x… only:
// a leading zero is refused, not read as octal.
func hashNumber(name, s string, bits int) (uint64, error) {
	if !hashNumberRe.MatchString(s) {
		return 0, fmt.Errorf("%s must be a number, decimal or 0x…, not %q", name, s)
	}
	v, err := strconv.ParseUint(s, 0, 64)
	if err != nil || (bits == 32 && v>>32 != 0) {
		return 0, fmt.Errorf("%s=%s does not fit the %d bits of this hash", name, s, bits)
	}
	return v, nil
}

func hashCase(in []byte, mode string) []byte {
	return mapBytes(in, func(b byte) byte {
		switch {
		case mode == "lower" && b >= 'A' && b <= 'Z', mode == "or20":
			return b | 0x20
		case mode == "upper" && b >= 'a' && b <= 'z':
			return b - 0x20
		}
		return b
	})
}

func hashValue(v uint64, bits int, big bool) []byte {
	out := binary.LittleEndian.AppendUint64(nil, v)[:bits/8]
	if big {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out
}

func hashTransform() *Transform {
	ids, labels := []string{}, []string{}
	valueRefs := map[string]string{"blockapi": hash.RefBlockAPI}
	for _, a := range hash.All() {
		ids = append(ids, a.ID)
		labels = append(labels, a.ID+" ("+a.Label+")")
		if a.Ref != "" {
			valueRefs[a.ID] = a.Ref
		}
	}
	ids = append(ids, "blockapi")
	return &Transform{ID: "hash", Family: "hash", Kind: Bytes, Label: "API hash value", CaseSensitive: true, MinLen: 1,
		Refs: []string{refDynamicAPI, refHashDB, refFloss}, ValueRefs: valueRefs,
		Desc: "The hash of the input, as the 4 or 8 bytes of the value: what a program holds when it finds an API function, a library or a process by the hash of its name and never stores the name. " +
			"Give a name as the input (LoadLibraryA, kernel32.dll). Algorithms: " + strings.Join(labels, "; ") + "; blockapi (the block_api stub of Metasploit and Cobalt Strike: ROR13 of the library name in upper case as UTF-16LE with its terminator, plus ROR13 of the function name with its terminator). " +
			"case, wide and nul change what is hashed, seed the value the hash starts from, xor the value at the end. Follow it with imm_x86 for the value inside an instruction.",
		Limits: "The pattern is the hash value alone, so it matches a table or an instruction that holds it, wherever that is, and anything else that happens to hold the same bytes: a 4-byte value is a weak signal. " +
			"A 4-byte value is written only in a rule that needs two patterns or more: hash several names, whose rule then needs two of them under one algorithm, or give --condition 2 or more. A build that changes the algorithm, the seed or the case gives other values.",
		Params: []ParamSpec{
			{Name: "alg", Type: "enum", Desc: "Hash algorithm", Required: true, Values: ids},
			enum("case", "Case of the name when it is hashed. or20 sets bit 5 of every byte, as loaders do in place of lower-casing: it also changes _ and @", "asis", "asis", "lower", "upper", "or20"),
			{Name: "wide", Type: "bool", Desc: "Hash the name as UTF-16LE, byte by byte: library names in the loader's module list are wide. A name outside ASCII is read as UTF-8 and hashed by its UTF-16 code units", Default: false},
			{Name: "nul", Type: "bool", Desc: "Hash the terminating NUL too (two bytes of it with wide)", Default: false},
			{Name: "seed", Type: "string", Desc: "Value the hash starts from, in place of the algorithm's own, e.g. 0x1505"},
			{Name: "xor", Type: "string", Desc: "Value XORed into the result"},
			enum("endian", "Byte order of the value in the pattern", "little", "little", "big"),
			{Name: "module", Type: "string", Desc: "For blockapi: the library the function is in, with its extension (kernel32.dll; the case does not matter; a name without one is refused), or common for one pattern for each of " + strings.Join(hash.Modules, ", ")},
		},
		Check: func(p Params) error {
			alg, module := p.Str("alg"), p.Str("module")
			if alg == "blockapi" {
				if module == "" {
					return fmt.Errorf("alg=blockapi needs module: the library the function is in, or common")
				}
				for _, c := range []byte(module) {
					if c <= ' ' || c > '~' {
						return fmt.Errorf("module must be a library name in plain ASCII, such as kernel32.dll, not %q", module)
					}
				}
				for _, name := range []string{"case", "wide", "nul", "seed"} {
					if v, has := p[name]; has && v != "asis" && v != false {
						return fmt.Errorf("%s does not apply to alg=blockapi, which fixes what is hashed", name)
					}
				}
				// block_api hashes the name the loader keeps, BaseDllName, extension and all.
				if module != "common" && !strings.Contains(module, ".") {
					return fmt.Errorf("module=%s has no extension: block_api hashes the library's name as the loader keeps it, such as %s.dll", module, module)
				}
			} else if module != "" {
				return fmt.Errorf("module is used only with alg=blockapi")
			}
			a, _ := hash.Get(alg)
			if alg == "blockapi" {
				a.Bits = 32
			}
			if s := p.Str("seed"); s != "" {
				if a.NoSeed {
					return fmt.Errorf("alg=%s has no starting value to set: use xor for a value XORed into the result", alg)
				}
				if _, err := hashNumber("seed", s, a.Bits); err != nil {
					return err
				}
			}
			if s := p.Str("xor"); s != "" {
				if _, err := hashNumber("xor", s, a.Bits); err != nil {
					return err
				}
			}
			return nil
		},
		Examples: []Example{
			{"hash(ror13)", "LoadLibraryA", raw("8e4e0eec")},
			{"hash(crc32,endian=big)", "123456789", raw("cbf43926")},
			{"hash(djb2,case=lower)", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", raw("90b6fe4b")},
			{"hash(blockapi,module=kernel32.dll)", "LoadLibraryA", raw("4c772607")},
			{"hash(fnv64a,case=lower,xor=6605813339339102567)", "apimonitor-x64", raw("3f3be35669d70a24")},
			{"hash(poly31,case=or20,seed=0x6c6c6a62)", "VirtualAlloc", raw("6c1aa791")},
		},
		CharsIf: func(p Params) bool { return p.Bool("wide") },
		Chars: func(c Chars, p Params) ([]Variant, error) {
			in := c.Bytes()
			big := p.Str("endian") == "big"
			var xor uint64
			if s := p.Str("xor"); s != "" {
				xor, _ = hashNumber("xor", s, 64)
			}
			if p.Str("alg") == "blockapi" {
				modules := []string{p.Str("module")}
				if modules[0] == "common" {
					modules = hash.Modules
				}
				var out []Variant
				for _, m := range modules {
					v := Variant{Bytes: hashValue(uint64(hash.BlockAPI(m, in))^xor, 32, big)}
					if len(modules) > 1 {
						v.Name = strings.TrimSuffix(m, ".dll")
					}
					out = append(out, v)
				}
				return out, nil
			}
			a, _ := hash.Get(p.Str("alg"))
			seed := a.Seed
			if s := p.Str("seed"); s != "" {
				seed, _ = hashNumber("seed", s, 64)
			}
			data := hashCase(in, p.Str("case"))
			if p.Bool("nul") {
				data = append(data, 0)
			}
			if p.Bool("wide") {
				// The case of the name is changed the way it is for bytes, in ASCII only.
				units := c.Units()
				for i, u := range units {
					if u < 0x80 {
						units[i] = uint16(hashCase([]byte{byte(u)}, p.Str("case"))[0])
					} else if p.Str("case") == "or20" {
						units[i] = u | 0x20
					}
				}
				if p.Bool("nul") {
					units = append(units, 0)
				}
				data = utf16Bytes(units, false)
			}
			return one(hashValue(a.Sum(data, seed)^xor, a.Bits, big))
		}}
}

// immediate is the emitter imm_x86: a 4-byte value as the operand of the instructions that
// push, load or compare a constant, or an 8-byte value as the operand of a 64-bit load.
func immediate() *Transform {
	alt := func(options ...[]byte) ir.HexToken {
		t := ir.HexToken{T: ir.TAlt}
		for _, o := range options {
			var toks []ir.HexToken
			for _, b := range o {
				toks = append(toks, ir.HexToken{T: ir.TByte, V: b})
			}
			t.Options = append(t.Options, toks)
		}
		return t
	}
	return &Transform{ID: "imm_x86", Family: "hash", Kind: Emitter, Label: "x86 and x64 immediate operand", MinLen: 4,
		Refs: []string{"https://www.felixcloutier.com/x86/push", "https://www.felixcloutier.com/x86/mov", "https://www.felixcloutier.com/x86/cmp"},
		Desc: "A 4-byte value as the constant of an x86 or x64 instruction, in one pattern: push imm32 (68), mov r32, imm32 (b8 to bf), cmp eax, imm32 (3d) and cmp r32, imm32 (81 f8 to 81 ff). " +
			"hash(ror13) | imm_x86 is a hash that code pushes before a call to its resolver, loads into a register or compares against the hash of each export. " +
			"An 8-byte value is the constant of mov r64, imm64 (48 or 49, then b8 to bf). The prefix that selects r8 to r15 comes before the opcode and needs no pattern of its own.",
		Limits: "Matches the value only as the operand of these instructions. A value stored in a table of hashes, built by other instructions (mov to memory, xor, add) or compared in memory needs the bare value: the hash step without imm_x86. " +
			"One opcode byte in front of four fixed bytes is little more than the four bytes: still a weak signal for one name.",
		Emit: func(in []byte, _ Params) ([]Emitted, error) {
			var head ir.HexToken
			var samples [][]byte
			sample := func(pre ...byte) { samples = append(samples, append(pre, in...)) }
			switch len(in) {
			case 4:
				options := [][]byte{{0x68}}
				for r := byte(0); r < 8; r++ {
					options = append(options, []byte{0xb8 + r})
				}
				options = append(options, []byte{0x3d})
				for r := byte(0); r < 8; r++ {
					options = append(options, []byte{0x81, 0xf8 + r})
				}
				head = alt(options...)
				sample(0x68)
				sample(0xb9)
				sample(0x41, 0xba)
				sample(0x3d)
				sample(0x81, 0xfb)
			case 8:
				head = alt([]byte{0x48}, []byte{0x49})
				reg := make([][]byte, 8)
				for r := range reg {
					reg[r] = []byte{0xb8 + byte(r)}
				}
				tokens := []ir.HexToken{head, alt(reg...)}
				for _, b := range in {
					tokens = append(tokens, ir.HexToken{T: ir.TByte, V: b})
				}
				sample(0x48, 0xb8)
				sample(0x49, 0xbb)
				return []Emitted{{Pattern: ir.Pattern{Kind: ir.Hex, Tokens: tokens}, Samples: samples}}, nil
			default:
				return nil, SkipError(fmt.Sprintf("an immediate operand is 4 or 8 bytes, not %d, skipped", len(in)))
			}
			tokens := []ir.HexToken{head}
			for _, b := range in {
				tokens = append(tokens, ir.HexToken{T: ir.TByte, V: b})
			}
			return []Emitted{{Pattern: ir.Pattern{Kind: ir.Hex, Tokens: tokens}, Samples: samples}}, nil
		}}
}

func init() { register(hashTransform(), immediate()) }
