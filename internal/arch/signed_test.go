package arch

import (
	"encoding/hex"
	"testing"

	"github.com/stvemillertime/Cerebro-NG/internal/ir"
)

// Compilers disagree on how to load a narrow constant with its top bit set: clang
// zero-extends it, GCC sign-extends it. These are bytes GCC 12 and clang 14 emitted.
func TestHighBitConstants(t *testing.T) {
	for _, c := range []struct {
		arch, in string
		size     int
		code     string
	}{
		{"ppc", "\xe9", 1, "3920ffe9" + "993f0008"},                    // GCC: li r9,-23; stb r9,8(r31)
		{"ppc", "\xe9", 1, "386000e9" + "987f0008"},                    // clang: li r3,233; stb r3,8(r31)
		{"ppc", "\x80\x41", 2, "60648041" + "b09f000e"},                // clang: (lis r3,0) ori r4,r3,0x8041; sth r4,14(r31)
		{"ppc", "\x80\x41", 2, "38e08041" + "b0e1000e"},                // GCC: li r7,-32703; sth r7,14(r1)
		{"riscv64", "\xe9", 1, "a557" + "2304f4fe"},                    // GCC: c.li a5,-23; sb a5,-24(s0)
		{"riscv64", "\x80", 1, "930700f8" + "2304f4fe"},                // GCC: li a5,-128; sb
		{"riscv64", "\xe9", 1, "1305900e" + "2304a4fe"},                // clang: li a0,233; sb a0,-24(s0)
		{"riscv64", "\xa9\xc3", 2, "f177" + "9387973a" + "2314f4fe"},   // GCC: c.lui a5,0xffffc; addi a5,a5,937; sh a5,-24(s0)
		{"riscv64", "\xa9\xc3", 2, "3165" + "1b05953a" + "2314a4fe"},   // clang: c.lui a0,12; addiw a0,a0,937; sh
		{"riscv64", "\xfe\xff", 2, "9307e0ff" + "2314f4fe"},            // GCC: li a5,-2; sh
		{"sparc", "\xe9", 1, "82103fe9" + "c22fbff8"},                  // GCC: mov -23,%g1; stb %g1,[%fp-8]
		{"sparc", "\xe9", 1, "b01020e9" + "f02fbff8"},                  // clang: mov 233,%i0; stb
		{"sparc", "\xc3\xa9", 2, "033ffff0" + "821063a9" + "c237bff8"}, // GCC: sethi %hi(0xffffc000),%g1; or %g1,0x3a9,%g1; sth
		{"sparc", "\xc3\xa9", 2, "31000030" + "b01623a9" + "f037bff8"}, // clang: sethi 48,%i0; or %i0,937,%i0; sth
		{"dalvik", "\xe9", 1, "1300e9ff" + "4f000102"},                 // const/16 v0,#-23; aput-byte v0,v1,v2
		// SuperH past offset 15: the base register is copied and added to before each store
		{"sh4", "BC", 1, "42e2" + "2021" + "e3611071" + "43e2" + "2360" + "1180"},
	} {
		r, err := must(t, c.arch).Emit([]byte(c.in), Options{Form: "load", Size: c.size})
		code, _ := hex.DecodeString(c.code)
		if err != nil || ir.FindHex(r.Tokens, code) < 0 {
			t.Errorf("%s %x size %d: %s is not matched (%v)", c.arch, c.in, c.size, c.code, err)
		}
	}
}
