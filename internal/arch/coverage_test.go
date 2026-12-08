package arch

import (
	"encoding/hex"
	"testing"
)

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GCC loads a byte with its top bit set sign-extended (li $2,-23 is addiu $2,$zero,0xffe9),
// clang zero-extended (addiu $1,$zero,233); sb stores the low byte of either.
func TestMIPSHighBitByte(t *testing.T) {
	for _, c := range []struct{ arch, code, what string }{
		{"mips", "2402ffe9" + "a3c20008", "GCC: li $2,-23; sb $2,8($fp)"},
		{"mips", "240100e9" + "a3c10008", "clang: addiu $1,$zero,233; sb $1,8($fp)"},
		{"mipsel", "e9ff0224" + "0800c2a3", "GCC: li $2,-23; sb $2,8($fp)"},
		{"mips64", "2402ffe9" + "a3c20008", "GCC: li $2,-23; sb $2,8($fp)"},
	} {
		mustMatch(t, must(t, c.arch), "\xe9", Options{Form: "load", Size: 1}, hexBytes(t, c.code), c.what)
	}
}

// A value that is a bitmask immediate (a rotated run of ones, repeated) is loaded with one
// orr from the zero register, which assemblers write as mov: GCC and clang take it over
// movz and movk. Encodings from Apple clang 21 (mov w8, #0x70707070 and so on; str w8, [sp, #8]).
func TestARM64BitmaskImmediate(t *testing.T) {
	a := must(t, "arm64")
	for _, c := range []struct {
		in   string
		size int
		code string
	}{
		{"pppp", 4, "e8cb0432" + "e80b00b9"},                                            // mov w8, #0x70707070
		{"0000", 4, "e8c70432" + "e80b00b9"},                                            // mov w8, #0x30303030
		{"????", 4, "e8d70032" + "e80b00b9"},                                            // mov w8, #0x3f3f3f3f
		{"p\x00p\x00", 4, "e88b0c32" + "e80b00b9"},                                      // mov w8, #0x700070 (a UTF-16 "pp")
		{"pppppppp", 8, "e8cb04b2" + "e80b00f9"},                                        // mov x8, #0x7070707070707070; str x8, [sp, #16]
		{"ppppkern", 4, "e8cb0432" + "e80b00b9" + "68ad8c52" + "48cead72" + "e80f00b9"}, // orr, then movz and movk for the second chunk
		{"kern", 4, "68ad8c52" + "48cead72" + "e80b00b9"},                               // not a bitmask: movz w8, #0x656b; movk w8, #0x6e72, lsl #16
	} {
		mustMatch(t, a, c.in, Options{Form: "load", Size: c.size}, hexBytes(t, c.code), c.code)
	}
}

// A terminator pushed from a register that holds zero (xor eax,eax; push eax) is as
// common in shellcode as push 0.
func TestPushTerminatorFromRegister(t *testing.T) {
	for _, c := range []struct{ arch, in, code, what string }{
		{"x86", "kernel32.dll", "31c0" + "50" + "682e646c6c" + "68656c3332" + "686b65726e", "xor eax,eax; push eax; push .dll ..."},
		{"x86", "kernel32.dll", "6a00" + "682e646c6c" + "68656c3332" + "686b65726e", "push 0; push .dll ..."},
		{"x64", "kernel32", "31c0" + "50" + "48b8" + hex.EncodeToString([]byte("kernel32")) + "50", "xor eax,eax; push rax; movabs rax; push rax"},
		{"x64", "kernel32", "4531e4" + "4154" + "48b8" + hex.EncodeToString([]byte("kernel32")) + "50", "xor r12d,r12d; push r12; movabs rax; push rax"},
	} {
		mustMatch(t, must(t, c.arch), c.in, Options{Form: "push", Nul: 1}, hexBytes(t, c.code), c.what)
	}
}

// A call over a string need not be followed by a pop: the return address the call pushed
// is often the argument of the next call (call over "user32.dll"; call [LoadLibraryA]).
func TestCallOverWithoutPop(t *testing.T) {
	for _, id := range []string{"x86", "x64"} {
		code := "e80d000000" + hex.EncodeToString([]byte("kernel32.dll\x00")) + "ffd0" // ...; call eax
		mustMatch(t, must(t, id), "kernel32.dll", Options{Form: "callover", Nul: 1}, hexBytes(t, code), "call over the string; call eax")
	}
}
