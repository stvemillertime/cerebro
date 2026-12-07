package pipeline

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// placed runs one pipeline over an input that declares its position in the plaintext and
// returns the patterns by variant name, with the notes of the run.
func placed(t *testing.T, step string, in []byte, at int) (map[string][]byte, string) {
	t.Helper()
	pl, err := Resolve(step)
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	outs, ds := pl.RunAt(in, at)
	var notes []string
	for _, d := range ds {
		if d.Severity == "error" {
			t.Fatalf("%s at %d: %v", step, at, d.Message)
		}
		notes = append(notes, d.Message)
	}
	m := map[string][]byte{}
	for _, o := range outs {
		m[o.Variant] = o.Pattern.Value
	}
	return m, strings.Join(notes, "\n")
}

func onlyAt(t *testing.T, step string, in []byte, at int) []byte {
	t.Helper()
	m, notes := placed(t, step, in, at)
	if len(m) != 1 {
		t.Fatalf("%s at %d: %d patterns, want 1 (%s)", step, at, len(m), notes)
	}
	for _, v := range m {
		return v
	}
	return nil
}

// The vectors of the documents that define the ciphers, with the position declared by the
// input and not by the step.
func TestPlacedInputPublishedVectors(t *testing.T) {
	const key = "key=hex:2b7e151628aed2a6abf7158809cf4f3c"
	const seq, ctr = "iv=hex:000102030405060708090a0b0c0d0e0f", "iv=hex:f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
	second := "ae2d8a571e03ac9c9eb76fac45af8e51" // the second block of the SP 800-38A plaintext
	for _, v := range []struct {
		source, step, in string
		at               int
		want             string
	}{
		{"SP 800-38A F.5.1 CTR-AES128, block 2", "aes(mode=ctr," + ctr + "," + key + ")", second, 16, "9806f66b7970fdff8617187bb9fffdff"},
		{"SP 800-38A F.4.1 OFB-AES128, block 2", "aes(mode=ofb," + seq + "," + key + ")", second, 16, "7789508d16918f03f53c52dac54ed825"},
		{"SP 800-38A F.5.1 CTR-AES128, block 2, half by the input and half by the step", "aes(mode=ctr,offset=8," + ctr + "," + key + ")", second, 8, "9806f66b7970fdff8617187bb9fffdff"},
		{"SP 800-38A F.1.1 ECB-AES128, block 2", "aes(pad=none," + key + ")", second, 16, "f5d3d58503b9699de785895a96fdbaaf"},
		// RFC 6229, key 0x0102030405: the keystream at 240 and at 768, which is the ciphertext of zero bytes there.
		{"RFC 6229 40-bit key, offset 240", "rc4(key=hex:0102030405)", "00000000000000000000000000000000", 240, "28cb1132c96ce286421dcaadb8b69eae"},
		{"RFC 6229 40-bit key, offset 768", "rc4(key=hex:0102030405)", "00000000000000000000000000000000", 768, "eb62638d4f0ba1fe9fca20e05bf8ff2b"},
		{"RFC 6229 40-bit key, offset 768 as RC4-drop[512] and position 256", "rc4(key=hex:0102030405,drop=512)", "00000000000000000000000000000000", 256, "eb62638d4f0ba1fe9fca20e05bf8ff2b"},
	} {
		if got := hex.EncodeToString(onlyAt(t, v.step, unhex(t, v.in), v.at)); got != v.want {
			t.Errorf("%s: %s at %d = %s, want %s", v.source, v.step, v.at, got, v.want)
		}
	}
}

// A declared position is the step's own offset= by another route, and the two add up.
func TestPlacedInputIsTheStepOffset(t *testing.T) {
	in := []byte("This program cannot be run in DOS mode.")
	for _, tc := range []struct {
		step    string
		at      int
		same    string
		variant string // of the pattern of the step it is compared with
	}{
		{"rc4", 78, "rc4(offset=78)", "null"},
		{"rc4(offset=2)", 76, "rc4(offset=78)", "null"},
		{"chacha20(counter=1)", 78, "chacha20(counter=1,offset=78)", "null"},
		{"salsa20", 78, "salsa20(offset=78)", "null"},
		{"aes(bits=128,mode=ctr)", 78, "aes(bits=128,mode=ctr,offset=78)", "null"},
		{"aes(mode=ofb,iv=key,key=hex:603deb1015ca71be2b73aef0857d7781)", 78, "aes(mode=ofb,iv=key,key=hex:603deb1015ca71be2b73aef0857d7781,offset=78)", "ivkey"},
		{"aes(bits=128)", 0x4e, "aes(bits=128,offset=14)", "null_blk"},
		{"aes(bits=128)", 0x40, "aes(bits=128)", "null_blk"},
		{"des", 0x4e, "des(offset=6)", "null_blk"},
		{"blowfish(offset=1)", 5, "blowfish(offset=6)", "null_blk"},
		{"aes(bits=128,mode=cbc)", 0, "aes(bits=128,mode=cbc)", "null_blk"},
		{"xxtea", 0, "xxtea", "null"},
		// The position holds through a step that keeps every byte in its place.
		{"add(1) | rc4", 78, "add(1) | rc4(offset=78)", "null"},
		{"rot13 | not | aes(bits=128,mode=ctr)", 78, "rot13 | not | aes(bits=128,mode=ctr,offset=78)", "null"},
		{"rc4 | xorkey(key=abc)", 79, "rc4(offset=79) | xorkey(key=abc,phase=all)", "null_p1"},
		// At position 0 nothing is lost with it.
		{"reverse | rc4", 0, "reverse | rc4", "null"},
	} {
		got, notes := placed(t, tc.step, in, tc.at)
		want := byVariant(t, tc.same, in)
		if len(got) != 1 || want[tc.variant] == nil {
			t.Errorf("%s at %d: %d patterns (%s); %s has %v", tc.step, tc.at, len(got), notes, tc.same, names(want))
			continue
		}
		for name, b := range got {
			if !bytes.Equal(b, want[tc.variant]) {
				t.Errorf("%s at %d (%s) = %x, want %x as %s gives", tc.step, tc.at, name, b, want[tc.variant], tc.same)
			}
		}
	}
}

// Where the ciphertext depends on everything before the string, only position 0 gets a
// pattern; and a position is lost after a step that moves the bytes.
func TestPlacedInputSkips(t *testing.T) {
	in := []byte("This program cannot be run in DOS mode.")
	for _, tc := range []struct{ step, note string }{
		{"aes(mode=cbc)", "in cbc every block depends on all the plaintext before it"},
		{"aes(mode=cfb)", "in cfb every block"},
		{"des(mode=cfb8)", "in cfb8 every block"},
		{"xxtea", "XXTEA encrypts the whole message as one block"},
		{"reverse | rc4", "after reverse that is not where its bytes are"},
		{"base64x | aes(mode=ctr)", "after base64x that is not where its bytes are"},
		{"rc4 | hex | aes", "after hex that is not where its bytes are"},
	} {
		got, notes := placed(t, tc.step, in, 78)
		if len(got) != 0 || !strings.Contains(notes, tc.note) || !strings.Contains(notes, "skipped") {
			t.Errorf("%s at 78: %d patterns, notes %q; want none and %q", tc.step, len(got), notes, tc.note)
		}
		if got, _ := placed(t, tc.step, in, 0); len(got) == 0 {
			t.Errorf("%s at 0: no patterns", tc.step)
		}
		if got, _ := placed(t, tc.step, in, -1); len(got) == 0 {
			t.Errorf("%s with no position: no patterns", tc.step)
		}
	}
}

// A repeating XOR key: the position says where in the key the string starts, so there is
// one pattern, the XOR worked out here by hand. After a step that moves the bytes the
// position says nothing, and every position of the key is written as before.
func TestPlacedInputXorKey(t *testing.T) {
	in := []byte("This program cannot be run in DOS mode.")
	key := []byte("s3cr3t")
	for _, at := range []int{0, 1, 0x4e, 0x1000 + 5} {
		want := make([]byte, len(in))
		for i, c := range in {
			want[i] = c ^ key[(at+i)%len(key)]
		}
		if got := onlyAt(t, "xorkey(key=s3cr3t)", in, at); !bytes.Equal(got, want) {
			t.Errorf("xorkey(key=s3cr3t) at %d = %x, want %x", at, got, want)
		}
		if got := onlyAt(t, "xorkey(key=s3cr3t,phase=first)", in, at); !bytes.Equal(got, want) {
			t.Errorf("xorkey(key=s3cr3t,phase=first) at %d = %x, want %x", at, got, want)
		}
	}
	if got, _ := placed(t, "xorkey(keys=seq)", in, 0x4e); len(got) != len(byVariant(t, "xorkey(keys=seq,phase=first)", in)) {
		t.Errorf("xorkey(keys=seq) at 0x4e: %d patterns, want one for each key", len(got))
	}
	if got, _ := placed(t, "reverse | xorkey(key=s3cr3t)", in, 0x4e); len(got) != len(key) {
		t.Errorf("reverse | xorkey(key=s3cr3t) at 0x4e: %d patterns, want %d, one for each position of the key", len(got), len(key))
	}
	if got, _ := placed(t, "xorkey(key=s3cr3t)", in, -1); len(got) != len(key) {
		t.Errorf("xorkey(key=s3cr3t) with no position: %d patterns, want %d", len(got), len(key))
	}
}

// goPE links a Windows executable with the Go toolchain: a real PE file from a tool that
// knows nothing of this code.
func goPE(t *testing.T) []byte {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("the go command is not installed")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module pe\n\ngo 1.21\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() { println(\"kernel32.dll\") }\n"), 0o644)
	cmd := exec.Command("go", "build", "-o", "pe.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("go build for windows/amd64: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "pe.exe"))
	if err != nil || len(b) < 0x1000 {
		t.Fatalf("pe.exe: %v, %d bytes", err, len(b))
	}
	return b[:0x1000]
}

// A PE file encrypted whole by OpenSSL: a piece of it that declares its position gives the
// bytes that are in the ciphertext, at that position (in ECB, from the next block boundary).
func TestPlacedInputsInsideEncryptedPE(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	pe := goPE(t)
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	const key16, key8, iv16 = "603deb1015ca71be2b73aef0857d7781", "0123456789abcdef", "000102030405060708090a0b0c0d0e0f"
	pieces := []struct{ at, n int }{{0, 0x3c}, {0x40, 0x40}, {0x4e, 39}, {0x80, 24}, {0x203, 100}}
	if got := string(pe[0x4e : 0x4e+39]); got != "This program cannot be run in DOS mode." {
		t.Fatalf("the Go linker's DOS stub has %q at 0x4e", got)
	}
	for _, c := range []struct {
		step string
		bs   int // block size in ECB; 0 for a keystream
		args []string
	}{
		{"rc4(key=hex:" + key16 + ")", 0, append([]string{"-rc4", "-K", key16}, legacy...)},
		{"chacha20(key=hex:" + key16 + key16 + ")", 0, []string{"-chacha20", "-K", key16 + key16, "-iv", strings.Repeat("0", 32)}},
		{"aes(mode=ctr,key=hex:" + key16 + ")", 0, []string{"-aes-128-ctr", "-K", key16, "-iv", strings.Repeat("0", 32)}},
		{"aes(mode=ctr,iv=hex:" + iv16 + ",key=hex:" + key16 + ")", 0, []string{"-aes-128-ctr", "-K", key16, "-iv", iv16}},
		{"aes(mode=ofb,iv=hex:" + iv16 + ",key=hex:" + key16 + ")", 0, []string{"-aes-128-ofb", "-K", key16, "-iv", iv16}},
		{"des(mode=ctr,key=hex:" + key8 + ")", -1, nil}, // OpenSSL has no DES-CTR: left to the vectors above
		{"aes(pad=none,key=hex:" + key16 + ")", 16, []string{"-aes-128-ecb", "-K", key16, "-nopad"}},
		{"des(pad=none,key=hex:" + key8 + ")", 8, append([]string{"-des-ecb", "-K", key8, "-nopad"}, legacy...)},
		{"blowfish(pad=none,key=hex:" + key16 + ")", 8, append([]string{"-bf-ecb", "-K", key16, "-nopad"}, legacy...)},
	} {
		if c.bs < 0 {
			continue
		}
		ct, ok := openssl(t, pe, c.args...)
		if !ok || len(ct) != len(pe) {
			t.Logf("openssl %v is not available, skipped", c.args)
			continue
		}
		for _, p := range pieces {
			got := onlyAt(t, c.step, pe[p.at:p.at+p.n], p.at)
			from := p.at
			if c.bs > 0 {
				from = (p.at + c.bs - 1) / c.bs * c.bs
			}
			if len(got) < 16 || !bytes.Equal(got, ct[from:from+len(got)]) {
				t.Errorf("%s, the %d bytes at %#x of the PE: pattern %x is not the ciphertext at %#x, %x", c.step, p.n, p.at, got, from, ct[from:from+len(got)])
			}
			if c.bs == 0 && len(got) != p.n {
				t.Errorf("%s: pattern of %d bytes for a piece of %d", c.step, len(got), p.n)
			}
			// Without its position the same piece is encrypted as the start of the data, which it is not.
			if p.at%16 != 0 {
				if plain := only(t, c.step, pe[p.at:p.at+p.n]); bytes.Contains(ct, plain) {
					t.Errorf("%s: the piece at %#x matches without its position", c.step, p.at)
				}
			}
		}
	}
}
