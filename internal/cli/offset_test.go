package cli

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/gen"
	"github.com/stvemillertime/cerebro/internal/validate"
	"github.com/stvemillertime/cerebro/lists"
)

// peList reads the built-in list the way gen does.
func peList(t *testing.T) []gen.Input {
	t.Helper()
	g, err := env{stdin: strings.NewReader("")}.parseGen([]string{"--list", "encrypted_pe_payload", "-t", "rc4"})
	if err != nil {
		t.Fatal(err)
	}
	return g.o.Inputs
}

// linkedPE links a Windows executable with the Go toolchain.
func linkedPE(t *testing.T) []byte {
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
	return b
}

// The list against the PE format: the DOS header built here field by field from the
// IMAGE_DOS_HEADER of the specification with the values the Microsoft linker writes, and
// the stub as the Go linker writes it into a real executable.
func TestEncryptedPEList(t *testing.T) {
	t.Parallel()
	ins := peList(t)
	if len(ins) != 3 {
		t.Fatalf("%d inputs, want 3", len(ins))
	}
	for i, at := range []int{0, 0x40, 0x4e} {
		if !ins[i].Placed || ins[i].At != at {
			t.Errorf("input %d: placed %v at %#x, want %#x", i, ins[i].Placed, ins[i].At, at)
		}
	}
	header := binary.LittleEndian.AppendUint16(nil, 0x5a4d) // e_magic, "MZ"
	for _, field := range []uint16{
		0x90,   // e_cblp: bytes on the last page
		3,      // e_cp: pages
		0,      // e_crlc: relocations
		4,      // e_cparhdr: header size in paragraphs
		0,      // e_minalloc
		0xffff, // e_maxalloc
		0,      // e_ss
		0xb8,   // e_sp
		0,      // e_csum
		0,      // e_ip
		0,      // e_cs
		0x40,   // e_lfarlc: 0x40 or more says there is a new header
		0,      // e_ovno
	} {
		header = binary.LittleEndian.AppendUint16(header, field)
	}
	header = append(header, make([]byte, 2*4+2+2+2*10)...) // e_res, e_oemid, e_oeminfo, e_res2; e_lfanew follows at 0x3c
	if len(header) != 0x3c || !bytes.Equal(ins[0].Value, header) {
		t.Errorf("the DOS header of the list is\n%x, want\n%x", ins[0].Value, header)
	}
	if got := string(ins[2].Value); got != "This program cannot be run in DOS mode." {
		t.Errorf("the message of the list is %q", got)
	}
	if !bytes.Equal(ins[1].Value[0x4e-0x40:0x4e-0x40+len(ins[2].Value)], ins[2].Value) || len(ins[1].Value) != 0x40 {
		t.Errorf("the stub of the list does not hold the message at 0x4e, or is not 0x40 bytes")
	}
	pe := linkedPE(t)
	for _, in := range ins[1:] {
		if !bytes.Equal(pe[in.At:in.At+len(in.Value)], in.Value) {
			t.Errorf("a PE from the Go linker has %x at %#x, the list %x", pe[in.At:in.At+len(in.Value)], in.At, in.Value)
		}
	}
	// The Go linker's header is the Microsoft one but for e_sp, as the list says.
	diff := 0
	for i := range header {
		if pe[i] != header[i] {
			diff++
		}
	}
	if diff != 1 || pe[0x10] != 0x8b {
		t.Errorf("a PE from the Go linker differs from the header in %d bytes, e_sp %#x; the list says only e_sp, 0x8b", diff, pe[0x10])
	}
	if b, _ := lists.FS.ReadFile("encrypted_pe_payload.txt"); !strings.Contains(string(b), "pe-format") || !strings.Contains(string(b), "Nothing here is from a malware family") {
		t.Error("the list does not name its source")
	}
	if _, out, _ := run("", "list"); !strings.Contains(out, "  encrypted_pe_payload\n") || !strings.Contains(out, "A line @N:VALUE of a list") {
		t.Errorf("list does not show the list and what an @ line is")
	}
}

func TestAtFlagAndLines(t *testing.T) {
	t.Parallel()
	parse := func(stdin string, args ...string) ([]gen.Input, error) {
		g, err := env{stdin: strings.NewReader(stdin)}.parseGen(append(args, "-t", "rc4"))
		return g.o.Inputs, err
	}
	ins, err := parse("", "--at", "0x4e:This program", "--at", "78:hex:54 68 69 73", "--at", "010:a:b", "-s", "@5:plain")
	if err != nil || len(ins) != 4 {
		t.Fatalf("%v, %d inputs", err, len(ins))
	}
	if in := ins[0]; in.Placed || string(in.Value) != "@5:plain" { // -s is always the string itself
		t.Errorf("-s @5:plain: %+v", in)
	}
	if in := ins[1]; !in.Placed || in.At != 0x4e || string(in.Value) != "This program" || in.Name != "This program" || in.Hex {
		t.Errorf("--at 0x4e:This program: %+v", in)
	}
	if in := ins[2]; !in.Placed || in.At != 78 || string(in.Value) != "This" || in.Name != "hex_54686973" || !in.Hex {
		t.Errorf("--at 78:hex:…: %+v", in)
	}
	if in := ins[3]; !in.Placed || in.At != 10 || string(in.Value) != "a:b" {
		t.Errorf("--at 010:a:b: %+v", in)
	}
	// Lines of a file and of standard input: @N:VALUE is placed, anything else is a string.
	file := filepath.Join(t.TempDir(), "in.txt")
	os.WriteFile(file, []byte("# comment\n@0x40:hex:0e1fba0e\n@echo off\n@12:\tkernel32.dll\nuser@example.invalid\n12:noon\n"), 0o644)
	ins, err = parse("", "-f", file)
	if err != nil || len(ins) != 5 {
		t.Fatalf("%v, %d inputs", err, len(ins))
	}
	if !ins[0].Placed || ins[0].At != 0x40 || !bytes.Equal(ins[0].Value, []byte{0x0e, 0x1f, 0xba, 0x0e}) {
		t.Errorf("@0x40:hex:0e1fba0e: %+v", ins[0])
	}
	if !ins[2].Placed || ins[2].At != 12 || string(ins[2].Value) != "\tkernel32.dll" {
		t.Errorf("@12:<tab>kernel32.dll: %+v", ins[2])
	}
	for i, want := range map[int]string{1: "@echo off", 3: "user@example.invalid", 4: "12:noon"} {
		if ins[i].Placed || string(ins[i].Value) != want {
			t.Errorf("line %q: %+v", want, ins[i])
		}
	}
	if ins, err = parse("@3:abcd\nplain\n"); err != nil || len(ins) != 2 || !ins[0].Placed || ins[0].At != 3 || ins[1].Placed {
		t.Errorf("standard input: %v %+v", err, ins)
	}
	for _, bad := range [][]string{{"--at", "This program"}, {"--at", "@5:abcd"}, {"--at", "5:"}, {"--at", "5:hex:zz"}, {"--at", "1048576:abcd"}, {"--at", "-1:abcd"}, {"--at", "99999999999999999999:abcd"}} {
		if code, _, e := run("", append([]string{"gen", "-t", "rc4"}, bad...)...); code != ExitInvalid || !strings.Contains(e, "--at") {
			t.Errorf("%v: exit %d %s", bad, code, e)
		}
	}
	if code, _, e := run("@5:hex:zz\n", "gen", "-t", "rc4"); code != ExitInvalid || !strings.Contains(e, "@5:hex:zz") {
		t.Errorf("a bad @ line: exit %d %s", code, e)
	}
	// The comment of a pattern says where it matches; mutations that match anywhere take the input as any other.
	code, out, e := run("", "gen", "--at", "0x4e:This program cannot be run in DOS mode.", "-t", "rc4,aes(mode=cbc),aes,xorkey(key=s3cr3t),reverse", "--validate", "none")
	if code != 0 || !strings.Contains(out, "(only at position 78 of the encrypted data)") || !strings.Contains(out, "(only at position 14 of a 16-byte block; its first 2 bytes are not matched)") ||
		!strings.Contains(out, "(only at position 78 of the data the key is run over)") || !strings.Contains(out, `".edom SOD ni nur eb tonnac margorp sihT"`) || strings.Contains(out, "_cbc_") {
		t.Errorf("exit %d\n%s\n%s", code, out, e)
	}
	if !strings.Contains(e, "in cbc every block depends on all the plaintext before it") {
		// A skipped step is a note, shown only when nothing at all was generated.
		if code, _, e := run("", "gen", "--at", "0x4e:This program", "-t", "aes(mode=cbc)", "--validate", "none"); code != ExitInvalid || !strings.Contains(e, "in cbc every block depends on all the plaintext before it") {
			t.Errorf("cbc alone at 0x4e: exit %d %s", code, e)
		}
	}
}

// A PE file encrypted whole by OpenSSL, scanned with YARA-X: the rules of the built-in list
// find it under the key and the cipher they were made for, and not under another key or
// when something is encrypted in front of it.
func TestEncryptedPEListAgainstOpenSSLOutput(t *testing.T) {
	t.Parallel()
	needEngine(t)
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed")
	}
	pe := linkedPE(t)[:0x2000]
	eng, _ := validate.Find("")
	dir := t.TempDir()
	files := filepath.Join(dir, "files")
	os.Mkdir(files, 0o755)
	legacy := []string{"-provider", "legacy", "-provider", "default"}
	zeros := func(n int) string { return strings.Repeat("0", n) }
	enc := func(name string, plain []byte, args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", append([]string{"enc", "-e"}, args...)...)
		cmd.Stdin = bytes.NewReader(plain)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("openssl %v: %v", args, err)
		}
		os.WriteFile(filepath.Join(files, name), append(append([]byte("HEADER.."), out...), "..TRAILER"...), 0o644)
	}
	behind := append([]byte("12345"), pe...)
	enc("rc4-yellow", pe, append([]string{"-rc4", "-K", "59454c4c4f57205355424d4152494e45"}, legacy...)...) // YELLOW SUBMARINE, of the common set
	enc("aes128-ctr-null", pe, "-aes-128-ctr", "-K", zeros(32), "-iv", zeros(32))
	enc("aes256-ecb-seq", pe, "-aes-256-ecb", "-K", "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	enc("des-ecb-ascii", pe, append([]string{"-des-ecb", "-K", "3132333435363738"}, legacy...)...)
	enc("chacha20-null", pe, "-chacha20", "-K", zeros(64), "-iv", zeros(32))
	enc("behind5-rc4-yellow", behind, append([]string{"-rc4", "-K", "59454c4c4f57205355424d4152494e45"}, legacy...)...)
	enc("no-rc4-otherkey", pe, append([]string{"-rc4", "-K", "a1b2c3d4e5f60718"}, legacy...)...)
	enc("no-aes-cbc", pe, "-aes-128-cbc", "-K", zeros(32), "-iv", "01"+zeros(30))
	xored := make([]byte, len(pe))
	for i, c := range pe {
		xored[i] = c ^ "password"[i%8]
	}
	os.WriteFile(filepath.Join(files, "xor-password"), xored, 0o644)
	os.WriteFile(filepath.Join(files, "no-plain"), pe, 0o644)

	scan := func(args ...string) map[string]bool {
		t.Helper()
		rules := filepath.Join(dir, "r.yar")
		code, _, e := run("", append([]string{"gen", "--list", "encrypted_pe_payload", "-o", rules, "--max-patterns", "0", "--validate", "yara-x"}, args...)...)
		if code != 0 || !strings.Contains(e, "self-test") {
			t.Fatalf("gen %v: exit %d %s", args, code, e)
		}
		out, err := exec.Command(eng.Path, "scan", "--disable-console-logs", rules, files).Output()
		if err != nil {
			t.Fatalf("scan: %v", err)
		}
		hit := map[string]bool{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if f := strings.Fields(line); len(f) == 2 {
				hit[filepath.Base(f[1])] = true
			}
		}
		return hit
	}
	hit := scan("-t", "rc4(keys=all),chacha20,aes(keys=all,mode=ctr),aes(keys=all),des(keys=all),xorkey(keys=all)")
	entries, _ := os.ReadDir(files)
	for _, e := range entries {
		want := !strings.HasPrefix(e.Name(), "no-") && !strings.HasPrefix(e.Name(), "behind5-")
		if hit[e.Name()] != want {
			t.Errorf("%s matched=%v, want %v", e.Name(), hit[e.Name()], want)
		}
	}
	// Something of unknown length in front of the payload: the step's offset= is added to the position.
	if hit := scan("-t", "rc4(keys=common,offset=0-8)"); !hit["behind5-rc4-yellow"] || !hit["rc4-yellow"] || hit["no-rc4-otherkey"] {
		t.Errorf("rc4(keys=common,offset=0-8): %v", hit)
	}
}
