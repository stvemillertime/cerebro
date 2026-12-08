package pipeline

import (
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/internal/diag"
	"github.com/stvemillertime/cerebro/internal/transform"
)

// Quoted-printable leaves a TAB as it is, as it does a space (RFC 2045 6.7 rule 3):
// Python's quopri, Perl's MIME::QuotedPrint and the mail clients write "a\tb", not "a=09b".
func TestQPLeavesTab(t *testing.T) {
	if got := values(t, "qp", []byte("a\tb=c"))[0]; string(got) != "a\tb=3Dc" {
		t.Errorf("qp of %q = %q, want a\\tb=3Dc", "a\tb=c", got)
	}
	if got := values(t, "qp(mode=all)", []byte("\t"))[0]; string(got) != "=09" {
		t.Errorf("qp(mode=all) of TAB = %q, want =09", got)
	}
}

// A key of --keys-file that a cipher cannot take is left out of that cipher's patterns,
// and the run says so, naming the key by its line.
func TestKeysFileKeyThatDoesNotFitIsNoted(t *testing.T) {
	keys, err := transform.ReadKeys(strings.NewReader("hunter2\nhex:00112233445566778899aabbccddeeff\n" + strings.Repeat("x", 40) + "\nZ\n"))
	if err != nil {
		t.Fatal(err)
	}
	// With keys=file the file's keys are all the step was asked for, and one left out is a
	// warning, printed whatever else the run makes; when they join another set, as they do
	// every cipher step of --set crypto, it is a note.
	severity := map[string]string{"aes(keys=file,pad=none)": diag.Warning, "xorkey(keys=file)": diag.Warning, "des(pad=none)": diag.Info}
	notes := func(text string) string {
		t.Helper()
		pl, err := ResolveWithKeys(text, keys)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		var out []string
		for _, d := range pl.Hints {
			if d.Code == "pipeline/keys-file" {
				out = append(out, d.Message)
				if d.Severity != severity[text] {
					t.Errorf("%s: %s, want %s", text, d.Severity, severity[text])
				}
			}
		}
		return strings.Join(out, "\n")
	}
	// AES takes hunter2 and Z padded, and the 16-byte key; the 40-byte key on line 3 fits nothing.
	if n := notes("aes(keys=file,pad=none)"); !strings.Contains(n, "f3") || strings.Contains(n, "f1") || strings.Contains(n, "f2") || strings.Contains(n, "f4") || !strings.Contains(n, "40 bytes") {
		t.Errorf("aes: notes %q, want one for f3 (40 bytes) alone", n)
	}
	// DES takes eight bytes: the 16- and the 40-byte keys are left out. A key set gets the file's keys too.
	if n := notes("des(pad=none)"); !strings.Contains(n, "f2") || !strings.Contains(n, "f3") || strings.Contains(n, "f1") {
		t.Errorf("des: notes %q, want f2 and f3", n)
	}
	// RC4 takes keys of 1 to 256 bytes: nothing is left out, nothing said.
	if n := notes("rc4(keys=file)"); n != "" {
		t.Errorf("rc4: notes %q, want none", n)
	}
	// An explicit key does not use the file: nothing said.
	if n := notes("des(key=12345678,pad=none)"); n != "" {
		t.Errorf("des with key=: notes %q, want none", n)
	}
	// xorkey leaves out a key of one byte, which is the xor modifier's work.
	if n := notes("xorkey(keys=file)"); !strings.Contains(n, "f4") || strings.Contains(n, "f1") {
		t.Errorf("xorkey: notes %q, want f4", n)
	}
}
