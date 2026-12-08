package pipeline

import "testing"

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
