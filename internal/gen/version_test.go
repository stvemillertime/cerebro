package gen

import "testing"

// The version of a build, from the module version Go records in it.
func TestVersionOf(t *testing.T) {
	for recorded, want := range map[string]string{
		"v0.3.0":                               "0.3.0",     // go install …@v0.3.0
		"v0.3.1-0.20261214183356-91e8693220fe": "0.3.1-dev", // a checkout after v0.3.0
		"v0.3.1-0.20261214183356-91e8693220fe+dirty": "0.3.1-dev",
		"v0.4.0-rc.1.0.20261214183356-91e8693220fe":  "0.4.0-dev", // after v0.4.0-rc.1
		"v0.3.0+dirty":                       "0.3.1-dev", // v0.3.0 with changes on it
		"v0.4.0-rc.1":                        "0.4.0-rc.1",
		"v0.0.0-20261214183356-91e8693220fe": "", // no tag to go by, as in a shallow clone
		"(devel)":                            "",
		"":                                   "",
	} {
		if got := versionOf(recorded); got != want {
			t.Errorf("%q: %q, want %q", recorded, got, want)
		}
	}
}
