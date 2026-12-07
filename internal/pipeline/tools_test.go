package pipeline

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// needTool skips a test that compares with a tool that is not installed. Where
// CEREBRO_REQUIRE_TOOLS is set, as it is in CI, the missing tool is a failure: a comparison
// with OpenSSL that never runs is no comparison.
//
// openssl has to be OpenSSL 3 or later with its legacy provider, which holds DES, Blowfish
// and RC4: LibreSSL, which some systems install under the same name, is not that.
func needTool(t *testing.T, name string) {
	t.Helper()
	missing := ""
	if _, err := exec.LookPath(name); err != nil {
		missing = name + " is not installed"
	} else if name == "openssl" {
		if out, err := exec.Command(name, "list", "-providers", "-provider", "legacy", "-provider", "default").CombinedOutput(); err != nil {
			missing = "the openssl here has no legacy provider (" + strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]) + ")"
		}
	}
	if missing == "" {
		return
	}
	if os.Getenv("CEREBRO_REQUIRE_TOOLS") != "" {
		t.Fatalf("%s, and CEREBRO_REQUIRE_TOOLS is set", missing)
	}
	t.Skip(missing)
}
