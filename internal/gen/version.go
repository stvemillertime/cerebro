package gen

import (
	"regexp"
	"runtime/debug"
	"strings"
)

// Version, Commit and Date describe the build. Release builds set all three with
// -ldflags -X; a `go install module@version` build takes them from the build information
// Go records; anything else is a development build.
var (
	Version = "0.1.0-dev"
	Commit  = ""
	Date    = ""
)

// A pseudo-version (v0.1.1-0.20261205101500-0123456789ab) names a commit, not a release.
var pseudo = regexp.MustCompile(`\d{14}-[0-9a-f]{12}`)

func init() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	stamped := Version != "0.1.0-dev"
	if v := info.Main.Version; !stamped && strings.HasPrefix(v, "v") && !pseudo.MatchString(v) && !strings.Contains(v, "+") {
		Version = strings.TrimPrefix(v, "v")
	}
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision" && Commit == "":
			Commit = s.Value
		case s.Key == "vcs.time" && Date == "":
			Date = s.Value
		}
	}
}
