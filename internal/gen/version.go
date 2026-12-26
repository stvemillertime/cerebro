package gen

import (
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
)

// Version, Commit and Date describe the build. Release builds set all three with
// -ldflags -X; any other build takes them from the build information Go records, where
// there is some: see versionOf.
var (
	Version = "0.1.0-dev"
	Commit  = ""
	Date    = ""
)

var (
	// A pseudo-version (v0.1.1-0.20261205101500-0123456789ab) names a commit after v0.1.0,
	// not a release.
	pseudo  = regexp.MustCompile(`^v(\d+\.\d+\.\d+)-(?:.*\.)?\d{14}-[0-9a-f]{12}$`)
	release = regexp.MustCompile(`^v(\d+\.\d+\.)(\d+)(-.+)?$`)
)

// versionOf is the version to show for the module version Go recorded in the build: a
// release as it is, and for a commit after one, or changes on top of it, the next version
// with -dev. It is empty when the record names no release.
func versionOf(recorded string) string {
	v, changed, _ := strings.Cut(recorded, "+")
	if m := pseudo.FindStringSubmatch(v); m != nil {
		if m[1] == "0.0.0" { // no tag was there to count from
			return ""
		}
		return m[1] + "-dev"
	}
	m := release.FindStringSubmatch(v)
	switch {
	case m == nil:
		return ""
	case changed == "":
		return strings.TrimPrefix(v, "v")
	case m[3] != "": // a pre-release: the version it leads to is still to come
		return m[1] + m[2] + "-dev"
	}
	patch, _ := strconv.Atoi(m[2])
	return m[1] + strconv.Itoa(patch+1) + "-dev"
}

func init() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}
	stamped := Version != "0.1.0-dev"
	if v := versionOf(info.Main.Version); !stamped && v != "" {
		Version = v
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
