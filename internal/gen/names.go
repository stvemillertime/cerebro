package gen

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/stvemillertime/cerebro/internal/pipeline"
)

var keywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields("all and any ascii at base64 base64wide condition contains defined endswith entrypoint false filesize for fullword global " +
		"icontains iendswith iequals import in include int16 int16be int32 int32be int8 int8be istartswith matches meta nocase none " +
		"not of or private rule startswith strings them true uint16 uint16be uint32 uint32be uint8 uint8be wide with xor " +
		// Not keywords, but functions YARA-X defines: a rule of the same name is refused.
		"float32 float32be float64 float64be int64 int64be uint64 uint64be") {
		keywords[k] = true
	}
}

var nonIdent = regexp.MustCompile(`[^A-Za-z0-9_]+`)
var underscores = regexp.MustCompile(`_+`)

const maxFragment = 48

func clean(s string) string {
	return strings.Trim(underscores.ReplaceAllString(nonIdent.ReplaceAllString(s, "_"), "_"), "_")
}

// Sanitize turns any text into an identifier fragment. Long values are cut and tagged with a hash.
func Sanitize(s string) string {
	out := clean(s)
	if out == "" {
		out = "x_" + pipeline.ShortHash(s)
	}
	if len(out) > maxFragment {
		out = out[:maxFragment-5] + "_" + pipeline.ShortHash(s)
	}
	return out
}

// RuleName turns any text into a valid YARA-X rule name.
func RuleName(s string) string {
	out := clean(s)
	if out == "" {
		out = "cerebro"
	}
	if out[0] >= '0' && out[0] <= '9' {
		out = "r_" + out
	}
	if keywords[out] {
		out += "_"
	}
	return out
}

// allocator hands out unique names, compared case-insensitively; a collision gets _2, _3, …
type allocator map[string]bool

func (a allocator) allocate(base string) string {
	name := base
	for n := 2; a[strings.ToLower(name)]; n++ {
		name = fmt.Sprintf("%s_%d", base, n)
	}
	a[strings.ToLower(name)] = true
	return name
}
