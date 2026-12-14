package transform

import (
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

var caseParam = enum("case", "Hex digit case", "lower", "lower", "upper")

func hx(v int, upper bool, width int) string {
	s := fmt.Sprintf("%0*x", width, v)
	if upper {
		return strings.ToUpper(s)
	}
	return s
}

// each maps every byte to text and joins the pieces.
func each(in []byte, sep string, f func(b byte) string) []byte {
	parts := make([]string, len(in))
	for i, b := range in {
		parts[i] = f(b)
	}
	return []byte(strings.Join(parts, sep))
}

var hexStyles = map[string][2]string{
	"plain": {"", ""}, "space": {"", " "}, "xesc": {`\x`, ""}, "0x": {"0x", ","}, "0xs": {"0x", ", "}, "percent": {"%", ""},
}

func hexText(in []byte, style string, upper bool) []byte {
	st := hexStyles[style]
	return each(in, st[1], func(b byte) string { return st[0] + hx(int(b), upper, 2) })
}

func dec(b byte) string { return strconv.Itoa(int(b)) }

var decOf = strconv.Itoa

func init() {
	enc := func(t *Transform) *Transform { t.Family, t.Kind = "encoding", Bytes; return t }
	upper := func(p Params) bool { return p.Str("case") == "upper" }
	caseUpper := caseParam
	caseUpper.Default = "upper"
	register(
		enc(&Transform{ID: "hex", Label: "hex text", Refs: []string{refWeakSignals},
			Desc:   `Hex digits as text. style: plain (4b65), space (4b 65), xesc (\x4b\x65), 0x (0x4b,0x65), 0xs (0x4b, 0x65), percent (%4b%65). Add nocase to match either digit case.`,
			Params: []ParamSpec{enum("style", "Digit prefix and separator", "plain", "plain", "space", "xesc", "0x", "0xs", "percent"), caseParam},
			Examples: []Example{{"hex", "Hi!", "486921"}, {"hex(style=space,case=upper)", "Hi!", "48 69 21"}, {"hex(style=xesc)", "kern", `\x6b\x65\x72\x6e`},
				{"hex(style=0x)", "kern", "0x6b,0x65,0x72,0x6e"}, {"hex(style=0xs,case=upper)", "kern", "0x6B, 0x65, 0x72, 0x6E"}, {"hex(style=percent)", "kern", "%6b%65%72%6e"}},
			Apply: func(in []byte, p Params) ([]Variant, error) { return one(hexText(in, p.Str("style"), upper(p))) }}),
		enc(&Transform{ID: "xesc", Label: `\x escapes`, Desc: `Each byte as \xNN, as in C, Python and shell string literals.`, Params: []ParamSpec{caseParam},
			Examples: []Example{{"xesc", "Hi", `\x48\x69`}, {"xesc(case=upper)", "kern", `\x6B\x65\x72\x6E`}},
			Apply:    func(in []byte, p Params) ([]Variant, error) { return one(hexText(in, "xesc", upper(p))) }}),
		enc(&Transform{ID: "decimal", Label: "decimal text", Refs: []string{refWeakSignals}, Desc: "Each byte as a decimal number.",
			Params:   []ParamSpec{enum("sep", "Separator", "space", "space", "comma", "commaspace")},
			Examples: []Example{{"decimal", "Hi!", "72 105 33"}, {"decimal(sep=commaspace)", "Hi!", "72, 105, 33"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return one(each(in, map[string]string{"space": " ", "comma": ",", "commaspace": ", "}[p.Str("sep")], dec))
			}}),
		enc(&Transform{ID: "octal", Label: "octal text", Desc: `Each byte as three octal digits, escaped (\153) or space-separated.`,
			Params:   []ParamSpec{enum("style", "escaped or space", "escaped", "escaped", "space")},
			Examples: []Example{{"octal", "Hi", `\110\151`}, {"octal(style=space)", "Hi", "110 151"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				if p.Str("style") == "space" {
					return one(each(in, " ", func(b byte) string { return fmt.Sprintf("%03o", b) }))
				}
				return one(each(in, "", func(b byte) string { return fmt.Sprintf(`\%03o`, b) }))
			}}),
		enc(&Transform{ID: "binary", Label: "binary text", Desc: "Each byte as eight binary digits.",
			Params:   []ParamSpec{enum("sep", "Separator between bytes", "space", "space", "none"), enum("bits", "msb: highest bit first. lsb: lowest bit first", "msb", "msb", "lsb")},
			Examples: []Example{{"binary", "Hi", "01001000 01101001"}, {"binary(sep=none)", "Hi", "0100100001101001"}, {"binary(bits=lsb)", "Hi", "00010010 10010110"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				return one(each(in, map[string]string{"space": " ", "none": ""}[p.Str("sep")], func(b byte) string {
					if p.Str("bits") == "lsb" {
						b = bits.Reverse8(b)
					}
					return fmt.Sprintf("%08b", b)
				}))
			}}),
		enc(&Transform{ID: "bytearray", Label: "byte-array initialiser", Desc: "The body of a byte-array literal: 0x6b, 0x65 or 107, 101.",
			Params: []ParamSpec{enum("radix", "hex (0x48) or dec (72)", "hex", "hex", "dec"),
				enum("sep", "Separator: comma (`,`) or commaspace (`, `)", "commaspace", "comma", "commaspace"), caseParam},
			Examples: []Example{{"bytearray", "Hi", "0x48, 0x69"}, {"bytearray(radix=dec,sep=comma)", "Hi", "72,105"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				sep := map[string]string{"comma": ",", "commaspace": ", "}[p.Str("sep")]
				if p.Str("radix") == "dec" {
					return one(each(in, sep, dec))
				}
				return one(each(in, sep, func(b byte) string { return "0x" + hx(int(b), upper(p), 2) }))
			}}),
		enc(&Transform{ID: "url", Label: "URL percent-encoding",
			Desc: "Percent-encoded bytes. mode all encodes every byte. reserved encodes what a URL must have encoded and leaves the unreserved characters of RFC 3986 (letters, digits and -._~) alone, " +
				"as curl --data-urlencode, PHP rawurlencode() and Python quote(s, safe='') write a value: /bin/sh is %2Fbin%2Fsh. component is JavaScript's encodeURIComponent(), which also leaves !*'() alone.",
			Refs:     []string{"https://www.rfc-editor.org/rfc/rfc3986#section-2.3", "https://tc39.es/ecma262/#sec-encodeuricomponent-uricomponent"},
			Params:   []ParamSpec{enum("mode", "all, reserved or component", "all", "all", "reserved", "component"), caseUpper},
			Examples: []Example{{"url", "a b/", "%61%20%62%2F"}, {"url(mode=reserved,case=lower)", "a b/", "a%20b%2f"}, {"url(mode=reserved)", "/bin/sh -c 'id'", "%2Fbin%2Fsh%20-c%20%27id%27"}, {"url(mode=component)", "/bin/sh -c 'id'", "%2Fbin%2Fsh%20-c%20'id'"}},
			Apply: func(in []byte, p Params) ([]Variant, error) {
				kept := map[string]string{"reserved": "-._~", "component": "-._~!*'()"}[p.Str("mode")]
				return one(each(in, "", func(b byte) string {
					if kept != "" && (b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte(kept, b) >= 0) {
						return string(b)
					}
					return "%" + hx(int(b), upper(p), 2)
				}))
			}}),
		enc(&Transform{ID: "percentu", Label: "%uXXXX escapes",
			Desc:     "JavaScript escape()/unescape() %uXXXX form. unit byte: one %uNNNN per character (%u00NN for ASCII). unit pair: two bytes per %u, little-endian, as in heap-spray shellcode (%u6948), one pattern for the string starting a pair and one for it starting in the middle of one, each of the whole pairs only; with mode=whole the string encoded on its own, an odd last byte as %NN. For unit byte:" + charsNote,
			Params:   []ParamSpec{enum("unit", "byte or pair", "byte", "byte", "pair"), caseUpper, func() ParamSpec { m := chunkMode(2); m.Desc = "With unit=pair. " + m.Desc; return m }()},
			Examples: []Example{{"percentu", "Hi", "%u0048%u0069"}, {"percentu(unit=pair,mode=whole)", "Hi!", "%u6948%21"}, {"percentu(unit=pair)", "Hi!!!", "%u6948%u2121"}},
			CharsIf:  func(p Params) bool { return p.Str("unit") != "pair" },
			Chars: func(c Chars, p Params) ([]Variant, error) {
				up := upper(p)
				if p.Str("unit") != "pair" {
					return one(eachUnit(c, "", func(v int) string { return "%u" + hx(v, up, 4) }))
				}
				pairs := func(in []byte) []byte {
					var sb strings.Builder
					for i := 0; i < len(in); i += 2 {
						if i+1 < len(in) {
							sb.WriteString("%u" + hx(int(in[i])|int(in[i+1])<<8, up, 4))
						} else {
							sb.WriteString("%" + hx(int(in[i]), up, 2))
						}
					}
					return []byte(sb.String())
				}
				whole := func() []Variant {
					limit := "only where the string starts a pair of the data"
					if len(c.Bytes())%2 != 0 {
						limit += " and ends it"
					}
					return []Variant{{Bytes: pairs(c.Bytes()), Limit: limit}}
				}
				if p.Str("mode") == "whole" {
					return whole(), nil
				}
				// Inside longer data the string's bytes pair up from its first byte or from
				// its second: a pattern for each, of the whole pairs. Two pairs are twelve
				// characters, which is enough for one.
				return chunkOffsets(c.Bytes(), 2, 4, pairs, whole)
			}}),
		enc(&Transform{ID: "htmlent", Label: "HTML numeric entities", Desc: "Each character as &#N; or &#xN;, N its code point." + charsNote,
			Params:   []ParamSpec{enum("radix", "dec or hex", "dec", "dec", "hex"), caseParam},
			Examples: []Example{{"htmlent", "Hi", "&#72;&#105;"}, {"htmlent(radix=hex)", "Hi", "&#x48;&#x69;"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				return one(eachOf(c.Points(), "", func(v int) string {
					if p.Str("radix") == "hex" {
						return "&#x" + hx(v, upper(p), 2) + ";"
					}
					return "&#" + decOf(v) + ";"
				}))
			}}),
		enc(&Transform{ID: "uesc", Label: `\uXXXX escapes`, Desc: `Each character as \uNNNN (\u00NN for ASCII, two for a character past U+FFFF), as in JavaScript, JSON, Java and C# string literals.` + charsNote, Params: []ParamSpec{caseParam},
			Examples: []Example{{"uesc", "Hi", `\u0048\u0069`}, {"uesc(case=upper)", "\xff", `\u00FF`}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				return one(eachUnit(c, "", func(v int) string { return `\u` + hx(v, upper(p), 4) }))
			}}),
	)

	script := func(t *Transform) *Transform { t.Family, t.Kind = "script", Bytes; return t }
	spaces := ParamSpec{Name: "spaces", Type: "bool", Desc: "Spaces around the concatenation operator", Default: false}
	spacesOn := spaces
	spacesOn.Default = true
	register(
		script(&Transform{ID: "fromcharcode", Label: "String.fromCharCode(…)", Desc: "JavaScript String.fromCharCode( with the character codes; the closing bracket is left off so longer calls still match." + charsNote,
			Params:   []ParamSpec{enum("sep", "Separator: comma (`,`) or commaspace (`, `)", "comma", "comma", "commaspace")},
			Examples: []Example{{"fromcharcode", "Hi", "String.fromCharCode(72,105"}, {"fromcharcode(sep=commaspace)", "Hi", "String.fromCharCode(72, 105"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				sep := map[string]string{"comma": ",", "commaspace": ", "}[p.Str("sep")]
				return one(append([]byte("String.fromCharCode("), eachUnit(c, sep, decOf)...))
			}}),
		script(&Transform{ID: "vbachr", Label: "VBA Chr() concatenation", Desc: "Chr(107) & Chr(101) …, as in VBA and VBScript. ChrW takes a UTF-16 code unit. Chr takes a byte of the ANSI code page: a character up to U+00FF is written by its number, as under Windows-1252, and a string with a character past that is skipped. ChrB writes the bytes as they are. For Chr and ChrW:" + charsNote,
			Params:   []ParamSpec{enum("fn", "Function name", "Chr", "Chr", "ChrW", "ChrB"), spacesOn},
			Examples: []Example{{"vbachr", "Hi", "Chr(72) & Chr(105)"}, {"vbachr(fn=ChrW,spaces=false)", "Hi", "ChrW(72)&ChrW(105)"}},
			CharsIf:  func(p Params) bool { return p.Str("fn") != "ChrB" },
			Chars: func(c Chars, p Params) ([]Variant, error) {
				sep := "&"
				if p.Bool("spaces") {
					sep = " & "
				}
				fn := p.Str("fn")
				call := func(v int) string { return fn + "(" + decOf(v) + ")" }
				switch fn {
				case "ChrB":
					return one(each(c.Bytes(), sep, func(b byte) string { return call(int(b)) }))
				case "ChrW":
					return one(eachUnit(c, sep, call))
				}
				for _, r := range c.Points() {
					if r > 0xff {
						return nil, SkipError(fmt.Sprintf("Chr takes a byte of the ANSI code page, and which byte %q (U+%04X) is depends on the code page, skipped: fn=ChrW writes it", r, r))
					}
				}
				return one(eachOf(c.Points(), sep, call))
			}}),
		script(&Transform{ID: "pschar", Label: "PowerShell [char] concatenation", Desc: "[char]107+[char]101 …, as in PowerShell." + charsNote, Params: []ParamSpec{spaces},
			Examples: []Example{{"pschar", "Hi", "[char]72+[char]105"}, {"pschar(spaces=true)", "Hi", "[char]72 + [char]105"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				sep := "+"
				if p.Bool("spaces") {
					sep = " + "
				}
				return one(eachUnit(c, sep, func(v int) string { return "[char]" + decOf(v) }))
			}}),
		script(&Transform{ID: "chr", Label: "chr() concatenation (PHP, Perl, Python)",
			Desc: "chr(47).chr(98) …, as PHP and Perl join characters, or with op=plus chr(47)+chr(98) …, as Python does. PHP's chr() takes a byte and its names are read in any case (add nocase): " +
				"op=dot writes each byte of the string. Python's takes a character: op=plus writes text outside ASCII by its characters (é is chr(233)).",
			Refs:     []string{"https://www.php.net/manual/en/function.chr.php", "https://perldoc.perl.org/functions/chr", "https://docs.python.org/3/builtins/functions.html#chr"},
			Params:   []ParamSpec{enum("op", "The operator that joins: dot (`.`, PHP and Perl) or plus (`+`, Python)", "dot", "dot", "plus"), spaces},
			Examples: []Example{{"chr", "Hi", "chr(72).chr(105)"}, {"chr(spaces=true)", "Hi", "chr(72) . chr(105)"}, {"chr(op=plus)", "Hi", "chr(72)+chr(105)"}, {"chr(op=plus,spaces=true)", "Hi", "chr(72) + chr(105)"}},
			CharsIf:  func(p Params) bool { return p.Str("op") == "plus" },
			Chars: func(c Chars, p Params) ([]Variant, error) {
				sep := map[string]string{"dot": ".", "plus": "+"}[p.Str("op")]
				if p.Bool("spaces") {
					sep = " " + sep + " "
				}
				call := func(v int) string { return "chr(" + decOf(v) + ")" }
				if p.Str("op") == "plus" {
					return one(eachOf(c.Points(), sep, call))
				}
				return one(each(c.Bytes(), sep, func(b byte) string { return call(int(b)) }))
			}}),
		script(&Transform{ID: "shquote", Label: "shell empty-quote split", MinLen: 2, CaseSensitive: true,
			Desc: "The string with an empty pair of quotes inside it, which a POSIX shell removes before it runs the word: bus''ybox runs busybox. at=half puts the quotes in the middle, " +
				"where the split of a word is found only when it was cut there. at=every writes one pattern for each place between two characters, and finds the split wherever it is.",
			Refs:     []string{"https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html#tag_19_02"},
			Params:   []ParamSpec{enum("quote", "sq ('') or dq (\"\")", "sq", "sq", "dq"), enum("at", "Where the quotes go: half (the middle) or every (a pattern for each place)", "half", "half", "every")},
			Examples: []Example{{"shquote", "busybox", "bus''ybox"}, {"shquote(quote=dq)", "busybox", `bus""ybox`}, {"shquote(at=every)", "wget", "w''get"}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				q := map[string]string{"sq": "''", "dq": `""`}[p.Str("quote")]
				cut := func(i int) []byte { return append(append(c.Raw(0, i), q...), c.Raw(i, c.Len())...) }
				if p.Str("at") != "every" {
					return one(cut(c.Len() / 2))
				}
				out := make([]Variant, 0, c.Len()-1)
				for i := 1; i < c.Len(); i++ {
					out = append(out, Variant{Bytes: cut(i), Name: fmt.Sprintf("p%d", i)})
				}
				return out, nil
			}}),
		script(&Transform{ID: "split", Label: "split and concatenated", MinLen: 2, CaseSensitive: false,
			Desc:     `The string cut in half and joined with a quote-plus-quote, as in "Virtua"+"lAlloc".`,
			Params:   []ParamSpec{enum("quote", "dq (\") or sq (')", "dq", "dq", "sq")},
			Examples: []Example{{"split", "cmd.exe", `cmd"+".exe`}, {"split(quote=sq)", "cmd.exe", `cmd'+'.exe`}},
			Chars: func(c Chars, p Params) ([]Variant, error) {
				q := map[string]string{"dq": `"+"`, "sq": `'+'`}[p.Str("quote")]
				h := c.Len() / 2
				return one(append(append(c.Raw(0, h), q...), c.Raw(h, c.Len())...))
			}}),
		script(&Transform{ID: "caret", Label: "cmd.exe caret-escaped", MinLen: 2, Desc: "A ^ between every character, as in cmd.exe obfuscation (p^o^w^e^r).",
			Examples: []Example{{"caret", "cmd", "c^m^d"}},
			Chars: func(c Chars, _ Params) ([]Variant, error) {
				var out []byte
				for i := range c.Len() {
					if i > 0 {
						out = append(out, '^')
					}
					out = append(out, c.Raw(i, i+1)...)
				}
				return one(out)
			}}),
		script(&Transform{ID: "backtick", Label: "PowerShell backtick-escaped", MinLen: 2,
			Desc: "A backtick after every character, except where it would form a PowerShell escape (`0 `a `b `f `n `r `t `v). The escapes are lowercase only: a backtick before an uppercase letter is the letter, " +
				"and obfuscators write `N `T `A on purpose, so NET becomes N`E`T where net becomes n`et. With nocase the pattern keeps the backticks where the case of the input put them.",
			Refs:     []string{"https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_special_characters", "https://github.com/danielbohannon/Invoke-Obfuscation"},
			Examples: []Example{{"backtick", "iex", "i`e`x"}, {"backtick", "net", "n`et"}, {"backtick", "NET", "N`E`T"}},
			Chars: func(c Chars, _ Params) ([]Variant, error) {
				var out []byte
				pts := c.Points()
				for i := range pts {
					out = append(out, c.Raw(i, i+1)...)
					if i+1 < len(pts) && (pts[i+1] >= 0x80 || strings.IndexByte("0abfnrtv", byte(pts[i+1])) < 0) {
						out = append(out, '`')
					}
				}
				return one(out)
			}}),
	)
}
