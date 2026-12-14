package transform

import (
	"fmt"
	"strings"

	"github.com/stvemillertime/cerebro/internal/ir"
)

// Alphabet is a named base64 alphabet: the 64 characters that stand for the values 0-63.
type Alphabet struct {
	Name  string `json:"name"`
	Chars string `json:"alphabet"`
	Desc  string `json:"description"`
	Ref   string `json:"reference"`
	Pad   string `json:"padding,omitempty"` // padding character when it is not =
	// Family is the malware family a report gives the alphabet for. Alphabets with a family
	// resolve by name only: no set uses them.
	Family string `json:"family,omitempty"`
}

const (
	upper  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lower  = "abcdefghijklmnopqrstuvwxyz"
	digits = "0123456789"

	refRFC4648   = "https://www.rfc-editor.org/rfc/rfc4648"
	refCyberChef = "https://github.com/gchq/CyberChef/blob/master/src/core/lib/Base64.mjs"
	refBcrypt    = "https://github.com/openbsd/src/blob/master/lib/libc/crypt/bcrypt.c"
)

// base64Alphabets is the table of named alphabets. The alphabets credited to CyberChef
// are the ones its Base64 operations offer; where CyberChef's entry has a 65th character
// (the padding), it is left off.
var base64Alphabets = []Alphabet{
	{"urlsafe", upper + lower + digits + "-_", "URL- and filename-safe base64 (RFC 4648 section 5), as in JWTs and most web APIs.", refRFC4648 + "#section-5", "", ""},
	{"filesafe", upper + lower + digits + "+-", "Standard order with - in place of /.", refCyberChef, "", ""},
	{"xml", upper + lower + digits + "_.", "Standard order ending _. (XML name tokens).", refCyberChef, "", ""},
	{"y64", upper + lower + digits + "._", "Standard order ending ._ (Yahoo's Y64), padded with -.", refCyberChef, "-", ""},
	{"z64", digits + lower + upper + "+/", "Digits, lowercase, uppercase.", refCyberChef, "", ""},
	{"digit64", digits + upper + lower + "+/", "Digits, uppercase, lowercase. CyberChef lists it as Radix-64; the Radix-64 of OpenPGP is the standard alphabet.", refCyberChef, "", ""},
	{"swapcase", lower + upper + digits + "+/", "Lowercase, uppercase, digits: the standard alphabet with the two cases swapped. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"digitmid", upper + digits + lower + "+/", "Uppercase, digits, lowercase: the standard alphabet with the digits between the two cases. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"digitmidswap", lower + digits + upper + "+/", "Lowercase, digits, uppercase. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"reversed", "/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA", "The standard alphabet backwards. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"crypt", "./" + digits + upper + lower, "The characters of Unix crypt(3) hashes and of itoa64, in base64's bit order (the hashes themselves pack bits differently). CyberChef lists it as UNIX crypt.", refCyberChef, "", ""},
	{"bcrypt", "./" + upper + lower + digits, "The order of bcrypt hashes: Base64Code in OpenBSD's bcrypt.c.", refBcrypt, "", ""},
	{"xx", "+-" + digits + upper + lower, "The xxencode alphabet. The xxencode step adds the line format.", "https://en.wikipedia.org/wiki/Xxencoding", "", ""},
	// After crypt, bcrypt and xx: where one of these gives the same pattern as one of those, the sourced name is kept.
	{"symuld", "+/" + upper + lower + digits, "The symbols +/ first, then uppercase, lowercase, digits. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"symlud", "+/" + lower + upper + digits, "The symbols +/ first, then lowercase, uppercase, digits. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"symudl", "+/" + upper + digits + lower, "The symbols +/ first, then uppercase, digits, lowercase. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"symldu", "+/" + lower + digits + upper, "The symbols +/ first, then lowercase, digits, uppercase. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"symdul", "+/" + digits + upper + lower, "The symbols +/ first, then digits, uppercase, lowercase. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"symdlu", "+/" + digits + lower + upper, "The symbols +/ first, then digits, lowercase, uppercase. Our own entry, built from the standard alphabet.", refRFC4648 + "#section-4", "", ""},
	{"uu", "`!\"#$%&'()*+,-./" + digits + ":;<=>?@" + upper + "[\\]^_", "The uuencode alphabet, with ` for zero. The uuencode step adds the line format.", "https://pubs.opengroup.org/onlinepubs/9799919799/utilities/uuencode.html", "", ""},
	{"binhex", "!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr", "The BinHex 4.0 alphabet.", "https://www.rfc-editor.org/rfc/rfc1741", "", ""},
	{"rot13", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm" + digits + "+/", "Base64 text passed through ROT13.", refCyberChef, "", ""},
	{"atom128", "/128GhIoPQROSTeUbADfgHijKLM+n0pFWXY456xyzB7=39VaqrstJklmNuZvwcdE", "Atom128, one of the shuffled alphabets of old online encoders; padded with C.", refCyberChef, "C", ""},
	{"megan35", "3GHIJKLMNOPQRSTUb=cdefghijklmnopWXYZ/12+406789VaqrstuvwxyzABCDEF", "Megan35, a shuffled alphabet; padded with 5.", refCyberChef, "5", ""},
	{"zong22", "ZKj9n+yf0wDVX1s/5YbdxSo=ILaUpPBCHg8uvNO4klm6iJGhQ7eFrWczAMEq3RTt", "Zong22, a shuffled alphabet; padded with 2.", refCyberChef, "2", ""},
	{"hazz15", "HNO4klm6ij9n+J2hyf0gzA8uvwDEq3X1Q7ZKeFrWcVTts/MRGYbdxSo=ILaUpPBC", "Hazz15, a shuffled alphabet; padded with 5.", refCyberChef, "5", ""},
}

// Base64Alphabets returns the named base64 alphabets.
func Base64Alphabets() []Alphabet { return base64Alphabets }

// ResolveAlphabet turns a base64 alphabet parameter into its 64 characters: a name from
// the table, or the characters themselves. Empty stays empty (the standard alphabet).
func ResolveAlphabet(s string) string {
	for _, a := range base64Alphabets {
		if a.Name == s {
			return a.Chars
		}
	}
	return s
}

// ModifierAlphabet says whether YARA-X accepts the alphabet in its base64 modifier. It
// takes no escape sequences there, so no quote or backslash, and it reserves =.
func ModifierAlphabet(chars string) bool { return !strings.ContainsAny(chars, "\"\\=") }

// alphabetNames lists the generic alphabets. The family alphabets are left out of
// parameter descriptions and error messages; `cerebro list` shows them.
func alphabetNames() string {
	var names []string
	for _, a := range base64Alphabets {
		if a.Family == "" {
			names = append(names, a.Name)
		}
	}
	return strings.Join(names, ", ")
}

func alphabetParam() ParamSpec {
	return ParamSpec{Name: "alphabet", Type: "string", Desc: "64 characters, or a named alphabet: " + alphabetNames() + " (default: standard; `cerebro list` gives each one's order and source, and the alphabets of malware families, which are also taken by name)"}
}

// alphabetPad returns the padding character of a base64 alphabet parameter.
func alphabetPad(s string) byte {
	for _, a := range base64Alphabets {
		if a.Name == s && a.Pad != "" {
			return a.Pad[0]
		}
	}
	return '='
}

// AlphabetRef returns the source of a named alphabet, or "" if s is not a name.
func AlphabetRef(s string) string {
	for _, a := range base64Alphabets {
		if a.Name == s {
			return a.Ref
		}
	}
	return ""
}

func checkAlphabet(a string) error {
	if len(a) != 64 || strings.ContainsFunc(a, func(r rune) bool { return r > 0x7e || r < 0x20 || strings.Count(a, string(r)) != 1 }) {
		return fmt.Errorf("alphabet must be 64 distinct printable ASCII characters, or one of the names %s", alphabetNames())
	}
	return nil
}

func init() {
	base64Alphabets = append(base64Alphabets, familyAlphabets...)
	seen := map[string]bool{}
	for _, a := range base64Alphabets {
		if seen[a.Name] || seen[a.Chars] {
			panic("base64 alphabet " + a.Name + " is in the table twice")
		}
		seen[a.Name], seen[a.Chars] = true, true
		if err := checkAlphabet(a.Chars); err != nil || a.Chars == ir.StdBase64 {
			panic("bad base64 alphabet " + a.Name)
		}
	}
}
