package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
)

// flossDoc is what Cerebro reads of a FLOSS result document: the strings FLOSS recovered
// from code (those built on the stack, those decoded in place by a short loop, those a
// decoding routine returned), and the plain ones, to tell which of the recovered strings
// the file also holds as they are. The layout is that of FLARE FLOSS's -j output
// (floss/results.py: ResultDocument), which floss-go writes too; floss-go adds an object
// that names the file's architecture, and FLOSS has none.
type flossDoc struct {
	Strings *struct {
		Stack    []flossString `json:"stack_strings"`
		Tight    []flossString `json:"tight_strings"`
		Decoded  []flossString `json:"decoded_strings"`
		Static   []flossString `json:"static_strings"`
		Language []flossString `json:"language_strings"`
	} `json:"strings"`
	FlossGo *struct {
		Arch       string `json:"arch"`
		Endianness string `json:"endianness"`
		Bits       int    `json:"bits"`
	} `json:"floss_go"`
}

type flossString struct {
	String string `json:"string"`
}

// flossRead is what one or more result documents gave.
type flossRead struct {
	strings                []string // the recovered strings, each once, in the documents' order
	stack, tight, decoded  int      // how many of them came from each analysis (a string counts for the first that has it)
	plain                  int      // recovered strings left out: the file holds them as plain strings too
	archs                  []string // Cerebro's architectures for the files the documents are of
	noTable                []string // architectures the documents name that Cerebro has no stack-string table for
	documents, withoutArch int      // documents read, and those that name no architecture (FLARE FLOSS)
}

// flossArch gives Cerebro's architecture ids for what floss-go says of a file. 32-bit ARM
// is both arm and thumb: a file of either holds code of both.
func flossArch(name, endianness string, bits int) []string {
	big := endianness == "big"
	pick := func(little, bigID string) []string {
		if big {
			return []string{bigID}
		}
		return []string{little}
	}
	switch strings.ToLower(name) {
	case "x86", "i386", "386":
		return []string{"x86"}
	case "x86_64", "amd64", "x64": // with 32 bits it is the x32 ABI, whose code is 64-bit
		return []string{"x64"}
	case "aarch64", "arm64":
		return pick("arm64", "arm64be")
	case "arm", "armeb", "thumb":
		if big || name == "armeb" {
			return []string{"armeb", "thumbeb"}
		}
		return []string{"arm", "thumb"}
	case "mips", "mipsel", "mips32":
		if name == "mipsel" || (!big && endianness != "") {
			return []string{"mipsel"}
		}
		return []string{"mips"}
	case "mips64", "mips64el":
		if name == "mips64el" || (!big && endianness != "") {
			return []string{"mips64el"}
		}
		return []string{"mips64"}
	case "ppc", "powerpc", "ppcle":
		if name == "ppcle" || (!big && endianness != "") {
			return []string{"ppcle"}
		}
		return []string{"ppc"}
	case "ppc64", "powerpc64", "ppc64le":
		if name == "ppc64le" || (!big && endianness != "") {
			return []string{"ppc64le"}
		}
		return []string{"ppc64"}
	case "riscv32":
		return []string{"riscv32"}
	case "riscv64":
		return []string{"riscv64"}
	case "riscv":
		if bits == 32 {
			return []string{"riscv32"}
		}
		return []string{"riscv64"}
	case "sparc":
		if bits == 64 {
			return []string{"sparc64"}
		}
		return []string{"sparc"}
	case "sparc64", "sparcv9":
		return []string{"sparc64"}
	case "m68k":
		return []string{"m68k"}
	case "sh", "sh4", "superh":
		return pick("sh4", "sh4eb")
	}
	return nil
}

// readFloss reads result documents from r: one document, or one a line as floss-go writes
// for several files.
func readFloss(r io.Reader) (flossRead, error) {
	var out flossRead
	seen := map[string]bool{}
	dec := json.NewDecoder(r)
	for {
		var doc flossDoc
		if err := dec.Decode(&doc); err == io.EOF {
			break
		} else if err != nil {
			return out, fmt.Errorf("not a FLOSS result document (the JSON that floss -j or floss-go -j writes): %v", err)
		}
		if doc.Strings == nil {
			return out, fmt.Errorf("not a FLOSS result document (the JSON that floss -j or floss-go -j writes): it has no strings object")
		}
		out.documents++
		plain := map[string]bool{}
		for _, list := range [][]flossString{doc.Strings.Static, doc.Strings.Language} {
			for _, s := range list {
				plain[s.String] = true
			}
		}
		take := func(list []flossString, n *int) {
			for _, s := range list {
				switch {
				case s.String == "" || seen[s.String]:
				case plain[s.String]:
					seen[s.String] = true
					out.plain++
				default:
					seen[s.String] = true
					out.strings = append(out.strings, s.String)
					*n++
				}
			}
		}
		take(doc.Strings.Stack, &out.stack)
		take(doc.Strings.Tight, &out.tight)
		take(doc.Strings.Decoded, &out.decoded)
		switch g := doc.FlossGo; {
		case g == nil || g.Arch == "":
			out.withoutArch++
		default:
			ids := flossArch(g.Arch, g.Endianness, g.Bits)
			if ids == nil && !slices.Contains(out.noTable, g.Arch) {
				out.noTable = append(out.noTable, g.Arch)
			}
			for _, id := range ids {
				if !slices.Contains(out.archs, id) {
					out.archs = append(out.archs, id)
				}
			}
		}
	}
	if out.documents == 0 {
		return out, fmt.Errorf("not a FLOSS result document (the JSON that floss -j or floss-go -j writes): it is empty")
	}
	return out, nil
}
