// Command gen writes the lists of Windows function names (lists/windows_*_functions.txt)
// from two sources that anybody can fetch, so that every name in them is one a library
// exports, spelt as it is exported: CreateServiceA and CreateServiceW, not CreateService.
//
// The sources, which a maintainer downloads (the build fetches nothing):
//
//   - the Win32 metadata of Microsoft as JSON, https://github.com/marlersoft/win32json : one
//     file for each namespace (System.Pipes, Networking.WinInet), holding its functions;
//   - the export definitions of mingw-w64, https://github.com/mingw-w64/mingw-w64 : the
//     .def files of mingw-w64-crt, which hold what each library exports, the
//     functions the metadata leaves out included (those of ntdll, say).
//
// A list is every function of its namespaces, and the names its entry in the table adds,
// each of which has to be in one of the sources. CREDITS.md names the versions the lists
// in the repository were made from.
//
//	go run ./lists/gen -win32json DIR -mingw DIR
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// minName is the shortest name a built-in list may hold (TestBuiltInListsHoldNoShortNames).
const minName = 4

// A list is one file of names.
type list struct {
	name       string   // the file is name + ".txt"
	namespaces []string // every function of these namespaces of the metadata
	prefix     string   // of those, only the names that start with this
	also       string   // further names, separated by white space
}

// sources is what the lists are made from.
type sources struct {
	namespaces map[string][]string // namespace -> its functions
	metadata   map[string]bool     // every function of the metadata
	exports    map[string]bool     // every name a .def file exports
}

func main() {
	win32json := flag.String("win32json", "", "a checkout of marlersoft/win32json")
	mingw := flag.String("mingw", "", "a checkout of mingw-w64/mingw-w64")
	out := flag.String("out", "lists", "the directory the lists are written to")
	flag.Parse()
	if *win32json == "" || *mingw == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./lists/gen -win32json DIR -mingw DIR [-out DIR]")
		os.Exit(2)
	}
	if err := run(*win32json, *mingw, *out); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run(win32json, mingw, out string) error {
	src := sources{namespaces: map[string][]string{}, metadata: map[string]bool{}, exports: map[string]bool{}}
	if err := src.readMetadata(filepath.Join(win32json, "api")); err != nil {
		return err
	}
	if err := src.readExports(filepath.Join(mingw, "mingw-w64-crt")); err != nil {
		return err
	}
	for _, l := range windowsLists {
		names, err := src.build(l)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, l.name+".txt"), []byte(strings.Join(names, "\n")+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Printf("%-52s %d\n", l.name, len(names))
	}
	return nil
}

// build returns the names of one list, each once, in byte order.
func (s sources) build(l list) ([]string, error) {
	set := map[string]bool{}
	for _, ns := range l.namespaces {
		fns, ok := s.namespaces[ns]
		if !ok {
			return nil, fmt.Errorf("%s: the metadata has no namespace %s", l.name, ns)
		}
		for _, n := range fns {
			if strings.HasPrefix(n, l.prefix) {
				set[n] = true
			}
		}
	}
	for _, n := range strings.Fields(l.also) {
		if !s.metadata[n] && !s.exports[n] {
			return nil, fmt.Errorf("%s: %s is in neither source", l.name, n)
		}
		set[n] = true
	}
	var names []string
	for n := range set {
		if len(n) >= minName {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%s: no names", l.name)
	}
	sort.Strings(names)
	return names, nil
}

// readMetadata reads every namespace file (System.Pipes.json) of a directory.
func (s sources) readMetadata(dir string) error {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("no namespace files in %s", dir)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		var doc struct {
			Functions []struct{ Name string }
		}
		if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &doc); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		ns := strings.TrimSuffix(filepath.Base(f), ".json")
		for _, fn := range doc.Functions {
			s.namespaces[ns] = append(s.namespaces[ns], fn.Name)
			s.metadata[fn.Name] = true
		}
	}
	return nil
}

// readExports reads the .def and .def.in files of the library directories of mingw-w64-crt.
func (s sources) readExports(dir string) error {
	n := 0
	for _, sub := range []string{"lib-common", "lib32", "lib64", "libarm32", "libarm64"} {
		for _, pat := range []string{"*.def", "*.def.in"} {
			files, err := filepath.Glob(filepath.Join(dir, sub, pat))
			if err != nil {
				return err
			}
			for _, f := range files {
				r, err := os.Open(f)
				if err != nil {
					return err
				}
				names, err := parseDef(r)
				if cerr := r.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					return fmt.Errorf("%s: %w", f, err)
				}
				for _, name := range names {
					s.exports[name] = true
				}
				n++
			}
		}
	}
	if n == 0 {
		return fmt.Errorf("no .def files under %s", dir)
	}
	return nil
}

// parseDef returns the names a module-definition file exports: the first word of each line
// after EXPORTS. A line may hold the name inside a macro that keeps it to some processors
// (F_X64(CreateUmsCompletionList)), and after the name a stdcall suffix (@8), an alias
// (= other), an ordinal or DATA. Comments start with a semicolon. Names that are not
// identifiers (C++ decorated names) are left out.
func parseDef(r io.Reader) ([]string, error) {
	var names []string
	exports := false
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<22)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(strings.ToUpper(line), "EXPORTS"):
			exports = true
			continue
		case !exports:
			continue
		}
		if open := strings.IndexByte(line, '('); open > 0 && strings.HasSuffix(line, ")") && isMacro(line[:open]) {
			line = strings.TrimSpace(line[open+1 : len(line)-1])
		}
		if i := strings.IndexAny(line, " \t=@"); i >= 0 {
			line = line[:i]
		}
		if isIdentifier(line) {
			names = append(names, line)
		}
	}
	return names, sc.Err()
}

// isMacro reports whether s is the name of a macro of the .def files: capitals, digits
// and underscores.
func isMacro(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '_' && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}

func isIdentifier(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_', 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z':
		case '0' <= c && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return s != ""
}
