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
// each of which has to be in one of the sources. The lists of the native API and of the
// kernel, which the metadata does not cover, are the exports of their libraries (ntdll,
// ntoskrnl) as the .def files have them. One list is made another way: the
// functions that the rules of capa, https://github.com/mandiant/capa-rules , name as what
// shows that a program can do something. CREDITS.md names the versions the lists in the
// repository were made from.
//
//	go run ./lists/gen -win32json DIR -mingw DIR -capa DIR
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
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
	libraries  []string // every export of these libraries (ntdll), the names of the C runtime apart
	prefix     string   // of those, only the names that start with this
	without    string   // and none that starts with this
	also       string   // further names, separated by white space
	not        string   // names left out: misprints of a source
	capa       bool     // the functions of Windows that the rules of capa name
}

// sources is what the lists are made from.
type sources struct {
	namespaces map[string][]string // namespace -> its functions
	metadata   map[string]bool     // every function of the metadata
	exports    map[string]bool     // every name a .def file exports, the C runtime's apart
	libraries  map[string][]string // library (ntdll) -> the names its .def files export
	runtime    map[string]bool     // every name a .def file of the C runtime exports
	capa       []string            // the names of the api features of the rules of capa
}

func main() {
	win32json := flag.String("win32json", "", "a checkout of marlersoft/win32json")
	mingw := flag.String("mingw", "", "a checkout of mingw-w64/mingw-w64")
	capa := flag.String("capa", "", "a checkout of mandiant/capa-rules")
	out := flag.String("out", "lists", "the directory the lists are written to")
	flag.Parse()
	if *win32json == "" || *mingw == "" || *capa == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./lists/gen -win32json DIR -mingw DIR -capa DIR [-out DIR]")
		os.Exit(2)
	}
	if err := run(*win32json, *mingw, *capa, *out); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func newSources() sources {
	return sources{namespaces: map[string][]string{}, metadata: map[string]bool{}, exports: map[string]bool{},
		libraries: map[string][]string{}, runtime: map[string]bool{}}
}

func run(win32json, mingw, capa, out string) error {
	src := newSources()
	if err := src.readMetadata(filepath.Join(win32json, "api")); err != nil {
		return err
	}
	if err := src.readExports(filepath.Join(mingw, "mingw-w64-crt")); err != nil {
		return err
	}
	var err error
	if src.capa, err = readCapa(capa); err != nil {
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
	wanted := func(n string) bool {
		return strings.HasPrefix(n, l.prefix) && (l.without == "" || !strings.HasPrefix(n, l.without))
	}
	for _, ns := range l.namespaces {
		fns, ok := s.namespaces[ns]
		if !ok {
			return nil, fmt.Errorf("%s: the metadata has no namespace %s", l.name, ns)
		}
		for _, n := range fns {
			if wanted(n) {
				set[n] = true
			}
		}
	}
	for _, lib := range l.libraries {
		names, ok := s.libraries[lib]
		if !ok {
			return nil, fmt.Errorf("%s: no .def file of %s", l.name, lib)
		}
		// ntoskrnl exports memcpy and sprintf too: a name the C runtime has is no
		// name of the kernel.
		for _, n := range names {
			if wanted(n) && !s.runtime[n] {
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
	if l.capa {
		if len(s.capa) == 0 {
			return nil, fmt.Errorf("%s: no names from the rules of capa", l.name)
		}
		// A rule names a function without its A or W and means both. A name that only
		// the C runtime exports (open, fork, execve) is as much a function of Linux, where
		// the rules use it too, and is left to the lists for Linux.
		for _, n := range s.capa {
			for _, form := range []string{n, n + "A", n + "W"} {
				if s.metadata[form] || s.exports[form] {
					set[form] = true
				}
			}
		}
	}
	for _, n := range strings.Fields(l.not) {
		if !set[n] {
			return nil, fmt.Errorf("%s: %s, which it leaves out, is not there", l.name, n)
		}
		delete(set, n)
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
				into := s.exports
				if isRuntime(filepath.Base(f)) {
					into = s.runtime
				} else {
					lib, _, _ := strings.Cut(strings.ToLower(filepath.Base(f)), ".")
					s.libraries[lib] = append(s.libraries[lib], names...)
				}
				for _, name := range names {
					into[name] = true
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

// isRuntime reports whether a .def file is of the C runtime (msvcrt, ucrtbase and the
// rest), whose exports are the functions of C and not of Windows.
func isRuntime(file string) bool {
	file = strings.ToLower(file)
	for _, p := range []string{"api-ms-win-crt-", "crtdll", "msvcirt", "msvcp", "msvcr", "ntdllcrt", "ucrt", "vcruntime"} {
		if strings.HasPrefix(file, p) {
			return true
		}
	}
	return false
}

// readCapa returns the name of every api feature in the rules under a directory: the
// lines "- api: kernel32.CreateFile" of its .yml files, without the library a rule may put
// in front, and without the features of .NET (System.IO.File::Delete).
func readCapa(dir string) ([]string, error) {
	set := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yml") {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if n := capaName(line); n != "" {
				set[n] = true
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no api features in the rules under %s", dir)
	}
	var names []string
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return names, nil
}

// capaName returns the function a line of a rule names, or "" if it names none.
func capaName(line string) string {
	n, ok := strings.CutPrefix(strings.TrimSpace(line), "- api: ")
	if !ok {
		return ""
	}
	if i := strings.Index(n, " = "); i >= 0 { // a description after the name
		n = n[:i]
	}
	if i := strings.Index(n, " #"); i >= 0 {
		n = n[:i]
	}
	n = strings.Trim(strings.TrimSpace(n), `"'`)
	if strings.Contains(n, "::") || strings.HasPrefix(n, "System.") || strings.HasPrefix(n, "Microsoft.") {
		return ""
	}
	if i := strings.IndexByte(n, '.'); i >= 0 {
		n = n[i+1:]
	}
	if !isIdentifier(n) {
		return ""
	}
	return n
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
