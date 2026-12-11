// Command gen writes the lists for Windows (lists/windows_*.txt) from sources that
// anybody can fetch, so that every name in them is one a library exports, spelt as it is
// exported (CreateServiceA and CreateServiceW, not CreateService), and every other string
// one that a header or a page of the documentation holds.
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
// A list of strings that are not names of functions takes them from the string constants
// of the metadata (the privilege names, the registry paths of regstr.h), or from a file of
// lists/sources, which gives each string with the address of a page that holds it. Those
// files are written by hand; -verify fetches the pages and says which strings they do
// not hold.
//
// The two lists of Linux functions come from the Linux manual pages,
// https://www.kernel.org/doc/man-pages/ : the system calls are the names of the table of
// syscalls(2), and a function of the C library goes in only if section 2 or 3 has a page
// of its name.
//
// The lists for macOS are files of sources too. A source that is not an address is a file
// of the macOS SDK, a manual page or a header, which -verify reads in the SDK that -sdk
// names.
//
//	go run ./lists/gen -win32json DIR -mingw DIR -capa DIR -manpages DIR
//	go run ./lists/gen -verify [-sdk DIR]
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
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
	constName  string   // the values of the string constants whose name matches this (SE_*_NAME)
	constValue string   // and, of those, only the values that match this regular expression
	sourced    bool     // the strings of lists/sources/NAME.tsv
	cased      bool     // with sourced: two strings that differ in case are two strings, as names of functions are
	syscalls   bool     // the system calls of Linux: the names of the table of syscalls(2)
	manual     bool     // a list for Linux: its names (also, capa) are those with a page in section 2 or 3
}

// A constant is a string constant of the metadata: SE_DEBUG_NAME is "SeDebugPrivilege".
type constant struct{ name, value string }

// sources is what the lists are made from.
type sources struct {
	namespaces map[string][]string // namespace -> its functions
	metadata   map[string]bool     // every function of the metadata
	exports    map[string]bool     // every name a .def file exports, the C runtime's apart
	libraries  map[string][]string // library (ntdll) -> the names its .def files export
	runtime    map[string]bool     // every name a .def file of the C runtime exports
	capa       []string            // the names of the api features of the rules of capa
	constants  []constant          // every string constant of the metadata
	sourced    map[string][]string // list -> the strings of its file in lists/sources
	syscalls   []string            // the names of the table of syscalls(2)
	pages      map[string]bool     // every name with a page in section 2 or 3 of the Linux manual
}

func main() {
	win32json := flag.String("win32json", "", "a checkout of marlersoft/win32json")
	mingw := flag.String("mingw", "", "a checkout of mingw-w64/mingw-w64")
	capa := flag.String("capa", "", "a checkout of mandiant/capa-rules")
	manpages := flag.String("manpages", "", "a release of the Linux man-pages, unpacked")
	out := flag.String("out", "lists", "the directory the lists are written to")
	srcDir := flag.String("sources", filepath.Join("lists", "sources"), "the directory of the files that give strings with their pages")
	check := flag.Bool("verify", false, "fetch the pages of the files in -sources and report the strings they do not hold")
	sdk := flag.String("sdk", "", "with -verify: a macOS SDK, to read the sources that are files of it")
	flag.Parse()
	if *check && flag.NArg() == 0 {
		if err := verify(*srcDir, *sdk, http.DefaultClient, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
		return
	}
	if *win32json == "" || *mingw == "" || *capa == "" || *manpages == "" || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: go run ./lists/gen -win32json DIR -mingw DIR -capa DIR -manpages DIR [-out DIR] [-sources DIR]\n       go run ./lists/gen -verify [-sources DIR] [-sdk DIR]")
		os.Exit(2)
	}
	if err := run(*win32json, *mingw, *capa, *manpages, *srcDir, *out); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func newSources() sources {
	return sources{namespaces: map[string][]string{}, metadata: map[string]bool{}, exports: map[string]bool{},
		libraries: map[string][]string{}, runtime: map[string]bool{}, sourced: map[string][]string{}, pages: map[string]bool{}}
}

func run(win32json, mingw, capa, manpages, srcDir, out string) error {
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
	if err := src.readManual(manpages); err != nil {
		return err
	}
	for _, l := range allLists() {
		if l.sourced {
			rows, err := readSourced(filepath.Join(srcDir, l.name+".tsv"))
			if err != nil {
				return err
			}
			for _, r := range rows {
				src.sourced[l.name] = append(src.sourced[l.name], r.text)
			}
		}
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
		switch {
		case l.manual && !s.pages[n]:
			return nil, fmt.Errorf("%s: %s has no page in section 2 or 3 of the manual", l.name, n)
		case !l.manual && !s.metadata[n] && !s.exports[n]:
			return nil, fmt.Errorf("%s: %s is in neither source", l.name, n)
		}
		set[n] = true
	}
	if l.syscalls {
		if len(s.syscalls) == 0 {
			return nil, fmt.Errorf("%s: no names from syscalls(2)", l.name)
		}
		for _, n := range s.syscalls {
			set[n] = true
		}
	}
	if l.capa && l.manual {
		// The rules of capa name the functions of Linux beside those of Windows, with
		// nothing to tell them apart: the ones of Linux are those the manual has.
		for _, n := range s.capa {
			if s.pages[n] {
				set[n] = true
			}
		}
	}
	if l.capa && !l.manual {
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
	// Strings that are not names of functions. Windows reads a registry path, a class of
	// WMI or a command in either case, and a list holds one spelling of each: of two
	// constants that differ in case only, the first in byte order, which is the one in
	// capitals; a string of a file of sources that is there in another case is refused.
	folded := map[string]string{}
	if l.constName != "" || l.constValue != "" {
		var value *regexp.Regexp
		if l.constValue != "" {
			var err error
			if value, err = regexp.Compile(l.constValue); err != nil {
				return nil, fmt.Errorf("%s: %w", l.name, err)
			}
		}
		for _, c := range s.constants {
			byName, err := path.Match(l.constName, c.name)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", l.name, err)
			}
			if l.constName != "" && !byName || value != nil && !value.MatchString(c.value) {
				continue
			}
			if have, ok := folded[strings.ToLower(c.value)]; !ok || c.value < have {
				folded[strings.ToLower(c.value)] = c.value
			}
		}
		if len(folded) == 0 {
			return nil, fmt.Errorf("%s: no constant of the metadata matches", l.name)
		}
	}
	if l.sourced {
		if len(s.sourced[l.name]) == 0 {
			return nil, fmt.Errorf("%s: no strings in its file of sources", l.name)
		}
		for _, text := range s.sourced[l.name] {
			if l.cased {
				set[text] = true
				continue
			}
			if have, ok := folded[strings.ToLower(text)]; ok && have != text {
				return nil, fmt.Errorf("%s: %q of its file of sources is there as %q", l.name, text, have)
			}
			folded[strings.ToLower(text)] = text
		}
	}
	for _, text := range folded {
		set[text] = true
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
func (s *sources) readMetadata(dir string) error {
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
			Constants []struct {
				Name      string
				ValueType string
				Value     json.RawMessage
			}
		}
		if err := json.Unmarshal(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &doc); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		ns := strings.TrimSuffix(filepath.Base(f), ".json")
		for _, fn := range doc.Functions {
			s.namespaces[ns] = append(s.namespaces[ns], fn.Name)
			s.metadata[fn.Name] = true
		}
		for _, c := range doc.Constants {
			var value string
			if c.ValueType == "String" && json.Unmarshal(c.Value, &value) == nil && value != "" {
				s.constants = append(s.constants, constant{c.Name, value})
			}
		}
	}
	return nil
}

// A row of the table of syscalls(2): the name in bold, its section, a tab, and the kernel
// it came with.
var syscallRow = regexp.MustCompile(`^\\fB([A-Za-z0-9_]+)\\fP\(2\)(\t|$)`)

// readManual reads the Linux manual pages: the names of the table of syscalls(2), and the
// name of every page of sections 2 and 3 (execve.2, dlsym.3). dir is a release as it
// unpacks, with the sections in dir/man or, before version 6.6, in dir itself.
func (s *sources) readManual(dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "man", "man2")); err == nil {
		dir = filepath.Join(dir, "man")
	}
	for _, section := range []string{"2", "3"} {
		files, err := filepath.Glob(filepath.Join(dir, "man"+section, "*."+section))
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("no pages of section %s in %s", section, dir)
		}
		for _, f := range files {
			s.pages[strings.TrimSuffix(filepath.Base(f), "."+section)] = true
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, "man2", "syscalls.2"))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if m := syscallRow.FindStringSubmatch(line); m != nil {
			s.syscalls = append(s.syscalls, m[1])
		}
	}
	if len(s.syscalls) == 0 {
		return fmt.Errorf("no system calls in the table of %s", filepath.Join(dir, "man2", "syscalls.2"))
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
