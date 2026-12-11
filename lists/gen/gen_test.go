package main

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// A .def file as mingw-w64 writes them: a header before EXPORTS, comments, names kept to
// some processors by a macro, stdcall suffixes, aliases, data and C++ decorated names.
const defFixture = `#include "func.def.in"

LIBRARY "KERNEL32.dll"
EXPORTS
AcquireSRWLockExclusive
; MSDN says this is exported from ADVAPI32.DLL.
; OpenThreadToken
F_X64(CreateUmsCompletionList)
F32(_chkstk@0)
AddAtomA@4
Beep = KERNEL32.Beep
GetTickCount ; a comment after the name
_acmdln DATA
OrdinalOnly @12 NONAME
?terminate@@YAXXZ
??0bad_cast@@QAE@ABQBD@Z
`

func TestParseDef(t *testing.T) {
	got, err := parseDef(strings.NewReader(defFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"AcquireSRWLockExclusive", "CreateUmsCompletionList", "_chkstk", "AddAtomA", "Beep", "GetTickCount", "_acmdln", "OrdinalOnly"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseDef:\n got %q\nwant %q", got, want)
	}
}

func testSources(t *testing.T) sources {
	t.Helper()
	dir := t.TempDir()
	write := func(path, text string) {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The first file starts with a byte order mark, as a file written on Windows may.
	write("win32json/api/System.Pipes.json", "\xef\xbb\xbf"+`{"Constants":[],"Types":[{"Name":"NAMED_PIPE_MODE"}],
		"Functions":[{"Name":"CreatePipe","DllImport":"KERNEL32.dll"},{"Name":"WaitNamedPipeW","DllImport":"KERNEL32.dll"},
		{"Name":"WaitNamedPipeA","DllImport":"KERNEL32.dll"}],"UnicodeAliases":["WaitNamedPipe"]}`)
	write("win32json/api/Networking.WinSock.json", `{"Functions":[{"Name":"WSAStartup"},{"Name":"send"},{"Name":"WSAPoll"},{"Name":"ntohl"}]}`)
	write("mingw/mingw-w64-crt/lib-common/ntdll.def.in", "LIBRARY \"ntdll.dll\"\nEXPORTS\nNtClose\nRtlGetSuiteMask\nZwClose\n")
	write("mingw/mingw-w64-crt/lib64/ntoskrnl.def", "LIBRARY ntoskrnl.exe\nEXPORTS\nIoCreateDevice\nZwClose\nZwOpenProcess\nKdDebuggerEnabled DATA\n_wfopen\neAudit\n")
	write("mingw/mingw-w64-crt/lib32/ntoskrnl.def", "LIBRARY ntoskrnl.exe\nEXPORTS\nIoCreateDevice@28\nKeTickCount DATA\n")
	write("mingw/mingw-w64-crt/lib32/psapi.def", "LIBRARY PSAPI.DLL\nEXPORTS\nGetMappedFileNameA@16\n")
	write("mingw/mingw-w64-crt/lib-common/msvcrt.def.in", "LIBRARY \"msvcrt.dll\"\nEXPORTS\nfopen\n_wfopen\n")
	write("mingw/mingw-w64-crt/lib-common/api-ms-win-crt-stdio-l1-1-0.def", "LIBRARY api-ms-win-crt-stdio-l1-1-0\nEXPORTS\nfopen\n")
	write("capa/nursery/a.yml", "rule:\n  features:\n    - or:\n      - api: kernel32.WaitNamedPipe\n      - api: NtClose = close a handle\n"+
		"      - api: fopen\n      - api: System.IO.File::Delete\n      - api: fork  # Linux\n      - string: \"- api: CreatePipe\"\n")
	write("capa/README.md", "- api: WSAStartup\n")
	s := newSources()
	if err := s.readMetadata(filepath.Join(dir, "win32json", "api")); err != nil {
		t.Fatal(err)
	}
	if err := s.readExports(filepath.Join(dir, "mingw", "mingw-w64-crt")); err != nil {
		t.Fatal(err)
	}
	var err error
	if s.capa, err = readCapa(filepath.Join(dir, "capa")); err != nil {
		t.Fatal(err)
	}
	return s
}

// A list is the functions of its namespaces, not the types or the aliases without A and
// W, with the names it adds from either source, in byte order.
func TestBuild(t *testing.T) {
	s := testSources(t)
	for _, c := range []struct {
		l    list
		want string
	}{
		{list{name: "pipes", namespaces: []string{"System.Pipes"}}, "CreatePipe WaitNamedPipeA WaitNamedPipeW"},
		{list{name: "both", namespaces: []string{"System.Pipes", "Networking.WinSock"}, prefix: "W"}, "WSAPoll WSAStartup WaitNamedPipeA WaitNamedPipeW"},
		{list{name: "also", namespaces: []string{"System.Pipes"}, prefix: "Create", also: "NtClose GetMappedFileNameA\n\tWSAStartup CreatePipe"},
			"CreatePipe GetMappedFileNameA NtClose WSAStartup"},
		{list{name: "length", namespaces: []string{"Networking.WinSock"}}, "WSAPoll WSAStartup ntohl send"},
		// The functions that rules name: with A and W where the function has them, and
		// without what only the C runtime exports (fopen) or no source holds (fork).
		{list{name: "capa", capa: true}, "NtClose WaitNamedPipeA WaitNamedPipeW"},
		// The exports of libraries, from the .def files of every processor, functions and
		// data, without the names the C runtime has (_wfopen).
		{list{name: "native", libraries: []string{"ntdll"}, without: "Zw"}, "NtClose RtlGetSuiteMask"},
		{list{name: "zw", libraries: []string{"ntdll", "ntoskrnl"}, prefix: "Zw"}, "ZwClose ZwOpenProcess"},
		{list{name: "kernel", libraries: []string{"ntoskrnl"}, not: "eAudit"}, "IoCreateDevice KdDebuggerEnabled KeTickCount ZwClose ZwOpenProcess"},
	} {
		got, err := s.build(c.l)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %q, %v; want %q", c.l.name, got, err, c.want)
		}
	}
	for _, l := range []list{
		{name: "C runtime", also: "fopen"},
		{name: "base name", also: "WaitNamedPipe"},
		{name: "library", libraries: []string{"win32k"}},
		{name: "not there", libraries: []string{"ntdll"}, not: "NtOpenFile"},
		{name: "unknown", also: "NtClose NoSuchFunction"},
		{name: "namespace", namespaces: []string{"System.Pipe"}},
		{name: "empty", namespaces: []string{"System.Pipes"}, prefix: "Zz"},
	} {
		if got, err := s.build(l); err == nil {
			t.Errorf("%s: no error, %q", l.name, got)
		}
	}
	// A name under four bytes is left out, as no built-in list may hold one.
	s.namespaces["Short"] = []string{"abs", "atoi"}
	if got, _ := s.build(list{name: "short", namespaces: []string{"Short"}}); strings.Join(got, " ") != "atoi" {
		t.Errorf("short names: %q", got)
	}
}

// The name of a function is read from a line of a rule as capa writes them.
func TestCapaName(t *testing.T) {
	for line, want := range map[string]string{
		"      - api: kernel32.VirtualAlloc":                 "VirtualAlloc",
		"    - api: CreateFile = create or open a file":      "CreateFile",
		"- api: ws2_32.send  # a comment":                    "send",
		`  - api: "UuidFromString"`:                          "UuidFromString",
		"  - api: System.Reflection.Assembly::Load":          "",
		"  - api: System.Diagnostics.Process::Start = start": "",
		"  - string: /api: CreateFile/":                      "",
		"  - api:":                                           "",
		"  description: - api: Sleep":                        "",
	} {
		if got := capaName(line); got != want {
			t.Errorf("capaName(%q) = %q, want %q", line, got, want)
		}
	}
	for file, want := range map[string]bool{"msvcrt.def.in": true, "MSVCR120.def.in": true, "ucrtbase.def.in": true,
		"api-ms-win-crt-math-l1-1-0.def.in": true, "ntdllcrt.def.in": true, "ntdll.def.in": false, "kernel32.def.in": false, "crypt32.def": false} {
		if isRuntime(file) != want {
			t.Errorf("isRuntime(%s) is not %v", file, want)
		}
	}
}

// The lists in the repository are what the table says, as far as that shows without the
// sources: each is there, in byte order, holds every name its entry adds and none it
// leaves out, and only names with the entry's prefix when it adds none.
func TestTableAgainstLists(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range windowsLists {
		if seen[l.name] || !strings.HasPrefix(l.name, "windows_") || !strings.HasSuffix(l.name, "_functions") {
			t.Errorf("%s: named twice, or not windows_…_functions", l.name)
		}
		seen[l.name] = true
		raw, err := os.ReadFile(filepath.Join("..", l.name+".txt"))
		if err != nil {
			t.Error(err)
			continue
		}
		names := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		if !sort.StringsAreSorted(names) {
			t.Errorf("%s is not in byte order", l.name)
		}
		have := map[string]bool{}
		for _, n := range names {
			have[n] = true
			if l.also == "" && !strings.HasPrefix(n, l.prefix) {
				t.Errorf("%s holds %s, without the prefix %s", l.name, n, l.prefix)
			}
			if l.without != "" && strings.HasPrefix(n, l.without) {
				t.Errorf("%s holds %s, with the prefix %s it leaves out", l.name, n, l.without)
			}
		}
		for _, n := range strings.Fields(l.not) {
			if have[n] {
				t.Errorf("%s holds %s, which its entry leaves out", l.name, n)
			}
		}
		for _, n := range strings.Fields(l.also) {
			if !have[n] {
				t.Errorf("%s does not hold %s, which its entry adds", l.name, n)
			}
		}
	}
}
