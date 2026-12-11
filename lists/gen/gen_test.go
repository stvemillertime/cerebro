package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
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
	write("win32json/api/System.Pipes.json", "\xef\xbb\xbf"+`{"Constants":[{"Name":"PIPE_WAIT","ValueType":"UInt32","Value":0},
		{"Name":"SE_DEBUG_NAME","ValueType":"String","Value":"SeDebugPrivilege"},{"Name":"SE_NONE_NAME","ValueType":"String","Value":null},
		{"Name":"SE_TCB_NAME","ValueType":"String","Value":"SeTcbPrivilege"},{"Name":"SE_GROUP_NAMES","ValueType":"String","Value":"Groups"},
		{"Name":"REGSTR_PATH_RUN","ValueType":"String","Value":"Software\\Microsoft\\Windows\\CurrentVersion\\Run"},
		{"Name":"REGSTR_KEY_RUN","ValueType":"String","Value":"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"},
		{"Name":"REGSTR_VAL_LOAD","ValueType":"String","Value":"Load"},{"Name":"EMPTY","ValueType":"String","Value":""}],
		"Types":[{"Name":"NAMED_PIPE_MODE"}],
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
	// The table of syscalls(2) as the manual writes it: a heading, rows of a name and
	// the kernel it came with, and a note that names another call.
	write("manpages/man/man2/syscalls.2", ".TH syscalls 2\n.SH DESCRIPTION\n\\fBSystem call\\fP\tKernel\tNotes\n_\n"+
		"\\fB_exit\\fP(2)\t1.0\n\\fBaccept\\fP(2)\t2.0\tT{\nSee notes on \\fBsocketcall\\fP(2)\nT}\n"+
		"\\fBmemfd_create\\fP(2)\t3.17\n\\fBbpf\\fP(2)\t3.18\n\\fBfork\\fP(2)\t1.0\n.SH SEE ALSO\n.BR fork (2)\n")
	for _, page := range []string{"man2/fork.2", "man2/memfd_create.2", "man2/accept.2", "man3/dlsym.3", "man3/fopen.3", "man3/intro.3", "man7/socket.7"} {
		write("manpages/man/"+page, ".TH\n")
	}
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
	if err := s.readManual(filepath.Join(dir, "manpages")); err != nil {
		t.Fatal(err)
	}
	s.sourced["keys"] = []string{`Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, "AppInit_DLLs"}
	s.sourced["commands"] = []string{"vssadmin delete shadows", "reg add"}
	s.sourced["twice"] = []string{`software\microsoft\windows\currentversion\run`}
	s.sourced["cased"] = []string{"execvp", "execvP"}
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
		// The values of string constants, by the name of the constant: not a number, not
		// a constant without a value, not SE_GROUP_NAMES.
		{list{name: "privileges", constName: "SE_*_NAME"}, "SeDebugPrivilege|SeTcbPrivilege"},
		// By the name and the value both (not REGSTR_VAL_LOAD, which is no path), with
		// the strings of a file of sources. Of two constants that differ in case only,
		// one is kept.
		{list{name: "keys", constName: "REGSTR_*", constValue: `(?i)^software\\.`, sourced: true},
			`AppInit_DLLs|SOFTWARE\Microsoft\Windows\CurrentVersion\Run|Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`},
		{list{name: "by value", constValue: `Privilege$`}, "SeDebugPrivilege|SeTcbPrivilege"},
		{list{name: "commands", sourced: true}, "reg add|vssadmin delete shadows"},
		// Names of functions that differ in case are two names.
		{list{name: "cased", sourced: true, cased: true}, "execvP execvp"},
		// The names of the table of syscalls(2), without the one a note names
		// (socketcall) and the one under four bytes (bpf).
		{list{name: "syscalls", syscalls: true}, "_exit accept fork memfd_create"},
		// A list for Linux: the names it adds and the names of the rules of capa that
		// have a page in section 2 or 3 (fork and fopen; not NtClose or WaitNamedPipe).
		{list{name: "libc", manual: true, capa: true, also: "dlsym memfd_create"}, "dlsym fopen fork memfd_create"},
	} {
		got, err := s.build(c.l)
		if strings.Contains(c.want, "|") {
			if err != nil || strings.Join(got, "|") != c.want {
				t.Errorf("%s: got %q, %v; want %q", c.l.name, got, err, c.want)
			}
			continue
		}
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
		{name: "no constant", constName: "SE_*_PRIVILEGE"},
		{name: "pattern", constValue: "("},
		{name: "no file", sourced: true},
		{name: "no page", manual: true, also: "dlsym socket"},      // socket has a page in section 7 only
		{name: "of Windows", manual: true, also: "dlsym NtClose"},  // an export, and no function of Linux
		{name: "twice", constName: "REGSTR_PATH_*", sourced: true}, // a string of the file in another case
		{name: "cased", sourced: true},                             // execvp and execvP, in a list of one spelling each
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
	for _, l := range allLists() {
		functions := l.constName == "" && l.constValue == "" && !l.syscalls && (!l.sourced || l.cased)
		system := "windows_"
		switch {
		case l.syscalls || l.manual:
			system = "linux_"
		case strings.HasPrefix(l.name, "macos_"):
			system = "macos_" // the lists of macosLists, checked below to be those
		}
		if seen[l.name] || !strings.HasPrefix(l.name, system) || strings.HasSuffix(l.name, "_functions") != functions {
			t.Errorf("%s: named twice, not %s…, or _functions and not a list of functions", l.name, system)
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
		if l.sourced {
			rows, err := readSourced(filepath.Join("..", "sources", l.name+".tsv"))
			if err != nil {
				t.Error(err)
			}
			for _, r := range rows {
				if !have[r.text] {
					t.Errorf("%s does not hold %q, which its file of sources gives", l.name, r.text)
				}
			}
			if l.constValue == "" && len(rows) != len(names) {
				t.Errorf("%s holds %d strings and its file of sources %d", l.name, len(names), len(rows))
			}
		}
		for _, n := range strings.Fields(l.also) {
			if !have[n] {
				t.Errorf("%s does not hold %s, which its entry adds", l.name, n)
			}
		}
	}
	for _, l := range windowsLists {
		if !strings.HasPrefix(l.name, "windows_") {
			t.Errorf("%s is among the lists for Windows", l.name)
		}
	}
	for _, l := range macosLists {
		if !strings.HasPrefix(l.name, "macos_") || !l.sourced {
			t.Errorf("%s is among the lists for macOS: its name or its source is not theirs", l.name)
		}
	}
}

// A file of sources is lines of a string, a tab and where the string is from.
func TestReadSourced(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) string {
		t.Helper()
		file := filepath.Join(dir, "list.tsv")
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	rows, err := readSourced(write("reg add\thttps://example.com/reg\n# a line that starts with # is a string too\tman 1 sh\n"))
	want := []sourced{{"reg add", "https://example.com/reg"}, {"# a line that starts with # is a string too", "man 1 sh"}}
	if err != nil || !reflect.DeepEqual(rows, want) {
		t.Errorf("got %q, %v", rows, err)
	}
	for name, text := range map[string]string{
		"no tab":       "reg add\n",
		"no source":    "reg add\t\n",
		"no string":    "\thttps://example.com\n",
		"three fields": "reg add\thttps://example.com\tmore\n",
		"space":        "reg add \thttps://example.com\n",
		"empty line":   "reg add\thttps://example.com\n\n",
		"twice":        "reg add\thttps://example.com/a\nreg add\thttps://example.com/b\n",
	} {
		if rows, err := readSourced(write(text)); err == nil {
			t.Errorf("%s: no error, %q", name, rows)
		}
	}
	if _, err := readSourced(filepath.Join(dir, "none.tsv")); err == nil {
		t.Error("a file that is not there: no error")
	}
}

// The text of a page is what a reader sees: no tags, scripts or comments, character
// references read, white space of any kind one space, in lower case.
func TestPageText(t *testing.T) {
	page := `<html><head><style>p { color: red }</style><script>var hidden = "Win32_Hidden";</script></head>
<body><!-- Win32_Comment --><p>The <code>HKEY_LOCAL_MACHINE&#92;Software&bsol;Run</code> key &amp;
<b>vssadmin</b>&nbsp;delete
	shadows</p><ul><li>REG_SZ</li><li>REG_<i>DWORD</i></li></ul></body></html>`
	want := ` the hkey_local_machine\software\run key & vssadmin delete shadows reg_sz reg_dword `
	if got := pageText(page); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A manual page is read as far as a check needs: the options of an mdoc page with their
// hyphens, the arguments of .BR side by side, escapes read, comments and fonts gone.
func TestManText(t *testing.T) {
	mdoc := `.\" Copyright
.Dd 1 October, 2014
.Dt LAUNCHCTL 1
.Sh SYNOPSIS
.Nm launchctl
.Ar subcommand Op Ar arguments ...
.It Xo Ar load | unload
.Op Fl wF
.Op Fl S Ar sessiontype
.Xc
.It Fl t , -type
.Fl
.It Pa ~/Library/LaunchAgents
Load the \fIjob\fP at \-w and no\&more.
`
	want := "1 october, 2014 launchctl 1 synopsis launchctl subcommand arguments ... load | unload -wf -s sessiontype -t , --type - ~/library/launchagents load the job at -w and nomore. "
	if got := manText(mdoc); got != want {
		t.Errorf("mdoc:\n got %q\nwant %q", got, want)
	}
	man := `.TH SECURITY 1
.SH NAME
security \- Command line interface to keychains
.TP
.BR find\-generic\-password " [" \-a " account]"
.IR /Library/Keychains/ System.keychain
.B "No Ar here"
back\eslash \(aqquoted\(aq \(ti/x
`
	want = "security 1 name security - command line interface to keychains find-generic-password [-a account] /library/keychains/system.keychain no ar here back\\slash 'quoted' ~/x "
	if got := manText(man); got != want {
		t.Errorf("man:\n got %q\nwant %q", got, want)
	}
}

// -verify fetches each page once and names the strings their pages do not hold.
func TestVerify(t *testing.T) {
	fetched := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched[r.URL.Path]++
		switch r.URL.Path {
		case "/reg":
			_, _ = w.Write([]byte(`<p>Syntax: <code>reg add &lt;keyname&gt; [/v valuename] [/f]</code></p><p>HKLM&#92;Software</p>`))
		case "/wmi":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<td>Win32_Process</td><td>Win32_ShadowCopy</td>"))
		case "/header.h":
			// Plain text: the angle brackets are not tags, and what is between them stays.
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("#include <mach/mach.h>\nint task_for_pid(int a, int b);\n#if A > 1\n#endif\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	write := func(dir, name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.ReplaceAll(text, "URL", server.URL)), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	good := t.TempDir()
	// A string its page holds; one in another case; a command whose words the page
	// holds apart; a source that is no address.
	write(good, "a.tsv", "reg add\tURL/reg\nhklm\\software\tURL/reg\nreg add /v /f\tURL/reg\nlaunchctl load\tmacOS 15, man 1 launchctl\n")
	write(good, "b.tsv", "Win32_Process\tURL/wmi\n")
	var out bytes.Buffer
	if err := verify(good, "", server.Client(), &out); err != nil {
		t.Errorf("good: %v\n%s", err, out.String())
	}
	if want := "4 strings checked on 2 pages, 0 not there; 1 with a source that is not an address\n"; out.String() != want {
		t.Errorf("good: got %q, want %q", out.String(), want)
	}
	if fetched["/reg"] != 1 || fetched["/wmi"] != 1 {
		t.Errorf("pages fetched: %v", fetched)
	}

	bad := t.TempDir()
	// A string that is on no page, and commands of which a word is missing or is there
	// only as the start of a longer word (value in valuename).
	write(bad, "a.tsv", "Win32_Service\tURL/wmi\nWin32_Process\tURL/wmi\nreg add /s\tURL/reg\nreg add value\tURL/reg\n")
	out.Reset()
	err := verify(bad, "", server.Client(), &out)
	if err == nil || !strings.Contains(out.String(), `a.tsv: "Win32_Service" is not on `+server.URL+"/wmi\n") ||
		!strings.Contains(out.String(), `a.tsv: "reg add /s" is not on `) || strings.Contains(out.String(), `"Win32_Process"`) ||
		!strings.Contains(out.String(), `a.tsv: "reg add value" is not on `) ||
		!strings.Contains(out.String(), "4 strings checked on 2 pages, 3 not there") {
		t.Errorf("bad: %v\n%s", err, out.String())
	}

	// A file of plain text, and sources that are files of the macOS SDK: a manual page
	// and a header, read in the directory -sdk names.
	sdk := t.TempDir()
	for name, text := range map[string]string{
		"usr/share/man/man1/launchctl.1": ".Dd 1 October, 2014\n.Nm launchctl\n.It Xo Ar load | unload\n.Op Fl wF\n",
		"usr/include/util.h":             "int forkpty(int *, char *, struct termios *, struct winsize *);\n",
	} {
		file := filepath.Join(sdk, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	files := t.TempDir()
	write(files, "a.tsv", "task_for_pid\tURL/header.h\nmach/mach.h\tURL/header.h\nlaunchctl load -wF\tusr/share/man/man1/launchctl.1\n"+
		"forkpty\tusr/include/util.h\nopenpty\tusr/include/util.h\nlaunchctl load -x\tusr/share/man/man1/launchctl.1\n")
	out.Reset()
	err = verify(files, sdk, server.Client(), &out)
	if err == nil || !strings.Contains(out.String(), `a.tsv: "openpty" is not on usr/include/util.h`) ||
		!strings.Contains(out.String(), `a.tsv: "launchctl load -x" is not on usr/share/man/man1/launchctl.1`) ||
		!strings.Contains(out.String(), "6 strings checked on 3 pages, 2 not there; 0 with a source that is not an address\n") ||
		strings.Count(out.String(), "is not on") != 2 {
		t.Errorf("files: %v\n%s", err, out.String())
	}
	// Without -sdk they are counted and not read; a source that leaves the SDK is refused.
	out.Reset()
	if err := verify(files, "", server.Client(), &out); err != nil || !strings.Contains(out.String(), "2 strings checked on 1 pages, 0 not there; 4 with a source that is not an address\n") {
		t.Errorf("files without an SDK: %v\n%s", err, out.String())
	}
	outside := t.TempDir()
	write(outside, "a.tsv", "forkpty\t../usr/include/util.h\n")
	if err := verify(outside, sdk, server.Client(), &out); err == nil || !strings.Contains(err.Error(), "neither an address nor a path under the SDK") {
		t.Errorf("a path that leaves the SDK: %v", err)
	}
	missingFile := t.TempDir()
	write(missingFile, "a.tsv", "forkpty\tusr/include/gone.h\n")
	if err := verify(missingFile, sdk, server.Client(), &out); err == nil {
		t.Error("a file the SDK does not have: no error")
	}

	gone := t.TempDir()
	write(gone, "a.tsv", "Win32_Process\tURL/moved\n")
	if err := verify(gone, "", server.Client(), &out); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("a page that is not there: %v", err)
	}
	if err := verify(t.TempDir(), "", server.Client(), &out); err == nil {
		t.Error("no files: no error")
	}
}
