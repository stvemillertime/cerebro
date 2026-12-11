package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stvemillertime/cerebro/lists"
)

// minListName is the shortest name a built-in list may hold: a name of 1 to 3 bytes gives
// patterns of 3 bytes or fewer, which match by chance in any file, and a list rule fires
// on any one of its patterns.
const minListName = 4

// Every built-in list, read as --list reads it, holds only names of minListName bytes or
// more.
func TestBuiltInListsHoldNoShortNames(t *testing.T) {
	t.Parallel()
	for _, name := range listNames() {
		f, builtIn, err := openList(name)
		if err != nil || !builtIn {
			t.Fatalf("%s: built in %v, %v", name, builtIn, err)
		}
		names, _, err := readLines(f, builtIn)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var short []string
		for _, n := range names {
			if len(n) < minListName {
				short = append(short, n)
			}
		}
		if len(short) > 0 {
			t.Errorf("%s holds %d name(s) under %d bytes: %q", name, len(short), minListName, short)
		}
	}
}

// isIdentifier reports whether s can be the name of a function: letters, digits and
// underscores, not starting with a digit.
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

// Every built-in list is a file of one string a line that --list reads as it is written:
// it ends with a newline, no line is blank, starts with # (a comment in a built-in list)
// or has white space at its ends, and no string is there twice. A list of function names
// holds only what can be one: a name with its library in front (ntdll.dll!NtClose), a note
// of the documentation after it or a type in brackets is not a string that a file holds.
func TestBuiltInListsAreClean(t *testing.T) {
	t.Parallel()
	for _, name := range listNames() {
		raw, err := lists.FS.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasSuffix(raw, []byte("\n")) || bytes.HasSuffix(raw, []byte("\n\n")) {
			t.Errorf("%s does not end with one newline", name)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		names, _, err := readLines(bytes.NewReader(raw), true) // as a built-in list is read: a line that starts with # is a comment
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(names) != len(lines) {
			t.Errorf("%s: %d of its %d lines are read (a blank line, or one that starts with #)", name, len(names), len(lines))
		}
		functions := strings.Contains(name, "_functions") || name == "z_all_custom_apis"
		seen := map[string]bool{}
		for i, n := range names {
			if seen[n] {
				t.Errorf("%s holds %q twice", name, n)
			}
			seen[n] = true
			if i < len(lines) && lines[i] != n {
				t.Errorf("%s line %d is %q and is read as %q", name, i+1, lines[i], n)
			}
			if functions && !isIdentifier(n) {
				t.Errorf("%s line %d, %q, is not the name of a function", name, i+1, n)
			}
		}
	}
}

// The lists of Windows functions hold names as libraries export them, LoadLibraryA and not
// LoadLibrary, so that a hash of a name is the value that code which resolves functions
// by hash holds. The values are the constants of Stephen Fewer's ReflectiveLoader.h
// (LOADLIBRARYA_HASH 0xEC0E4E8E, GETPROCADDRESS_HASH 0x7C0DFCAA, with HASH_KEY 13),
// https://github.com/stephenfewer/ReflectiveDLLInjection/blob/master/dll/src/ReflectiveLoader.h
func TestWindowsListsHoldExportNames(t *testing.T) {
	code, out, errOut := run("", "gen", "--list", "windows_dll_functions", "-t", "hash(ror13)", "--validate", "none", "-q")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	for _, want := range []string{
		"$LoadLibraryA_hash_ror13 = { 8e 4e 0e ec }",
		"$GetProcAddress_hash_ror13 = { aa fc 0d 7c }",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("--list windows_dll_functions -t hash(ror13) lacks %s", want)
		}
	}
	if strings.Contains(out, "$LoadLibrary_hash") {
		t.Error("windows_dll_functions holds LoadLibrary, which no library exports")
	}
}

// The lists of Windows strings that are not names of functions hold the strings that the
// documentation of Microsoft names, as it writes them: SE_DEBUG_NAME is "SeDebugPrivilege"
// (Privilege Constants), the Run key is Software\Microsoft\Windows\CurrentVersion\Run
// (Run and RunOnce Registry Keys), a pipe is \\.\pipe\name (Pipe Names). A string of
// such a list is text that a rule can hold as it is: printable ASCII with no tab.
func TestWindowsStringLists(t *testing.T) {
	_, listed, _ := run("", "list", "--json")
	for name, want := range map[string][]string{
		"windows_privilege_names": {"SeDebugPrivilege", "SeLoadDriverPrivilege", "SeImpersonatePrivilege", "SeTcbPrivilege"},
		"windows_registry_keys": {`Software\Microsoft\Windows\CurrentVersion\Run`, `Software\Microsoft\Windows\CurrentVersion\RunOnce`,
			`System\CurrentControlSet\Services`, "HKEY_LOCAL_MACHINE", "AppInit_DLLs"},
		"windows_system_paths":   {`\\.\pipe\`, `\\.\PhysicalDrive0`, "%APPDATA%", "%USERPROFILE%"},
		"windows_shell_commands": {"vssadmin delete shadows", "schtasks /create", "reg add", "wevtutil cl"},
		"windows_wmi_classes":    {"Win32_Process", "Win32_ShadowCopy", `root\cimv2`, "__EventFilter"},
		"windows_com_progids":    {"WScript.Shell", "Schedule.Service", "MSXML2.XMLHTTP", "Scripting.FileSystemObject"},
	} {
		if !strings.Contains(listed, `"`+name+`"`) {
			t.Errorf("cerebro list --json does not name %s", name)
		}
		listHolds(t, name, want)
	}
	// A path goes into a rule with each backslash doubled, as YARA writes one.
	code, out, errOut := run("", "gen", "--list", "windows_system_paths", "-t", "xor", "--validate", "none", "-q")
	if want := `"\\\\.\\pipe\\" xor(1-255)`; code != ExitOK || !strings.Contains(out, want) {
		t.Errorf("--list windows_system_paths -t xor: exit %d, no %s\n%s", code, want, errOut)
	}
}

// listHolds checks a built-in list of strings: 30 or more, printable ASCII, and with the
// strings given among them.
func listHolds(t *testing.T, name string, want []string) {
	t.Helper()
	raw, err := lists.FS.ReadFile(name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	lines, _, err := readLines(bytes.NewReader(raw), true)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if len(lines) < 30 {
		t.Errorf("%s holds only %d strings", name, len(lines))
	}
	have := map[string]bool{}
	for _, line := range lines {
		have[line] = true
		for i := 0; i < len(line); i++ {
			if line[i] < ' ' || line[i] > '~' {
				t.Errorf("%s: %q is not printable ASCII", name, line)
				break
			}
		}
	}
	for _, w := range want {
		if !have[w] {
			t.Errorf("%s does not hold %s", name, w)
		}
	}
}

// The lists for macOS hold what Apple's documentation names: the functions that load
// code, reach another process, read the keychain and watch the keyboard; the paths a
// program is started from; the commands that start, sign and hide one.
func TestMacosLists(t *testing.T) {
	_, listed, _ := run("", "list", "--json")
	for name, want := range map[string][]string{
		"macos_api_functions": {"task_for_pid", "mach_vm_write", "thread_create_running", "NSCreateObjectFileImageFromMemory",
			"_dyld_get_image_name", "dlsym", "ptrace", "posix_spawn", "sysctlbyname", "SecKeychainFindGenericPassword",
			"SecItemCopyMatching", "AuthorizationExecuteWithPrivileges", "CGEventTapCreate", "CGWindowListCreateImage",
			"AXIsProcessTrusted", "SMLoginItemSetEnabled", "method_exchangeImplementations", "IOServiceGetMatchingService",
			"execvp", "execvP"},
		"macos_system_paths": {"/Library/LaunchDaemons", "/Library/LaunchAgents", "~/Library/LaunchAgents", "DYLD_INSERT_LIBRARIES",
			"@executable_path", "com.apple.quarantine", "/Library/Keychains/System.keychain", "/etc/sudoers", "Contents/MacOS"},
		"macos_shell_commands": {"launchctl load", "osascript -e", "do shell script", "with administrator privileges",
			"security find-generic-password", "security dump-keychain", "xattr -d", "spctl --global-disable", "csrutil disable",
			"defaults write", "dscl . -create", "tmutil deletelocalsnapshots", "chflags hidden", "codesign --force"},
	} {
		if !strings.Contains(listed, `"`+name+`"`) {
			t.Errorf("cerebro list --json does not name %s", name)
		}
		listHolds(t, name, want)
	}
	// With --macho a rule of a list asks for a Mach-O file, thin or universal.
	code, out, errOut := run("", "gen", "--list", "macos_system_paths", "-t", "xor", "--macho", "--validate", "none", "-q")
	if code != ExitOK || !strings.Contains(out, `"DYLD_INSERT_LIBRARIES" xor(1-255)`) ||
		!strings.Contains(out, "uint32be(0) == 0xfeedfacf") || !strings.Contains(out, "uint32be(0) == 0xcafebabe") {
		t.Errorf("--list macos_system_paths -t xor --macho: exit %d\n%s", code, errOut)
	}
}

// The lists for Linux and network devices are built in and hold 40 strings or more.
func TestLinuxLists(t *testing.T) {
	_, listed, _ := run("", "list", "--json")
	for _, name := range []string{"linux_system_paths", "linux_shell_commands", "busybox_applets", "linux_syscalls", "linux_libc_functions"} {
		if !strings.Contains(listed, `"`+name+`"`) {
			t.Errorf("cerebro list --json does not name %s", name)
		}
		raw, err := lists.FS.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		names, _, err := readLines(bytes.NewReader(raw), true)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(names) < 40 {
			t.Errorf("%s holds only %d strings", name, len(names))
		}
	}
	// A list runs under the preset it is meant for, which keeps the names long enough to
	// be told from chance and drops the rest.
	code, out, errOut := run("", "gen", "--list", "busybox_applets", "-t", "xor", "--preset", "edge", "--validate", "none", "-q")
	if code != ExitOK || !strings.Contains(out, `"dnsdomainname" xor`) || strings.Contains(out, `"wget" xor`) {
		t.Errorf("--list busybox_applets --preset edge: exit %d\n%s", code, errOut)
	}
	if _, out, _ := run("", "gen", "--list", "busybox_applets", "-t", "xor", "--validate", "none", "-q"); !strings.Contains(out, `"wget" xor`) {
		t.Error("--list busybox_applets without the preset drops wget")
	}
	// The lists of functions hold the names the Linux manual has: the system calls of
	// syscalls(2), and in the C library the calls that load, map, trace and run.
	for name, want := range map[string][]string{
		"linux_syscalls":       {"execve", "ptrace", "memfd_create", "process_vm_writev", "init_module", "io_uring_setup"},
		"linux_libc_functions": {"dlsym", "dlopen", "mprotect", "ptrace", "prctl", "memfd_create", "execve", "getaddrinfo"},
	} {
		raw, err := lists.FS.ReadFile(name + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !bytes.Contains(raw, []byte("\n"+w+"\n")) {
				t.Errorf("%s does not hold %s", name, w)
			}
		}
	}
	code, out, errOut = run("", "gen", "--list", "linux_syscalls", "-t", "xor", "--preset", "edge", "--validate", "none", "-q")
	if code != ExitOK || !strings.Contains(out, `"process_vm_writev" xor`) || strings.Contains(out, `"fork" xor`) {
		t.Errorf("--list linux_syscalls --preset edge: exit %d\n%s", code, errOut)
	}
}
