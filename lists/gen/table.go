package main

// windowsLists is every list this command writes. A list is the functions of its
// namespaces of the Win32 metadata; also holds the names its documentation groups with
// them that the metadata files under another namespace, or leaves out and a .def file
// has. The lists of the native API and of the kernel are the exports of libraries.
var windowsLists = []list{
	{name: "windows_console_functions", namespaces: []string{"System.Console"}},
	{name: "windows_dll_functions", namespaces: []string{"System.LibraryLoader"},
		also: "QueryOptionalDelayLoadedAPI"},
	{name: "windows_dns_functions", namespaces: []string{"NetworkManagement.Dns"},
		also: "DnsRecordListFree DnsValidateServerStatus"},
	{name: "windows_handle_functions",
		also: "CloseHandle CompareObjectHandles DuplicateHandle GetHandleInformation SetHandleInformation"},
	{name: "windows_iphelper_functions", namespaces: []string{"NetworkManagement.IpHelper"},
		also: `AllocateAndGetTcpExTableFromStack AllocateAndGetUdpExTableFromStack
			CancelSecurityHealthChangeNotify NotifySecurityHealthChange ParseNetworkString
			RtlEthernetAddressToStringA RtlEthernetAddressToStringW RtlEthernetStringToAddressA
			RtlEthernetStringToAddressW RtlIpv4AddressToStringA RtlIpv4AddressToStringExA
			RtlIpv4AddressToStringExW RtlIpv4AddressToStringW RtlIpv4StringToAddressA
			RtlIpv4StringToAddressExA RtlIpv4StringToAddressExW RtlIpv4StringToAddressW
			RtlIpv6AddressToStringA RtlIpv6AddressToStringExA RtlIpv6AddressToStringExW
			RtlIpv6AddressToStringW RtlIpv6StringToAddressA RtlIpv6StringToAddressExA
			RtlIpv6StringToAddressExW RtlIpv6StringToAddressW`},
	// The metadata files these with the file functions (Storage.FileSystem).
	{name: "windows_kernel_transaction_manager_functions",
		also: `CommitComplete CommitEnlistment CommitTransaction CommitTransactionAsync
			CreateEnlistment CreateResourceManager CreateTransaction CreateTransactionManager
			GetCurrentClockTransactionManager GetEnlistmentId GetEnlistmentRecoveryInformation
			GetNotificationResourceManager GetNotificationResourceManagerAsync GetTransactionId
			GetTransactionInformation GetTransactionManagerId OpenEnlistment OpenResourceManager
			OpenTransaction OpenTransactionManager OpenTransactionManagerById PrePrepareComplete
			PrePrepareEnlistment PrepareComplete PrepareEnlistment ReadOnlyEnlistment
			RecoverEnlistment RecoverResourceManager RecoverTransactionManager
			RenameTransactionManager RollbackComplete RollbackEnlistment RollbackTransaction
			RollbackTransactionAsync RollforwardTransactionManager SetEnlistmentRecoveryInformation
			SetResourceManagerCompletionPort SetTransactionInformation SinglePhaseReject`},
	{name: "windows_memory_management_functions", namespaces: []string{"System.Memory"},
		also: `CreateEnclave GetMappedFileNameA GetMappedFileNameW GetPhysicallyInstalledSystemMemory
			GetProcessDEPPolicy GetSystemDEPPolicy GlobalMemoryStatus GlobalMemoryStatusEx
			InitializeEnclave IsEnclaveTypeSupported LoadEnclaveData ReadProcessMemory
			SetProcessDEPPolicy WriteProcessMemory`},
	{name: "windows_p2p_groupingapi_functions", namespaces: []string{"NetworkManagement.P2P"}, prefix: "PeerGroup"},
	{name: "windows_pipe_functions", namespaces: []string{"System.Pipes"}},
	{name: "windows_process_and_thread_functions", namespaces: []string{"System.Threading", "System.JobObjects"},
		also: `BindIoCompletionCallback CreateDispatcherQueueController FreeEnvironmentStringsA
			FreeEnvironmentStringsW GetAutoRotationState GetCommandLineA GetCommandLineW
			GetDisplayAutoRotationPreferences GetEnvironmentStrings GetEnvironmentVariableA
			GetEnvironmentVariableW GetLogicalProcessorInformation GetLogicalProcessorInformationEx
			GetProcessWorkingSetSizeEx GetProcessorSystemCycleTime GetSystemCpuSetInformation
			IsWow64Message NeedCurrentDirectoryForExePathA NeedCurrentDirectoryForExePathW
			NtGetCurrentProcessorNumber QueryIdleProcessorCycleTime QueryIdleProcessorCycleTimeEx
			QueryProcessCycleTime QueryThreadCycleTime SetDisplayAutoRotationPreferences
			SetEnvironmentVariableA SetEnvironmentVariableW SetProcessWorkingSetSizeEx
			ZwQueryInformationProcess`},
	{name: "windows_registry_functions", namespaces: []string{"System.Registry"},
		also: `GetPrivateProfileIntA GetPrivateProfileIntW GetPrivateProfileSectionA
			GetPrivateProfileSectionNamesA GetPrivateProfileSectionNamesW GetPrivateProfileSectionW
			GetPrivateProfileStringA GetPrivateProfileStringW GetPrivateProfileStructA
			GetPrivateProfileStructW GetProfileIntA GetProfileIntW GetProfileSectionA
			GetProfileSectionW GetProfileStringA GetProfileStringW WritePrivateProfileSectionA
			WritePrivateProfileSectionW WritePrivateProfileStringA WritePrivateProfileStringW
			WritePrivateProfileStructA WritePrivateProfileStructW WriteProfileSectionA
			WriteProfileSectionW WriteProfileStringA WriteProfileStringW`},
	{name: "windows_remoteprocedurecall_rpc_functions", namespaces: []string{"System.Rpc"},
		also: "RpcDiagnoseError"},
	{name: "windows_service_functions", namespaces: []string{"System.Services"},
		also: "InstallELAMCertificateInfo NotifyServiceStatusChange"},
	{name: "windows_system_information_functions", namespaces: []string{"System.SystemInformation"},
		also: `ApiSetQueryApiSetPresence CeipIsOptedIn DnsHostnameToComputerNameA
			DnsHostnameToComputerNameW ExpandEnvironmentStringsA ExpandEnvironmentStringsW
			GetComputerNameA GetComputerNameW GetComputerObjectNameA GetComputerObjectNameW
			GetCurrentHwProfileA GetCurrentHwProfileW GetFirmwareEnvironmentVariableA
			GetFirmwareEnvironmentVariableExA GetFirmwareEnvironmentVariableExW
			GetFirmwareEnvironmentVariableW GetSystemRegistryQuota GetUserNameA GetUserNameExA
			GetUserNameExW GetUserNameW IsNativeVhdBoot IsProcessorFeaturePresent
			NtQuerySystemInformation QueryPerformanceCounter QueryPerformanceFrequency
			RtlGetSuiteMask SetFirmwareEnvironmentVariableA SetFirmwareEnvironmentVariableExA
			SetFirmwareEnvironmentVariableExW SetFirmwareEnvironmentVariableW TranslateNameA
			TranslateNameW`},
	{name: "windows_time_functions", namespaces: []string{"System.Time"},
		also: `CompareFileTime ConvertAuxiliaryCounterToPerformanceCounter
			ConvertPerformanceCounterToAuxiliaryCounter DosDateTimeToFileTime FileTimeToDosDateTime
			FileTimeToLocalFileTime GetFileTime GetLocalTime GetSystemTime GetSystemTimeAdjustment
			GetSystemTimeAdjustmentPrecise GetSystemTimeAsFileTime GetSystemTimePreciseAsFileTime
			GetSystemTimes GetTickCount GetTickCount64 LocalFileTimeToFileTime NtQuerySystemTime
			QueryAuxiliaryCounterFrequency QueryInterruptTime QueryInterruptTimePrecise
			QueryUnbiasedInterruptTime QueryUnbiasedInterruptTimePrecise RtlLocalTimeToSystemTime
			RtlTimeToSecondsSince1970 SetFileTime SetLocalTime SetSystemTime SetSystemTimeAdjustment
			SetSystemTimeAdjustmentPrecise TimeProvClose TimeProvCommand TimeProvOpen`},
	{name: "windows_webdav_functions", namespaces: []string{"NetworkManagement.WebDav"}},
	{name: "windows_webservicesapi_functions", namespaces: []string{"Networking.WindowsWebServices"}},
	{name: "windows_websocket_functions", namespaces: []string{"Networking.WebSocket"}},
	{name: "windows_winfilteringplatform_functions", namespaces: []string{"NetworkManagement.WindowsFilteringPlatform"}},
	{name: "windows_winhttp_functions", namespaces: []string{"Networking.WinHttp"}},
	{name: "windows_wininet_functions", namespaces: []string{"Networking.WinInet"},
		also: "InternetDeInitializeAutoProxyDll InternetGetProxyInfo"},
	{name: "windows_wnet_functions", namespaces: []string{"NetworkManagement.WNet"},
		also: "WNetRestoreConnectionW"},
	{name: "windows_ws2_functions", namespaces: []string{"Networking.WinSock"}},

	// What a program does to a system, by area.
	{name: "windows_activedirectory_functions", namespaces: []string{"Networking.ActiveDirectory", "Networking.Ldap"}},
	// The functions of ntdll that the others end in, which is where a program that
	// silences tracing patches.
	{name: "windows_amsi_etw_functions", namespaces: []string{"System.Antimalware", "System.Diagnostics.Etw"},
		also: `EtwEventActivityIdControl EtwEventEnabled EtwEventProviderEnabled EtwEventRegister
			EtwEventSetInformation EtwEventUnregister EtwEventWrite EtwEventWriteEndScenario
			EtwEventWriteEx EtwEventWriteFull EtwEventWriteNoRegistration EtwEventWriteStartScenario
			EtwEventWriteString EtwEventWriteTransfer EtwNotificationRegister EtwRegisterTraceGuidsA
			EtwRegisterTraceGuidsW NtTraceControl NtTraceEvent`},
	{name: "windows_clipboard_dde_functions", namespaces: []string{"System.DataExchange"}},
	{name: "windows_com_urlmon_functions", namespaces: []string{"System.Com", "System.Com.StructuredStorage", "System.Com.Urlmon"}},
	{name: "windows_credential_lsa_functions", namespaces: []string{"Security.Authentication.Identity", "Security.Credentials"}},
	{name: "windows_cryptography_functions", namespaces: []string{"Security.Cryptography", "Security.Cryptography.Catalog", "Security.Cryptography.Sip", "Security.WinTrust"}},
	{name: "windows_debug_functions", namespaces: []string{"System.Diagnostics.Debug", "System.Diagnostics.ProcessSnapshotting"}},
	{name: "windows_device_setup_functions", namespaces: []string{"Devices.DeviceAndDriverInstallation"}},
	{name: "windows_eventlog_functions", namespaces: []string{"System.EventLog"}},
	{name: "windows_file_functions", namespaces: []string{"Storage.FileSystem", "System.IO"}},
	{name: "windows_gdi_functions", namespaces: []string{"Graphics.Gdi"}},
	{name: "windows_keyboard_mouse_functions", namespaces: []string{"UI.Input", "UI.Input.KeyboardAndMouse"}},
	{name: "windows_multimedia_functions", namespaces: []string{"Media.Audio", "Media.Multimedia"}},
	{name: "windows_netmanagement_functions", namespaces: []string{"NetworkManagement.NetManagement"}},
	{name: "windows_remotedesktop_functions", namespaces: []string{"System.RemoteDesktop"}},
	{name: "windows_security_token_functions", namespaces: []string{"Security", "Security.Authorization"}},
	{name: "windows_shell_functions", namespaces: []string{"UI.Shell"}},
	{name: "windows_shutdown_restart_functions", namespaces: []string{"System.RestartManager", "System.Shutdown"}},
	// The metadata has these as kernel32 exports them (K32EnumProcesses); psapi exports
	// them under the names without K32.
	{name: "windows_toolhelp_psapi_functions", namespaces: []string{"System.Diagnostics.ToolHelp", "System.ProcessStatus"},
		also: `EmptyWorkingSet EnumDeviceDrivers EnumPageFilesA EnumPageFilesW EnumProcessModules
			EnumProcessModulesEx EnumProcesses GetDeviceDriverBaseNameA GetDeviceDriverBaseNameW
			GetDeviceDriverFileNameA GetDeviceDriverFileNameW GetMappedFileNameA GetMappedFileNameW
			GetModuleBaseNameA GetModuleBaseNameW GetModuleFileNameExA GetModuleFileNameExW
			GetModuleInformation GetPerformanceInfo GetProcessImageFileNameA GetProcessImageFileNameW
			GetProcessMemoryInfo GetWsChanges GetWsChangesEx InitializeProcessForWsWatch
			QueryWorkingSet QueryWorkingSetEx`},
	{name: "windows_window_message_functions", namespaces: []string{"System.StationsAndDesktops", "UI.WindowsAndMessaging"}},

	// The native API: what ntdll exports. A system call is there twice, as Nt and as Zw,
	// and the Zw names have a list of their own, with those the kernel exports to drivers.
	{name: "windows_ntapi_undoc_functions", libraries: []string{"ntdll"}, without: "Zw"},
	{name: "windows_zw_functions", libraries: []string{"ntdll", "ntoskrnl"}, prefix: "Zw"},
	// What a driver imports: the exports of the kernel and of the hardware abstraction layer.
	// The 64-bit .def file of ntoskrnl has SeAuditTransactionStateChange without its S.
	{name: "windows_kernel_driver_functions", libraries: []string{"ntoskrnl", "hal"},
		not: "eAuditTransactionStateChange"},

	// Strings that are not names of functions. The privilege names are the SE_…_NAME
	// constants of winnt.h and ntsecapi.h. The registry keys are the REGSTR_PATH_
	// constants of regstr.h that are a path under a root key, with the keys and the
	// value names of its file of sources. The rest are selections, each string with its
	// page in lists/sources.
	{name: "windows_privilege_names", constName: "SE_*_NAME"},
	{name: "windows_registry_keys", sourced: true, constName: "REGSTR_PATH_*",
		constValue: `(?i)^(Software|System|Hardware)\\.`},
	{name: "windows_com_progids", sourced: true},
	{name: "windows_shell_commands", sourced: true},
	{name: "windows_system_paths", sourced: true},
	{name: "windows_wmi_classes", sourced: true},

	// Across the areas: the functions the rules of capa look for.
	{name: "windows_capability_functions", capa: true},
}

// linuxLists are the lists of Linux functions, from the Linux manual pages.
var linuxLists = []list{
	// Every name of the table of syscalls(2), of every processor and every version
	// of the kernel.
	{name: "linux_syscalls", syscalls: true},

	// What a program calls in the C library to do something to a system. The selection
	// is ours, with every function that the rules of capa name; each name has a page in
	// section 2 or 3. The functions for strings, numbers and buffered files are not
	// here unless capa names them: every program has those.
	{name: "linux_libc_functions", manual: true, capa: true, also: `
		fork vfork clone clone3 execve execveat execv execvp execvpe execl execlp execle fexecve
		system popen pclose posix_spawn posix_spawnp daemon setsid setpgid getpgid
		kill tgkill killpg waitpid wait4 waitid prctl ptrace personality
		unshare setns chroot pivot_root nice setpriority sched_setaffinity
		setuid setgid seteuid setegid setreuid setregid setresuid setresgid setgroups initgroups
		getuid geteuid getgid getegid capset capget
		mmap mprotect munmap mremap madvise mlock mlockall memfd_create
		process_vm_readv process_vm_writev shm_open shm_unlink shmget shmat
		dlopen dlsym dlclose dladdr dl_iterate_phdr dlvsym
		init_module finit_module delete_module kexec_load
		perf_event_open seccomp userfaultfd keyctl add_key request_key
		open openat creat unlink unlinkat rename renameat renameat2 remove rmdir mkdir
		chmod fchmod fchmodat chown fchown lchown truncate ftruncate
		readlink readlinkat symlink link mknod mkfifo mount umount umount2
		opendir readdir readdir_r scandir closedir getdents64 nftw
		stat lstat fstat statfs statvfs access faccessat utime utimes utimensat futimens
		inotify_init inotify_init1 inotify_add_watch fanotify_init fanotify_mark
		flock fcntl ioctl dup2 dup3 pipe pipe2 sendfile splice
		setxattr getxattr listxattr removexattr
		name_to_handle_at open_by_handle_at
		socket connect bind listen accept accept4 send sendto sendmsg recv recvfrom recvmsg
		setsockopt getsockopt getsockname getpeername shutdown socketpair
		gethostbyname gethostbyname_r gethostbyaddr getaddrinfo getnameinfo freeaddrinfo
		inet_addr inet_aton inet_ntoa inet_pton inet_ntop getifaddrs if_nametoindex
		res_init res_query getservbyname
		openpty forkpty login_tty posix_openpt grantpt unlockpt ptsname ptsname_r
		tcgetattr tcsetattr isatty ttyname
		sleep usleep nanosleep alarm setitimer timerfd_create clock_gettime gettimeofday
		getenv setenv putenv unsetenv clearenv secure_getenv
		uname sysinfo gethostname sethostname getdomainname getpid getppid gettid
		getpwnam getpwuid getpwent getspnam getgrnam getgrgid getlogin getlogin_r
		sysconf getrlimit setrlimit prlimit
		signal sigaction sigprocmask raise
		crypt crypt_r getrandom getentropy srand srandom
		pthread_create pthread_join pthread_detach pthread_kill pthread_setname_np
		select poll epoll_create epoll_create1 epoll_ctl epoll_wait eventfd signalfd
		pidfd_open pidfd_getfd pidfd_send_signal process_madvise kcmp
		syscall reboot sync syslog openlog klogctl acct swapon swapoff quotactl
		iopl ioperm modify_ldt atexit abort _exit`},
}

// macosLists are the lists for macOS. Each string is in its file of lists/sources beside
// the file that holds it: a file of Apple's open source at a tag, a page of Apple's
// documentation, or a manual page or header of the macOS SDK.
var macosLists = []list{
	{name: "macos_api_functions", sourced: true, cased: true},
	{name: "macos_shell_commands", sourced: true},
	{name: "macos_system_paths", sourced: true},
}

// allLists is every list the generator writes.
func allLists() []list {
	return append(append(append([]list{}, windowsLists...), linuxLists...), macosLists...)
}
