package main

// windowsLists is every list this command writes. A list is the functions of its
// namespaces of the Win32 metadata; also holds the names its documentation groups with
// them that the metadata files under another namespace, or leaves out and a .def file
// has.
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
}
