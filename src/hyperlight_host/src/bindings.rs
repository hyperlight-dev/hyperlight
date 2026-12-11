windows_core::link!("kernel32.dll" "system" fn AssignProcessToJobObject(hjob : HANDLE, hprocess : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CloseHandle(hobject : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CreateFileMappingA(hfile : HANDLE, lpfilemappingattributes : LPSECURITY_ATTRIBUTES, flprotect : DWORD, dwmaximumsizehigh : DWORD, dwmaximumsizelow : DWORD, lpname : windows_core::PCSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateFileMappingW(hfile : HANDLE, lpfilemappingattributes : LPSECURITY_ATTRIBUTES, flprotect : DWORD, dwmaximumsizehigh : DWORD, dwmaximumsizelow : DWORD, lpname : windows_core::PCWSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateJobObjectA(lpjobattributes : LPSECURITY_ATTRIBUTES, lpname : windows_core::PCSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateProcessW(lpapplicationname : windows_core::PCWSTR, lpcommandline : windows_core::PWSTR, lpprocessattributes : LPSECURITY_ATTRIBUTES, lpthreadattributes : LPSECURITY_ATTRIBUTES, binherithandles : windows_core::BOOL, dwcreationflags : DWORD, lpenvironment : LPVOID, lpcurrentdirectory : windows_core::PCWSTR, lpstartupinfo : LPSTARTUPINFOW, lpprocessinformation : LPPROCESS_INFORMATION) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CreateToolhelp32Snapshot(dwflags : DWORD, th32processid : DWORD) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn FlushInstructionCache(hprocess : HANDLE, lpbaseaddress : LPCVOID, dwsize : SIZE_T) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn FreeLibrary(hlibmodule : HMODULE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetCurrentProcess() -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn GetModuleHandleA(lpmodulename : windows_core::PCSTR) -> HMODULE);
windows_core::link!("kernel32.dll" "system" fn GetProcAddress(hmodule : HMODULE, lpprocname : windows_core::PCSTR) -> FARPROC);
windows_core::link!("advapi32.dll" "system" fn InitializeSecurityDescriptor(psecuritydescriptor : PSECURITY_DESCRIPTOR, dwrevision : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn IsProcessInJob(processhandle : HANDLE, jobhandle : HANDLE, result : PBOOL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn LoadLibraryExA(lplibfilename : windows_core::PCSTR, hfile : HANDLE, dwflags : DWORD) -> HMODULE);
windows_core::link!("kernel32.dll" "system" fn MapViewOfFile(hfilemappingobject : HANDLE, dwdesiredaccess : DWORD, dwfileoffsethigh : DWORD, dwfileoffsetlow : DWORD, dwnumberofbytestomap : SIZE_T) -> LPVOID);
windows_core::link!("api-ms-win-core-memory-l1-1-6.dll" "system" fn MapViewOfFile3(filemapping : HANDLE, process : HANDLE, baseaddress : PVOID, offset : ULONG64, viewsize : SIZE_T, allocationtype : ULONG, pageprotection : ULONG, extendedparameters : *mut MEM_EXTENDED_PARAMETER, parametercount : ULONG) -> PVOID);
windows_core::link!("api-ms-win-core-memory-l1-1-5.dll" "system" fn MapViewOfFileNuma2(filemappinghandle : HANDLE, processhandle : HANDLE, offset : ULONG64, baseaddress : PVOID, viewsize : SIZE_T, allocationtype : ULONG, pageprotection : ULONG, preferrednode : ULONG) -> PVOID);
windows_core::link!("kernel32.dll" "system" fn Process32First(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn Process32Next(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ReadProcessMemory(hprocess : HANDLE, lpbaseaddress : LPCVOID, lpbuffer : LPVOID, nsize : SIZE_T, lpnumberofbytesread : *mut SIZE_T) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn SetInformationJobObject(hjob : HANDLE, jobobjectinformationclass : JOBOBJECTINFOCLASS, lpjobobjectinformation : LPVOID, cbjobobjectinformationlength : DWORD) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn SetSecurityDescriptorDacl(psecuritydescriptor : PSECURITY_DESCRIPTOR, bdaclpresent : windows_core::BOOL, pdacl : PACL, bdacldefaulted : windows_core::BOOL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn TerminateJobObject(hjob : HANDLE, uexitcode : UINT) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn UnmapViewOfFile(lpbaseaddress : LPCVOID) -> windows_core::BOOL);
windows_core::link!("api-ms-win-core-memory-l1-1-5.dll" "system" fn UnmapViewOfFile2(process : HANDLE, baseaddress : PVOID, unmapflags : ULONG) -> windows_core::BOOL);
windows_core::link!("api-ms-win-core-memory-l1-1-6.dll" "system" fn VirtualAlloc2(process : HANDLE, baseaddress : PVOID, size : SIZE_T, allocationtype : ULONG, pageprotection : ULONG, extendedparameters : *mut MEM_EXTENDED_PARAMETER, parametercount : ULONG) -> PVOID);
windows_core::link!("kernel32.dll" "system" fn VirtualFree(lpaddress : LPVOID, dwsize : SIZE_T, dwfreetype : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn VirtualProtect(lpaddress : LPVOID, dwsize : SIZE_T, flnewprotect : DWORD, lpfloldprotect : PDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn VirtualProtectEx(hprocess : HANDLE, lpaddress : LPVOID, dwsize : SIZE_T, flnewprotect : DWORD, lpfloldprotect : PDWORD) -> windows_core::BOOL);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvCancelRunVirtualProcessor(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, flags : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvCreatePartition(partition : *mut WHV_PARTITION_HANDLE) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvCreateVirtualProcessor(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, flags : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvDeletePartition(partition : WHV_PARTITION_HANDLE) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvDeleteVirtualProcessor(partition : WHV_PARTITION_HANDLE, vpindex : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvGetCapability(capabilitycode : WHV_CAPABILITY_CODE, capabilitybuffer : *mut core::ffi::c_void, capabilitybuffersizeinbytes : UINT32, writtensizeinbytes : *mut UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvGetPartitionProperty(partition : WHV_PARTITION_HANDLE, propertycode : WHV_PARTITION_PROPERTY_CODE, propertybuffer : *mut core::ffi::c_void, propertybuffersizeinbytes : UINT32, writtensizeinbytes : *mut UINT32) -> windows_core::HRESULT);
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
windows_core::link!("winhvplatform.dll" "system" fn WHvGetVirtualProcessorInterruptControllerState2(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, state : *mut core::ffi::c_void, statesize : UINT32, writtensize : *mut UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvGetVirtualProcessorRegisters(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, registernames : *const WHV_REGISTER_NAME, registercount : UINT32, registervalues : *mut WHV_REGISTER_VALUE) -> windows_core::HRESULT);
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
windows_core::link!("winhvplatform.dll" "system" fn WHvGetVirtualProcessorXsaveState(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, buffer : *mut core::ffi::c_void, buffersizeinbytes : UINT32, byteswritten : *mut UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvMapGpaRange(partition : WHV_PARTITION_HANDLE, sourceaddress : *const core::ffi::c_void, guestaddress : WHV_GUEST_PHYSICAL_ADDRESS, sizeinbytes : UINT64, flags : WHV_MAP_GPA_RANGE_FLAGS) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvRequestInterrupt(partition : WHV_PARTITION_HANDLE, interrupt : *const WHV_INTERRUPT_CONTROL, interruptcontrolsize : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvRunVirtualProcessor(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, exitcontext : *mut core::ffi::c_void, exitcontextsizeinbytes : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvSetPartitionProperty(partition : WHV_PARTITION_HANDLE, propertycode : WHV_PARTITION_PROPERTY_CODE, propertybuffer : *const core::ffi::c_void, propertybuffersizeinbytes : UINT32) -> windows_core::HRESULT);
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
windows_core::link!("winhvplatform.dll" "system" fn WHvSetVirtualProcessorInterruptControllerState2(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, state : *const core::ffi::c_void, statesize : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvSetVirtualProcessorRegisters(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, registernames : *const WHV_REGISTER_NAME, registercount : UINT32, registervalues : *const WHV_REGISTER_VALUE) -> windows_core::HRESULT);
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
windows_core::link!("winhvplatform.dll" "system" fn WHvSetVirtualProcessorXsaveState(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, buffer : *const core::ffi::c_void, buffersizeinbytes : UINT32) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvSetupPartition(partition : WHV_PARTITION_HANDLE) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvTranslateGva(partition : WHV_PARTITION_HANDLE, vpindex : UINT32, gva : WHV_GUEST_VIRTUAL_ADDRESS, translateflags : WHV_TRANSLATE_GVA_FLAGS, translationresult : *mut WHV_TRANSLATE_GVA_RESULT, gpa : *mut WHV_GUEST_PHYSICAL_ADDRESS) -> windows_core::HRESULT);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
windows_core::link!("winhvplatform.dll" "system" fn WHvUnmapGpaRange(partition : WHV_PARTITION_HANDLE, guestaddress : WHV_GUEST_PHYSICAL_ADDRESS, sizeinbytes : UINT64) -> windows_core::HRESULT);
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ACL {
    pub AclRevision: BYTE,
    pub Sbz1: BYTE,
    pub AclSize: WORD,
    pub AceCount: WORD,
    pub Sbz2: WORD,
}
pub type BYTE = u8;
pub type CHAR = i8;
pub const CREATE_SUSPENDED: i32 = 4;
pub type DWORD = u32;
pub type DWORD64 = u64;
#[cfg(target_arch = "x86")]
pub type FARPROC = Option<unsafe extern "system" fn() -> i32>;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type FARPROC = Option<unsafe extern "system" fn() -> INT_PTR>;
pub const FILE_MAP_ALL_ACCESS: i32 = 983071;
pub const FILE_MAP_READ: i32 = 4;
pub type HANDLE = *mut core::ffi::c_void;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HINSTANCE__ {
    pub unused: i32,
}
pub type HMODULE = *mut HINSTANCE__;
pub type INT_PTR = isize;
pub const INVALID_HANDLE_VALUE: HANDLE = -1 as _;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IO_COUNTERS {
    pub ReadOperationCount: ULONGLONG,
    pub WriteOperationCount: ULONGLONG,
    pub OtherOperationCount: ULONGLONG,
    pub ReadTransferCount: ULONGLONG,
    pub WriteTransferCount: ULONGLONG,
    pub OtherTransferCount: ULONGLONG,
}
pub type JOBOBJECTINFOCLASS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub PerProcessUserTimeLimit: LARGE_INTEGER,
    pub PerJobUserTimeLimit: LARGE_INTEGER,
    pub LimitFlags: DWORD,
    pub MinimumWorkingSetSize: SIZE_T,
    pub MaximumWorkingSetSize: SIZE_T,
    pub ActiveProcessLimit: DWORD,
    pub Affinity: ULONG_PTR,
    pub PriorityClass: DWORD,
    pub SchedulingClass: DWORD,
}
impl Default for JOBOBJECT_BASIC_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub IoInfo: IO_COUNTERS,
    pub ProcessMemoryLimit: SIZE_T,
    pub JobMemoryLimit: SIZE_T,
    pub PeakProcessMemoryUsed: SIZE_T,
    pub PeakJobMemoryUsed: SIZE_T,
}
impl Default for JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: i32 = 8192;
pub const JobObjectExtendedLimitInformation: JOBOBJECTINFOCLASS = 9;
#[repr(C)]
#[derive(Clone, Copy)]
pub union LARGE_INTEGER {
    pub Anonymous: LARGE_INTEGER_0,
    pub u: LARGE_INTEGER_1,
    pub QuadPart: LONGLONG,
}
impl Default for LARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
pub const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: i32 = 4096;
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPBYTE = *mut u8;
pub type LPCVOID = *const core::ffi::c_void;
pub type LPPROCESSENTRY32 = *mut PROCESSENTRY32;
pub type LPPROCESS_INFORMATION = *mut PROCESS_INFORMATION;
pub type LPSECURITY_ATTRIBUTES = *mut SECURITY_ATTRIBUTES;
pub type LPSTARTUPINFOW = *mut STARTUPINFOW;
pub type LPVOID = *mut core::ffi::c_void;
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct MEM_EXTENDED_PARAMETER {
    pub Anonymous: MEM_EXTENDED_PARAMETER_0,
    pub Anonymous2: MEM_EXTENDED_PARAMETER_1,
}
impl Default for MEM_EXTENDED_PARAMETER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MEM_EXTENDED_PARAMETER_0 {
    pub _bitfield: u64,
}
impl MEM_EXTENDED_PARAMETER_0 {
    pub fn Type(&self) -> DWORD64 {
        (self._bitfield) & 255
    }
    pub fn set_Type(&mut self, value: DWORD64) {
        self._bitfield = (self._bitfield & !255) | (value & 255);
    }
    pub fn Reserved(&self) -> DWORD64 {
        self._bitfield >> 8
    }
    pub fn set_Reserved(&mut self, value: DWORD64) {
        self._bitfield =
            (self._bitfield & !(72057594037927935 << 8)) | ((value & 72057594037927935) << 8);
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union MEM_EXTENDED_PARAMETER_1 {
    pub ULong64: DWORD64,
    pub Pointer: PVOID,
    pub Size: SIZE_T,
    pub Handle: HANDLE,
    pub ULong: DWORD,
}
impl Default for MEM_EXTENDED_PARAMETER_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const MEM_PRESERVE_PLACEHOLDER: i32 = 2;
pub const MEM_RELEASE: i32 = 32768;
pub const MEM_REPLACE_PLACEHOLDER: i32 = 16384;
pub const MEM_RESERVE: i32 = 8192;
pub const MEM_RESERVE_PLACEHOLDER: i32 = 262144;
pub const NUMA_NO_PREFERRED_NODE: DWORD = 4294967295;
pub type PACL = *mut ACL;
pub const PAGE_NOACCESS: i32 = 1;
pub const PAGE_READONLY: i32 = 2;
pub const PAGE_READWRITE: i32 = 4;
pub type PBOOL = *mut i32;
pub type PDWORD = *mut u32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PROCESSENTRY32 {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: ULONG_PTR,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: LONG,
    pub dwFlags: DWORD,
    pub szExeFile: [CHAR; 260],
}
impl Default for PROCESSENTRY32 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: DWORD,
    pub dwThreadId: DWORD,
}
impl Default for PROCESS_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type PSECURITY_DESCRIPTOR = *mut core::ffi::c_void;
pub type PSID = *mut core::ffi::c_void;
pub type PVOID = *mut core::ffi::c_void;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: LPVOID,
    pub bInheritHandle: windows_core::BOOL,
}
impl Default for SECURITY_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SECURITY_DESCRIPTOR {
    pub Revision: BYTE,
    pub Sbz1: BYTE,
    pub Control: SECURITY_DESCRIPTOR_CONTROL,
    pub Owner: PSID,
    pub Group: PSID,
    pub Sacl: PACL,
    pub Dacl: PACL,
}
impl Default for SECURITY_DESCRIPTOR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SECURITY_DESCRIPTOR_CONTROL = u16;
pub const SECURITY_DESCRIPTOR_REVISION1: i32 = 1;
pub type SIZE_T = usize;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lpReserved: windows_core::PWSTR,
    pub lpDesktop: windows_core::PWSTR,
    pub lpTitle: windows_core::PWSTR,
    pub dwX: DWORD,
    pub dwY: DWORD,
    pub dwXSize: DWORD,
    pub dwYSize: DWORD,
    pub dwXCountChars: DWORD,
    pub dwYCountChars: DWORD,
    pub dwFillAttribute: DWORD,
    pub dwFlags: DWORD,
    pub wShowWindow: WORD,
    pub cbReserved2: WORD,
    pub lpReserved2: LPBYTE,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}
impl Default for STARTUPINFOW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const STATUS_ACCESS_VIOLATION: windows_core::NTSTATUS =
    windows_core::NTSTATUS(0xC0000005_u32 as _);
pub const TH32CS_SNAPPROCESS: i32 = 2;
pub type UINT = u32;
pub type UINT16 = u16;
pub type UINT32 = u32;
pub type UINT64 = u64;
pub type UINT8 = u8;
pub type ULONG = u32;
pub type ULONG64 = u64;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
pub type USHORT = u16;
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS {
    pub AsUINT32: UINT32,
    pub Anonymous: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS_0,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS_0 {
    pub _bitfield: u32,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS_0 {
    pub fn Prefetch(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_Prefetch(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn AvoidHardFaults(&self) -> UINT32 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_AvoidHardFaults(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 2
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1073741823 << 2)) | ((value & 1073741823) << 2);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_ARM64_HYPERCALL_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
    pub Immediate: UINT16,
    pub Reserved1: UINT16,
    pub Reserved2: UINT32,
    pub X: [UINT64; 18],
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_HYPERCALL_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(target_arch = "aarch64")]
pub type WHV_ARM64_IC_EMULATION_MODE = i32;
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_ARM64_IC_GIC_V3_PARAMETERS {
    pub GicdBaseAddress: WHV_GUEST_PHYSICAL_ADDRESS,
    pub GitsTranslaterBaseAddress: WHV_GUEST_PHYSICAL_ADDRESS,
    pub Reserved: UINT32,
    pub GicLpiIntIdBits: UINT32,
    pub GicPpiOverflowInterruptFromCntv: WHV_ARM64_INTERRUPT_VECTOR,
    pub GicPpiPerformanceMonitorsInterrupt: WHV_ARM64_INTERRUPT_VECTOR,
    pub Reserved1: [UINT32; 6],
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_IC_GIC_V3_PARAMETERS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_ARM64_IC_PARAMETERS {
    pub EmulationMode: WHV_ARM64_IC_EMULATION_MODE,
    pub Reserved: UINT32,
    pub Anonymous: WHV_ARM64_IC_PARAMETERS_0,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_IC_PARAMETERS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_ARM64_IC_PARAMETERS_0 {
    pub GicV3Parameters: WHV_ARM64_IC_GIC_V3_PARAMETERS,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_IC_PARAMETERS_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(target_arch = "aarch64")]
pub type WHV_ARM64_INTERRUPT_VECTOR = u32;
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_ARM64_PROCESSOR_FEATURES {
    pub Anonymous: WHV_ARM64_PROCESSOR_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_PROCESSOR_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_ARM64_PROCESSOR_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_ARM64_PROCESSOR_FEATURES_0 {
    pub fn Asid16(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_Asid16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn TGran16(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_TGran16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn TGran64(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_TGran64(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Haf(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Haf(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Hdbs(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_Hdbs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Pan(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_Pan(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn AtS1E1(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_AtS1E1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn Uao(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_Uao(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn El0Aarch32(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_El0Aarch32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Fp(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_Fp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn FpHp(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_FpHp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn AdvSimd(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_AdvSimd(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn AdvSimdHp(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_AdvSimdHp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn GicV3V4(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_GicV3V4(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn GicV41(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_GicV41(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Ras(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_Ras(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn PmuV3(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_PmuV3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn PmuV3ArmV81(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_PmuV3ArmV81(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn PmuV3ArmV84(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_PmuV3ArmV84(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn PmuV3ArmV85(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_PmuV3ArmV85(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn Aes(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_Aes(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn PolyMul(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_PolyMul(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn Sha1(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_Sha1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn Sha256(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_Sha256(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn Sha512(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_Sha512(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn Crc32(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_Crc32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn Atomic(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_Atomic(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn Rdm(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_Rdm(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn Sha3(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_Sha3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn Sm3(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_Sm3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn Sm4(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_Sm4(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn Dp(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_Dp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn Fhm(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_Fhm(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn DcCvap(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_DcCvap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn DcCvadp(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_DcCvadp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn ApaBase(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_ApaBase(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn ApaEp(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_ApaEp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn ApaEp2(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_ApaEp2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn ApaEp2Fp(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_ApaEp2Fp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn ApaEp2Fpc(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_ApaEp2Fpc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn Jscvt(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_Jscvt(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn Fcma(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_Fcma(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn RcpcV83(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_RcpcV83(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn RcpcV84(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_RcpcV84(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn Gpa(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_Gpa(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn L1ipPipt(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_L1ipPipt(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn DzPermitted(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_DzPermitted(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn Ssbs(&self) -> UINT64 {
        (self._bitfield >> 47) & 1
    }
    pub fn set_Ssbs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 47)) | ((value & 1) << 47);
    }
    pub fn SsbsRw(&self) -> UINT64 {
        (self._bitfield >> 48) & 1
    }
    pub fn set_SsbsRw(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 48)) | ((value & 1) << 48);
    }
    pub fn Reserved49(&self) -> UINT64 {
        (self._bitfield >> 49) & 1
    }
    pub fn set_Reserved49(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 49)) | ((value & 1) << 49);
    }
    pub fn Reserved50(&self) -> UINT64 {
        (self._bitfield >> 50) & 1
    }
    pub fn set_Reserved50(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 50)) | ((value & 1) << 50);
    }
    pub fn Reserved51(&self) -> UINT64 {
        (self._bitfield >> 51) & 1
    }
    pub fn set_Reserved51(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 51)) | ((value & 1) << 51);
    }
    pub fn Reserved52(&self) -> UINT64 {
        (self._bitfield >> 52) & 1
    }
    pub fn set_Reserved52(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 52)) | ((value & 1) << 52);
    }
    pub fn Csv2(&self) -> UINT64 {
        (self._bitfield >> 53) & 1
    }
    pub fn set_Csv2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 53)) | ((value & 1) << 53);
    }
    pub fn Csv3(&self) -> UINT64 {
        (self._bitfield >> 54) & 1
    }
    pub fn set_Csv3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 54)) | ((value & 1) << 54);
    }
    pub fn Sb(&self) -> UINT64 {
        (self._bitfield >> 55) & 1
    }
    pub fn set_Sb(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 55)) | ((value & 1) << 55);
    }
    pub fn Idc(&self) -> UINT64 {
        (self._bitfield >> 56) & 1
    }
    pub fn set_Idc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 56)) | ((value & 1) << 56);
    }
    pub fn Dic(&self) -> UINT64 {
        (self._bitfield >> 57) & 1
    }
    pub fn set_Dic(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 57)) | ((value & 1) << 57);
    }
    pub fn TlbiOs(&self) -> UINT64 {
        (self._bitfield >> 58) & 1
    }
    pub fn set_TlbiOs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 58)) | ((value & 1) << 58);
    }
    pub fn TlbiOsRange(&self) -> UINT64 {
        (self._bitfield >> 59) & 1
    }
    pub fn set_TlbiOsRange(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 59)) | ((value & 1) << 59);
    }
    pub fn FlagsM(&self) -> UINT64 {
        (self._bitfield >> 60) & 1
    }
    pub fn set_FlagsM(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 60)) | ((value & 1) << 60);
    }
    pub fn FlagsM2(&self) -> UINT64 {
        (self._bitfield >> 61) & 1
    }
    pub fn set_FlagsM2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 61)) | ((value & 1) << 61);
    }
    pub fn Bf16(&self) -> UINT64 {
        (self._bitfield >> 62) & 1
    }
    pub fn set_Bf16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 62)) | ((value & 1) << 62);
    }
    pub fn Ebf16(&self) -> UINT64 {
        self._bitfield >> 63
    }
    pub fn set_Ebf16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 63)) | ((value & 1) << 63);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_ARM64_PROCESSOR_FEATURES1 {
    pub Anonymous: WHV_ARM64_PROCESSOR_FEATURES1_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_PROCESSOR_FEATURES1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_ARM64_PROCESSOR_FEATURES1_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_ARM64_PROCESSOR_FEATURES1_0 {
    pub fn SveBf16(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_SveBf16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn SveEbf16(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_SveEbf16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn I8mm(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_I8mm(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn SveI8mm(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_SveI8mm(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Frintts(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_Frintts(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Specres(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_Specres(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn Reserved6(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_Reserved6(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn Rpres(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_Rpres(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn Exs(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_Exs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn SpecSei(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_SpecSei(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn Ets(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_Ets(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn Afp(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_Afp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn Iesb(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_Iesb(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn Rng(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_Rng(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn Lse2(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_Lse2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Idst(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_Idst(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn Reserved16(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_Reserved16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn Reserved17(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_Reserved17(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn Reserved18(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_Reserved18(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn Reserved19(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_Reserved19(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn Reserved20(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_Reserved20(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn Reserved21(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_Reserved21(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn Ccidx(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_Ccidx(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn Reserved23(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_Reserved23(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn Reserved24(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_Reserved24(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn Ecv(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_Ecv(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn EcvPoff(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_EcvPoff(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn Reserved27(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_Reserved27(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn Reserved28(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_Reserved28(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn Reserved29(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_Reserved29(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn Reserved30(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_Reserved30(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn Reserved31(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_Reserved31(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn Reserved32(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_Reserved32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn Reserved33(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_Reserved33(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn Reserved34(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_Reserved34(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn TtCnp(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_TtCnp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn Hpds(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_Hpds(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn Sve(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_Sve(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn SveV2(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_SveV2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn SveV2P1(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_SveV2P1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn SpecFpacc(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_SpecFpacc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn SveAes(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_SveAes(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn SveBitPerm(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_SveBitPerm(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn SveSha3(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_SveSha3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn SveSm4(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_SveSm4(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn E0PD(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_E0PD(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn Gpa3(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_Gpa3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn Apa3Base(&self) -> UINT64 {
        (self._bitfield >> 47) & 1
    }
    pub fn set_Apa3Base(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 47)) | ((value & 1) << 47);
    }
    pub fn Apa3Ep(&self) -> UINT64 {
        (self._bitfield >> 48) & 1
    }
    pub fn set_Apa3Ep(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 48)) | ((value & 1) << 48);
    }
    pub fn Apa3Ep2(&self) -> UINT64 {
        (self._bitfield >> 49) & 1
    }
    pub fn set_Apa3Ep2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 49)) | ((value & 1) << 49);
    }
    pub fn Apa3Ep2Fp(&self) -> UINT64 {
        (self._bitfield >> 50) & 1
    }
    pub fn set_Apa3Ep2Fp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 50)) | ((value & 1) << 50);
    }
    pub fn Apa3Ep2Fpc(&self) -> UINT64 {
        (self._bitfield >> 51) & 1
    }
    pub fn set_Apa3Ep2Fpc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 51)) | ((value & 1) << 51);
    }
    pub fn Lrcpc3(&self) -> UINT64 {
        (self._bitfield >> 52) & 1
    }
    pub fn set_Lrcpc3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 52)) | ((value & 1) << 52);
    }
    pub fn Sme(&self) -> UINT64 {
        (self._bitfield >> 53) & 1
    }
    pub fn set_Sme(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 53)) | ((value & 1) << 53);
    }
    pub fn SmeF32F32(&self) -> UINT64 {
        (self._bitfield >> 54) & 1
    }
    pub fn set_SmeF32F32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 54)) | ((value & 1) << 54);
    }
    pub fn SmeB16F32(&self) -> UINT64 {
        (self._bitfield >> 55) & 1
    }
    pub fn set_SmeB16F32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 55)) | ((value & 1) << 55);
    }
    pub fn SmeF16F32(&self) -> UINT64 {
        (self._bitfield >> 56) & 1
    }
    pub fn set_SmeF16F32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 56)) | ((value & 1) << 56);
    }
    pub fn SmeI8I32(&self) -> UINT64 {
        (self._bitfield >> 57) & 1
    }
    pub fn set_SmeI8I32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 57)) | ((value & 1) << 57);
    }
    pub fn SmeF64F64(&self) -> UINT64 {
        (self._bitfield >> 58) & 1
    }
    pub fn set_SmeF64F64(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 58)) | ((value & 1) << 58);
    }
    pub fn SmeI16I64(&self) -> UINT64 {
        (self._bitfield >> 59) & 1
    }
    pub fn set_SmeI16I64(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 59)) | ((value & 1) << 59);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 60
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 60)) | ((value & 15) << 60);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_ARM64_RESET_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
    pub ResetType: WHV_ARM64_RESET_TYPE,
    pub Reserved: UINT32,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_ARM64_RESET_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(target_arch = "aarch64")]
pub type WHV_ARM64_RESET_TYPE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_CAPABILITY {
    pub HypervisorPresent: windows_core::BOOL,
    pub Features: WHV_CAPABILITY_FEATURES,
    pub ExtendedVmExits: WHV_EXTENDED_VM_EXITS,
    pub ProcessorVendor: WHV_PROCESSOR_VENDOR,
    pub ProcessorFeatures: WHV_PROCESSOR_FEATURES,
    pub SyntheticProcessorFeaturesBanks: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS,
    pub ProcessorClFlushSize: UINT8,
    pub ProcessorClockFrequency: UINT64,
    pub ProcessorFeaturesBanks: WHV_PROCESSOR_FEATURES_BANKS,
    pub GpaRangePopulateFlags: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS,
    pub ProcessorFrequencyCap: WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP,
    pub SchedulerFeatures: WHV_SCHEDULER_FEATURES,
    pub PhysicalAddressWidth: UINT32,
    pub NestedFeatureRegister: UINT64,
    pub ProcessorXsaveFeatures: WHV_PROCESSOR_XSAVE_FEATURES,
    pub InterruptClockFrequency: UINT64,
    pub ProcessorPerfmonFeatures: WHV_PROCESSOR_PERFMON_FEATURES,
    pub X64MsrExitBitmap: WHV_X64_MSR_EXIT_BITMAP,
    pub ExceptionExitBitmap: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_CAPABILITY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_CAPABILITY {
    pub HypervisorPresent: windows_core::BOOL,
    pub Features: WHV_CAPABILITY_FEATURES,
    pub ExtendedVmExits: WHV_EXTENDED_VM_EXITS,
    pub ProcessorVendor: WHV_PROCESSOR_VENDOR,
    pub ProcessorFeatures: WHV_PROCESSOR_FEATURES,
    pub SyntheticProcessorFeaturesBanks: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS,
    pub ProcessorClFlushSize: UINT8,
    pub ProcessorClockFrequency: UINT64,
    pub ProcessorFeaturesBanks: WHV_PROCESSOR_FEATURES_BANKS,
    pub GpaRangePopulateFlags: WHV_ADVISE_GPA_RANGE_POPULATE_FLAGS,
    pub ProcessorFrequencyCap: WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP,
    pub SchedulerFeatures: WHV_SCHEDULER_FEATURES,
    pub PhysicalAddressWidth: UINT32,
    pub NestedFeatureRegister: UINT64,
    pub GicLpiIntIdBits: UINT32,
    pub MaxSveVectorLength: UINT32,
    pub MaxSmeStreamingVectorLength: UINT32,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_CAPABILITY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_CAPABILITY_CODE = i32;
#[cfg(target_arch = "aarch64")]
pub type WHV_CAPABILITY_CODE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_CAPABILITY_FEATURES {
    pub Anonymous: WHV_CAPABILITY_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_CAPABILITY_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_CAPABILITY_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_CAPABILITY_FEATURES_0 {
    pub fn PartialUnmap(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_PartialUnmap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn LocalApicEmulation(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_LocalApicEmulation(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Xsave(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Xsave(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn DirtyPageTracking(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_DirtyPageTracking(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn SpeculationControl(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_SpeculationControl(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn ApicRemoteRead(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_ApicRemoteRead(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn IdleSuspend(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_IdleSuspend(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn VirtualPciDeviceSupport(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_VirtualPciDeviceSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn IommuSupport(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_IommuSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn VpHotAddRemove(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_VpHotAddRemove(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn DeviceAccessTracking(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_DeviceAccessTracking(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn ReservedX640(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_ReservedX640(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 12
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(4503599627370495 << 12)) | ((value & 4503599627370495) << 12);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_CAPABILITY_FEATURES {
    pub Anonymous: WHV_CAPABILITY_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_CAPABILITY_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_CAPABILITY_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_CAPABILITY_FEATURES_0 {
    pub fn PartialUnmap(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_PartialUnmap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn ReservedArm0(&self) -> UINT64 {
        (self._bitfield >> 1) & 3
    }
    pub fn set_ReservedArm0(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(3 << 1)) | ((value & 3) << 1);
    }
    pub fn DirtyPageTracking(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_DirtyPageTracking(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn SpeculationControl(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_SpeculationControl(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn ReservedArm1(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_ReservedArm1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn IdleSuspend(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_IdleSuspend(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn VirtualPciDeviceSupport(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_VirtualPciDeviceSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn IommuSupport(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_IommuSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn VpHotAddRemove(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_VpHotAddRemove(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn DeviceAccessTracking(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_DeviceAccessTracking(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn Arm64Support(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_Arm64Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 12
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(4503599627370495 << 12)) | ((value & 4503599627370495) << 12);
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP {
    pub _bitfield: u32,
    pub HighestFrequencyMhz: UINT32,
    pub NominalFrequencyMhz: UINT32,
    pub LowestFrequencyMhz: UINT32,
    pub FrequencyStepMhz: UINT32,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl WHV_CAPABILITY_PROCESSOR_FREQUENCY_CAP {
    pub fn IsSupported(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_IsSupported(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 1
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(2147483647 << 1)) | ((value & 2147483647) << 1);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_CPUID_OUTPUT {
    pub Eax: UINT32,
    pub Ebx: UINT32,
    pub Ecx: UINT32,
    pub Edx: UINT32,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER {
    pub Anonymous: WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0 {
    pub fn NmiNotification(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_NmiNotification(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn InterruptNotification(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_InterruptNotification(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn InterruptPriority(&self) -> UINT64 {
        (self._bitfield >> 2) & 15
    }
    pub fn set_InterruptPriority(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 2)) | ((value & 15) << 2);
    }
    pub fn Reserved(&self) -> UINT64 {
        (self._bitfield >> 6) & 4398046511103
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(4398046511103 << 6)) | ((value & 4398046511103) << 6);
    }
    pub fn Sint(&self) -> UINT64 {
        self._bitfield >> 48
    }
    pub fn set_Sint(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(65535 << 48)) | ((value & 65535) << 48);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER {
    pub Anonymous: WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER_0 {
    pub fn Reserved(&self) -> UINT64 {
        (self._bitfield) & 281474976710655
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !281474976710655) | (value & 281474976710655);
    }
    pub fn Sint(&self) -> UINT64 {
        self._bitfield >> 48
    }
    pub fn set_Sint(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(65535 << 48)) | ((value & 65535) << 48);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_EXCEPTION_TYPE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_EXTENDED_VM_EXITS {
    pub Anonymous: WHV_EXTENDED_VM_EXITS_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_EXTENDED_VM_EXITS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_EXTENDED_VM_EXITS_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_EXTENDED_VM_EXITS_0 {
    pub fn X64CpuidExit(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_X64CpuidExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn X64MsrExit(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_X64MsrExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn ExceptionExit(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_ExceptionExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn X64RdtscExit(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_X64RdtscExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn X64ApicSmiExitTrap(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_X64ApicSmiExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn HypercallExit(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_HypercallExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn X64ApicInitSipiExitTrap(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_X64ApicInitSipiExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn X64ApicWriteLint0ExitTrap(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_X64ApicWriteLint0ExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn X64ApicWriteLint1ExitTrap(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_X64ApicWriteLint1ExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn X64ApicWriteSvrExitTrap(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_X64ApicWriteSvrExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn UnknownSynicConnection(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_UnknownSynicConnection(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn RetargetUnknownVpciDevice(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_RetargetUnknownVpciDevice(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn X64ApicWriteLdrExitTrap(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_X64ApicWriteLdrExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn X64ApicWriteDfrExitTrap(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_X64ApicWriteDfrExitTrap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn GpaAccessFaultExit(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_GpaAccessFaultExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 15
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(562949953421311 << 15)) | ((value & 562949953421311) << 15);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_EXTENDED_VM_EXITS {
    pub Anonymous: WHV_EXTENDED_VM_EXITS_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_EXTENDED_VM_EXITS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_EXTENDED_VM_EXITS_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_EXTENDED_VM_EXITS_0 {
    pub fn ReservedArm0(&self) -> UINT64 {
        (self._bitfield) & 31
    }
    pub fn set_ReservedArm0(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !31) | (value & 31);
    }
    pub fn HypercallExit(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_HypercallExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn ReservedArm1(&self) -> UINT64 {
        (self._bitfield >> 6) & 15
    }
    pub fn set_ReservedArm1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 6)) | ((value & 15) << 6);
    }
    pub fn UnknownSynicConnection(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_UnknownSynicConnection(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn RetargetUnknownVpciDevice(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_RetargetUnknownVpciDevice(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn ReservedArm2(&self) -> UINT64 {
        (self._bitfield >> 12) & 3
    }
    pub fn set_ReservedArm2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(3 << 12)) | ((value & 3) << 12);
    }
    pub fn GpaAccessFaultExit(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_GpaAccessFaultExit(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 15
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(562949953421311 << 15)) | ((value & 562949953421311) << 15);
    }
}
pub const WHV_E_INSUFFICIENT_BUFFER: windows_core::HRESULT =
    windows_core::HRESULT(0x80370301_u32 as _);
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_GUEST_PHYSICAL_ADDRESS = u64;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_GUEST_VIRTUAL_ADDRESS = u64;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_HYPERCALL_CONTEXT = WHV_X64_HYPERCALL_CONTEXT;
#[cfg(target_arch = "aarch64")]
pub type WHV_HYPERCALL_CONTEXT = WHV_ARM64_HYPERCALL_CONTEXT;
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_INTERCEPT_MESSAGE_HEADER {
    pub VpIndex: UINT32,
    pub InstructionLength: UINT8,
    pub InterceptAccessType: UINT8,
    pub ExecutionState: WHV_VP_EXECUTION_STATE,
    pub Pc: UINT64,
    pub Cpsr: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_INTERCEPT_MESSAGE_HEADER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_INTERNAL_ACTIVITY_REGISTER {
    pub Anonymous: WHV_INTERNAL_ACTIVITY_REGISTER_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_INTERNAL_ACTIVITY_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_INTERNAL_ACTIVITY_REGISTER_0 {
    pub _bitfield: u64,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl WHV_INTERNAL_ACTIVITY_REGISTER_0 {
    pub fn StartupSuspend(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_StartupSuspend(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn HaltSuspend(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_HaltSuspend(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn IdleSuspend(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_IdleSuspend(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 3
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(2305843009213693951 << 3)) | ((value & 2305843009213693951) << 3);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_INTERRUPT_CONTROL {
    pub _bitfield: u64,
    pub Destination: UINT32,
    pub Vector: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_INTERRUPT_CONTROL {
    pub fn Type(&self) -> UINT64 {
        (self._bitfield) & 255
    }
    pub fn set_Type(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !255) | (value & 255);
    }
    pub fn DestinationMode(&self) -> UINT64 {
        (self._bitfield >> 8) & 15
    }
    pub fn set_DestinationMode(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 8)) | ((value & 15) << 8);
    }
    pub fn TriggerMode(&self) -> UINT64 {
        (self._bitfield >> 12) & 15
    }
    pub fn set_TriggerMode(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 12)) | ((value & 15) << 12);
    }
    pub fn TargetVtl(&self) -> UINT64 {
        (self._bitfield >> 16) & 255
    }
    pub fn set_TargetVtl(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(255 << 16)) | ((value & 255) << 16);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 24
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(1099511627775 << 24)) | ((value & 1099511627775) << 24);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_INTERRUPT_CONTROL {
    pub TargetPartition: UINT64,
    pub InterruptControl: WHV_INTERRUPT_CONTROL2,
    pub DestinationAddress: UINT64,
    pub RequestedVector: UINT32,
    pub TargetVtl: UINT8,
    pub ReservedZ0: UINT8,
    pub ReservedZ1: UINT16,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_INTERRUPT_CONTROL {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_INTERRUPT_CONTROL2 {
    pub AsUINT64: UINT64,
    pub Anonymous: WHV_INTERRUPT_CONTROL2_0,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_INTERRUPT_CONTROL2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_INTERRUPT_CONTROL2_0 {
    pub InterruptType: WHV_INTERRUPT_TYPE,
    pub _bitfield: u32,
}
#[cfg(target_arch = "aarch64")]
impl WHV_INTERRUPT_CONTROL2_0 {
    pub fn Reserved1(&self) -> UINT32 {
        (self._bitfield) & 3
    }
    pub fn set_Reserved1(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !3) | (value & 3);
    }
    pub fn Asserted(&self) -> UINT32 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Asserted(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Retarget(&self) -> UINT32 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Retarget(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Reserved2(&self) -> UINT32 {
        self._bitfield >> 4
    }
    pub fn set_Reserved2(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(268435455 << 4)) | ((value & 268435455) << 4);
    }
}
#[cfg(target_arch = "aarch64")]
pub type WHV_INTERRUPT_TYPE = i32;
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_INVALID_VP_REGISTER_CONTEXT {
    pub VpIndex: UINT32,
    pub Reserved: UINT32,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_MAP_GPA_RANGE_FLAGS = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_MEMORY_ACCESS_CONTEXT {
    pub InstructionByteCount: UINT8,
    pub Reserved: [UINT8; 3],
    pub InstructionBytes: [UINT8; 16],
    pub AccessInfo: WHV_MEMORY_ACCESS_INFO,
    pub Gpa: WHV_GUEST_PHYSICAL_ADDRESS,
    pub Gva: WHV_GUEST_VIRTUAL_ADDRESS,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_MEMORY_ACCESS_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_MEMORY_ACCESS_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
    pub Reserved0: UINT32,
    pub InstructionByteCount: UINT8,
    pub AccessInfo: WHV_MEMORY_ACCESS_INFO,
    pub Reserved1: UINT16,
    pub InstructionBytes: [UINT8; 4],
    pub Reserved2: UINT32,
    pub Gva: UINT64,
    pub Gpa: UINT64,
    pub Syndrome: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_MEMORY_ACCESS_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_MEMORY_ACCESS_INFO {
    pub Anonymous: WHV_MEMORY_ACCESS_INFO_0,
    pub AsUINT32: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_MEMORY_ACCESS_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_MEMORY_ACCESS_INFO_0 {
    pub _bitfield: u32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_MEMORY_ACCESS_INFO_0 {
    pub fn AccessType(&self) -> UINT32 {
        (self._bitfield) & 3
    }
    pub fn set_AccessType(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !3) | (value & 3);
    }
    pub fn GpaUnmapped(&self) -> UINT32 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_GpaUnmapped(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn GvaValid(&self) -> UINT32 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_GvaValid(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 4
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(268435455 << 4)) | ((value & 268435455) << 4);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_MEMORY_ACCESS_INFO {
    pub AsUINT8: UINT8,
    pub Anonymous: WHV_MEMORY_ACCESS_INFO_0,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_MEMORY_ACCESS_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_MEMORY_ACCESS_INFO_0 {
    pub _bitfield: u8,
}
#[cfg(target_arch = "aarch64")]
impl WHV_MEMORY_ACCESS_INFO_0 {
    pub fn GvaValid(&self) -> UINT8 {
        (self._bitfield) & 1
    }
    pub fn set_GvaValid(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn GvaGpaValid(&self) -> UINT8 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_GvaGpaValid(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn HypercallOutputPending(&self) -> UINT8 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_HypercallOutputPending(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Reserved(&self) -> UINT8 {
        self._bitfield >> 3
    }
    pub fn set_Reserved(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !(31 << 3)) | ((value & 31) << 3);
    }
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_MEMORY_ACCESS_TYPE = i32;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_MSR_ACTION = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_MSR_ACTION_ENTRY {
    pub Index: UINT32,
    pub ReadAction: UINT8,
    pub WriteAction: UINT8,
    pub Reserved: UINT16,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_PARTITION_HANDLE = *mut core::ffi::c_void;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_PARTITION_PROPERTY {
    pub ExtendedVmExits: WHV_EXTENDED_VM_EXITS,
    pub ProcessorFeatures: WHV_PROCESSOR_FEATURES,
    pub SyntheticProcessorFeaturesBanks: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS,
    pub ProcessorClFlushSize: UINT8,
    pub ProcessorCount: UINT32,
    pub SeparateSecurityDomain: windows_core::BOOL,
    pub NestedVirtualization: windows_core::BOOL,
    pub ProcessorClockFrequency: UINT64,
    pub ProcessorFeaturesBanks: WHV_PROCESSOR_FEATURES_BANKS,
    pub ReferenceTime: UINT64,
    pub PrimaryNumaNode: USHORT,
    pub CpuReserve: UINT32,
    pub CpuCap: UINT32,
    pub CpuWeight: UINT32,
    pub CpuGroupId: UINT64,
    pub ProcessorFrequencyCap: UINT32,
    pub AllowDeviceAssignment: windows_core::BOOL,
    pub DisableSmt: windows_core::BOOL,
    pub PhysicalAddressWidth: UINT32,
    pub ProcessorXsaveFeatures: WHV_PROCESSOR_XSAVE_FEATURES,
    pub CpuidExitList: [UINT32; 1],
    pub ExceptionExitBitmap: UINT64,
    pub ApicRemoteRead: windows_core::BOOL,
    pub X64MsrExitBitmap: WHV_X64_MSR_EXIT_BITMAP,
    pub ProcessorPerfmonFeatures: WHV_PROCESSOR_PERFMON_FEATURES,
    pub InterruptClockFrequency: UINT64,
    pub CpuidResultList: [WHV_X64_CPUID_RESULT; 1],
    pub CpuidResultList2: [WHV_X64_CPUID_RESULT2; 1],
    pub MsrActionList: [WHV_MSR_ACTION_ENTRY; 1],
    pub UnimplementedMsrAction: WHV_MSR_ACTION,
    pub LocalApicEmulationMode: WHV_X64_LOCAL_APIC_EMULATION_MODE,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_PARTITION_PROPERTY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_PARTITION_PROPERTY {
    pub ExtendedVmExits: WHV_EXTENDED_VM_EXITS,
    pub ProcessorFeatures: WHV_PROCESSOR_FEATURES,
    pub SyntheticProcessorFeaturesBanks: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS,
    pub ProcessorClFlushSize: UINT8,
    pub ProcessorCount: UINT32,
    pub SeparateSecurityDomain: windows_core::BOOL,
    pub NestedVirtualization: windows_core::BOOL,
    pub ProcessorClockFrequency: UINT64,
    pub ProcessorFeaturesBanks: WHV_PROCESSOR_FEATURES_BANKS,
    pub ReferenceTime: UINT64,
    pub PrimaryNumaNode: USHORT,
    pub CpuReserve: UINT32,
    pub CpuCap: UINT32,
    pub CpuWeight: UINT32,
    pub CpuGroupId: UINT64,
    pub ProcessorFrequencyCap: UINT32,
    pub AllowDeviceAssignment: windows_core::BOOL,
    pub DisableSmt: windows_core::BOOL,
    pub PhysicalAddressWidth: UINT32,
    pub Arm64IcParameters: WHV_ARM64_IC_PARAMETERS,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_PARTITION_PROPERTY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_PARTITION_PROPERTY_CODE = i32;
#[cfg(target_arch = "aarch64")]
pub type WHV_PARTITION_PROPERTY_CODE = i32;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_PROCESSOR_FEATURES = WHV_X64_PROCESSOR_FEATURES;
#[cfg(target_arch = "aarch64")]
pub type WHV_PROCESSOR_FEATURES = WHV_ARM64_PROCESSOR_FEATURES;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_PROCESSOR_FEATURES1 = WHV_X64_PROCESSOR_FEATURES1;
#[cfg(target_arch = "aarch64")]
pub type WHV_PROCESSOR_FEATURES1 = WHV_ARM64_PROCESSOR_FEATURES1;
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub struct WHV_PROCESSOR_FEATURES_BANKS {
    pub BanksCount: UINT32,
    pub Reserved0: UINT32,
    pub Anonymous: WHV_PROCESSOR_FEATURES_BANKS_0,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_PROCESSOR_FEATURES_BANKS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_PROCESSOR_FEATURES_BANKS_0 {
    pub Anonymous: WHV_PROCESSOR_FEATURES_BANKS_0_0,
    pub AsUINT64: [UINT64; 2],
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_PROCESSOR_FEATURES_BANKS_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub struct WHV_PROCESSOR_FEATURES_BANKS_0_0 {
    pub Bank0: WHV_PROCESSOR_FEATURES,
    pub Bank1: WHV_PROCESSOR_FEATURES1,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_PROCESSOR_FEATURES_BANKS_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_PROCESSOR_PERFMON_FEATURES {
    pub Anonymous: WHV_PROCESSOR_PERFMON_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_PROCESSOR_PERFMON_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_PROCESSOR_PERFMON_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_PROCESSOR_PERFMON_FEATURES_0 {
    pub fn PmuSupport(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_PmuSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn LbrSupport(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_LbrSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 2
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(4611686018427387903 << 2)) | ((value & 4611686018427387903) << 2);
    }
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_PROCESSOR_VENDOR = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_PROCESSOR_XSAVE_FEATURES {
    pub Anonymous: WHV_PROCESSOR_XSAVE_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_PROCESSOR_XSAVE_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_PROCESSOR_XSAVE_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_PROCESSOR_XSAVE_FEATURES_0 {
    pub fn XsaveSupport(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_XsaveSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn XsaveoptSupport(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_XsaveoptSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn AvxSupport(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_AvxSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Avx2Support(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Avx2Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn FmaSupport(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_FmaSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn MpxSupport(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_MpxSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn Avx512Support(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_Avx512Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn Avx512DQSupport(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_Avx512DQSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn Avx512CDSupport(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_Avx512CDSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Avx512BWSupport(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_Avx512BWSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn Avx512VLSupport(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_Avx512VLSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn XsaveCompSupport(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_XsaveCompSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn XsaveSupervisorSupport(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_XsaveSupervisorSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn Xcr1Support(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_Xcr1Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn Avx512BitalgSupport(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_Avx512BitalgSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Avx512IfmaSupport(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_Avx512IfmaSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn Avx512VBmiSupport(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_Avx512VBmiSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn Avx512VBmi2Support(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_Avx512VBmi2Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn Avx512VnniSupport(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_Avx512VnniSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn GfniSupport(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_GfniSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn VaesSupport(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_VaesSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn Avx512VPopcntdqSupport(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_Avx512VPopcntdqSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn VpclmulqdqSupport(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_VpclmulqdqSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn Avx512Bf16Support(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_Avx512Bf16Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn Avx512Vp2IntersectSupport(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_Avx512Vp2IntersectSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn Avx512Fp16Support(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_Avx512Fp16Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn XfdSupport(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_XfdSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn AmxTileSupport(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_AmxTileSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn AmxBf16Support(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_AmxBf16Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn AmxInt8Support(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_AmxInt8Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn AvxVnniSupport(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_AvxVnniSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn AvxIfmaSupport(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_AvxIfmaSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn AvxNeConvertSupport(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_AvxNeConvertSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn AvxVnniInt8Support(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_AvxVnniInt8Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn AvxVnniInt16Support(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_AvxVnniInt16Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn Avx10_1_256Support(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_Avx10_1_256Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn Avx10_1_512Support(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_Avx10_1_512Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn AmxFp16Support(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_AmxFp16Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 38
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(67108863 << 38)) | ((value & 67108863) << 38);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_REGISTER_ACCESS_INFO {
    pub SourceValue: WHV_REGISTER_VALUE,
    pub DestinationRegister: WHV_REGISTER_NAME,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_REGISTER_ACCESS_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_REGISTER_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
    pub Anonymous: WHV_REGISTER_CONTEXT_0,
    pub Reserved8: UINT8,
    pub Reserved16: UINT16,
    pub RegisterName: WHV_REGISTER_NAME,
    pub AccessInfo: WHV_REGISTER_ACCESS_INFO,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_REGISTER_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_REGISTER_CONTEXT_0 {
    pub _bitfield: u8,
}
#[cfg(target_arch = "aarch64")]
impl WHV_REGISTER_CONTEXT_0 {
    pub fn IsMemoryOp(&self) -> UINT8 {
        (self._bitfield) & 1
    }
    pub fn set_IsMemoryOp(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Reserved(&self) -> UINT8 {
        self._bitfield >> 1
    }
    pub fn set_Reserved(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !(127 << 1)) | ((value & 127) << 1);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_REGISTER_NAME = i32;
#[cfg(target_arch = "aarch64")]
pub type WHV_REGISTER_NAME = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_REGISTER_VALUE {
    pub Reg128: WHV_UINT128,
    pub Reg64: UINT64,
    pub Reg32: UINT32,
    pub Reg16: UINT16,
    pub Reg8: UINT8,
    pub InternalActivity: WHV_INTERNAL_ACTIVITY_REGISTER,
    pub DeliverabilityNotifications: WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER,
    pub Fp: WHV_X64_FP_REGISTER,
    pub FpControlStatus: WHV_X64_FP_CONTROL_STATUS_REGISTER,
    pub XmmControlStatus: WHV_X64_XMM_CONTROL_STATUS_REGISTER,
    pub Segment: WHV_X64_SEGMENT_REGISTER,
    pub Table: WHV_X64_TABLE_REGISTER,
    pub InterruptState: WHV_X64_INTERRUPT_STATE_REGISTER,
    pub PendingInterruption: WHV_X64_PENDING_INTERRUPTION_REGISTER,
    pub ExceptionEvent: WHV_X64_PENDING_EXCEPTION_EVENT,
    pub ExtIntEvent: WHV_X64_PENDING_EXT_INT_EVENT,
    pub PendingDebugException: WHV_X64_PENDING_DEBUG_EXCEPTION,
    pub NestedState: WHV_X64_NESTED_GUEST_STATE,
    pub InvEpt: WHV_X64_NESTED_INVEPT_REGISTER,
    pub InvVpid: WHV_X64_NESTED_INVVPID_REGISTER,
    pub SvmNestedExit0: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0,
    pub SvmNestedExit1: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT1,
    pub SvmNestedExit2: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2,
    pub SvmNestedExit3: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3,
    pub VmxNestedExit0: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0,
    pub VmxNestedExit1: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT1,
    pub VmxNestedExit2: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT2,
    pub VmxNestedExit3: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT3,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_REGISTER_VALUE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_REGISTER_VALUE {
    pub Reg128: WHV_UINT128,
    pub Reg64: UINT64,
    pub Reg32: UINT32,
    pub Reg16: UINT16,
    pub Reg8: UINT8,
    pub InternalActivity: WHV_INTERNAL_ACTIVITY_REGISTER,
    pub DeliverabilityNotifications: WHV_DELIVERABILITY_NOTIFICATIONS_REGISTER,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_REGISTER_VALUE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_RUN_VP_CANCELED_CONTEXT {
    pub CancelReason: WHV_RUN_VP_CANCEL_REASON,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_RUN_VP_CANCEL_REASON = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_RUN_VP_EXIT_CONTEXT {
    pub ExitReason: WHV_RUN_VP_EXIT_REASON,
    pub Reserved: UINT32,
    pub VpContext: WHV_VP_EXIT_CONTEXT,
    pub Anonymous: WHV_RUN_VP_EXIT_CONTEXT_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_RUN_VP_EXIT_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_RUN_VP_EXIT_CONTEXT_0 {
    pub MemoryAccess: WHV_MEMORY_ACCESS_CONTEXT,
    pub CancelReason: WHV_RUN_VP_CANCELED_CONTEXT,
    pub Hypercall: WHV_HYPERCALL_CONTEXT,
    pub SynicSintDeliverable: WHV_SYNIC_SINT_DELIVERABLE_CONTEXT,
    pub IoPortAccess: WHV_X64_IO_PORT_ACCESS_CONTEXT,
    pub MsrAccess: WHV_X64_MSR_ACCESS_CONTEXT,
    pub CpuidAccess: WHV_X64_CPUID_ACCESS_CONTEXT,
    pub VpException: WHV_VP_EXCEPTION_CONTEXT,
    pub InterruptWindow: WHV_X64_INTERRUPTION_DELIVERABLE_CONTEXT,
    pub UnsupportedFeature: WHV_X64_UNSUPPORTED_FEATURE_CONTEXT,
    pub ApicEoi: WHV_X64_APIC_EOI_CONTEXT,
    pub ReadTsc: WHV_X64_RDTSC_CONTEXT,
    pub ApicSmi: WHV_X64_APIC_SMI_CONTEXT,
    pub ApicInitSipi: WHV_X64_APIC_INIT_SIPI_CONTEXT,
    pub ApicWrite: WHV_X64_APIC_WRITE_CONTEXT,
    pub AsUINT64: [UINT64; 22],
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_RUN_VP_EXIT_CONTEXT_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_RUN_VP_EXIT_CONTEXT {
    pub ExitReason: WHV_RUN_VP_EXIT_REASON,
    pub Reserved: UINT32,
    pub Reserved1: UINT64,
    pub Anonymous: WHV_RUN_VP_EXIT_CONTEXT_0,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_RUN_VP_EXIT_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_RUN_VP_EXIT_CONTEXT_0 {
    pub MemoryAccess: WHV_MEMORY_ACCESS_CONTEXT,
    pub CancelReason: WHV_RUN_VP_CANCELED_CONTEXT,
    pub Hypercall: WHV_HYPERCALL_CONTEXT,
    pub SynicSintDeliverable: WHV_SYNIC_SINT_DELIVERABLE_CONTEXT,
    pub UnrecoverableException: WHV_UNRECOVERABLE_EXCEPTION_CONTEXT,
    pub InvalidVpRegister: WHV_INVALID_VP_REGISTER_CONTEXT,
    pub Register: WHV_REGISTER_CONTEXT,
    pub Arm64Reset: WHV_ARM64_RESET_CONTEXT,
    pub AsUINT64: [UINT64; 32],
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_RUN_VP_EXIT_CONTEXT_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_RUN_VP_EXIT_REASON = i32;
#[cfg(target_arch = "aarch64")]
pub type WHV_RUN_VP_EXIT_REASON = i32;
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_SCHEDULER_FEATURES {
    pub Anonymous: WHV_SCHEDULER_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_SCHEDULER_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_SCHEDULER_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl WHV_SCHEDULER_FEATURES_0 {
    pub fn CpuReserve(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_CpuReserve(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn CpuCap(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_CpuCap(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn CpuWeight(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_CpuWeight(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn CpuGroupId(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_CpuGroupId(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn DisableSmt(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_DisableSmt(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 5
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(576460752303423487 << 5)) | ((value & 576460752303423487) << 5);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_SYNIC_SINT_DELIVERABLE_CONTEXT {
    pub DeliverableSints: UINT16,
    pub Reserved1: UINT16,
    pub Reserved2: UINT32,
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_SYNIC_SINT_DELIVERABLE_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
    pub DeliverableSints: UINT16,
    pub Reserved1: UINT16,
    pub Reserved2: UINT32,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_SYNIC_SINT_DELIVERABLE_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_SYNTHETIC_PROCESSOR_FEATURES {
    pub Anonymous: WHV_SYNTHETIC_PROCESSOR_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_SYNTHETIC_PROCESSOR_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_SYNTHETIC_PROCESSOR_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_SYNTHETIC_PROCESSOR_FEATURES_0 {
    pub fn HypervisorPresent(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_HypervisorPresent(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Hv1(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_Hv1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn AccessVpRunTimeReg(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_AccessVpRunTimeReg(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn AccessPartitionReferenceCounter(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_AccessPartitionReferenceCounter(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn AccessSynicRegs(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_AccessSynicRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn AccessSyntheticTimerRegs(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_AccessSyntheticTimerRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn AccessIntrCtrlRegs(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_AccessIntrCtrlRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn AccessHypercallRegs(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_AccessHypercallRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn AccessVpIndex(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_AccessVpIndex(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn AccessPartitionReferenceTsc(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_AccessPartitionReferenceTsc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn AccessGuestIdleReg(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_AccessGuestIdleReg(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn AccessFrequencyRegs(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_AccessFrequencyRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn ReservedZ12(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_ReservedZ12(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn ReservedZ13(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_ReservedZ13(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn ReservedZ14(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_ReservedZ14(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn EnableExtendedGvaRangesForFlushVirtualAddressList(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_EnableExtendedGvaRangesForFlushVirtualAddressList(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn ReservedZ16(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_ReservedZ16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn ReservedZ17(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_ReservedZ17(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn FastHypercallOutput(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_FastHypercallOutput(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn ReservedZ19(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_ReservedZ19(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn ReservedZ20(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_ReservedZ20(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn ReservedZ21(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_ReservedZ21(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn DirectSyntheticTimers(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_DirectSyntheticTimers(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn ReservedZ23(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_ReservedZ23(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn ExtendedProcessorMasks(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_ExtendedProcessorMasks(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn TbFlushHypercalls(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_TbFlushHypercalls(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn SyntheticClusterIpi(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_SyntheticClusterIpi(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn NotifyLongSpinWait(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_NotifyLongSpinWait(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn QueryNumaDistance(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_QueryNumaDistance(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn SignalEvents(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_SignalEvents(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn RetargetDeviceInterrupt(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_RetargetDeviceInterrupt(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn RestoreTime(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_RestoreTime(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn EnlightenedVmcs(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_EnlightenedVmcs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn NestedDebugCtl(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_NestedDebugCtl(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn SyntheticTimeUnhaltedTimer(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_SyntheticTimeUnhaltedTimer(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn IdleSpecCtrl(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_IdleSpecCtrl(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn ReservedZ36(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_ReservedZ36(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn WakeVps(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_WakeVps(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn AccessVpRegs(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_AccessVpRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn ReservedZ39(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_ReservedZ39(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn ReservedZ40(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_ReservedZ40(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn ReservedZ41(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_ReservedZ41(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn ReservedZ42(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_ReservedZ42(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn ReservedZ43(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_ReservedZ43(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn ReservedZ44(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_ReservedZ44(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn ReservedZ45(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_ReservedZ45(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn ReservedZ46(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_ReservedZ46(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 47
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(131071 << 47)) | ((value & 131071) << 47);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_SYNTHETIC_PROCESSOR_FEATURES {
    pub Anonymous: WHV_SYNTHETIC_PROCESSOR_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_SYNTHETIC_PROCESSOR_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_SYNTHETIC_PROCESSOR_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(target_arch = "aarch64")]
impl WHV_SYNTHETIC_PROCESSOR_FEATURES_0 {
    pub fn HypervisorPresent(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_HypervisorPresent(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Hv1(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_Hv1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn AccessVpRunTimeReg(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_AccessVpRunTimeReg(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn AccessPartitionReferenceCounter(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_AccessPartitionReferenceCounter(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn AccessSynicRegs(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_AccessSynicRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn AccessSyntheticTimerRegs(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_AccessSyntheticTimerRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn AccessIntrCtrlRegs(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_AccessIntrCtrlRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn AccessHypercallRegs(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_AccessHypercallRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn AccessVpIndex(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_AccessVpIndex(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn AccessPartitionReferenceTsc(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_AccessPartitionReferenceTsc(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn ReservedZ10(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_ReservedZ10(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn ReservedZ11(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_ReservedZ11(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn ReservedZ12(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_ReservedZ12(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn ReservedZ13(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_ReservedZ13(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn ReservedZ14(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_ReservedZ14(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn ReservedZ15(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_ReservedZ15(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn ReservedZ16(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_ReservedZ16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn ReservedZ17(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_ReservedZ17(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn FastHypercallOutput(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_FastHypercallOutput(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn ReservedZ19(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_ReservedZ19(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn ReservedZ20(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_ReservedZ20(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn ReservedZ21(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_ReservedZ21(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn DirectSyntheticTimers(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_DirectSyntheticTimers(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn ReservedZ23(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_ReservedZ23(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn ExtendedProcessorMasks(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_ExtendedProcessorMasks(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn TbFlushHypercalls(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_TbFlushHypercalls(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn SyntheticClusterIpi(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_SyntheticClusterIpi(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn NotifyLongSpinWait(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_NotifyLongSpinWait(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn QueryNumaDistance(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_QueryNumaDistance(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn SignalEvents(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_SignalEvents(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn RetargetDeviceInterrupt(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_RetargetDeviceInterrupt(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn ReservedZ31(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_ReservedZ31(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn ReservedZ32(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_ReservedZ32(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn ReservedZ33(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_ReservedZ33(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn ReservedZ34(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_ReservedZ34(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn ReservedZ35(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_ReservedZ35(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn ReservedZ36(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_ReservedZ36(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn WakeVps(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_WakeVps(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn AccessVpRegs(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_AccessVpRegs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn SyncContext(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_SyncContext(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn ReservedZ40(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_ReservedZ40(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn ReservedZ41(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_ReservedZ41(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn ReservedZ42(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_ReservedZ42(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn ReservedZ43(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_ReservedZ43(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn ReservedZ44(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_ReservedZ44(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn ReservedZ45(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_ReservedZ45(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn ReservedZ46(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_ReservedZ46(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 47
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(131071 << 47)) | ((value & 131071) << 47);
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub struct WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS {
    pub BanksCount: UINT32,
    pub Reserved0: UINT32,
    pub Anonymous: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0 {
    pub Anonymous: WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0_0,
    pub AsUINT64: [UINT64; 1],
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub struct WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0_0 {
    pub Bank0: WHV_SYNTHETIC_PROCESSOR_FEATURES,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_SYNTHETIC_PROCESSOR_FEATURES_BANKS_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_TRANSLATE_GVA_FLAGS = i32;
#[cfg(target_arch = "aarch64")]
pub type WHV_TRANSLATE_GVA_FLAGS = i32;
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_TRANSLATE_GVA_RESULT {
    pub ResultCode: WHV_TRANSLATE_GVA_RESULT_CODE,
    pub Reserved: UINT32,
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type WHV_TRANSLATE_GVA_RESULT_CODE = i32;
#[repr(C, align(16))]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy)]
pub union WHV_UINT128 {
    pub Anonymous: WHV_UINT128_0,
    pub Dword: [UINT32; 4],
}
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
impl Default for WHV_UINT128 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_UINT128_0 {
    pub Low64: UINT64,
    pub High64: UINT64,
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub struct WHV_UNRECOVERABLE_EXCEPTION_CONTEXT {
    pub Header: WHV_INTERCEPT_MESSAGE_HEADER,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_UNRECOVERABLE_EXCEPTION_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_VP_EXCEPTION_CONTEXT {
    pub InstructionByteCount: UINT8,
    pub Reserved: [UINT8; 3],
    pub InstructionBytes: [UINT8; 16],
    pub ExceptionInfo: WHV_VP_EXCEPTION_INFO,
    pub ExceptionType: UINT8,
    pub Reserved2: [UINT8; 3],
    pub ErrorCode: UINT32,
    pub ExceptionParameter: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_VP_EXCEPTION_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_VP_EXCEPTION_INFO {
    pub Anonymous: WHV_VP_EXCEPTION_INFO_0,
    pub AsUINT32: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_VP_EXCEPTION_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_VP_EXCEPTION_INFO_0 {
    pub _bitfield: u32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_VP_EXCEPTION_INFO_0 {
    pub fn ErrorCodeValid(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_ErrorCodeValid(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn SoftwareException(&self) -> UINT32 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_SoftwareException(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 2
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1073741823 << 2)) | ((value & 1073741823) << 2);
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy)]
pub union WHV_VP_EXECUTION_STATE {
    pub AsUINT16: UINT16,
    pub Anonymous: WHV_VP_EXECUTION_STATE_0,
}
#[cfg(target_arch = "aarch64")]
impl Default for WHV_VP_EXECUTION_STATE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(target_arch = "aarch64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_VP_EXECUTION_STATE_0 {
    pub _bitfield: u16,
}
#[cfg(target_arch = "aarch64")]
impl WHV_VP_EXECUTION_STATE_0 {
    pub fn Cpl(&self) -> UINT16 {
        (self._bitfield) & 3
    }
    pub fn set_Cpl(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !3) | (value & 3);
    }
    pub fn DebugActive(&self) -> UINT16 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_DebugActive(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn InterruptionPending(&self) -> UINT16 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_InterruptionPending(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Vtl(&self) -> UINT16 {
        (self._bitfield >> 4) & 15
    }
    pub fn set_Vtl(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(15 << 4)) | ((value & 15) << 4);
    }
    pub fn VirtualizationFaultActive(&self) -> UINT16 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_VirtualizationFaultActive(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Reserved(&self) -> UINT16 {
        self._bitfield >> 9
    }
    pub fn set_Reserved(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(127 << 9)) | ((value & 127) << 9);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_VP_EXIT_CONTEXT = WHV_X64_VP_EXIT_CONTEXT;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_APIC_EOI_CONTEXT {
    pub InterruptVector: UINT32,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_APIC_INIT_SIPI_CONTEXT {
    pub ApicIcr: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_APIC_SMI_CONTEXT {
    pub ApicIcr: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_APIC_WRITE_CONTEXT {
    pub Type: WHV_X64_APIC_WRITE_TYPE,
    pub Reserved: UINT32,
    pub WriteValue: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_X64_APIC_WRITE_TYPE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_CPUID_ACCESS_CONTEXT {
    pub Rax: UINT64,
    pub Rcx: UINT64,
    pub Rdx: UINT64,
    pub Rbx: UINT64,
    pub DefaultResultRax: UINT64,
    pub DefaultResultRcx: UINT64,
    pub DefaultResultRdx: UINT64,
    pub DefaultResultRbx: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_CPUID_RESULT {
    pub Function: UINT32,
    pub Reserved: [UINT32; 3],
    pub Eax: UINT32,
    pub Ebx: UINT32,
    pub Ecx: UINT32,
    pub Edx: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_CPUID_RESULT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_CPUID_RESULT2 {
    pub Function: UINT32,
    pub Index: UINT32,
    pub VpIndex: UINT32,
    pub Flags: WHV_X64_CPUID_RESULT2_FLAGS,
    pub Output: WHV_CPUID_OUTPUT,
    pub Mask: WHV_CPUID_OUTPUT,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_X64_CPUID_RESULT2_FLAGS = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_FP_CONTROL_STATUS_REGISTER {
    pub Anonymous: WHV_X64_FP_CONTROL_STATUS_REGISTER_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_FP_CONTROL_STATUS_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_FP_CONTROL_STATUS_REGISTER_0 {
    pub FpControl: UINT16,
    pub FpStatus: UINT16,
    pub FpTag: UINT8,
    pub Reserved: UINT8,
    pub LastFpOp: UINT16,
    pub Anonymous: WHV_X64_FP_CONTROL_STATUS_REGISTER_0_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_FP_CONTROL_STATUS_REGISTER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_FP_CONTROL_STATUS_REGISTER_0_0 {
    pub LastFpRip: UINT64,
    pub Anonymous: WHV_X64_FP_CONTROL_STATUS_REGISTER_0_0_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_FP_CONTROL_STATUS_REGISTER_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_FP_CONTROL_STATUS_REGISTER_0_0_0 {
    pub LastFpEip: UINT32,
    pub LastFpCs: UINT16,
    pub Reserved2: UINT16,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_FP_REGISTER {
    pub Anonymous: WHV_X64_FP_REGISTER_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_FP_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_FP_REGISTER_0 {
    pub Mantissa: UINT64,
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_FP_REGISTER_0 {
    pub fn BiasedExponent(&self) -> UINT64 {
        (self._bitfield) & 32767
    }
    pub fn set_BiasedExponent(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !32767) | (value & 32767);
    }
    pub fn Sign(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_Sign(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 16
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(281474976710655 << 16)) | ((value & 281474976710655) << 16);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_HYPERCALL_CONTEXT {
    pub Rax: UINT64,
    pub Rbx: UINT64,
    pub Rcx: UINT64,
    pub Rdx: UINT64,
    pub R8: UINT64,
    pub Rsi: UINT64,
    pub Rdi: UINT64,
    pub Reserved0: UINT64,
    pub XmmRegisters: [WHV_UINT128; 6],
    pub Reserved1: [UINT64; 2],
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_HYPERCALL_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_INTERRUPTION_DELIVERABLE_CONTEXT {
    pub DeliverableType: WHV_X64_PENDING_INTERRUPTION_TYPE,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_INTERRUPT_STATE_REGISTER {
    pub Anonymous: WHV_X64_INTERRUPT_STATE_REGISTER_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_INTERRUPT_STATE_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_INTERRUPT_STATE_REGISTER_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_INTERRUPT_STATE_REGISTER_0 {
    pub fn InterruptShadow(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_InterruptShadow(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn NmiMasked(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_NmiMasked(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 2
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(4611686018427387903 << 2)) | ((value & 4611686018427387903) << 2);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_IO_PORT_ACCESS_CONTEXT {
    pub InstructionByteCount: UINT8,
    pub Reserved: [UINT8; 3],
    pub InstructionBytes: [UINT8; 16],
    pub AccessInfo: WHV_X64_IO_PORT_ACCESS_INFO,
    pub PortNumber: UINT16,
    pub Reserved2: [UINT16; 3],
    pub Rax: UINT64,
    pub Rcx: UINT64,
    pub Rsi: UINT64,
    pub Rdi: UINT64,
    pub Ds: WHV_X64_SEGMENT_REGISTER,
    pub Es: WHV_X64_SEGMENT_REGISTER,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_IO_PORT_ACCESS_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_IO_PORT_ACCESS_INFO {
    pub Anonymous: WHV_X64_IO_PORT_ACCESS_INFO_0,
    pub AsUINT32: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_IO_PORT_ACCESS_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_IO_PORT_ACCESS_INFO_0 {
    pub _bitfield: u32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_IO_PORT_ACCESS_INFO_0 {
    pub fn IsWrite(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_IsWrite(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn AccessSize(&self) -> UINT32 {
        (self._bitfield >> 1) & 7
    }
    pub fn set_AccessSize(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(7 << 1)) | ((value & 7) << 1);
    }
    pub fn StringOp(&self) -> UINT32 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_StringOp(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn RepPrefix(&self) -> UINT32 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_RepPrefix(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 6
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(67108863 << 6)) | ((value & 67108863) << 6);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_X64_LOCAL_APIC_EMULATION_MODE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_MSR_ACCESS_CONTEXT {
    pub AccessInfo: WHV_X64_MSR_ACCESS_INFO,
    pub MsrNumber: UINT32,
    pub Rax: UINT64,
    pub Rdx: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_MSR_ACCESS_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_MSR_ACCESS_INFO {
    pub Anonymous: WHV_X64_MSR_ACCESS_INFO_0,
    pub AsUINT32: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_MSR_ACCESS_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_MSR_ACCESS_INFO_0 {
    pub _bitfield: u32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_MSR_ACCESS_INFO_0 {
    pub fn IsWrite(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_IsWrite(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Reserved(&self) -> UINT32 {
        self._bitfield >> 1
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(2147483647 << 1)) | ((value & 2147483647) << 1);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_MSR_EXIT_BITMAP {
    pub AsUINT64: UINT64,
    pub Anonymous: WHV_X64_MSR_EXIT_BITMAP_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_MSR_EXIT_BITMAP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_MSR_EXIT_BITMAP_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_MSR_EXIT_BITMAP_0 {
    pub fn UnhandledMsrs(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_UnhandledMsrs(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn TscMsrWrite(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_TscMsrWrite(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn TscMsrRead(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_TscMsrRead(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn ApicBaseMsrWrite(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_ApicBaseMsrWrite(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn MiscEnableMsrRead(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_MiscEnableMsrRead(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn McUpdatePatchLevelMsrRead(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_McUpdatePatchLevelMsrRead(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 6
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(288230376151711743 << 6)) | ((value & 288230376151711743) << 6);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_NESTED_GUEST_STATE {
    pub Anonymous: WHV_X64_NESTED_GUEST_STATE_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_NESTED_GUEST_STATE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_NESTED_GUEST_STATE_0 {
    pub _bitfield: u64,
    pub Reserved1: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_NESTED_GUEST_STATE_0 {
    pub fn NestedVirtActive(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_NestedVirtActive(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn NestedGuestMode(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_NestedGuestMode(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn VmEntryPending(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_VmEntryPending(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Reserved0(&self) -> UINT64 {
        self._bitfield >> 3
    }
    pub fn set_Reserved0(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(2305843009213693951 << 3)) | ((value & 2305843009213693951) << 3);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_NESTED_INVEPT_REGISTER {
    pub Anonymous: WHV_X64_NESTED_INVEPT_REGISTER_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_NESTED_INVEPT_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_NESTED_INVEPT_REGISTER_0 {
    pub Type: UINT8,
    pub Reserved: [UINT8; 7],
    pub Eptp: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_NESTED_INVEPT_REGISTER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_NESTED_INVVPID_REGISTER {
    pub Anonymous: WHV_X64_NESTED_INVVPID_REGISTER_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_NESTED_INVVPID_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_NESTED_INVVPID_REGISTER_0 {
    pub Type: UINT8,
    pub Reserved: [UINT8; 3],
    pub Vpid: UINT32,
    pub LinearAddress: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_NESTED_INVVPID_REGISTER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_DEBUG_EXCEPTION {
    pub AsUINT64: UINT64,
    pub Anonymous: WHV_X64_PENDING_DEBUG_EXCEPTION_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_DEBUG_EXCEPTION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_DEBUG_EXCEPTION_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_DEBUG_EXCEPTION_0 {
    pub fn Breakpoint0(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_Breakpoint0(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Breakpoint1(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_Breakpoint1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Breakpoint2(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Breakpoint2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Breakpoint3(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Breakpoint3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn SingleStep(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_SingleStep(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Reserved0(&self) -> UINT64 {
        self._bitfield >> 5
    }
    pub fn set_Reserved0(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(576460752303423487 << 5)) | ((value & 576460752303423487) << 5);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_EXCEPTION_EVENT {
    pub Anonymous: WHV_X64_PENDING_EXCEPTION_EVENT_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_EXCEPTION_EVENT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_EXCEPTION_EVENT_0 {
    pub _bitfield: u32,
    pub ErrorCode: UINT32,
    pub ExceptionParameter: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_EXCEPTION_EVENT_0 {
    pub fn EventPending(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_EventPending(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn EventType(&self) -> UINT32 {
        (self._bitfield >> 1) & 7
    }
    pub fn set_EventType(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(7 << 1)) | ((value & 7) << 1);
    }
    pub fn Reserved0(&self) -> UINT32 {
        (self._bitfield >> 4) & 15
    }
    pub fn set_Reserved0(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(15 << 4)) | ((value & 15) << 4);
    }
    pub fn DeliverErrorCode(&self) -> UINT32 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_DeliverErrorCode(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Reserved1(&self) -> UINT32 {
        (self._bitfield >> 9) & 127
    }
    pub fn set_Reserved1(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(127 << 9)) | ((value & 127) << 9);
    }
    pub fn Vector(&self) -> UINT32 {
        self._bitfield >> 16
    }
    pub fn set_Vector(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(65535 << 16)) | ((value & 65535) << 16);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_EXT_INT_EVENT {
    pub Anonymous: WHV_X64_PENDING_EXT_INT_EVENT_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_EXT_INT_EVENT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_EXT_INT_EVENT_0 {
    pub _bitfield: u64,
    pub Reserved2: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_EXT_INT_EVENT_0 {
    pub fn EventPending(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_EventPending(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn EventType(&self) -> UINT64 {
        (self._bitfield >> 1) & 7
    }
    pub fn set_EventType(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(7 << 1)) | ((value & 7) << 1);
    }
    pub fn Reserved0(&self) -> UINT64 {
        (self._bitfield >> 4) & 15
    }
    pub fn set_Reserved0(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 4)) | ((value & 15) << 4);
    }
    pub fn Vector(&self) -> UINT64 {
        (self._bitfield >> 8) & 255
    }
    pub fn set_Vector(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(255 << 8)) | ((value & 255) << 8);
    }
    pub fn Reserved1(&self) -> UINT64 {
        self._bitfield >> 16
    }
    pub fn set_Reserved1(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(281474976710655 << 16)) | ((value & 281474976710655) << 16);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_INTERRUPTION_REGISTER {
    pub Anonymous: WHV_X64_PENDING_INTERRUPTION_REGISTER_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_INTERRUPTION_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_INTERRUPTION_REGISTER_0 {
    pub _bitfield: u32,
    pub ErrorCode: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_INTERRUPTION_REGISTER_0 {
    pub fn InterruptionPending(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_InterruptionPending(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn InterruptionType(&self) -> UINT32 {
        (self._bitfield >> 1) & 7
    }
    pub fn set_InterruptionType(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(7 << 1)) | ((value & 7) << 1);
    }
    pub fn DeliverErrorCode(&self) -> UINT32 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_DeliverErrorCode(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn InstructionLength(&self) -> UINT32 {
        (self._bitfield >> 5) & 15
    }
    pub fn set_InstructionLength(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(15 << 5)) | ((value & 15) << 5);
    }
    pub fn NestedGuestEvent(&self) -> UINT32 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_NestedGuestEvent(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn NestedException(&self) -> UINT32 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_NestedException(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn Reserved(&self) -> UINT32 {
        (self._bitfield >> 11) & 31
    }
    pub fn set_Reserved(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(31 << 11)) | ((value & 31) << 11);
    }
    pub fn InterruptionVector(&self) -> UINT32 {
        self._bitfield >> 16
    }
    pub fn set_InterruptionVector(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(65535 << 16)) | ((value & 65535) << 16);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_X64_PENDING_INTERRUPTION_TYPE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0 {
    pub Anonymous: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0_0 {
    pub _bitfield: u64,
    pub ExitCode: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT0_0 {
    pub fn EventPending(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_EventPending(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn EventType(&self) -> UINT64 {
        (self._bitfield >> 1) & 15
    }
    pub fn set_EventType(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(15 << 1)) | ((value & 15) << 1);
    }
    pub fn Reserved0(&self) -> UINT64 {
        (self._bitfield >> 5) & 7
    }
    pub fn set_Reserved0(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(7 << 5)) | ((value & 7) << 5);
    }
    pub fn InstructionBytesValid(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_InstructionBytesValid(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Reserved1(&self) -> UINT64 {
        self._bitfield >> 9
    }
    pub fn set_Reserved1(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(36028797018963967 << 9)) | ((value & 36028797018963967) << 9);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT1 {
    pub Anonymous: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT1_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT1_0 {
    pub ExitInfo1: UINT64,
    pub ExitInfo2: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2 {
    pub Anonymous: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2_0 {
    pub NextRip: UINT64,
    pub InstructionBytesFetchedCount: UINT8,
    pub InstructionBytes: [UINT8; 7],
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT2_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3 {
    pub Anonymous: WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3_0 {
    pub InstructionBytes: [UINT8; 8],
    pub Reserved2: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_SVM_NESTED_EXIT_EVENT3_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0 {
    pub Anonymous: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0_0 {
    pub _bitfield: u32,
    pub ExitReason: UINT32,
    pub ExitQualification: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT0_0 {
    pub fn EventPending(&self) -> UINT32 {
        (self._bitfield) & 1
    }
    pub fn set_EventPending(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn EventType(&self) -> UINT32 {
        (self._bitfield >> 1) & 15
    }
    pub fn set_EventType(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(15 << 1)) | ((value & 15) << 1);
    }
    pub fn Reserved0(&self) -> UINT32 {
        self._bitfield >> 5
    }
    pub fn set_Reserved0(&mut self, value: UINT32) {
        self._bitfield = (self._bitfield & !(134217727 << 5)) | ((value & 134217727) << 5);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT1 {
    pub Anonymous: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT1_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT1_0 {
    pub InstructionLength: UINT32,
    pub InstructionInfo: UINT32,
    pub ExitInterruptionInfo: UINT32,
    pub ExitExceptionErrorCode: UINT32,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT2 {
    pub Anonymous: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT2_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT2_0 {
    pub GuestLinearAddress: UINT64,
    pub GuestPhysicalAddress: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT3 {
    pub Anonymous: WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT3_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT3 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PENDING_VMX_NESTED_EXIT_EVENT3_0 {
    pub MsrData: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PROCESSOR_FEATURES {
    pub Anonymous: WHV_X64_PROCESSOR_FEATURES_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PROCESSOR_FEATURES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PROCESSOR_FEATURES_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PROCESSOR_FEATURES_0 {
    pub fn Sse3Support(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_Sse3Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn LahfSahfSupport(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_LahfSahfSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn Ssse3Support(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Ssse3Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Sse4_1Support(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Sse4_1Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn Sse4_2Support(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_Sse4_2Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn Sse4aSupport(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_Sse4aSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn XopSupport(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_XopSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn PopCntSupport(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_PopCntSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn Cmpxchg16bSupport(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_Cmpxchg16bSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn Altmovcr8Support(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_Altmovcr8Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn LzcntSupport(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_LzcntSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn MisAlignSseSupport(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_MisAlignSseSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn MmxExtSupport(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_MmxExtSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn Amd3DNowSupport(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_Amd3DNowSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn ExtendedAmd3DNowSupport(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_ExtendedAmd3DNowSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Page1GbSupport(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_Page1GbSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn AesSupport(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_AesSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn PclmulqdqSupport(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_PclmulqdqSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn PcidSupport(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_PcidSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn Fma4Support(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_Fma4Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn F16CSupport(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_F16CSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn RdRandSupport(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_RdRandSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn RdWrFsGsSupport(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_RdWrFsGsSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn SmepSupport(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_SmepSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn EnhancedFastStringSupport(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_EnhancedFastStringSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn Bmi1Support(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_Bmi1Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn Bmi2Support(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_Bmi2Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn Reserved1(&self) -> UINT64 {
        (self._bitfield >> 27) & 3
    }
    pub fn set_Reserved1(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(3 << 27)) | ((value & 3) << 27);
    }
    pub fn MovbeSupport(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_MovbeSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn Npiep1Support(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_Npiep1Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn DepX87FPUSaveSupport(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_DepX87FPUSaveSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn RdSeedSupport(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_RdSeedSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn AdxSupport(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_AdxSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn IntelPrefetchSupport(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_IntelPrefetchSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn SmapSupport(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_SmapSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn HleSupport(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_HleSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn RtmSupport(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_RtmSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn RdtscpSupport(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_RdtscpSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn ClflushoptSupport(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_ClflushoptSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn ClwbSupport(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_ClwbSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn ShaSupport(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_ShaSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn X87PointersSavedSupport(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_X87PointersSavedSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn InvpcidSupport(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_InvpcidSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn IbrsSupport(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_IbrsSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn StibpSupport(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_StibpSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn IbpbSupport(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_IbpbSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn UnrestrictedGuestSupport(&self) -> UINT64 {
        (self._bitfield >> 47) & 1
    }
    pub fn set_UnrestrictedGuestSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 47)) | ((value & 1) << 47);
    }
    pub fn SsbdSupport(&self) -> UINT64 {
        (self._bitfield >> 48) & 1
    }
    pub fn set_SsbdSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 48)) | ((value & 1) << 48);
    }
    pub fn FastShortRepMovSupport(&self) -> UINT64 {
        (self._bitfield >> 49) & 1
    }
    pub fn set_FastShortRepMovSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 49)) | ((value & 1) << 49);
    }
    pub fn Reserved3(&self) -> UINT64 {
        (self._bitfield >> 50) & 1
    }
    pub fn set_Reserved3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 50)) | ((value & 1) << 50);
    }
    pub fn RdclNo(&self) -> UINT64 {
        (self._bitfield >> 51) & 1
    }
    pub fn set_RdclNo(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 51)) | ((value & 1) << 51);
    }
    pub fn IbrsAllSupport(&self) -> UINT64 {
        (self._bitfield >> 52) & 1
    }
    pub fn set_IbrsAllSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 52)) | ((value & 1) << 52);
    }
    pub fn Reserved4(&self) -> UINT64 {
        (self._bitfield >> 53) & 1
    }
    pub fn set_Reserved4(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 53)) | ((value & 1) << 53);
    }
    pub fn SsbNo(&self) -> UINT64 {
        (self._bitfield >> 54) & 1
    }
    pub fn set_SsbNo(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 54)) | ((value & 1) << 54);
    }
    pub fn RsbANo(&self) -> UINT64 {
        (self._bitfield >> 55) & 1
    }
    pub fn set_RsbANo(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 55)) | ((value & 1) << 55);
    }
    pub fn Reserved5(&self) -> UINT64 {
        (self._bitfield >> 56) & 1
    }
    pub fn set_Reserved5(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 56)) | ((value & 1) << 56);
    }
    pub fn RdPidSupport(&self) -> UINT64 {
        (self._bitfield >> 57) & 1
    }
    pub fn set_RdPidSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 57)) | ((value & 1) << 57);
    }
    pub fn UmipSupport(&self) -> UINT64 {
        (self._bitfield >> 58) & 1
    }
    pub fn set_UmipSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 58)) | ((value & 1) << 58);
    }
    pub fn MdsNoSupport(&self) -> UINT64 {
        (self._bitfield >> 59) & 1
    }
    pub fn set_MdsNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 59)) | ((value & 1) << 59);
    }
    pub fn MdClearSupport(&self) -> UINT64 {
        (self._bitfield >> 60) & 1
    }
    pub fn set_MdClearSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 60)) | ((value & 1) << 60);
    }
    pub fn TaaNoSupport(&self) -> UINT64 {
        (self._bitfield >> 61) & 1
    }
    pub fn set_TaaNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 61)) | ((value & 1) << 61);
    }
    pub fn TsxCtrlSupport(&self) -> UINT64 {
        (self._bitfield >> 62) & 1
    }
    pub fn set_TsxCtrlSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 62)) | ((value & 1) << 62);
    }
    pub fn Reserved6(&self) -> UINT64 {
        self._bitfield >> 63
    }
    pub fn set_Reserved6(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 63)) | ((value & 1) << 63);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_PROCESSOR_FEATURES1 {
    pub Anonymous: WHV_X64_PROCESSOR_FEATURES1_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_PROCESSOR_FEATURES1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_PROCESSOR_FEATURES1_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_PROCESSOR_FEATURES1_0 {
    pub fn ACountMCountSupport(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_ACountMCountSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn TscInvariantSupport(&self) -> UINT64 {
        (self._bitfield >> 1) & 1
    }
    pub fn set_TscInvariantSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 1)) | ((value & 1) << 1);
    }
    pub fn ClZeroSupport(&self) -> UINT64 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_ClZeroSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn RdpruSupport(&self) -> UINT64 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_RdpruSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn La57Support(&self) -> UINT64 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_La57Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn MbecSupport(&self) -> UINT64 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_MbecSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn NestedVirtSupport(&self) -> UINT64 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_NestedVirtSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn PsfdSupport(&self) -> UINT64 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_PsfdSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn CetSsSupport(&self) -> UINT64 {
        (self._bitfield >> 8) & 1
    }
    pub fn set_CetSsSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 8)) | ((value & 1) << 8);
    }
    pub fn CetIbtSupport(&self) -> UINT64 {
        (self._bitfield >> 9) & 1
    }
    pub fn set_CetIbtSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 9)) | ((value & 1) << 9);
    }
    pub fn VmxExceptionInjectSupport(&self) -> UINT64 {
        (self._bitfield >> 10) & 1
    }
    pub fn set_VmxExceptionInjectSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 10)) | ((value & 1) << 10);
    }
    pub fn Reserved2(&self) -> UINT64 {
        (self._bitfield >> 11) & 1
    }
    pub fn set_Reserved2(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 11)) | ((value & 1) << 11);
    }
    pub fn UmwaitTpauseSupport(&self) -> UINT64 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_UmwaitTpauseSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn MovdiriSupport(&self) -> UINT64 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_MovdiriSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn Movdir64bSupport(&self) -> UINT64 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_Movdir64bSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn CldemoteSupport(&self) -> UINT64 {
        (self._bitfield >> 15) & 1
    }
    pub fn set_CldemoteSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
    pub fn SerializeSupport(&self) -> UINT64 {
        (self._bitfield >> 16) & 1
    }
    pub fn set_SerializeSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 16)) | ((value & 1) << 16);
    }
    pub fn TscDeadlineTmrSupport(&self) -> UINT64 {
        (self._bitfield >> 17) & 1
    }
    pub fn set_TscDeadlineTmrSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 17)) | ((value & 1) << 17);
    }
    pub fn TscAdjustSupport(&self) -> UINT64 {
        (self._bitfield >> 18) & 1
    }
    pub fn set_TscAdjustSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 18)) | ((value & 1) << 18);
    }
    pub fn FZLRepMovsb(&self) -> UINT64 {
        (self._bitfield >> 19) & 1
    }
    pub fn set_FZLRepMovsb(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 19)) | ((value & 1) << 19);
    }
    pub fn FSRepStosb(&self) -> UINT64 {
        (self._bitfield >> 20) & 1
    }
    pub fn set_FSRepStosb(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 20)) | ((value & 1) << 20);
    }
    pub fn FSRepCmpsb(&self) -> UINT64 {
        (self._bitfield >> 21) & 1
    }
    pub fn set_FSRepCmpsb(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 21)) | ((value & 1) << 21);
    }
    pub fn TsxLdTrkSupport(&self) -> UINT64 {
        (self._bitfield >> 22) & 1
    }
    pub fn set_TsxLdTrkSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 22)) | ((value & 1) << 22);
    }
    pub fn VmxInsOutsExitInfoSupport(&self) -> UINT64 {
        (self._bitfield >> 23) & 1
    }
    pub fn set_VmxInsOutsExitInfoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 23)) | ((value & 1) << 23);
    }
    pub fn Reserved3(&self) -> UINT64 {
        (self._bitfield >> 24) & 1
    }
    pub fn set_Reserved3(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 24)) | ((value & 1) << 24);
    }
    pub fn SbdrSsdpNoSupport(&self) -> UINT64 {
        (self._bitfield >> 25) & 1
    }
    pub fn set_SbdrSsdpNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 25)) | ((value & 1) << 25);
    }
    pub fn FbsdpNoSupport(&self) -> UINT64 {
        (self._bitfield >> 26) & 1
    }
    pub fn set_FbsdpNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 26)) | ((value & 1) << 26);
    }
    pub fn PsdpNoSupport(&self) -> UINT64 {
        (self._bitfield >> 27) & 1
    }
    pub fn set_PsdpNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 27)) | ((value & 1) << 27);
    }
    pub fn FbClearSupport(&self) -> UINT64 {
        (self._bitfield >> 28) & 1
    }
    pub fn set_FbClearSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 28)) | ((value & 1) << 28);
    }
    pub fn BtcNoSupport(&self) -> UINT64 {
        (self._bitfield >> 29) & 1
    }
    pub fn set_BtcNoSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 29)) | ((value & 1) << 29);
    }
    pub fn IbpbRsbFlushSupport(&self) -> UINT64 {
        (self._bitfield >> 30) & 1
    }
    pub fn set_IbpbRsbFlushSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 30)) | ((value & 1) << 30);
    }
    pub fn StibpAlwaysOnSupport(&self) -> UINT64 {
        (self._bitfield >> 31) & 1
    }
    pub fn set_StibpAlwaysOnSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 31)) | ((value & 1) << 31);
    }
    pub fn PerfGlobalCtrlSupport(&self) -> UINT64 {
        (self._bitfield >> 32) & 1
    }
    pub fn set_PerfGlobalCtrlSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 32)) | ((value & 1) << 32);
    }
    pub fn NptExecuteOnlySupport(&self) -> UINT64 {
        (self._bitfield >> 33) & 1
    }
    pub fn set_NptExecuteOnlySupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 33)) | ((value & 1) << 33);
    }
    pub fn NptADFlagsSupport(&self) -> UINT64 {
        (self._bitfield >> 34) & 1
    }
    pub fn set_NptADFlagsSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 34)) | ((value & 1) << 34);
    }
    pub fn Npt1GbPageSupport(&self) -> UINT64 {
        (self._bitfield >> 35) & 1
    }
    pub fn set_Npt1GbPageSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 35)) | ((value & 1) << 35);
    }
    pub fn Reserved4(&self) -> UINT64 {
        (self._bitfield >> 36) & 1
    }
    pub fn set_Reserved4(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 36)) | ((value & 1) << 36);
    }
    pub fn Reserved5(&self) -> UINT64 {
        (self._bitfield >> 37) & 1
    }
    pub fn set_Reserved5(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 37)) | ((value & 1) << 37);
    }
    pub fn Reserved6(&self) -> UINT64 {
        (self._bitfield >> 38) & 1
    }
    pub fn set_Reserved6(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 38)) | ((value & 1) << 38);
    }
    pub fn Reserved7(&self) -> UINT64 {
        (self._bitfield >> 39) & 1
    }
    pub fn set_Reserved7(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 39)) | ((value & 1) << 39);
    }
    pub fn CmpccxaddSupport(&self) -> UINT64 {
        (self._bitfield >> 40) & 1
    }
    pub fn set_CmpccxaddSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 40)) | ((value & 1) << 40);
    }
    pub fn Reserved8(&self) -> UINT64 {
        (self._bitfield >> 41) & 1
    }
    pub fn set_Reserved8(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 41)) | ((value & 1) << 41);
    }
    pub fn Reserved9(&self) -> UINT64 {
        (self._bitfield >> 42) & 1
    }
    pub fn set_Reserved9(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 42)) | ((value & 1) << 42);
    }
    pub fn Reserved10(&self) -> UINT64 {
        (self._bitfield >> 43) & 1
    }
    pub fn set_Reserved10(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 43)) | ((value & 1) << 43);
    }
    pub fn Reserved11(&self) -> UINT64 {
        (self._bitfield >> 44) & 1
    }
    pub fn set_Reserved11(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 44)) | ((value & 1) << 44);
    }
    pub fn PrefetchISupport(&self) -> UINT64 {
        (self._bitfield >> 45) & 1
    }
    pub fn set_PrefetchISupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 45)) | ((value & 1) << 45);
    }
    pub fn Sha512Support(&self) -> UINT64 {
        (self._bitfield >> 46) & 1
    }
    pub fn set_Sha512Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 46)) | ((value & 1) << 46);
    }
    pub fn Reserved12(&self) -> UINT64 {
        (self._bitfield >> 47) & 1
    }
    pub fn set_Reserved12(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 47)) | ((value & 1) << 47);
    }
    pub fn Reserved13(&self) -> UINT64 {
        (self._bitfield >> 48) & 1
    }
    pub fn set_Reserved13(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 48)) | ((value & 1) << 48);
    }
    pub fn Reserved14(&self) -> UINT64 {
        (self._bitfield >> 49) & 1
    }
    pub fn set_Reserved14(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 49)) | ((value & 1) << 49);
    }
    pub fn SM3Support(&self) -> UINT64 {
        (self._bitfield >> 50) & 1
    }
    pub fn set_SM3Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 50)) | ((value & 1) << 50);
    }
    pub fn SM4Support(&self) -> UINT64 {
        (self._bitfield >> 51) & 1
    }
    pub fn set_SM4Support(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 51)) | ((value & 1) << 51);
    }
    pub fn Reserved15(&self) -> UINT64 {
        (self._bitfield >> 52) & 1
    }
    pub fn set_Reserved15(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 52)) | ((value & 1) << 52);
    }
    pub fn Reserved16(&self) -> UINT64 {
        (self._bitfield >> 53) & 1
    }
    pub fn set_Reserved16(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 53)) | ((value & 1) << 53);
    }
    pub fn SbpbSupported(&self) -> UINT64 {
        (self._bitfield >> 54) & 1
    }
    pub fn set_SbpbSupported(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 54)) | ((value & 1) << 54);
    }
    pub fn IbpbBrTypeSupported(&self) -> UINT64 {
        (self._bitfield >> 55) & 1
    }
    pub fn set_IbpbBrTypeSupported(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 55)) | ((value & 1) << 55);
    }
    pub fn SrsoNoSupported(&self) -> UINT64 {
        (self._bitfield >> 56) & 1
    }
    pub fn set_SrsoNoSupported(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 56)) | ((value & 1) << 56);
    }
    pub fn SrsoUserKernelNoSupported(&self) -> UINT64 {
        (self._bitfield >> 57) & 1
    }
    pub fn set_SrsoUserKernelNoSupported(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 57)) | ((value & 1) << 57);
    }
    pub fn Reserved17(&self) -> UINT64 {
        (self._bitfield >> 58) & 1
    }
    pub fn set_Reserved17(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 58)) | ((value & 1) << 58);
    }
    pub fn Reserved18(&self) -> UINT64 {
        (self._bitfield >> 59) & 1
    }
    pub fn set_Reserved18(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 59)) | ((value & 1) << 59);
    }
    pub fn Reserved19(&self) -> UINT64 {
        (self._bitfield >> 60) & 1
    }
    pub fn set_Reserved19(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 60)) | ((value & 1) << 60);
    }
    pub fn LassSupport(&self) -> UINT64 {
        (self._bitfield >> 61) & 1
    }
    pub fn set_LassSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 61)) | ((value & 1) << 61);
    }
    pub fn IdleHltInterceptSupport(&self) -> UINT64 {
        (self._bitfield >> 62) & 1
    }
    pub fn set_IdleHltInterceptSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 62)) | ((value & 1) << 62);
    }
    pub fn MsrListSupport(&self) -> UINT64 {
        self._bitfield >> 63
    }
    pub fn set_MsrListSupport(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !(1 << 63)) | ((value & 1) << 63);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_RDTSC_CONTEXT {
    pub TscAux: UINT64,
    pub VirtualOffset: UINT64,
    pub Tsc: UINT64,
    pub ReferenceTime: UINT64,
    pub RdtscInfo: WHV_X64_RDTSC_INFO,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_RDTSC_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_RDTSC_INFO {
    pub Anonymous: WHV_X64_RDTSC_INFO_0,
    pub AsUINT64: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_RDTSC_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_RDTSC_INFO_0 {
    pub _bitfield: u64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_RDTSC_INFO_0 {
    pub fn IsRdtscp(&self) -> UINT64 {
        (self._bitfield) & 1
    }
    pub fn set_IsRdtscp(&mut self, value: UINT64) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Reserved(&self) -> UINT64 {
        self._bitfield >> 1
    }
    pub fn set_Reserved(&mut self, value: UINT64) {
        self._bitfield =
            (self._bitfield & !(9223372036854775807 << 1)) | ((value & 9223372036854775807) << 1);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_SEGMENT_REGISTER {
    pub Base: UINT64,
    pub Limit: UINT32,
    pub Selector: UINT16,
    pub Anonymous: WHV_X64_SEGMENT_REGISTER_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_SEGMENT_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_SEGMENT_REGISTER_0 {
    pub Anonymous: WHV_X64_SEGMENT_REGISTER_0_0,
    pub Attributes: UINT16,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_SEGMENT_REGISTER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_SEGMENT_REGISTER_0_0 {
    pub _bitfield: u16,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_SEGMENT_REGISTER_0_0 {
    pub fn SegmentType(&self) -> UINT16 {
        (self._bitfield) & 15
    }
    pub fn set_SegmentType(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !15) | (value & 15);
    }
    pub fn NonSystemSegment(&self) -> UINT16 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_NonSystemSegment(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn DescriptorPrivilegeLevel(&self) -> UINT16 {
        (self._bitfield >> 5) & 3
    }
    pub fn set_DescriptorPrivilegeLevel(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(3 << 5)) | ((value & 3) << 5);
    }
    pub fn Present(&self) -> UINT16 {
        (self._bitfield >> 7) & 1
    }
    pub fn set_Present(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 7)) | ((value & 1) << 7);
    }
    pub fn Reserved(&self) -> UINT16 {
        (self._bitfield >> 8) & 15
    }
    pub fn set_Reserved(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(15 << 8)) | ((value & 15) << 8);
    }
    pub fn Available(&self) -> UINT16 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_Available(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn Long(&self) -> UINT16 {
        (self._bitfield >> 13) & 1
    }
    pub fn set_Long(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 13)) | ((value & 1) << 13);
    }
    pub fn Default(&self) -> UINT16 {
        (self._bitfield >> 14) & 1
    }
    pub fn set_Default(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 14)) | ((value & 1) << 14);
    }
    pub fn Granularity(&self) -> UINT16 {
        self._bitfield >> 15
    }
    pub fn set_Granularity(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 15)) | ((value & 1) << 15);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WHV_X64_TABLE_REGISTER {
    pub Pad: [UINT16; 3],
    pub Limit: UINT16,
    pub Base: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_TABLE_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub type WHV_X64_UNSUPPORTED_FEATURE_CODE = i32;
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_UNSUPPORTED_FEATURE_CONTEXT {
    pub FeatureCode: WHV_X64_UNSUPPORTED_FEATURE_CODE,
    pub Reserved: UINT32,
    pub FeatureParameter: UINT64,
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_VP_EXECUTION_STATE {
    pub Anonymous: WHV_X64_VP_EXECUTION_STATE_0,
    pub AsUINT16: UINT16,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_VP_EXECUTION_STATE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_VP_EXECUTION_STATE_0 {
    pub _bitfield: u16,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_VP_EXECUTION_STATE_0 {
    pub fn Cpl(&self) -> UINT16 {
        (self._bitfield) & 3
    }
    pub fn set_Cpl(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !3) | (value & 3);
    }
    pub fn Cr0Pe(&self) -> UINT16 {
        (self._bitfield >> 2) & 1
    }
    pub fn set_Cr0Pe(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 2)) | ((value & 1) << 2);
    }
    pub fn Cr0Am(&self) -> UINT16 {
        (self._bitfield >> 3) & 1
    }
    pub fn set_Cr0Am(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 3)) | ((value & 1) << 3);
    }
    pub fn EferLma(&self) -> UINT16 {
        (self._bitfield >> 4) & 1
    }
    pub fn set_EferLma(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 4)) | ((value & 1) << 4);
    }
    pub fn DebugActive(&self) -> UINT16 {
        (self._bitfield >> 5) & 1
    }
    pub fn set_DebugActive(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 5)) | ((value & 1) << 5);
    }
    pub fn InterruptionPending(&self) -> UINT16 {
        (self._bitfield >> 6) & 1
    }
    pub fn set_InterruptionPending(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 6)) | ((value & 1) << 6);
    }
    pub fn Reserved0(&self) -> UINT16 {
        (self._bitfield >> 7) & 31
    }
    pub fn set_Reserved0(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(31 << 7)) | ((value & 31) << 7);
    }
    pub fn InterruptShadow(&self) -> UINT16 {
        (self._bitfield >> 12) & 1
    }
    pub fn set_InterruptShadow(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(1 << 12)) | ((value & 1) << 12);
    }
    pub fn Reserved1(&self) -> UINT16 {
        self._bitfield >> 13
    }
    pub fn set_Reserved1(&mut self, value: UINT16) {
        self._bitfield = (self._bitfield & !(7 << 13)) | ((value & 7) << 13);
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_VP_EXIT_CONTEXT {
    pub ExecutionState: WHV_X64_VP_EXECUTION_STATE,
    pub _bitfield: u8,
    pub Reserved: UINT8,
    pub Reserved2: UINT32,
    pub Cs: WHV_X64_SEGMENT_REGISTER,
    pub Rip: UINT64,
    pub Rflags: UINT64,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl WHV_X64_VP_EXIT_CONTEXT {
    pub fn InstructionLength(&self) -> UINT8 {
        (self._bitfield) & 15
    }
    pub fn set_InstructionLength(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !15) | (value & 15);
    }
    pub fn Cr8(&self) -> UINT8 {
        self._bitfield >> 4
    }
    pub fn set_Cr8(&mut self, value: UINT8) {
        self._bitfield = (self._bitfield & !(15 << 4)) | ((value & 15) << 4);
    }
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_VP_EXIT_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_XMM_CONTROL_STATUS_REGISTER {
    pub Anonymous: WHV_X64_XMM_CONTROL_STATUS_REGISTER_0,
    pub AsUINT128: WHV_UINT128,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_XMM_CONTROL_STATUS_REGISTER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub struct WHV_X64_XMM_CONTROL_STATUS_REGISTER_0 {
    pub Anonymous: WHV_X64_XMM_CONTROL_STATUS_REGISTER_0_0,
    pub XmmStatusControl: UINT32,
    pub XmmStatusControlMask: UINT32,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_XMM_CONTROL_STATUS_REGISTER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy)]
pub union WHV_X64_XMM_CONTROL_STATUS_REGISTER_0_0 {
    pub LastFpRdp: UINT64,
    pub Anonymous: WHV_X64_XMM_CONTROL_STATUS_REGISTER_0_0_0,
}
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
impl Default for WHV_X64_XMM_CONTROL_STATUS_REGISTER_0_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WHV_X64_XMM_CONTROL_STATUS_REGISTER_0_0_0 {
    pub LastFpDp: UINT32,
    pub LastFpDs: UINT16,
    pub Reserved: UINT16,
}
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterActlrEl1: WHV_REGISTER_NAME = 262147;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApdAKeyHiEl1: WHV_REGISTER_NAME = 262182;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApdAKeyLoEl1: WHV_REGISTER_NAME = 262183;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApdBKeyHiEl1: WHV_REGISTER_NAME = 262184;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApdBKeyLoEl1: WHV_REGISTER_NAME = 262185;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApgAKeyHiEl1: WHV_REGISTER_NAME = 262186;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApgAKeyLoEl1: WHV_REGISTER_NAME = 262187;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApiAKeyHiEl1: WHV_REGISTER_NAME = 262188;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApiAKeyLoEl1: WHV_REGISTER_NAME = 262189;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApiBKeyHiEl1: WHV_REGISTER_NAME = 262190;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterApiBKeyLoEl1: WHV_REGISTER_NAME = 262191;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCntkctlEl1: WHV_REGISTER_NAME = 360456;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCntvCtlEl0: WHV_REGISTER_NAME = 360462;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCntvCvalEl0: WHV_REGISTER_NAME = 360463;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCntvctEl0: WHV_REGISTER_NAME = 360465;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterContextidrEl1: WHV_REGISTER_NAME = 262157;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCpacrEl1: WHV_REGISTER_NAME = 262148;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterCsselrEl1: WHV_REGISTER_NAME = 262197;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr0El1: WHV_REGISTER_NAME = 327680;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr10El1: WHV_REGISTER_NAME = 327690;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr11El1: WHV_REGISTER_NAME = 327691;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr12El1: WHV_REGISTER_NAME = 327692;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr13El1: WHV_REGISTER_NAME = 327693;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr14El1: WHV_REGISTER_NAME = 327694;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr15El1: WHV_REGISTER_NAME = 327695;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr1El1: WHV_REGISTER_NAME = 327681;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr2El1: WHV_REGISTER_NAME = 327682;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr3El1: WHV_REGISTER_NAME = 327683;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr4El1: WHV_REGISTER_NAME = 327684;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr5El1: WHV_REGISTER_NAME = 327685;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr6El1: WHV_REGISTER_NAME = 327686;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr7El1: WHV_REGISTER_NAME = 327687;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr8El1: WHV_REGISTER_NAME = 327688;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbcr9El1: WHV_REGISTER_NAME = 327689;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr0El1: WHV_REGISTER_NAME = 327712;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr10El1: WHV_REGISTER_NAME = 327722;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr11El1: WHV_REGISTER_NAME = 327723;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr12El1: WHV_REGISTER_NAME = 327724;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr13El1: WHV_REGISTER_NAME = 327725;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr14El1: WHV_REGISTER_NAME = 327726;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr15El1: WHV_REGISTER_NAME = 327727;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr1El1: WHV_REGISTER_NAME = 327713;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr2El1: WHV_REGISTER_NAME = 327714;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr3El1: WHV_REGISTER_NAME = 327715;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr4El1: WHV_REGISTER_NAME = 327716;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr5El1: WHV_REGISTER_NAME = 327717;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr6El1: WHV_REGISTER_NAME = 327718;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr7El1: WHV_REGISTER_NAME = 327719;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr8El1: WHV_REGISTER_NAME = 327720;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgbvr9El1: WHV_REGISTER_NAME = 327721;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgprcrEl1: WHV_REGISTER_NAME = 327749;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr0El1: WHV_REGISTER_NAME = 327696;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr10El1: WHV_REGISTER_NAME = 327706;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr11El1: WHV_REGISTER_NAME = 327707;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr12El1: WHV_REGISTER_NAME = 327708;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr13El1: WHV_REGISTER_NAME = 327709;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr14El1: WHV_REGISTER_NAME = 327710;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr15El1: WHV_REGISTER_NAME = 327711;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr1El1: WHV_REGISTER_NAME = 327697;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr2El1: WHV_REGISTER_NAME = 327698;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr3El1: WHV_REGISTER_NAME = 327699;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr4El1: WHV_REGISTER_NAME = 327700;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr5El1: WHV_REGISTER_NAME = 327701;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr6El1: WHV_REGISTER_NAME = 327702;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr7El1: WHV_REGISTER_NAME = 327703;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr8El1: WHV_REGISTER_NAME = 327704;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwcr9El1: WHV_REGISTER_NAME = 327705;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr0El1: WHV_REGISTER_NAME = 327728;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr10El1: WHV_REGISTER_NAME = 327738;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr11El1: WHV_REGISTER_NAME = 327739;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr12El1: WHV_REGISTER_NAME = 327740;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr13El1: WHV_REGISTER_NAME = 327741;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr14El1: WHV_REGISTER_NAME = 327742;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr15El1: WHV_REGISTER_NAME = 327743;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr1El1: WHV_REGISTER_NAME = 327729;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr2El1: WHV_REGISTER_NAME = 327730;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr3El1: WHV_REGISTER_NAME = 327731;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr4El1: WHV_REGISTER_NAME = 327732;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr5El1: WHV_REGISTER_NAME = 327733;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr6El1: WHV_REGISTER_NAME = 327734;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr7El1: WHV_REGISTER_NAME = 327735;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr8El1: WHV_REGISTER_NAME = 327736;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterDbgwvr9El1: WHV_REGISTER_NAME = 327737;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterElrEl1: WHV_REGISTER_NAME = 262165;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterEsrEl1: WHV_REGISTER_NAME = 262152;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterFarEl1: WHV_REGISTER_NAME = 262153;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterFp: WHV_REGISTER_NAME = 131101;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterFpcr: WHV_REGISTER_NAME = 262162;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterFpsr: WHV_REGISTER_NAME = 262163;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterGicrBaseGpa: WHV_REGISTER_NAME = 405504;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Dfr0El1: WHV_REGISTER_NAME = 139304;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Dfr1El1: WHV_REGISTER_NAME = 139305;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Isar0El1: WHV_REGISTER_NAME = 139312;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Isar1El1: WHV_REGISTER_NAME = 139313;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Isar2El1: WHV_REGISTER_NAME = 139314;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Mmfr0El1: WHV_REGISTER_NAME = 139320;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Mmfr1El1: WHV_REGISTER_NAME = 139321;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Mmfr2El1: WHV_REGISTER_NAME = 139322;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Mmfr3El1: WHV_REGISTER_NAME = 139323;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Mmfr4El1: WHV_REGISTER_NAME = 139324;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Pfr0El1: WHV_REGISTER_NAME = 139296;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Pfr1El1: WHV_REGISTER_NAME = 139297;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Pfr2El1: WHV_REGISTER_NAME = 139298;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Smfr0El1: WHV_REGISTER_NAME = 139301;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdAa64Zfr0El1: WHV_REGISTER_NAME = 139300;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdDfr0El1: WHV_REGISTER_NAME = 139274;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar0El1: WHV_REGISTER_NAME = 139280;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar1El1: WHV_REGISTER_NAME = 139281;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar2El1: WHV_REGISTER_NAME = 139282;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar3El1: WHV_REGISTER_NAME = 139283;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar4El1: WHV_REGISTER_NAME = 139284;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdIsar5El1: WHV_REGISTER_NAME = 139285;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMidrEl1: WHV_REGISTER_NAME = 139264;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMmfr0El1: WHV_REGISTER_NAME = 139276;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMmfr1El1: WHV_REGISTER_NAME = 139277;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMmfr2El1: WHV_REGISTER_NAME = 139278;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMmfr3El1: WHV_REGISTER_NAME = 139279;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMpidrEl1: WHV_REGISTER_NAME = 139269;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMvfr0El1: WHV_REGISTER_NAME = 139288;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMvfr1El1: WHV_REGISTER_NAME = 139289;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdMvfr2El1: WHV_REGISTER_NAME = 139290;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdPfr0El1: WHV_REGISTER_NAME = 139272;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdPfr1El1: WHV_REGISTER_NAME = 139273;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdPfr2El1: WHV_REGISTER_NAME = 139292;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes01El1: WHV_REGISTER_NAME = 139265;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes02El1: WHV_REGISTER_NAME = 139266;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes03El1: WHV_REGISTER_NAME = 139267;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes04El1: WHV_REGISTER_NAME = 139268;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes07El1: WHV_REGISTER_NAME = 139271;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes100El1: WHV_REGISTER_NAME = 139344;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes101El1: WHV_REGISTER_NAME = 139345;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes102El1: WHV_REGISTER_NAME = 139346;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes103El1: WHV_REGISTER_NAME = 139347;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes104El1: WHV_REGISTER_NAME = 139348;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes105El1: WHV_REGISTER_NAME = 139349;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes106El1: WHV_REGISTER_NAME = 139350;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes107El1: WHV_REGISTER_NAME = 139351;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes110El1: WHV_REGISTER_NAME = 139352;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes111El1: WHV_REGISTER_NAME = 139353;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes112El1: WHV_REGISTER_NAME = 139354;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes113El1: WHV_REGISTER_NAME = 139355;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes114El1: WHV_REGISTER_NAME = 139356;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes115El1: WHV_REGISTER_NAME = 139357;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes116El1: WHV_REGISTER_NAME = 139358;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes117El1: WHV_REGISTER_NAME = 139359;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes120El1: WHV_REGISTER_NAME = 139360;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes121El1: WHV_REGISTER_NAME = 139361;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes122El1: WHV_REGISTER_NAME = 139362;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes123El1: WHV_REGISTER_NAME = 139363;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes124El1: WHV_REGISTER_NAME = 139364;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes125El1: WHV_REGISTER_NAME = 139365;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes126El1: WHV_REGISTER_NAME = 139366;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes127El1: WHV_REGISTER_NAME = 139367;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes130El1: WHV_REGISTER_NAME = 139368;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes131El1: WHV_REGISTER_NAME = 139369;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes132El1: WHV_REGISTER_NAME = 139370;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes133El1: WHV_REGISTER_NAME = 139371;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes134El1: WHV_REGISTER_NAME = 139372;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes135El1: WHV_REGISTER_NAME = 139373;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes136El1: WHV_REGISTER_NAME = 139374;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes137El1: WHV_REGISTER_NAME = 139375;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes13El1: WHV_REGISTER_NAME = 139275;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes140El1: WHV_REGISTER_NAME = 139376;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes141El1: WHV_REGISTER_NAME = 139377;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes142El1: WHV_REGISTER_NAME = 139378;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes143El1: WHV_REGISTER_NAME = 139379;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes144El1: WHV_REGISTER_NAME = 139380;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes145El1: WHV_REGISTER_NAME = 139381;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes146El1: WHV_REGISTER_NAME = 139382;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes147El1: WHV_REGISTER_NAME = 139383;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes150El1: WHV_REGISTER_NAME = 139384;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes151El1: WHV_REGISTER_NAME = 139385;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes152El1: WHV_REGISTER_NAME = 139386;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes153El1: WHV_REGISTER_NAME = 139387;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes154El1: WHV_REGISTER_NAME = 139388;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes155El1: WHV_REGISTER_NAME = 139389;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes156El1: WHV_REGISTER_NAME = 139390;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes157El1: WHV_REGISTER_NAME = 139391;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes26El1: WHV_REGISTER_NAME = 139286;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes27El1: WHV_REGISTER_NAME = 139287;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes33El1: WHV_REGISTER_NAME = 139291;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes35El1: WHV_REGISTER_NAME = 139293;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes36El1: WHV_REGISTER_NAME = 139294;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes37El1: WHV_REGISTER_NAME = 139295;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes43El1: WHV_REGISTER_NAME = 139299;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes46El1: WHV_REGISTER_NAME = 139302;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes47El1: WHV_REGISTER_NAME = 139303;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes52El1: WHV_REGISTER_NAME = 139306;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes53El1: WHV_REGISTER_NAME = 139307;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes54El1: WHV_REGISTER_NAME = 139308;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes55El1: WHV_REGISTER_NAME = 139309;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes56El1: WHV_REGISTER_NAME = 139310;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes57El1: WHV_REGISTER_NAME = 139311;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes63El1: WHV_REGISTER_NAME = 139315;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes64El1: WHV_REGISTER_NAME = 139316;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes65El1: WHV_REGISTER_NAME = 139317;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes66El1: WHV_REGISTER_NAME = 139318;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes67El1: WHV_REGISTER_NAME = 139319;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes75El1: WHV_REGISTER_NAME = 139325;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes76El1: WHV_REGISTER_NAME = 139326;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes77El1: WHV_REGISTER_NAME = 139327;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes80El1: WHV_REGISTER_NAME = 139328;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes81El1: WHV_REGISTER_NAME = 139329;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes82El1: WHV_REGISTER_NAME = 139330;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes83El1: WHV_REGISTER_NAME = 139331;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes84El1: WHV_REGISTER_NAME = 139332;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes85El1: WHV_REGISTER_NAME = 139333;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes86El1: WHV_REGISTER_NAME = 139334;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes87El1: WHV_REGISTER_NAME = 139335;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes90El1: WHV_REGISTER_NAME = 139336;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes91El1: WHV_REGISTER_NAME = 139337;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes92El1: WHV_REGISTER_NAME = 139338;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes93El1: WHV_REGISTER_NAME = 139339;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes94El1: WHV_REGISTER_NAME = 139340;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes95El1: WHV_REGISTER_NAME = 139341;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes96El1: WHV_REGISTER_NAME = 139342;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRes97El1: WHV_REGISTER_NAME = 139343;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterIdRevidrEl1: WHV_REGISTER_NAME = 139270;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterLr: WHV_REGISTER_NAME = 131102;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterMairEl1: WHV_REGISTER_NAME = 262155;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterMdrarEl1: WHV_REGISTER_NAME = 327756;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterMdscrEl1: WHV_REGISTER_NAME = 327757;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterMidrEl1: WHV_REGISTER_NAME = 262225;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterMpidrEl1: WHV_REGISTER_NAME = 262145;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterOsdlrEl1: WHV_REGISTER_NAME = 327758;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterOslarEl1: WHV_REGISTER_NAME = 327762;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterOslsrEl1: WHV_REGISTER_NAME = 327763;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterParEl1: WHV_REGISTER_NAME = 262154;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPartitionInfoPage: WHV_REGISTER_NAME = 589845;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPc: WHV_REGISTER_NAME = 131106;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmccfiltrEl0: WHV_REGISTER_NAME = 335872;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmccntrEl0: WHV_REGISTER_NAME = 335873;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmceid0El0: WHV_REGISTER_NAME = 335874;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmceid1El0: WHV_REGISTER_NAME = 335875;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmcntenclrEl0: WHV_REGISTER_NAME = 335876;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmcntensetEl0: WHV_REGISTER_NAME = 335877;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmcrEl0: WHV_REGISTER_NAME = 335878;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr0El0: WHV_REGISTER_NAME = 335879;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr10El0: WHV_REGISTER_NAME = 335889;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr11El0: WHV_REGISTER_NAME = 335890;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr12El0: WHV_REGISTER_NAME = 335891;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr13El0: WHV_REGISTER_NAME = 335892;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr14El0: WHV_REGISTER_NAME = 335893;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr15El0: WHV_REGISTER_NAME = 335894;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr16El0: WHV_REGISTER_NAME = 335895;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr17El0: WHV_REGISTER_NAME = 335896;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr18El0: WHV_REGISTER_NAME = 335897;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr19El0: WHV_REGISTER_NAME = 335898;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr1El0: WHV_REGISTER_NAME = 335880;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr20El0: WHV_REGISTER_NAME = 335899;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr21El0: WHV_REGISTER_NAME = 335900;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr22El0: WHV_REGISTER_NAME = 335901;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr23El0: WHV_REGISTER_NAME = 335902;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr24El0: WHV_REGISTER_NAME = 335903;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr25El0: WHV_REGISTER_NAME = 335904;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr26El0: WHV_REGISTER_NAME = 335905;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr27El0: WHV_REGISTER_NAME = 335906;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr28El0: WHV_REGISTER_NAME = 335907;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr29El0: WHV_REGISTER_NAME = 335908;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr2El0: WHV_REGISTER_NAME = 335881;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr30El0: WHV_REGISTER_NAME = 335909;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr3El0: WHV_REGISTER_NAME = 335882;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr4El0: WHV_REGISTER_NAME = 335883;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr5El0: WHV_REGISTER_NAME = 335884;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr6El0: WHV_REGISTER_NAME = 335885;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr7El0: WHV_REGISTER_NAME = 335886;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr8El0: WHV_REGISTER_NAME = 335887;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevcntr9El0: WHV_REGISTER_NAME = 335888;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper0El0: WHV_REGISTER_NAME = 335910;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper10El0: WHV_REGISTER_NAME = 335920;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper11El0: WHV_REGISTER_NAME = 335921;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper12El0: WHV_REGISTER_NAME = 335922;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper13El0: WHV_REGISTER_NAME = 335923;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper14El0: WHV_REGISTER_NAME = 335924;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper15El0: WHV_REGISTER_NAME = 335925;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper16El0: WHV_REGISTER_NAME = 335926;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper17El0: WHV_REGISTER_NAME = 335927;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper18El0: WHV_REGISTER_NAME = 335928;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper19El0: WHV_REGISTER_NAME = 335929;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper1El0: WHV_REGISTER_NAME = 335911;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper20El0: WHV_REGISTER_NAME = 335930;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper21El0: WHV_REGISTER_NAME = 335931;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper22El0: WHV_REGISTER_NAME = 335932;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper23El0: WHV_REGISTER_NAME = 335933;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper24El0: WHV_REGISTER_NAME = 335934;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper25El0: WHV_REGISTER_NAME = 335935;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper26El0: WHV_REGISTER_NAME = 335936;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper27El0: WHV_REGISTER_NAME = 335937;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper28El0: WHV_REGISTER_NAME = 335938;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper29El0: WHV_REGISTER_NAME = 335939;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper2El0: WHV_REGISTER_NAME = 335912;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper30El0: WHV_REGISTER_NAME = 335940;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper3El0: WHV_REGISTER_NAME = 335913;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper4El0: WHV_REGISTER_NAME = 335914;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper5El0: WHV_REGISTER_NAME = 335915;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper6El0: WHV_REGISTER_NAME = 335916;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper7El0: WHV_REGISTER_NAME = 335917;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper8El0: WHV_REGISTER_NAME = 335918;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmevtyper9El0: WHV_REGISTER_NAME = 335919;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmintenclrEl1: WHV_REGISTER_NAME = 335941;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmintensetEl1: WHV_REGISTER_NAME = 335942;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmovsclrEl0: WHV_REGISTER_NAME = 335944;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmovssetEl0: WHV_REGISTER_NAME = 335945;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmselrEl0: WHV_REGISTER_NAME = 335946;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPmuserenrEl0: WHV_REGISTER_NAME = 335948;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterPstate: WHV_REGISTER_NAME = 131107;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ0: WHV_REGISTER_NAME = 196608;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ1: WHV_REGISTER_NAME = 196609;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ10: WHV_REGISTER_NAME = 196618;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ11: WHV_REGISTER_NAME = 196619;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ12: WHV_REGISTER_NAME = 196620;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ13: WHV_REGISTER_NAME = 196621;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ14: WHV_REGISTER_NAME = 196622;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ15: WHV_REGISTER_NAME = 196623;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ16: WHV_REGISTER_NAME = 196624;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ17: WHV_REGISTER_NAME = 196625;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ18: WHV_REGISTER_NAME = 196626;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ19: WHV_REGISTER_NAME = 196627;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ2: WHV_REGISTER_NAME = 196610;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ20: WHV_REGISTER_NAME = 196628;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ21: WHV_REGISTER_NAME = 196629;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ22: WHV_REGISTER_NAME = 196630;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ23: WHV_REGISTER_NAME = 196631;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ24: WHV_REGISTER_NAME = 196632;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ25: WHV_REGISTER_NAME = 196633;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ26: WHV_REGISTER_NAME = 196634;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ27: WHV_REGISTER_NAME = 196635;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ28: WHV_REGISTER_NAME = 196636;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ29: WHV_REGISTER_NAME = 196637;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ3: WHV_REGISTER_NAME = 196611;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ30: WHV_REGISTER_NAME = 196638;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ31: WHV_REGISTER_NAME = 196639;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ4: WHV_REGISTER_NAME = 196612;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ5: WHV_REGISTER_NAME = 196613;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ6: WHV_REGISTER_NAME = 196614;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ7: WHV_REGISTER_NAME = 196615;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ8: WHV_REGISTER_NAME = 196616;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterQ9: WHV_REGISTER_NAME = 196617;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSctlrEl1: WHV_REGISTER_NAME = 262146;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSmcrEl1: WHV_REGISTER_NAME = 262237;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSmidrEl1: WHV_REGISTER_NAME = 262239;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSmpriEl1: WHV_REGISTER_NAME = 262240;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSp: WHV_REGISTER_NAME = 131103;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSpEl0: WHV_REGISTER_NAME = 131104;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSpEl1: WHV_REGISTER_NAME = 131105;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSpsrEl1: WHV_REGISTER_NAME = 262164;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterSvcr: WHV_REGISTER_NAME = 262274;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTcrEl1: WHV_REGISTER_NAME = 262151;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTpidr2El0: WHV_REGISTER_NAME = 262246;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTpidrEl0: WHV_REGISTER_NAME = 262161;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTpidrEl1: WHV_REGISTER_NAME = 262158;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTpidrroEl0: WHV_REGISTER_NAME = 262160;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTtbr0El1: WHV_REGISTER_NAME = 262149;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterTtbr1El1: WHV_REGISTER_NAME = 262150;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterVbarEl1: WHV_REGISTER_NAME = 262156;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX0: WHV_REGISTER_NAME = 131072;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX1: WHV_REGISTER_NAME = 131073;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX10: WHV_REGISTER_NAME = 131082;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX11: WHV_REGISTER_NAME = 131083;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX12: WHV_REGISTER_NAME = 131084;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX13: WHV_REGISTER_NAME = 131085;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX14: WHV_REGISTER_NAME = 131086;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX15: WHV_REGISTER_NAME = 131087;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX16: WHV_REGISTER_NAME = 131088;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX17: WHV_REGISTER_NAME = 131089;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX18: WHV_REGISTER_NAME = 131090;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX19: WHV_REGISTER_NAME = 131091;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX2: WHV_REGISTER_NAME = 131074;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX20: WHV_REGISTER_NAME = 131092;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX21: WHV_REGISTER_NAME = 131093;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX22: WHV_REGISTER_NAME = 131094;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX23: WHV_REGISTER_NAME = 131095;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX24: WHV_REGISTER_NAME = 131096;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX25: WHV_REGISTER_NAME = 131097;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX26: WHV_REGISTER_NAME = 131098;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX27: WHV_REGISTER_NAME = 131099;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX28: WHV_REGISTER_NAME = 131100;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX3: WHV_REGISTER_NAME = 131075;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX4: WHV_REGISTER_NAME = 131076;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX5: WHV_REGISTER_NAME = 131077;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX6: WHV_REGISTER_NAME = 131078;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX7: WHV_REGISTER_NAME = 131079;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX8: WHV_REGISTER_NAME = 131080;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterX9: WHV_REGISTER_NAME = 131081;
#[cfg(target_arch = "aarch64")]
pub const WHvArm64RegisterZcrEl1: WHV_REGISTER_NAME = 262257;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvCapabilityCodeFeatures: WHV_CAPABILITY_CODE = 1;
#[cfg(target_arch = "aarch64")]
pub const WHvCapabilityCodeFeatures: WHV_CAPABILITY_CODE = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvCapabilityCodeHypervisorPresent: WHV_CAPABILITY_CODE = 0;
#[cfg(target_arch = "aarch64")]
pub const WHvCapabilityCodeHypervisorPresent: WHV_CAPABILITY_CODE = 0;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMapGpaRangeFlagExecute: WHV_MAP_GPA_RANGE_FLAGS = 4;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMapGpaRangeFlagNone: WHV_MAP_GPA_RANGE_FLAGS = 0;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMapGpaRangeFlagRead: WHV_MAP_GPA_RANGE_FLAGS = 1;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMapGpaRangeFlagTrackDirtyPages: WHV_MAP_GPA_RANGE_FLAGS = 8;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMapGpaRangeFlagWrite: WHV_MAP_GPA_RANGE_FLAGS = 2;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMemoryAccessExecute: WHV_MEMORY_ACCESS_TYPE = 2;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMemoryAccessRead: WHV_MEMORY_ACCESS_TYPE = 0;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const WHvMemoryAccessWrite: WHV_MEMORY_ACCESS_TYPE = 1;
#[cfg(target_arch = "aarch64")]
pub const WHvMessageTypeRegisterIntercept: WHV_RUN_VP_EXIT_REASON = -2147418106;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeAllowDeviceAssignment: WHV_PARTITION_PROPERTY_CODE = 12;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeAllowDeviceAssignment: WHV_PARTITION_PROPERTY_CODE = 12;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeApicRemoteReadSupport: WHV_PARTITION_PROPERTY_CODE = 4105;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeArm64IcParameters: WHV_PARTITION_PROPERTY_CODE = 4114;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuCap: WHV_PARTITION_PROPERTY_CODE = 8;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeCpuCap: WHV_PARTITION_PROPERTY_CODE = 8;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuGroupId: WHV_PARTITION_PROPERTY_CODE = 10;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeCpuGroupId: WHV_PARTITION_PROPERTY_CODE = 10;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuReserve: WHV_PARTITION_PROPERTY_CODE = 7;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeCpuReserve: WHV_PARTITION_PROPERTY_CODE = 7;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuWeight: WHV_PARTITION_PROPERTY_CODE = 9;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeCpuWeight: WHV_PARTITION_PROPERTY_CODE = 9;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuidExitList: WHV_PARTITION_PROPERTY_CODE = 4099;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuidResultList: WHV_PARTITION_PROPERTY_CODE = 4100;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeCpuidResultList2: WHV_PARTITION_PROPERTY_CODE = 4109;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeDisableSmt: WHV_PARTITION_PROPERTY_CODE = 13;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeDisableSmt: WHV_PARTITION_PROPERTY_CODE = 13;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeExceptionExitBitmap: WHV_PARTITION_PROPERTY_CODE = 2;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeExtendedVmExits: WHV_PARTITION_PROPERTY_CODE = 1;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeExtendedVmExits: WHV_PARTITION_PROPERTY_CODE = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeInterruptClockFrequency: WHV_PARTITION_PROPERTY_CODE = 4104;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeLocalApicEmulationMode: WHV_PARTITION_PROPERTY_CODE = 4101;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeMsrActionList: WHV_PARTITION_PROPERTY_CODE = 4111;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeNestedVirtualization: WHV_PARTITION_PROPERTY_CODE = 4;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeNestedVirtualization: WHV_PARTITION_PROPERTY_CODE = 4;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodePhysicalAddressWidth: WHV_PARTITION_PROPERTY_CODE = 4113;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodePhysicalAddressWidth: WHV_PARTITION_PROPERTY_CODE = 4113;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodePrimaryNumaNode: WHV_PARTITION_PROPERTY_CODE = 6;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodePrimaryNumaNode: WHV_PARTITION_PROPERTY_CODE = 6;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorClFlushSize: WHV_PARTITION_PROPERTY_CODE = 4098;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorClFlushSize: WHV_PARTITION_PROPERTY_CODE = 4098;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorClockFrequency: WHV_PARTITION_PROPERTY_CODE = 4103;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorClockFrequency: WHV_PARTITION_PROPERTY_CODE = 4103;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorCount: WHV_PARTITION_PROPERTY_CODE = 8191;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorCount: WHV_PARTITION_PROPERTY_CODE = 8191;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorFeatures: WHV_PARTITION_PROPERTY_CODE = 4097;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorFeatures: WHV_PARTITION_PROPERTY_CODE = 4097;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorFeaturesBanks: WHV_PARTITION_PROPERTY_CODE = 4106;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorFeaturesBanks: WHV_PARTITION_PROPERTY_CODE = 4106;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorFrequencyCap: WHV_PARTITION_PROPERTY_CODE = 11;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeProcessorFrequencyCap: WHV_PARTITION_PROPERTY_CODE = 11;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorPerfmonFeatures: WHV_PARTITION_PROPERTY_CODE = 4110;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeProcessorXsaveFeatures: WHV_PARTITION_PROPERTY_CODE = 4102;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeReferenceTime: WHV_PARTITION_PROPERTY_CODE = 4107;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeReferenceTime: WHV_PARTITION_PROPERTY_CODE = 4107;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeSeparateSecurityDomain: WHV_PARTITION_PROPERTY_CODE = 3;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeSeparateSecurityDomain: WHV_PARTITION_PROPERTY_CODE = 3;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks: WHV_PARTITION_PROPERTY_CODE =
    4108;
#[cfg(target_arch = "aarch64")]
pub const WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks: WHV_PARTITION_PROPERTY_CODE =
    4108;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeUnimplementedMsrAction: WHV_PARTITION_PROPERTY_CODE = 4112;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvPartitionPropertyCodeX64MsrExitBitmap: WHV_PARTITION_PROPERTY_CODE = 5;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterCpuManagementFeaturesInfo: WHV_REGISTER_NAME = 516;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterDeliverabilityNotifications: WHV_REGISTER_NAME = -2147483644;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterDeliverabilityNotifications: WHV_REGISTER_NAME = 65542;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterEom: WHV_REGISTER_NAME = 16404;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterEom: WHV_REGISTER_NAME = 655380;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterFeaturesInfo: WHV_REGISTER_NAME = 513;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashCtl: WHV_REGISTER_NAME = 533;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashP0: WHV_REGISTER_NAME = 528;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashP1: WHV_REGISTER_NAME = 529;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashP2: WHV_REGISTER_NAME = 530;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashP3: WHV_REGISTER_NAME = 531;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestCrashP4: WHV_REGISTER_NAME = 532;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterGuestOsId: WHV_REGISTER_NAME = 20482;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterGuestOsId: WHV_REGISTER_NAME = 589826;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterHardwareFeaturesInfo: WHV_REGISTER_NAME = 515;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterHypervisorVersion: WHV_REGISTER_NAME = 256;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterImplementationLimitsInfo: WHV_REGISTER_NAME = 514;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterInternalActivityState: WHV_REGISTER_NAME = -2147483643;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterInternalActivityState: WHV_REGISTER_NAME = 4;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterInterruptState: WHV_REGISTER_NAME = -2147483647;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPasidFeaturesInfo: WHV_REGISTER_NAME = 517;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterPendingEvent: WHV_REGISTER_NAME = -2147483646;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPendingEvent: WHV_REGISTER_NAME = 65540;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPendingEvent0: WHV_REGISTER_NAME = 65540;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterPendingEvent1: WHV_REGISTER_NAME = -2147483645;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPendingEvent1: WHV_REGISTER_NAME = 65541;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterPendingEvent2: WHV_REGISTER_NAME = -2147483641;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPendingEvent2: WHV_REGISTER_NAME = 65544;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterPendingEvent3: WHV_REGISTER_NAME = -2147483640;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPendingEvent3: WHV_REGISTER_NAME = 65545;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterPendingInterruption: WHV_REGISTER_NAME = -2147483648;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterPrivilegesAndFeaturesInfo: WHV_REGISTER_NAME = 512;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterReferenceTsc: WHV_REGISTER_NAME = 20503;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterReferenceTsc: WHV_REGISTER_NAME = 589847;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterReferenceTscSequence: WHV_REGISTER_NAME = 20506;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterReferenceTscSequence: WHV_REGISTER_NAME = 589850;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterScontrol: WHV_REGISTER_NAME = 16400;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterScontrol: WHV_REGISTER_NAME = 655376;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSiefp: WHV_REGISTER_NAME = 16402;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSiefp: WHV_REGISTER_NAME = 655378;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSifp: WHV_REGISTER_NAME = 655378;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSimp: WHV_REGISTER_NAME = 16403;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSimp: WHV_REGISTER_NAME = 655379;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint0: WHV_REGISTER_NAME = 16384;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint0: WHV_REGISTER_NAME = 655360;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint1: WHV_REGISTER_NAME = 16385;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint1: WHV_REGISTER_NAME = 655361;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint10: WHV_REGISTER_NAME = 16394;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint10: WHV_REGISTER_NAME = 655370;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint11: WHV_REGISTER_NAME = 16395;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint11: WHV_REGISTER_NAME = 655371;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint12: WHV_REGISTER_NAME = 16396;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint12: WHV_REGISTER_NAME = 655372;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint13: WHV_REGISTER_NAME = 16397;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint13: WHV_REGISTER_NAME = 655373;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint14: WHV_REGISTER_NAME = 16398;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint14: WHV_REGISTER_NAME = 655374;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint15: WHV_REGISTER_NAME = 16399;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint15: WHV_REGISTER_NAME = 655375;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint2: WHV_REGISTER_NAME = 16386;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint2: WHV_REGISTER_NAME = 655362;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint3: WHV_REGISTER_NAME = 16387;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint3: WHV_REGISTER_NAME = 655363;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint4: WHV_REGISTER_NAME = 16388;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint4: WHV_REGISTER_NAME = 655364;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint5: WHV_REGISTER_NAME = 16389;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint5: WHV_REGISTER_NAME = 655365;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint6: WHV_REGISTER_NAME = 16390;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint6: WHV_REGISTER_NAME = 655366;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint7: WHV_REGISTER_NAME = 16391;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint7: WHV_REGISTER_NAME = 655367;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint8: WHV_REGISTER_NAME = 16392;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint8: WHV_REGISTER_NAME = 655368;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSint9: WHV_REGISTER_NAME = 16393;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSint9: WHV_REGISTER_NAME = 655369;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSipp: WHV_REGISTER_NAME = 655379;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterSversion: WHV_REGISTER_NAME = 16401;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterSversion: WHV_REGISTER_NAME = 655377;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterVpAssistPage: WHV_REGISTER_NAME = 20499;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterVpAssistPage: WHV_REGISTER_NAME = 589843;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRegisterVpRuntime: WHV_REGISTER_NAME = 20480;
#[cfg(target_arch = "aarch64")]
pub const WHvRegisterVpRuntime: WHV_REGISTER_NAME = 589824;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonArm64Reset: WHV_RUN_VP_EXIT_REASON = -2147418100;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonCanceled: WHV_RUN_VP_EXIT_REASON = 8193;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonCanceled: WHV_RUN_VP_EXIT_REASON = -1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonException: WHV_RUN_VP_EXIT_REASON = 4098;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonGpaIntercept: WHV_RUN_VP_EXIT_REASON = -2147483647;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonHypercall: WHV_RUN_VP_EXIT_REASON = 4101;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonHypercall: WHV_RUN_VP_EXIT_REASON = -2147483568;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonInvalidVpRegisterValue: WHV_RUN_VP_EXIT_REASON = 5;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonInvalidVpRegisterValue: WHV_RUN_VP_EXIT_REASON = -2147483616;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonMemoryAccess: WHV_RUN_VP_EXIT_REASON = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonNone: WHV_RUN_VP_EXIT_REASON = 0;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonNone: WHV_RUN_VP_EXIT_REASON = 0;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonSynicSintDeliverable: WHV_RUN_VP_EXIT_REASON = 10;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonSynicSintDeliverable: WHV_RUN_VP_EXIT_REASON = -2147483550;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonUnmappedGpa: WHV_RUN_VP_EXIT_REASON = -2147483648;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonUnrecoverableException: WHV_RUN_VP_EXIT_REASON = 4;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonUnrecoverableException: WHV_RUN_VP_EXIT_REASON = -2147483615;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonUnsupportedFeature: WHV_RUN_VP_EXIT_REASON = 6;
#[cfg(target_arch = "aarch64")]
pub const WHvRunVpExitReasonUnsupportedFeature: WHV_RUN_VP_EXIT_REASON = -2147483614;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64ApicEoi: WHV_RUN_VP_EXIT_REASON = 9;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64ApicInitSipiTrap: WHV_RUN_VP_EXIT_REASON = 4102;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64ApicSmiTrap: WHV_RUN_VP_EXIT_REASON = 4100;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64ApicWriteTrap: WHV_RUN_VP_EXIT_REASON = 4103;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64Cpuid: WHV_RUN_VP_EXIT_REASON = 4097;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64Halt: WHV_RUN_VP_EXIT_REASON = 8;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64InterruptWindow: WHV_RUN_VP_EXIT_REASON = 7;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64IoPortAccess: WHV_RUN_VP_EXIT_REASON = 2;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64MsrAccess: WHV_RUN_VP_EXIT_REASON = 4096;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvRunVpExitReasonX64Rdtsc: WHV_RUN_VP_EXIT_REASON = 4099;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvTranslateGvaFlagValidateRead: WHV_TRANSLATE_GVA_FLAGS = 1;
#[cfg(target_arch = "aarch64")]
pub const WHvTranslateGvaFlagValidateRead: WHV_TRANSLATE_GVA_FLAGS = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64ExceptionTypeBreakpointTrap: WHV_EXCEPTION_TYPE = 3;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64ExceptionTypeDebugTrapOrFault: WHV_EXCEPTION_TYPE = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64LocalApicEmulationModeXApic: WHV_X64_LOCAL_APIC_EMULATION_MODE = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterACount: WHV_REGISTER_NAME = 8319;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterAmdVmCr: WHV_REGISTER_NAME = 8372;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterAmdVmHsavePa: WHV_REGISTER_NAME = 8371;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicBase: WHV_REGISTER_NAME = 8195;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicCurrentCount: WHV_REGISTER_NAME = 12345;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicDivide: WHV_REGISTER_NAME = 12350;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicEoi: WHV_REGISTER_NAME = 12299;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicEse: WHV_REGISTER_NAME = 12328;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIcr: WHV_REGISTER_NAME = 12336;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicId: WHV_REGISTER_NAME = 12290;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicInitCount: WHV_REGISTER_NAME = 12344;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr0: WHV_REGISTER_NAME = 12320;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr1: WHV_REGISTER_NAME = 12321;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr2: WHV_REGISTER_NAME = 12322;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr3: WHV_REGISTER_NAME = 12323;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr4: WHV_REGISTER_NAME = 12324;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr5: WHV_REGISTER_NAME = 12325;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr6: WHV_REGISTER_NAME = 12326;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIrr7: WHV_REGISTER_NAME = 12327;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr0: WHV_REGISTER_NAME = 12304;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr1: WHV_REGISTER_NAME = 12305;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr2: WHV_REGISTER_NAME = 12306;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr3: WHV_REGISTER_NAME = 12307;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr4: WHV_REGISTER_NAME = 12308;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr5: WHV_REGISTER_NAME = 12309;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr6: WHV_REGISTER_NAME = 12310;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicIsr7: WHV_REGISTER_NAME = 12311;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLdr: WHV_REGISTER_NAME = 12301;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtError: WHV_REGISTER_NAME = 12343;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtLint0: WHV_REGISTER_NAME = 12341;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtLint1: WHV_REGISTER_NAME = 12342;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtPerfmon: WHV_REGISTER_NAME = 12340;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtThermal: WHV_REGISTER_NAME = 12339;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicLvtTimer: WHV_REGISTER_NAME = 12338;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicPpr: WHV_REGISTER_NAME = 12298;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicSelfIpi: WHV_REGISTER_NAME = 12351;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicSpurious: WHV_REGISTER_NAME = 12303;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr0: WHV_REGISTER_NAME = 12312;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr1: WHV_REGISTER_NAME = 12313;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr2: WHV_REGISTER_NAME = 12314;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr3: WHV_REGISTER_NAME = 12315;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr4: WHV_REGISTER_NAME = 12316;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr5: WHV_REGISTER_NAME = 12317;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr6: WHV_REGISTER_NAME = 12318;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTmr7: WHV_REGISTER_NAME = 12319;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicTpr: WHV_REGISTER_NAME = 12296;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterApicVersion: WHV_REGISTER_NAME = 12291;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterBndcfgs: WHV_REGISTER_NAME = 8316;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCr0: WHV_REGISTER_NAME = 28;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCr2: WHV_REGISTER_NAME = 29;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCr3: WHV_REGISTER_NAME = 30;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCr4: WHV_REGISTER_NAME = 31;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCr8: WHV_REGISTER_NAME = 32;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCs: WHV_REGISTER_NAME = 19;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterCstar: WHV_REGISTER_NAME = 8202;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDeliverabilityNotifications: WHV_REGISTER_NAME = -2147483644;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr0: WHV_REGISTER_NAME = 33;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr1: WHV_REGISTER_NAME = 34;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr2: WHV_REGISTER_NAME = 35;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr3: WHV_REGISTER_NAME = 36;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr6: WHV_REGISTER_NAME = 37;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDr7: WHV_REGISTER_NAME = 38;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterDs: WHV_REGISTER_NAME = 21;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterEfer: WHV_REGISTER_NAME = 8193;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterEs: WHV_REGISTER_NAME = 18;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpControlStatus: WHV_REGISTER_NAME = 4120;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx0: WHV_REGISTER_NAME = 4112;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx1: WHV_REGISTER_NAME = 4113;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx2: WHV_REGISTER_NAME = 4114;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx3: WHV_REGISTER_NAME = 4115;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx4: WHV_REGISTER_NAME = 4116;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx5: WHV_REGISTER_NAME = 4117;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx6: WHV_REGISTER_NAME = 4118;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFpMmx7: WHV_REGISTER_NAME = 4119;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterFs: WHV_REGISTER_NAME = 22;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterGdtr: WHV_REGISTER_NAME = 27;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterGs: WHV_REGISTER_NAME = 23;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterHypercall: WHV_REGISTER_NAME = 20481;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32FeatureControl: WHV_REGISTER_NAME = 8353;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxBasic: WHV_REGISTER_NAME = 8354;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxCr0Fixed0: WHV_REGISTER_NAME = 8360;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxCr0Fixed1: WHV_REGISTER_NAME = 8361;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxCr4Fixed0: WHV_REGISTER_NAME = 8362;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxCr4Fixed1: WHV_REGISTER_NAME = 8363;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxEntryCtls: WHV_REGISTER_NAME = 8358;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxEptVpidCap: WHV_REGISTER_NAME = 8366;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxExitCtls: WHV_REGISTER_NAME = 8357;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxMisc: WHV_REGISTER_NAME = 8359;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxPinbasedCtls: WHV_REGISTER_NAME = 8355;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxProcbasedCtls: WHV_REGISTER_NAME = 8356;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxProcbasedCtls2: WHV_REGISTER_NAME = 8365;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxTrueEntryCtls: WHV_REGISTER_NAME = 8370;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxTrueExitCtls: WHV_REGISTER_NAME = 8369;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxTruePinbasedCtls: WHV_REGISTER_NAME = 8367;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxTrueProcbasedCtls: WHV_REGISTER_NAME = 8368;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIa32VmxVmcsEnum: WHV_REGISTER_NAME = 8364;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterIdtr: WHV_REGISTER_NAME = 26;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterInitialApicId: WHV_REGISTER_NAME = 8204;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterInterruptSspTableAddr: WHV_REGISTER_NAME = 8339;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterKernelGsBase: WHV_REGISTER_NAME = 8194;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterLdtr: WHV_REGISTER_NAME = 24;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterLstar: WHV_REGISTER_NAME = 8201;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMCount: WHV_REGISTER_NAME = 8318;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrIa32MiscEnable: WHV_REGISTER_NAME = 8352;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrCap: WHV_REGISTER_NAME = 8205;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrDefType: WHV_REGISTER_NAME = 8206;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix16k80000: WHV_REGISTER_NAME = 8305;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix16kA0000: WHV_REGISTER_NAME = 8306;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kC0000: WHV_REGISTER_NAME = 8307;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kC8000: WHV_REGISTER_NAME = 8308;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kD0000: WHV_REGISTER_NAME = 8309;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kD8000: WHV_REGISTER_NAME = 8310;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kE0000: WHV_REGISTER_NAME = 8311;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kE8000: WHV_REGISTER_NAME = 8312;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kF0000: WHV_REGISTER_NAME = 8313;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix4kF8000: WHV_REGISTER_NAME = 8314;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrFix64k00000: WHV_REGISTER_NAME = 8304;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase0: WHV_REGISTER_NAME = 8208;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase1: WHV_REGISTER_NAME = 8209;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase2: WHV_REGISTER_NAME = 8210;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase3: WHV_REGISTER_NAME = 8211;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase4: WHV_REGISTER_NAME = 8212;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase5: WHV_REGISTER_NAME = 8213;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase6: WHV_REGISTER_NAME = 8214;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase7: WHV_REGISTER_NAME = 8215;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase8: WHV_REGISTER_NAME = 8216;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBase9: WHV_REGISTER_NAME = 8217;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseA: WHV_REGISTER_NAME = 8218;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseB: WHV_REGISTER_NAME = 8219;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseC: WHV_REGISTER_NAME = 8220;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseD: WHV_REGISTER_NAME = 8221;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseE: WHV_REGISTER_NAME = 8222;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysBaseF: WHV_REGISTER_NAME = 8223;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask0: WHV_REGISTER_NAME = 8256;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask1: WHV_REGISTER_NAME = 8257;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask2: WHV_REGISTER_NAME = 8258;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask3: WHV_REGISTER_NAME = 8259;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask4: WHV_REGISTER_NAME = 8260;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask5: WHV_REGISTER_NAME = 8261;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask6: WHV_REGISTER_NAME = 8262;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask7: WHV_REGISTER_NAME = 8263;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask8: WHV_REGISTER_NAME = 8264;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMask9: WHV_REGISTER_NAME = 8265;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskA: WHV_REGISTER_NAME = 8266;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskB: WHV_REGISTER_NAME = 8267;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskC: WHV_REGISTER_NAME = 8268;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskD: WHV_REGISTER_NAME = 8269;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskE: WHV_REGISTER_NAME = 8270;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterMsrMtrrPhysMaskF: WHV_REGISTER_NAME = 8271;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterNestedCurrentVmGpa: WHV_REGISTER_NAME = 20561;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterNestedGuestState: WHV_REGISTER_NAME = 20560;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterNestedVmxInvEpt: WHV_REGISTER_NAME = 20562;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterNestedVmxInvVpid: WHV_REGISTER_NAME = 20563;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPat: WHV_REGISTER_NAME = 8196;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPendingDebugException: WHV_REGISTER_NAME = -2147483642;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPl0Ssp: WHV_REGISTER_NAME = 8335;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPl1Ssp: WHV_REGISTER_NAME = 8336;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPl2Ssp: WHV_REGISTER_NAME = 8337;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPl3Ssp: WHV_REGISTER_NAME = 8338;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterPredCmd: WHV_REGISTER_NAME = 8325;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR10: WHV_REGISTER_NAME = 10;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR11: WHV_REGISTER_NAME = 11;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR12: WHV_REGISTER_NAME = 12;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR13: WHV_REGISTER_NAME = 13;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR14: WHV_REGISTER_NAME = 14;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR15: WHV_REGISTER_NAME = 15;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR8: WHV_REGISTER_NAME = 8;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterR9: WHV_REGISTER_NAME = 9;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRax: WHV_REGISTER_NAME = 0;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRbp: WHV_REGISTER_NAME = 5;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRbx: WHV_REGISTER_NAME = 3;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRcx: WHV_REGISTER_NAME = 1;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRdi: WHV_REGISTER_NAME = 7;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRdx: WHV_REGISTER_NAME = 2;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRflags: WHV_REGISTER_NAME = 17;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRip: WHV_REGISTER_NAME = 16;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRsi: WHV_REGISTER_NAME = 6;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterRsp: WHV_REGISTER_NAME = 4;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSCet: WHV_REGISTER_NAME = 8333;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSfmask: WHV_REGISTER_NAME = 8203;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSpecCtrl: WHV_REGISTER_NAME = 8324;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSs: WHV_REGISTER_NAME = 20;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSsp: WHV_REGISTER_NAME = 8334;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterStar: WHV_REGISTER_NAME = 8200;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSysenterCs: WHV_REGISTER_NAME = 8197;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSysenterEip: WHV_REGISTER_NAME = 8198;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterSysenterEsp: WHV_REGISTER_NAME = 8199;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTr: WHV_REGISTER_NAME = 25;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTsc: WHV_REGISTER_NAME = 8192;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTscAdjust: WHV_REGISTER_NAME = 8342;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTscAux: WHV_REGISTER_NAME = 8315;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTscDeadline: WHV_REGISTER_NAME = 8341;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTscVirtualOffset: WHV_REGISTER_NAME = 8327;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterTsxCtrl: WHV_REGISTER_NAME = 8328;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterUCet: WHV_REGISTER_NAME = 8332;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterUmwaitControl: WHV_REGISTER_NAME = 8344;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterVirtualCr0: WHV_REGISTER_NAME = 40;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterVirtualCr3: WHV_REGISTER_NAME = 41;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterVirtualCr4: WHV_REGISTER_NAME = 42;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterVirtualCr8: WHV_REGISTER_NAME = 43;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXCr0: WHV_REGISTER_NAME = 39;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXfd: WHV_REGISTER_NAME = 8345;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXfdErr: WHV_REGISTER_NAME = 8346;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm0: WHV_REGISTER_NAME = 4096;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm1: WHV_REGISTER_NAME = 4097;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm10: WHV_REGISTER_NAME = 4106;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm11: WHV_REGISTER_NAME = 4107;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm12: WHV_REGISTER_NAME = 4108;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm13: WHV_REGISTER_NAME = 4109;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm14: WHV_REGISTER_NAME = 4110;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm15: WHV_REGISTER_NAME = 4111;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm2: WHV_REGISTER_NAME = 4098;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm3: WHV_REGISTER_NAME = 4099;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm4: WHV_REGISTER_NAME = 4100;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm5: WHV_REGISTER_NAME = 4101;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm6: WHV_REGISTER_NAME = 4102;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm7: WHV_REGISTER_NAME = 4103;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm8: WHV_REGISTER_NAME = 4104;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmm9: WHV_REGISTER_NAME = 4105;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXmmControlStatus: WHV_REGISTER_NAME = 4121;
#[cfg(any(target_arch = "arm64ec", target_arch = "x86_64"))]
pub const WHvX64RegisterXss: WHV_REGISTER_NAME = 8331;
pub type WORD = u16;
