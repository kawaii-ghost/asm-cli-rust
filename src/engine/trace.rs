use std::fmt::Write as _;

/// Maximum number of trace lines captured per single execution step/block to prevent log flooding.
pub const MAX_TRACES_PER_EXEC: usize = 64;

/// Maximum number of buffer/string bytes previewed in a trace line.
pub const MAX_PREVIEW_BYTES: usize = 48;

pub fn format_ptr_or_null(addr: u64) -> String {
    if addr == 0 {
        "NULL".to_string()
    } else {
        format!("0x{:x}", addr)
    }
}

pub fn format_win32_handle(val: u64) -> String {
    match val {
        0 => "NULL".to_string(),
        u64::MAX => "INVALID_HANDLE_VALUE".to_string(),
        _ => format!("0x{:x}", val),
    }
}

/// Format raw bytes as a compact escaped C-style string preview, appending `...` when truncated.
pub fn format_bytes_preview(bytes: &[u8], total_len: usize) -> String {
    let mut out = String::with_capacity(bytes.len() + 6);
    out.push('"');
    for &b in bytes {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0 => out.push_str("\\0"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{:02x}", b);
            }
        }
    }
    out.push('"');
    if total_len > bytes.len() {
        out.push_str("...");
    }
    out
}

/// Format a NUL-terminated C string preview from a remote byte slice.
pub fn format_cstr_preview(bytes: &[u8]) -> String {
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        format_bytes_preview(&bytes[..nul], nul)
    } else {
        format_bytes_preview(bytes, bytes.len() + 1)
    }
}

fn format_ptr_with_preview(addr: u64, preview: Option<&str>) -> String {
    if addr == 0 {
        return "NULL".to_string();
    }
    match preview {
        Some(p) => format!("0x{:x} {}", addr, p),
        None => format!("0x{:x}", addr),
    }
}

fn format_out_u32(addr: u64, val: Option<u32>) -> String {
    if addr == 0 {
        return "NULL".to_string();
    }
    match val {
        Some(v) => format!("0x{:x} [{}]", addr, v),
        None => format!("0x{:x}", addr),
    }
}

fn format_out_u32_hex(addr: u64, val: Option<u32>) -> String {
    if addr == 0 {
        return "NULL".to_string();
    }
    match val {
        Some(v) => format!("0x{:x} [0x{:x}]", addr, v),
        None => format!("0x{:x}", addr),
    }
}

fn format_out_u64(addr: u64, val: Option<u64>) -> String {
    if addr == 0 {
        return "NULL".to_string();
    }
    match val {
        Some(v) => format!("0x{:x} [{}]", addr, v),
        None => format!("0x{:x}", addr),
    }
}

fn read_u32_remote<F: Fn(u64, usize) -> Option<Vec<u8>>>(addr: u64, read_mem: &F) -> Option<u32> {
    if addr == 0 {
        return None;
    }
    let bytes = read_mem(addr, 4)?;
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u64_remote<F: Fn(u64, usize) -> Option<Vec<u8>>>(addr: u64, read_mem: &F) -> Option<u64> {
    if addr == 0 {
        return None;
    }
    let bytes = read_mem(addr, 8)?;
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn format_win32_std_handle(val: u32) -> String {
    match val as i32 {
        -10 => "STD_INPUT_HANDLE".to_string(),
        -11 => "STD_OUTPUT_HANDLE".to_string(),
        -12 => "STD_ERROR_HANDLE".to_string(),
        signed => signed.to_string(),
    }
}

fn format_win32_timeout(ms: u32) -> String {
    if ms == u32::MAX {
        "INFINITE".to_string()
    } else {
        ms.to_string()
    }
}

fn format_win32_alloc_type(flags: u32) -> String {
    let mut parts = Vec::new();
    let known = [
        (0x0000_1000u32, "MEM_COMMIT"),
        (0x0000_2000u32, "MEM_RESERVE"),
        (0x0008_0000u32, "MEM_RESET"),
        (0x0010_0000u32, "MEM_TOP_DOWN"),
        (0x2000_0000u32, "MEM_LARGE_PAGES"),
    ];
    let mut rem = flags;
    for (bit, name) in known {
        if rem & bit != 0 {
            parts.push(name);
            rem &= !bit;
        }
    }
    if parts.is_empty() {
        format!("0x{:x}", flags)
    } else if rem != 0 {
        format!("{}|0x{:x}", parts.join("|"), rem)
    } else {
        parts.join("|")
    }
}

fn format_win32_free_type(flags: u32) -> String {
    match flags {
        0x4000 => "MEM_DECOMMIT".to_string(),
        0x8000 => "MEM_RELEASE".to_string(),
        _ => format!("0x{:x}", flags),
    }
}

fn format_win32_page_prot(prot: u32) -> String {
    let name = match prot & 0xFF {
        0x01 => Some("PAGE_NOACCESS"),
        0x02 => Some("PAGE_READONLY"),
        0x04 => Some("PAGE_READWRITE"),
        0x08 => Some("PAGE_WRITECOPY"),
        0x10 => Some("PAGE_EXECUTE"),
        0x20 => Some("PAGE_EXECUTE_READ"),
        0x40 => Some("PAGE_EXECUTE_READWRITE"),
        0x80 => Some("PAGE_EXECUTE_WRITECOPY"),
        _ => None,
    };
    match name {
        Some(n) if prot & !0xFF == 0 => n.to_string(),
        Some(n) => format!("{}|0x{:x}", n, prot & !0xFF),
        None => format!("0x{:x}", prot),
    }
}

pub fn is_win32_noreturn(name: &str) -> bool {
    matches!(
        name,
        "ExitProcess" | "TerminateProcess" | "ExitThread" | "RaiseException" | "RtlRestoreContext"
    )
}

fn win32_returns_bool(name: &str) -> bool {
    matches!(
        name,
        "WriteFile"
            | "ReadFile"
            | "CloseHandle"
            | "FlushFileBuffers"
            | "FlushInstructionCache"
            | "VirtualFree"
            | "VirtualProtect"
            | "QueryPerformanceCounter"
            | "TerminateThread"
            | "SetEvent"
            | "ResetEvent"
            | "WaitOnAddress"
            | "SleepConditionVariableCS"
            | "SleepConditionVariableSRW"
            | "TryAcquireSRWLockExclusive"
            | "TryAcquireSRWLockShared"
            | "UnmapViewOfFile2"
            | "QueryVirtualMemoryInformation"
    )
}

fn win32_returns_void(name: &str) -> bool {
    matches!(
        name,
        "Sleep"
            | "InitializeSRWLock"
            | "AcquireSRWLockExclusive"
            | "AcquireSRWLockShared"
            | "ReleaseSRWLockExclusive"
            | "ReleaseSRWLockShared"
            | "InitializeConditionVariable"
            | "WakeConditionVariable"
            | "WakeAllConditionVariable"
            | "WakeByAddressSingle"
            | "WakeByAddressAll"
    )
}

fn win32_returns_ptr_or_handle(name: &str) -> bool {
    matches!(
        name,
        "GetStdHandle"
            | "VirtualAlloc"
            | "VirtualAlloc2"
            | "MapViewOfFile3"
            | "CreateThread"
            | "CreateRemoteThreadEx"
    )
}

#[derive(Clone, Debug)]
pub struct Win32CallEntry {
    pub name: &'static str,
    pub args: [u64; 6],
    pub entry_buf_preview: Option<String>,
}

impl Win32CallEntry {
    pub fn capture<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        name: &'static str,
        args: [u64; 6],
        read_mem: F,
    ) -> Self {
        let entry_buf_preview = match name {
            "WriteFile" => {
                let buf_addr = args[1];
                let count = args[2] as u32 as usize;
                if buf_addr != 0 && count > 0 {
                    let take = count.min(MAX_PREVIEW_BYTES);
                    read_mem(buf_addr, take).map(|b| format_bytes_preview(&b, count))
                } else {
                    None
                }
            }
            _ => None,
        };
        Self {
            name,
            args,
            entry_buf_preview,
        }
    }

    pub fn format_entry_only(&self) -> String {
        self.format_call_signature::<fn(u64, usize) -> Option<Vec<u8>>>(None, None)
    }

    pub fn format_with_return<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        &self,
        ret_val: u64,
        last_error: Option<u32>,
        read_mem: F,
    ) -> String {
        let sig = self.format_call_signature(Some(ret_val), Some(&read_mem));
        if win32_returns_void(self.name) {
            return format!("{} = void", sig);
        }

        let ret_str = if win32_returns_bool(self.name) {
            format!("{}", (ret_val as u32 != 0) as u32)
        } else if win32_returns_ptr_or_handle(self.name) {
            format_win32_handle(ret_val)
        } else if self.name == "VirtualQuery" || self.name == "SleepEx" {
            format!("{}", ret_val)
        } else {
            format!("0x{:x}", ret_val)
        };

        let failed = (win32_returns_bool(self.name) && (ret_val as u32) == 0)
            || (win32_returns_ptr_or_handle(self.name)
                && (ret_val == 0 || (self.name == "GetStdHandle" && ret_val == u64::MAX)))
            || (self.name == "VirtualQuery" && ret_val == 0);

        if failed && let Some(err) = last_error.filter(|&e| e != 0) {
            let msg = std::io::Error::from_raw_os_error(err as i32);
            format!("{} = {} (last_error={}: {})", sig, ret_str, err, msg)
        } else {
            format!("{} = {}", sig, ret_str)
        }
    }

    fn format_call_signature<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        &self,
        ret_val: Option<u64>,
        read_mem: Option<&F>,
    ) -> String {
        let a = self.args;
        match self.name {
            "GetStdHandle" => format!(
                "GetStdHandle(nStdHandle={})",
                format_win32_std_handle(a[0] as u32)
            ),
            "WriteFile" => {
                let written = read_mem.and_then(|rm| read_u32_remote(a[3], rm));
                format!(
                    "WriteFile(hFile={}, lpBuffer={}, nBytes={}, lpWritten={}, lpOverlapped={})",
                    format_win32_handle(a[0]),
                    format_ptr_with_preview(a[1], self.entry_buf_preview.as_deref()),
                    a[2] as u32,
                    format_out_u32(a[3], written),
                    format_ptr_or_null(a[4]),
                )
            }
            "ReadFile" => {
                let bytes_read = read_mem.and_then(|rm| read_u32_remote(a[3], rm));
                let preview = if ret_val.is_some_and(|r| (r as u32) != 0) {
                    let count = bytes_read.unwrap_or(0) as usize;
                    if a[1] != 0 && count > 0 {
                        let take = count.min(MAX_PREVIEW_BYTES);
                        read_mem
                            .and_then(|rm| rm(a[1], take))
                            .map(|b| format_bytes_preview(&b, count))
                    } else {
                        None
                    }
                } else {
                    None
                };
                format!(
                    "ReadFile(hFile={}, lpBuffer={}, nBytes={}, lpRead={}, lpOverlapped={})",
                    format_win32_handle(a[0]),
                    format_ptr_with_preview(a[1], preview.as_deref()),
                    a[2] as u32,
                    format_out_u32(a[3], bytes_read),
                    format_ptr_or_null(a[4]),
                )
            }
            "CloseHandle" => format!("CloseHandle(hObject={})", format_win32_handle(a[0])),
            "FlushFileBuffers" => {
                format!("FlushFileBuffers(hFile={})", format_win32_handle(a[0]))
            }
            "FlushInstructionCache" => format!(
                "FlushInstructionCache(hProcess={}, lpBase={}, dwSize={})",
                format_win32_handle(a[0]),
                format_ptr_or_null(a[1]),
                a[2]
            ),
            "Sleep" => format!(
                "Sleep(dwMilliseconds={})",
                format_win32_timeout(a[0] as u32)
            ),
            "SleepEx" => format!(
                "SleepEx(dwMilliseconds={}, bAlertable={})",
                format_win32_timeout(a[0] as u32),
                a[1] as u32
            ),
            "VirtualAlloc" => format!(
                "VirtualAlloc(lpAddress={}, dwSize={}, flAllocationType={}, flProtect={})",
                format_ptr_or_null(a[0]),
                a[1],
                format_win32_alloc_type(a[2] as u32),
                format_win32_page_prot(a[3] as u32),
            ),
            "VirtualFree" => format!(
                "VirtualFree(lpAddress={}, dwSize={}, dwFreeType={})",
                format_ptr_or_null(a[0]),
                a[1],
                format_win32_free_type(a[2] as u32),
            ),
            "VirtualProtect" => {
                let old_prot = read_mem.and_then(|rm| read_u32_remote(a[3], rm));
                format!(
                    "VirtualProtect(lpAddress={}, dwSize={}, flNewProtect={}, lpflOldProtect={})",
                    format_ptr_or_null(a[0]),
                    a[1],
                    format_win32_page_prot(a[2] as u32),
                    format_out_u32_hex(a[3], old_prot),
                )
            }
            "VirtualQuery" => format!(
                "VirtualQuery(lpAddress={}, lpBuffer={}, dwLength={})",
                format_ptr_or_null(a[0]),
                format_ptr_or_null(a[1]),
                a[2]
            ),
            "ExitProcess" => format!("ExitProcess(uExitCode={})", a[0] as u32),
            "TerminateProcess" => format!(
                "TerminateProcess(hProcess={}, uExitCode={})",
                format_win32_handle(a[0]),
                a[1] as u32
            ),
            "ExitThread" => format!("ExitThread(dwExitCode={})", a[0] as u32),
            "TerminateThread" => format!(
                "TerminateThread(hThread={}, dwExitCode={})",
                format_win32_handle(a[0]),
                a[1] as u32
            ),
            "CreateThread" => {
                let tid = read_mem.and_then(|rm| read_u32_remote(a[5], rm));
                format!(
                    "CreateThread(lpAttr={}, dwStackSize={}, lpStart={}, lpParam={}, dwFlags=0x{:x}, lpThreadId={})",
                    format_ptr_or_null(a[0]),
                    a[1],
                    format_ptr_or_null(a[2]),
                    format_ptr_or_null(a[3]),
                    a[4] as u32,
                    format_out_u32(a[5], tid),
                )
            }
            "QueryPerformanceCounter" => {
                let qpc = read_mem.and_then(|rm| read_u64_remote(a[0], rm));
                format!(
                    "QueryPerformanceCounter(lpPerformanceCount={})",
                    format_out_u64(a[0], qpc)
                )
            }
            "WaitForSingleObject" => format!(
                "WaitForSingleObject(hHandle={}, dwMilliseconds={})",
                format_win32_handle(a[0]),
                format_win32_timeout(a[1] as u32)
            ),
            "WaitForSingleObjectEx" => format!(
                "WaitForSingleObjectEx(hHandle={}, dwMilliseconds={}, bAlertable={})",
                format_win32_handle(a[0]),
                format_win32_timeout(a[1] as u32),
                a[2] as u32
            ),
            "WaitForMultipleObjects" => format!(
                "WaitForMultipleObjects(nCount={}, lpHandles={}, bWaitAll={}, dwMilliseconds={})",
                a[0] as u32,
                format_ptr_or_null(a[1]),
                a[2] as u32,
                format_win32_timeout(a[3] as u32),
            ),
            "SetEvent" | "ResetEvent" => {
                format!("{}(hEvent={})", self.name, format_win32_handle(a[0]))
            }
            "InitializeSRWLock"
            | "AcquireSRWLockExclusive"
            | "AcquireSRWLockShared"
            | "ReleaseSRWLockExclusive"
            | "ReleaseSRWLockShared"
            | "TryAcquireSRWLockExclusive"
            | "TryAcquireSRWLockShared" => {
                format!("{}(SRWLock={})", self.name, format_ptr_or_null(a[0]))
            }
            "InitializeConditionVariable"
            | "WakeConditionVariable"
            | "WakeAllConditionVariable" => {
                format!(
                    "{}(ConditionVariable={})",
                    self.name,
                    format_ptr_or_null(a[0])
                )
            }
            "WakeByAddressSingle" | "WakeByAddressAll" => {
                format!("{}(Address={})", self.name, format_ptr_or_null(a[0]))
            }
            "WaitOnAddress" => format!(
                "WaitOnAddress(Address={}, CompareAddress={}, AddressSize={}, dwMilliseconds={})",
                format_ptr_or_null(a[0]),
                format_ptr_or_null(a[1]),
                a[2],
                format_win32_timeout(a[3] as u32),
            ),
            "RaiseException" => format!(
                "RaiseException(dwExceptionCode=0x{:08x}, dwExceptionFlags=0x{:x}, nArgs={}, lpArgs={})",
                a[0] as u32,
                a[1] as u32,
                a[2] as u32,
                format_ptr_or_null(a[3]),
            ),
            _ => format!(
                "{}(rcx=0x{:x}, rdx=0x{:x}, r8=0x{:x}, r9=0x{:x})",
                self.name, a[0], a[1], a[2], a[3]
            ),
        }
    }
}

pub fn is_linux_syscall_noreturn(nr: u64) -> bool {
    matches!(nr, 60 | 231) // exit, exit_group
}

pub fn linux_syscall_name(nr: u64) -> Option<&'static str> {
    match nr {
        0 => Some("read"),
        1 => Some("write"),
        2 => Some("open"),
        3 => Some("close"),
        4 => Some("stat"),
        5 => Some("fstat"),
        6 => Some("lstat"),
        8 => Some("lseek"),
        9 => Some("mmap"),
        10 => Some("mprotect"),
        11 => Some("munmap"),
        12 => Some("brk"),
        13 => Some("rt_sigaction"),
        14 => Some("rt_sigprocmask"),
        16 => Some("ioctl"),
        17 => Some("pread64"),
        18 => Some("pwrite64"),
        19 => Some("readv"),
        20 => Some("writev"),
        21 => Some("access"),
        22 => Some("pipe"),
        24 => Some("sched_yield"),
        32 => Some("dup"),
        33 => Some("dup2"),
        35 => Some("nanosleep"),
        39 => Some("getpid"),
        41 => Some("socket"),
        42 => Some("connect"),
        56 => Some("clone"),
        57 => Some("fork"),
        59 => Some("execve"),
        60 => Some("exit"),
        61 => Some("wait4"),
        62 => Some("kill"),
        63 => Some("uname"),
        72 => Some("fcntl"),
        79 => Some("getcwd"),
        80 => Some("chdir"),
        89 => Some("readlink"),
        96 => Some("gettimeofday"),
        102 => Some("getuid"),
        104 => Some("getgid"),
        107 => Some("geteuid"),
        108 => Some("getegid"),
        110 => Some("getppid"),
        158 => Some("arch_prctl"),
        186 => Some("gettid"),
        202 => Some("futex"),
        228 => Some("clock_gettime"),
        231 => Some("exit_group"),
        257 => Some("openat"),
        262 => Some("newfstatat"),
        293 => Some("pipe2"),
        318 => Some("getrandom"),
        _ => None,
    }
}

fn linux_errno_name(errno: i32) -> Option<&'static str> {
    match errno {
        1 => Some("EPERM"),
        2 => Some("ENOENT"),
        3 => Some("ESRCH"),
        4 => Some("EINTR"),
        5 => Some("EIO"),
        9 => Some("EBADF"),
        11 => Some("EAGAIN"),
        12 => Some("ENOMEM"),
        13 => Some("EACCES"),
        14 => Some("EFAULT"),
        16 => Some("EBUSY"),
        17 => Some("EEXIST"),
        20 => Some("ENOTDIR"),
        21 => Some("EISDIR"),
        22 => Some("EINVAL"),
        24 => Some("EMFILE"),
        28 => Some("ENOSPC"),
        29 => Some("ESPIPE"),
        32 => Some("EPIPE"),
        38 => Some("ENOSYS"),
        _ => None,
    }
}

fn format_linux_fd(fd: i32) -> String {
    match fd {
        0 => "STDIN_FILENO".to_string(),
        1 => "STDOUT_FILENO".to_string(),
        2 => "STDERR_FILENO".to_string(),
        _ => fd.to_string(),
    }
}

fn format_linux_whence(whence: i32) -> String {
    match whence {
        0 => "SEEK_SET".to_string(),
        1 => "SEEK_CUR".to_string(),
        2 => "SEEK_END".to_string(),
        _ => whence.to_string(),
    }
}

fn format_linux_prot(prot: u64) -> String {
    if prot == 0 {
        return "PROT_NONE".to_string();
    }
    let mut parts = Vec::new();
    let mut rem = prot;
    for (bit, name) in [(1u64, "PROT_READ"), (2, "PROT_WRITE"), (4, "PROT_EXEC")] {
        if rem & bit != 0 {
            parts.push(name);
            rem &= !bit;
        }
    }
    if parts.is_empty() {
        format!("0x{:x}", prot)
    } else if rem != 0 {
        format!("{}|0x{:x}", parts.join("|"), rem)
    } else {
        parts.join("|")
    }
}

fn format_linux_mmap_flags(flags: u64) -> String {
    let mut parts = Vec::new();
    let mut rem = flags;
    for (bit, name) in [
        (0x01u64, "MAP_SHARED"),
        (0x02, "MAP_PRIVATE"),
        (0x10, "MAP_FIXED"),
        (0x20, "MAP_ANONYMOUS"),
    ] {
        if rem & bit != 0 {
            parts.push(name);
            rem &= !bit;
        }
    }
    if parts.is_empty() {
        format!("0x{:x}", flags)
    } else if rem != 0 {
        format!("{}|0x{:x}", parts.join("|"), rem)
    } else {
        parts.join("|")
    }
}

fn format_linux_dirfd(dirfd: i32) -> String {
    if dirfd == -100 {
        "AT_FDCWD".to_string()
    } else {
        dirfd.to_string()
    }
}

#[derive(Clone, Debug)]
pub struct LinuxSyscallEntry {
    pub nr: u64,
    pub args: [u64; 6],
    pub entry_buf_preview: Option<String>,
}

impl LinuxSyscallEntry {
    pub fn capture<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        nr: u64,
        args: [u64; 6],
        read_mem: F,
    ) -> Self {
        let entry_buf_preview = match nr {
            1 | 18 => {
                // write / pwrite64(fd, buf, count, ...)
                let buf = args[1];
                let count = args[2] as usize;
                if buf != 0 && count > 0 {
                    let take = count.min(MAX_PREVIEW_BYTES);
                    read_mem(buf, take).map(|b| format_bytes_preview(&b, count))
                } else {
                    None
                }
            }
            2 | 4 | 6 | 21 | 59 | 80 | 89 => {
                // open / stat / lstat / access / execve / chdir / readlink: arg0 = pathname
                let path = args[0];
                if path != 0 {
                    read_mem(path, MAX_PREVIEW_BYTES).map(|b| format_cstr_preview(&b))
                } else {
                    None
                }
            }
            257 | 262 => {
                // openat / newfstatat: arg1 = pathname
                let path = args[1];
                if path != 0 {
                    read_mem(path, MAX_PREVIEW_BYTES).map(|b| format_cstr_preview(&b))
                } else {
                    None
                }
            }
            _ => None,
        };
        Self {
            nr,
            args,
            entry_buf_preview,
        }
    }

    pub fn format_entry_only(&self) -> String {
        self.format_signature::<fn(u64, usize) -> Option<Vec<u8>>>(None, None)
    }

    pub fn format_with_return<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        &self,
        ret_val: i64,
        read_mem: F,
    ) -> String {
        let sig = self.format_signature(Some(ret_val), Some(&read_mem));
        if (-4095..=-1).contains(&ret_val) {
            let errno = (-ret_val) as i32;
            let os_desc = std::io::Error::from_raw_os_error(errno);
            if let Some(name) = linux_errno_name(errno) {
                return format!("{} = -1 {} ({})", sig, name, os_desc);
            }
            return format!("{} = -1 (errno {}: {})", sig, errno, os_desc);
        }
        let ret_str = if matches!(self.nr, 9 | 12) {
            format!("0x{:x}", ret_val as u64)
        } else {
            format!("{}", ret_val)
        };
        format!("{} = {}", sig, ret_str)
    }

    fn format_signature<F: Fn(u64, usize) -> Option<Vec<u8>>>(
        &self,
        ret_val: Option<i64>,
        read_mem: Option<&F>,
    ) -> String {
        let a = self.args;
        match self.nr {
            0 => {
                // read(fd, buf, count)
                let preview = if let Some(n) = ret_val.filter(|&n| n > 0) {
                    let count = n as usize;
                    let take = count.min(MAX_PREVIEW_BYTES);
                    if a[1] != 0 {
                        read_mem
                            .and_then(|rm| rm(a[1], take))
                            .map(|b| format_bytes_preview(&b, count))
                    } else {
                        None
                    }
                } else {
                    None
                };
                format!(
                    "read(fd={}, buf={}, count={})",
                    format_linux_fd(a[0] as i32),
                    format_ptr_with_preview(a[1], preview.as_deref()),
                    a[2]
                )
            }
            1 => format!(
                "write(fd={}, buf={}, count={})",
                format_linux_fd(a[0] as i32),
                format_ptr_with_preview(a[1], self.entry_buf_preview.as_deref()),
                a[2]
            ),
            2 => format!(
                "open(pathname={}, flags=0x{:x}, mode=0o{:o})",
                format_ptr_with_preview(a[0], self.entry_buf_preview.as_deref()),
                a[1],
                a[2]
            ),
            3 => format!("close(fd={})", format_linux_fd(a[0] as i32)),
            8 => format!(
                "lseek(fd={}, offset={}, whence={})",
                format_linux_fd(a[0] as i32),
                a[1] as i64,
                format_linux_whence(a[2] as i32)
            ),
            9 => format!(
                "mmap(addr={}, length={}, prot={}, flags={}, fd={}, offset=0x{:x})",
                format_ptr_or_null(a[0]),
                a[1],
                format_linux_prot(a[2]),
                format_linux_mmap_flags(a[3]),
                a[4] as i32,
                a[5]
            ),
            10 => format!(
                "mprotect(addr={}, len={}, prot={})",
                format_ptr_or_null(a[0]),
                a[1],
                format_linux_prot(a[2])
            ),
            11 => format!("munmap(addr={}, length={})", format_ptr_or_null(a[0]), a[1]),
            12 => format!("brk(addr={})", format_ptr_or_null(a[0])),
            39 | 102 | 104 | 107 | 108 | 110 | 186 => {
                format!("{}()", linux_syscall_name(self.nr).unwrap_or("syscall"))
            }
            60 => format!("exit(status={})", a[0] as i32),
            62 => format!("kill(pid={}, sig={})", a[0] as i32, a[1] as i32),
            231 => format!("exit_group(status={})", a[0] as i32),
            257 => format!(
                "openat(dirfd={}, pathname={}, flags=0x{:x}, mode=0o{:o})",
                format_linux_dirfd(a[0] as i32),
                format_ptr_with_preview(a[1], self.entry_buf_preview.as_deref()),
                a[2],
                a[3]
            ),
            318 => format!(
                "getrandom(buf={}, buflen={}, flags=0x{:x})",
                format_ptr_or_null(a[0]),
                a[1],
                a[2]
            ),
            _ => {
                if let Some(name) = linux_syscall_name(self.nr) {
                    format!(
                        "{}(0x{:x}, 0x{:x}, 0x{:x}, 0x{:x}, 0x{:x}, 0x{:x})",
                        name, a[0], a[1], a[2], a[3], a[4], a[5]
                    )
                } else {
                    format!(
                        "syscall_{}(0x{:x}, 0x{:x}, 0x{:x}, 0x{:x}, 0x{:x}, 0x{:x})",
                        self.nr, a[0], a[1], a[2], a[3], a[4], a[5]
                    )
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes_and_cstr_preview() {
        assert_eq!(format_bytes_preview(b"ASj\n\0", 5), "\"ASj\\n\\0\"");
        assert_eq!(format_bytes_preview(b"abcd", 10), "\"abcd\"...");
        assert_eq!(format_cstr_preview(b"/etc/hosts\0extra"), "\"/etc/hosts\"");
        assert_eq!(format_cstr_preview(b"no_nul"), "\"no_nul\"...");
    }

    #[test]
    fn test_win32_call_formatting() {
        let write_entry = Win32CallEntry::capture(
            "WriteFile",
            [0x1a0, 0x2000, 3, 0x3000, 0, 0],
            |addr, len| match addr {
                0x2000 => Some(b"ASj"[..len].to_vec()),
                _ => None,
            },
        );
        let formatted = write_entry.format_with_return(1, None, |addr, _len| match addr {
            0x3000 => Some(3u32.to_le_bytes().to_vec()),
            _ => None,
        });
        assert_eq!(
            formatted,
            "WriteFile(hFile=0x1a0, lpBuffer=0x2000 \"ASj\", nBytes=3, lpWritten=0x3000 [3], lpOverlapped=NULL) = 1"
        );

        let read_entry =
            Win32CallEntry::capture("ReadFile", [0x190, 0x4000, 64, 0x5000, 0, 0], |_, _| None);
        let read_formatted = read_entry.format_with_return(1, None, |addr, len| match addr {
            0x5000 => Some(4u32.to_le_bytes().to_vec()),
            0x4000 => Some(b"hi!\n"[..len].to_vec()),
            _ => None,
        });
        assert_eq!(
            read_formatted,
            "ReadFile(hFile=0x190, lpBuffer=0x4000 \"hi!\\n\", nBytes=64, lpRead=0x5000 [4], lpOverlapped=NULL) = 1"
        );

        let std_entry = Win32CallEntry::capture(
            "GetStdHandle",
            [(-11i32) as u32 as u64, 0, 0, 0, 0, 0],
            |_, _| None,
        );
        assert_eq!(
            std_entry.format_with_return(0x1a0, None, |_, _| None),
            "GetStdHandle(nStdHandle=STD_OUTPUT_HANDLE) = 0x1a0"
        );

        let va_entry =
            Win32CallEntry::capture("VirtualAlloc", [0, 4096, 0x3000, 0x4, 0, 0], |_, _| None);
        assert_eq!(
            va_entry.format_with_return(0x10000, None, |_, _| None),
            "VirtualAlloc(lpAddress=NULL, dwSize=4096, flAllocationType=MEM_COMMIT|MEM_RESERVE, flProtect=PAGE_READWRITE) = 0x10000"
        );

        assert!(is_win32_noreturn("ExitProcess"));
        assert!(!is_win32_noreturn("WriteFile"));
    }

    #[test]
    fn test_linux_syscall_formatting() {
        let w = LinuxSyscallEntry::capture(1, [1, 0x2000, 3, 0, 0, 0], |addr, len| match addr {
            0x2000 => Some(b"ASj"[..len].to_vec()),
            _ => None,
        });
        assert_eq!(
            w.format_with_return(3, |_, _| None),
            "write(fd=STDOUT_FILENO, buf=0x2000 \"ASj\", count=3) = 3"
        );

        let r = LinuxSyscallEntry::capture(0, [0, 0x3000, 64, 0, 0, 0], |_, _| None);
        assert_eq!(
            r.format_with_return(3, |addr, len| match addr {
                0x3000 => Some(b"ok\n"[..len].to_vec()),
                _ => None,
            }),
            "read(fd=STDIN_FILENO, buf=0x3000 \"ok\\n\", count=64) = 3"
        );

        let open_err = LinuxSyscallEntry::capture(
            257,
            [(-100i32) as u32 as u64, 0x4000, 0, 0, 0, 0],
            |addr, _| match addr {
                0x4000 => Some(b"/nope\0".to_vec()),
                _ => None,
            },
        );
        let err_line = open_err.format_with_return(-2, |_, _| None);
        assert!(err_line.starts_with(
            "openat(dirfd=AT_FDCWD, pathname=0x4000 \"/nope\", flags=0x0, mode=0o0) = -1 ENOENT ("
        ));

        let mmap_call =
            LinuxSyscallEntry::capture(9, [0, 4096, 3, 0x22, (-1i32) as u32 as u64, 0], |_, _| {
                None
            });
        assert_eq!(
            mmap_call.format_with_return(0x7f00_0000, |_, _| None),
            "mmap(addr=NULL, length=4096, prot=PROT_READ|PROT_WRITE, flags=MAP_PRIVATE|MAP_ANONYMOUS, fd=-1, offset=0x0) = 0x7f000000"
        );

        let exit_call = LinuxSyscallEntry::capture(60, [0, 0, 0, 0, 0, 0], |_, _| None);
        assert_eq!(exit_call.format_entry_only(), "exit(status=0)");
        assert!(is_linux_syscall_noreturn(60));
        assert!(is_linux_syscall_noreturn(231));
        assert!(!is_linux_syscall_noreturn(1));
    }
}
