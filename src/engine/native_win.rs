use std::collections::HashMap;
use std::ffi::{CString, c_void};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    EXCEPTION_BREAKPOINT, EXCEPTION_ILLEGAL_INSTRUCTION, GENERIC_WRITE, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, PIPE_ACCESS_INBOUND,
    ReadFile, WriteFile,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64,
    CONTEXT_SEGMENTS_AMD64, CONTEXT_XSTATE_AMD64, CREATE_PROCESS_DEBUG_EVENT, ContinueDebugEvent,
    DEBUG_EVENT, DebugBreakProcess, DebugSetProcessKillOnExit, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, FlushInstructionCache, GetEnabledXStateFeatures, GetThreadContext,
    GetXStateFeaturesMask, InitializeContext2, LOAD_DLL_DEBUG_EVENT, LocateXStateFeature,
    ReadProcessMemory, SetThreadContext, SetXStateFeaturesMask, WaitForDebugEvent,
    WriteProcessMemory,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
    PostQueuedCompletionStatus,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READONLY, PAGE_READWRITE,
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, CreatePipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DEBUG_ONLY_THIS_PROCESS, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW, Sleep, TerminateProcess,
};

use super::trace::{MAX_TRACES_PER_EXEC, Win32CallEntry, is_win32_noreturn};

const PAGE_SIZE: usize = 0x1000;
const TEXT_SECTION_SIZE: usize = 0x10000; // 64 KiB persistent .text + scratch slot
const IAT_OFFSET: usize = TEXT_SECTION_SIZE; // +0x10000 (4 KiB RO)
const TRAMPOLINE_OFFSET: usize = IAT_OFFSET + PAGE_SIZE; // +0x11000 (4 KiB RX)
const STATIC_SECTION_SIZE: usize = 0x10000; // 64 KiB per static section (.rodata/.data/.bss)
const RODATA_OFFSET: usize = 0x20000;
const DATA_OFFSET: usize = 0x30000;
const BSS_OFFSET: usize = 0x40000;
const ARENA_SIZE: usize = BSS_OFFSET + STATIC_SECTION_SIZE; // 320 KiB total arena
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const TRAMPOLINE_STRIDE: usize = 8; // 1-byte `int3`/`nop` trace hook + 6-byte `jmp [rip+disp32]` + 1-byte nop padding

const CONTEXT_MASK: u32 = CONTEXT_CONTROL_AMD64
    | CONTEXT_INTEGER_AMD64
    | CONTEXT_SEGMENTS_AMD64
    | CONTEXT_FLOATING_POINT_AMD64;

const XSTATE_AVX: u32 = 2;
const XSTATE_AVX512_KMASK: u32 = 5;
const XSTATE_AVX512_ZMM_H: u32 = 6;
const XSTATE_AVX512_ZMM: u32 = 7;
const XSTATE_MASK_AVX: u64 = 1u64 << XSTATE_AVX;
const XSTATE_MASK_AVX512: u64 =
    (1u64 << XSTATE_AVX512_KMASK) | (1u64 << XSTATE_AVX512_ZMM_H) | (1u64 << XSTATE_AVX512_ZMM);
const IOCP_KEY_STDOUT: usize = 1;
const IOCP_KEY_EXEC_DONE: usize = 2;
const IOCP_KEY_USER: usize = 3;

static PIPE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct SendHandle(HANDLE);
// SAFETY: Win32 `HANDLE` values are opaque kernel handle indices that can be safely transferred across threads
// when access is synchronized by the owning protocol (IOCP / debugger thread / `Drop`).
unsafe impl Send for SendHandle {}
// SAFETY: Shared references to `SendHandle` only read the raw handle value for thread-safe Win32 APIs (e.g. `PostQueuedCompletionStatus`).
unsafe impl Sync for SendHandle {}

fn last_win32_err() -> u32 {
    // SAFETY: `GetLastError` reads the calling thread's TEB last-error slot and has no memory safety preconditions.
    unsafe { GetLastError() }
}

fn format_win32_error(code: u32) -> String {
    std::io::Error::from_raw_os_error(code as i32).to_string()
}

fn last_win32_error_msg() -> String {
    format_win32_error(last_win32_err())
}

fn win32_exception_name(code: u32) -> Option<&'static str> {
    match code {
        0xC000_0005 => Some("ACCESS_VIOLATION (#PF/#GP)"),
        0xC000_0006 => Some("IN_PAGE_ERROR"),
        0xC000_001D => Some("ILLEGAL_INSTRUCTION (#UD)"),
        0xC000_008C => Some("ARRAY_BOUNDS_EXCEEDED (#BR)"),
        0xC000_008D => Some("FLT_DENORMAL_OPERAND"),
        0xC000_008E => Some("FLT_DIVIDE_BY_ZERO"),
        0xC000_008F => Some("FLT_INEXACT_RESULT"),
        0xC000_0090 => Some("FLT_INVALID_OPERATION"),
        0xC000_0091 => Some("FLT_OVERFLOW"),
        0xC000_0092 => Some("FLT_STACK_CHECK"),
        0xC000_0093 => Some("FLT_UNDERFLOW"),
        0xC000_0094 => Some("INT_DIVIDE_BY_ZERO (#DE)"),
        0xC000_0095 => Some("INT_OVERFLOW (#OF)"),
        0xC000_0096 => Some("PRIV_INSTRUCTION (#GP)"),
        0xC000_00FD => Some("STACK_OVERFLOW"),
        0xC000_0409 => Some("STACK_BUFFER_OVERRUN (fast-fail)"),
        0x8000_0002 => Some("DATATYPE_MISALIGNMENT (#AC)"),
        0x8000_0004 => Some("SINGLE_STEP (#DB)"),
        _ => None,
    }
}

fn format_win32_exception(
    exc_code: i32,
    exc_addr: u64,
    num_params: u32,
    params: &[usize],
) -> String {
    let code = exc_code as u32;
    if exc_code == EXCEPTION_ILLEGAL_INSTRUCTION {
        return format!(
            "illegal instruction (#UD / 0x{:08x}) at 0x{:016x} — host CPU/OS may not support this ISA extension (AVX/YMM requires x86-64-v3, AVX-512/ZMM requires x86-64-v4)",
            code, exc_addr
        );
    }
    let detail = if code == 0xC000_0005 && num_params >= 2 && params.len() >= 2 {
        let access = match params[0] {
            0 => "read",
            1 => "write",
            8 => "DEP/execute",
            other => {
                return format!(
                    "exception ACCESS_VIOLATION (#PF/#GP) (0x{:08x}) at 0x{:016x} (op={} addr=0x{:016x})",
                    code, exc_addr, other, params[1] as u64
                );
            }
        };
        let fault_addr = params[1] as u64;
        if fault_addr == u64::MAX {
            " (unaligned / #GP fault)".to_string()
        } else {
            format!(" ({} at 0x{:016x})", access, fault_addr)
        }
    } else {
        String::new()
    };
    if let Some(name) = win32_exception_name(code) {
        format!(
            "exception {} (0x{:08x}) at 0x{:016x}{}",
            name, code, exc_addr, detail
        )
    } else {
        format!("exception 0x{:08x} at 0x{:016x}{}", code, exc_addr, detail)
    }
}

/// Thread-safe handle to wake the Windows IOCP event loop (e.g. from console keyboard input).
#[derive(Clone)]
pub struct IocpNotifier {
    iocp: SendHandle,
}

impl IocpNotifier {
    pub fn notify(&self) {
        // SAFETY: `self.iocp.0` is an open IOCP handle owned by `NativeWin64` (outliving notifier callers), and `PostQueuedCompletionStatus` is thread-safe.
        unsafe {
            PostQueuedCompletionStatus(self.iocp.0, 0, IOCP_KEY_USER, null_mut());
        }
    }
}

/// Completion events delivered by the Windows IOCP Proactor (`GetQueuedCompletionStatus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IocpEvent {
    Stdout(Vec<u8>),
    ExecDone(Result<(), String>),
    UserWakeup,
}

struct OverlappedRead {
    overlapped: OVERLAPPED,
    buf: [u8; 4096],
    pending: bool,
}

struct ExecCompletion {
    result: Result<(), String>,
    ctx: AlignedContext,
    simd: SimdState,
    exited: Option<u32>,
    traces: Vec<String>,
}

enum DebugCmd {
    ConfigureTrace {
        code_base: u64,
        trampoline_base: u64,
        export_names: Vec<&'static str>,
        teb_address: Option<u64>,
    },
    Run {
        entry_rip: u64,
        expected_bp: u64,
        ctx: Box<AlignedContext>,
        simd: Box<SimdState>,
        trace_enabled: bool,
        sync_done: Option<mpsc::Sender<ExecCompletion>>,
    },
    Shutdown,
}

struct SpawnInit {
    pid: u32,
    process_handle: SendHandle,
    thread_handle: SendHandle,
    initial_ctx: AlignedContext,
    initial_simd: SimdState,
}

/// Exported Windows API function names resolved for assembly symbol substitution.
pub const EXPORTED_FUNCTIONS: &[&str] = &[
    // Memory management
    "VirtualAlloc",
    "VirtualAlloc2",
    "VirtualFree",
    "MapViewOfFile3",
    "UnmapViewOfFile2",
    "VirtualProtect",
    "VirtualQuery",
    "QueryVirtualMemoryInformation",
    // Process & thread management
    "TerminateProcess",
    "ExitProcess",
    "TerminateThread",
    "ExitThread",
    "CreateThread",
    "CreateRemoteThreadEx",
    // Processor & performance
    "GetCurrentProcessorNumberEx",
    "QueryPerformanceCounter",
    // Synchronization (WaitOnAddress, SRW lock, condition variable, events, waits)
    "WakeByAddressSingle",
    "WakeByAddressAll",
    "WaitOnAddress",
    "InitializeSRWLock",
    "AcquireSRWLockExclusive",
    "AcquireSRWLockShared",
    "ReleaseSRWLockExclusive",
    "ReleaseSRWLockShared",
    "TryAcquireSRWLockExclusive",
    "TryAcquireSRWLockShared",
    "InitializeConditionVariable",
    "SleepConditionVariableCS",
    "SleepConditionVariableSRW",
    "WakeConditionVariable",
    "WakeAllConditionVariable",
    "ResetEvent",
    "SetEvent",
    "WaitForSingleObject",
    "WaitForSingleObjectEx",
    "WaitForMultipleObjects",
    "WaitForMultipleObjectsEx",
    // Exception & context
    "RtlRestoreContext",
    "RaiseException",
    // Handles, I/O, sleep, cache
    "GetStdHandle",
    "CloseHandle",
    "ReadFile",
    "WriteFile",
    "Sleep",
    "SleepEx",
    "FlushInstructionCache",
    "FlushFileBuffers",
];

const SEARCH_DLLS: &[&str] = &["kernel32.dll", "kernelbase.dll", "ntdll.dll"];

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AlignedContext(CONTEXT);

impl Default for AlignedContext {
    fn default() -> Self {
        // SAFETY: `CONTEXT` is a C POD struct where all-zero bits are a valid representation.
        Self(unsafe { zeroed() })
    }
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct Aligned64([u8; 64]);

#[derive(Clone, Debug)]
struct SimdState {
    zmm: [[u8; 64]; 32],
    k: [u64; 8],
}

impl Default for SimdState {
    fn default() -> Self {
        Self {
            zmm: [[0u8; 64]; 32],
            k: [0u64; 8],
        }
    }
}

struct XStateBuffer {
    _storage: Vec<Aligned64>,
    ctx_ptr: *mut CONTEXT,
    flags: u32,
    want_mask: u64,
}

impl XStateBuffer {
    fn new() -> Result<Self, String> {
        // SAFETY: `GetEnabledXStateFeatures` queries the OS XSTATE feature mask and has no pointer preconditions.
        let enabled = unsafe { GetEnabledXStateFeatures() };
        let want_mask = enabled & (XSTATE_MASK_AVX | XSTATE_MASK_AVX512);
        let flags = if want_mask != 0 {
            CONTEXT_MASK | CONTEXT_XSTATE_AMD64
        } else {
            CONTEXT_MASK
        };

        let mut len: u32 = 0;
        let mut dummy: *mut CONTEXT = null_mut();
        // SAFETY: Passing null buffer queries the required XSTATE buffer size into `len` without dereferencing `dummy`.
        unsafe {
            InitializeContext2(null_mut(), flags, &mut dummy, &mut len, want_mask);
        }
        if len == 0 {
            return Err(format!(
                "InitializeContext2(size query) failed: {}",
                last_win32_error_msg()
            ));
        }
        let chunks = (len as usize).div_ceil(64).max(1);
        let mut storage = vec![Aligned64([0u8; 64]); chunks];
        let mut ctx_ptr: *mut CONTEXT = null_mut();
        // SAFETY: `storage` is 64-byte aligned and at least `len` bytes long; `InitializeContext2` initializes `ctx_ptr` within `storage`.
        let ok = unsafe {
            InitializeContext2(
                storage.as_mut_ptr().cast(),
                flags,
                &mut ctx_ptr,
                &mut len,
                want_mask,
            )
        };
        if ok == 0 || ctx_ptr.is_null() {
            return Err(format!(
                "InitializeContext2 failed: {}",
                last_win32_error_msg()
            ));
        }
        if want_mask != 0 {
            // SAFETY: `ctx_ptr` was just initialized by `InitializeContext2` with `want_mask` and lives in `storage`.
            let ok_mask = unsafe { SetXStateFeaturesMask(ctx_ptr, want_mask) };
            if ok_mask == 0 {
                return Err(format!(
                    "SetXStateFeaturesMask failed: {}",
                    last_win32_error_msg()
                ));
            }
        }
        Ok(Self {
            _storage: storage,
            ctx_ptr,
            flags,
            want_mask,
        })
    }
}

fn read_thread_context_xstate(thread: HANDLE) -> Result<(AlignedContext, SimdState), String> {
    let xbuf = XStateBuffer::new()?;
    // SAFETY: `thread` is a valid suspended/debug-stopped child thread handle and `xbuf.ctx_ptr` is an initialized XSTATE `CONTEXT`.
    let ok = unsafe { GetThreadContext(thread, xbuf.ctx_ptr) };
    if ok == 0 {
        return Err(format!(
            "GetThreadContext failed: {}",
            last_win32_error_msg()
        ));
    }

    // SAFETY: `xbuf.ctx_ptr` is valid, aligned, and populated by `GetThreadContext` inside `xbuf._storage`.
    let ctx = AlignedContext(unsafe { *xbuf.ctx_ptr });
    let mut simd = SimdState::default();

    // SAFETY: `CONTEXT_FLOATING_POINT_AMD64` was requested, so the `FltSave` union view of `CONTEXT` is active and valid.
    let flt = unsafe { &ctx.0.Anonymous.FltSave };
    for i in 0..16 {
        let m = flt.XmmRegisters[i];
        simd.zmm[i][0..8].copy_from_slice(&m.Low.to_le_bytes());
        simd.zmm[i][8..16].copy_from_slice(&(m.High as u64).to_le_bytes());
    }

    if xbuf.want_mask != 0 {
        let mut present_mask: u64 = 0;
        // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` populated by `GetThreadContext`.
        let got_mask = unsafe { GetXStateFeaturesMask(xbuf.ctx_ptr, &mut present_mask) };
        if got_mask != 0 {
            if (present_mask & XSTATE_MASK_AVX) != 0 {
                let mut flen: u32 = 0;
                // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the feature byte length.
                let ptr = unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX, &mut flen) };
                if !ptr.is_null() && flen >= 256 {
                    // SAFETY: `LocateXStateFeature` returned a non-null pointer into `xbuf._storage` with at least 256 readable bytes.
                    let src = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 256) };
                    for i in 0..16 {
                        simd.zmm[i][16..32].copy_from_slice(&src[i * 16..(i + 1) * 16]);
                    }
                }
            }
            if (present_mask & (1u64 << XSTATE_AVX512_KMASK)) != 0 {
                let mut flen: u32 = 0;
                // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the opmask feature byte length.
                let ptr =
                    unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_KMASK, &mut flen) };
                if !ptr.is_null() && flen >= 64 {
                    // SAFETY: `LocateXStateFeature` returned a non-null pointer into `xbuf._storage` with at least 64 readable bytes.
                    let src = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 64) };
                    for i in 0..8 {
                        simd.k[i] = u64::from_le_bytes(src[i * 8..(i + 1) * 8].try_into().unwrap());
                    }
                }
            }
            if (present_mask & (1u64 << XSTATE_AVX512_ZMM_H)) != 0 {
                let mut flen: u32 = 0;
                // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the ZMM_Hi256 feature byte length.
                let ptr =
                    unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_ZMM_H, &mut flen) };
                if !ptr.is_null() && flen >= 512 {
                    // SAFETY: `LocateXStateFeature` returned a non-null pointer into `xbuf._storage` with at least 512 readable bytes.
                    let src = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 512) };
                    for i in 0..16 {
                        simd.zmm[i][32..64].copy_from_slice(&src[i * 32..(i + 1) * 32]);
                    }
                }
            }
            if (present_mask & (1u64 << XSTATE_AVX512_ZMM)) != 0 {
                let mut flen: u32 = 0;
                // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the Hi16_ZMM feature byte length.
                let ptr =
                    unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_ZMM, &mut flen) };
                if !ptr.is_null() && flen >= 1024 {
                    // SAFETY: `LocateXStateFeature` returned a non-null pointer into `xbuf._storage` with at least 1024 readable bytes.
                    let src = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), 1024) };
                    for i in 0..16 {
                        simd.zmm[16 + i][0..64].copy_from_slice(&src[i * 64..(i + 1) * 64]);
                    }
                }
            }
        }
    }

    Ok((ctx, simd))
}

fn write_thread_context_xstate(
    thread: HANDLE,
    ctx: &AlignedContext,
    simd: &SimdState,
) -> Result<(), String> {
    let xbuf = XStateBuffer::new()?;
    // SAFETY: `xbuf.ctx_ptr` points to a uniquely owned, aligned `CONTEXT` inside `xbuf._storage`; `FltSave` is active under `xbuf.flags`.
    unsafe {
        *xbuf.ctx_ptr = ctx.0;
        (*xbuf.ctx_ptr).ContextFlags = xbuf.flags;
        for (i, reg) in simd.zmm.iter().enumerate().take(16) {
            let m = &mut (*xbuf.ctx_ptr).Anonymous.FltSave.XmmRegisters[i];
            m.Low = u64::from_le_bytes(reg[0..8].try_into().unwrap());
            m.High = u64::from_le_bytes(reg[8..16].try_into().unwrap()) as i64;
        }
    }

    if xbuf.want_mask != 0 {
        // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` initialized with `xbuf.want_mask`.
        let ok_mask = unsafe { SetXStateFeaturesMask(xbuf.ctx_ptr, xbuf.want_mask) };
        if ok_mask == 0 {
            return Err(format!(
                "SetXStateFeaturesMask(write) failed: {}",
                last_win32_error_msg()
            ));
        }
        if (xbuf.want_mask & XSTATE_MASK_AVX) != 0 {
            let mut flen: u32 = 0;
            // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the AVX feature byte length.
            let ptr = unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX, &mut flen) };
            if !ptr.is_null() && flen >= 256 {
                // SAFETY: `ptr` points into uniquely owned `xbuf._storage` with at least 256 writable bytes.
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), 256) };
                for i in 0..16 {
                    dst[i * 16..(i + 1) * 16].copy_from_slice(&simd.zmm[i][16..32]);
                }
            }
        }
        if (xbuf.want_mask & (1u64 << XSTATE_AVX512_KMASK)) != 0 {
            let mut flen: u32 = 0;
            // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the opmask feature byte length.
            let ptr = unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_KMASK, &mut flen) };
            if !ptr.is_null() && flen >= 64 {
                // SAFETY: `ptr` points into uniquely owned `xbuf._storage` with at least 64 writable bytes.
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), 64) };
                for i in 0..8 {
                    dst[i * 8..(i + 1) * 8].copy_from_slice(&simd.k[i].to_le_bytes());
                }
            }
        }
        if (xbuf.want_mask & (1u64 << XSTATE_AVX512_ZMM_H)) != 0 {
            let mut flen: u32 = 0;
            // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the ZMM_Hi256 feature byte length.
            let ptr = unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_ZMM_H, &mut flen) };
            if !ptr.is_null() && flen >= 512 {
                // SAFETY: `ptr` points into uniquely owned `xbuf._storage` with at least 512 writable bytes.
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), 512) };
                for i in 0..16 {
                    dst[i * 32..(i + 1) * 32].copy_from_slice(&simd.zmm[i][32..64]);
                }
            }
        }
        if (xbuf.want_mask & (1u64 << XSTATE_AVX512_ZMM)) != 0 {
            let mut flen: u32 = 0;
            // SAFETY: `xbuf.ctx_ptr` is a valid XSTATE `CONTEXT` and `flen` receives the Hi16_ZMM feature byte length.
            let ptr = unsafe { LocateXStateFeature(xbuf.ctx_ptr, XSTATE_AVX512_ZMM, &mut flen) };
            if !ptr.is_null() && flen >= 1024 {
                // SAFETY: `ptr` points into uniquely owned `xbuf._storage` with at least 1024 writable bytes.
                let dst = unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), 1024) };
                for i in 0..16 {
                    dst[i * 64..(i + 1) * 64].copy_from_slice(&simd.zmm[16 + i][0..64]);
                }
            }
        }
    }

    // SAFETY: `thread` is a valid debug-stopped child thread handle and `xbuf.ctx_ptr` is a fully initialized XSTATE `CONTEXT`.
    let ok = unsafe { SetThreadContext(thread, xbuf.ctx_ptr) };
    if ok == 0 {
        return Err(format!(
            "SetThreadContext failed: {}",
            last_win32_error_msg()
        ));
    }
    Ok(())
}

#[repr(C)]
struct ThreadBasicInformation {
    exit_status: i32,
    teb_base_address: *mut c_void,
    client_id: [usize; 2],
    affinity_mask: usize,
    priority: i32,
    base_priority: i32,
}

type NtQueryInformationThreadFn = unsafe extern "system" fn(
    thread_handle: HANDLE,
    thread_information_class: u32,
    thread_information: *mut c_void,
    thread_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[derive(Clone, Debug)]
pub struct ExportedSymbol {
    pub name: &'static str,
    pub dll: &'static str,
    pub target_addr: u64,
    pub trampoline_addr: u64,
}

/// Entry point for the internal suspended child stub process (`--internal-stub`).
pub fn run_stub() -> ! {
    loop {
        // SAFETY: `Sleep(INFINITE)` parks the child stub thread until the parent debugger redirects RIP or terminates it.
        unsafe {
            Sleep(INFINITE);
        }
    }
}

pub struct NativeWin64 {
    process_handle: HANDLE,
    thread_handle: HANDLE,
    job_handle: HANDLE,
    iocp: HANDLE,
    stdin_write: HANDLE,
    stdout_read: HANDLE,
    stdout_ov: Box<OverlappedRead>,
    pending_stdout: Vec<u8>,
    cmd_tx: Option<mpsc::Sender<DebugCmd>>,
    dbg_thread: Option<JoinHandle<()>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
    pid: u32,
    code_base: u64,
    ret_exit_stub: Option<u64>,
    exports: Vec<ExportedSymbol>,
    export_map: HashMap<&'static str, usize>,
    last_ctx: AlignedContext,
    last_simd: SimdState,
    exited: Option<u32>,
    teb_address: Option<u64>,
    trace_enabled: bool,
    pending_traces: Vec<String>,
}

impl NativeWin64 {
    pub fn spawn() -> Result<Self, String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {}", e))?;

        let cmd_wide: Vec<u16> = format!("\"{}\" --internal-stub", exe_path.display())
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let app_wide: Vec<u16> = exe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Create IOCP Proactor completion queue (single consumer: main thread).
        // SAFETY: Creating a new standalone IOCP with `INVALID_HANDLE_VALUE` and null existing port has no pointer preconditions.
        let iocp = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if iocp.is_null() {
            return Err(format!(
                "CreateIoCompletionPort failed: {}",
                last_win32_error_msg()
            ));
        }

        // Create Overlapped Named Pipe for child stdout/stderr and bind parent end directly to IOCP.
        let pipe_seq = PIPE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pipe_name = format!(
            r"\\.\pipe\asm-cli-rust-out-{}-{}",
            std::process::id(),
            pipe_seq
        );
        let pipe_name_wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `pipe_name_wide` is NUL-terminated UTF-16 and security attributes pointer is null (default descriptor).
        let stdout_read = unsafe {
            CreateNamedPipeW(
                pipe_name_wide.as_ptr(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                null(),
            )
        };
        if stdout_read == INVALID_HANDLE_VALUE || stdout_read.is_null() {
            // SAFETY: `iocp` is an open handle owned by this function, closed on error path.
            unsafe {
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateNamedPipeW(stdout) failed: {}",
                last_win32_error_msg()
            ));
        }

        // SAFETY: `stdout_read` (opened with `FILE_FLAG_OVERLAPPED`) and `iocp` are valid open handles.
        let bound = unsafe { CreateIoCompletionPort(stdout_read, iocp, IOCP_KEY_STDOUT, 0) };
        if bound.is_null() {
            let err = last_win32_err();
            // SAFETY: `stdout_read` and `iocp` are open handles owned by this function, closed on error path.
            unsafe {
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateIoCompletionPort(stdout) failed: {}",
                format_win32_error(err)
            ));
        }

        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        // SAFETY: `pipe_name_wide` is NUL-terminated UTF-16 and `&sa` is a valid initialized `SECURITY_ATTRIBUTES`.
        let stdout_write = unsafe {
            CreateFileW(
                pipe_name_wide.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if stdout_write == INVALID_HANDLE_VALUE || stdout_write.is_null() {
            let err = last_win32_err();
            // SAFETY: `stdout_read` and `iocp` are open handles owned by this function, closed on error path.
            unsafe {
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreateFileW(stdout pipe client) failed: {}",
                format_win32_error(err)
            ));
        }

        let mut stdin_read: HANDLE = null_mut();
        let mut stdin_write: HANDLE = null_mut();
        // SAFETY: `&mut stdin_read`, `&mut stdin_write`, and `&sa` are valid pointers for `CreatePipe`.
        if unsafe { CreatePipe(&mut stdin_read, &mut stdin_write, &sa, 0) } == 0 {
            let err = last_win32_err();
            // SAFETY: `stdout_write`, `stdout_read`, and `iocp` are open handles owned by this function, closed on error path.
            unsafe {
                CloseHandle(stdout_write);
                CloseHandle(stdout_read);
                CloseHandle(iocp);
            }
            return Err(format!(
                "CreatePipe(stdin) failed: {}",
                format_win32_error(err)
            ));
        }
        // SAFETY: `stdin_write` is an open handle owned by this function; clearing `HANDLE_FLAG_INHERIT` prevents child inheritance.
        unsafe {
            SetHandleInformation(stdin_write, HANDLE_FLAG_INHERIT, 0);
        }

        // Spawn dedicated Win32 Debug API thread (strict thread affinity for CreateProcessW / WaitForDebugEvent / ContinueDebugEvent).
        let (cmd_tx, cmd_rx) = mpsc::channel::<DebugCmd>();
        let (init_tx, init_rx) = mpsc::channel::<Result<SpawnInit, String>>();
        let shared_completion = Arc::new(Mutex::new(None));
        let interrupt_flag = Arc::new(AtomicBool::new(false));

        let dbg_iocp = SendHandle(iocp);
        let dbg_stdout_write = SendHandle(stdout_write);
        let dbg_stdin_read = SendHandle(stdin_read);
        let dbg_completion = Arc::clone(&shared_completion);
        let dbg_interrupt = Arc::clone(&interrupt_flag);

        let dbg_thread = thread::Builder::new()
            .name("win64-debugger".to_string())
            .spawn(move || {
                debugger_thread_main(
                    app_wide,
                    cmd_wide,
                    dbg_stdout_write,
                    dbg_stdin_read,
                    dbg_iocp,
                    cmd_rx,
                    init_tx,
                    dbg_completion,
                    dbg_interrupt,
                );
            })
            .map_err(|e| format!("failed to spawn debugger thread: {}", e))?;

        let init = match init_rx.recv() {
            Ok(Ok(init)) => init,
            Ok(Err(err)) => {
                let _ = dbg_thread.join();
                // SAFETY: Debugger thread exited without transferring ownership; close parent-owned handles.
                unsafe {
                    CloseHandle(stdin_write);
                    CloseHandle(stdout_read);
                    CloseHandle(iocp);
                }
                return Err(err);
            }
            Err(_) => {
                let _ = dbg_thread.join();
                // SAFETY: Debugger thread exited without transferring ownership; close parent-owned handles.
                unsafe {
                    CloseHandle(stdin_write);
                    CloseHandle(stdout_read);
                    CloseHandle(iocp);
                }
                return Err("debugger thread exited during startup".to_string());
            }
        };

        let job_handle = create_kill_on_close_job(init.process_handle.0);

        // SAFETY: `OVERLAPPED` is a C POD struct where all-zero bits are required before passing to overlapped I/O.
        let initial_overlapped: OVERLAPPED = unsafe { zeroed() };
        let mut instance = Self {
            process_handle: init.process_handle.0,
            thread_handle: init.thread_handle.0,
            job_handle,
            iocp,
            stdin_write,
            stdout_read,
            stdout_ov: Box::new(OverlappedRead {
                overlapped: initial_overlapped,
                buf: [0u8; 4096],
                pending: false,
            }),
            pending_stdout: Vec::new(),
            cmd_tx: Some(cmd_tx),
            dbg_thread: Some(dbg_thread),
            shared_completion,
            interrupt_flag,
            pid: init.pid,
            code_base: 0,
            ret_exit_stub: None,
            exports: Vec::new(),
            export_map: HashMap::new(),
            last_ctx: init.initial_ctx,
            last_simd: init.initial_simd,
            exited: None,
            teb_address: None,
            trace_enabled: true,
            pending_traces: Vec::new(),
        };

        // Arm the initial overlapped ReadFile on child stdout/stderr (kernel auto-posts to IOCP).
        instance.arm_stdout_read()?;

        // Allocate execution arena (code + IAT + trampolines) with DEP-safe W^X permissions.
        // SAFETY: `instance.process_handle` is our debugged child process; null base lets the OS choose a page-aligned `ARENA_SIZE` region.
        let arena = unsafe {
            VirtualAllocEx(
                instance.process_handle,
                null(),
                ARENA_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if arena.is_null() {
            return Err(format!("VirtualAllocEx failed: {}", last_win32_error_msg()));
        }
        instance.code_base = arena as u64;

        // Resolve exported Windows API functions and populate IAT + trampolines.
        instance.setup_exports()?;

        // Lock .rodata/.rdata section to PAGE_READONLY (DEP + real read-only protection).
        let mut old_prot = 0u32;
        // SAFETY: `code_base + RODATA_OFFSET` with length `STATIC_SECTION_SIZE` is a valid page-aligned subrange of our child arena.
        let ok_ro = unsafe {
            VirtualProtectEx(
                instance.process_handle,
                (instance.code_base + RODATA_OFFSET as u64) as *const c_void,
                STATIC_SECTION_SIZE,
                PAGE_READONLY,
                &mut old_prot,
            )
        };
        if ok_ro == 0 {
            return Err(format!(
                "VirtualProtectEx(.rodata -> RO) failed: {}",
                last_win32_error_msg()
            ));
        }

        // Query real TEB (GS_BASE) of the child thread.
        instance.teb_address = query_thread_teb(instance.thread_handle);

        if let Some(tx) = instance.cmd_tx.as_ref() {
            let _ = tx.send(DebugCmd::ConfigureTrace {
                code_base: instance.code_base,
                trampoline_base: instance.code_base + TRAMPOLINE_OFFSET as u64,
                export_names: instance.exports.iter().map(|e| e.name).collect(),
                teb_address: instance.teb_address,
            });
        }

        // Initialize thread context: keep real OS stack, segment selectors, and flags;
        // zero general-purpose volatile registers for a clean initial REPL state.
        {
            let ctx = &mut instance.last_ctx.0;
            ctx.Rax = 0;
            ctx.Rbx = 0;
            ctx.Rcx = 0;
            ctx.Rdx = 0;
            ctx.Rsi = 0;
            ctx.Rdi = 0;
            ctx.R8 = 0;
            ctx.R9 = 0;
            ctx.R10 = 0;
            ctx.R11 = 0;
            ctx.R12 = 0;
            ctx.R13 = 0;
            ctx.R14 = 0;
            ctx.R15 = 0;
            // Follow Microsoft x64 function-entry ABI (`RSP % 16 == 8`, matching entry to `main`
            // after a `call`) so standard prologues like `sub rsp, 40` or `push rbp; mov rbp, rsp;
            // sub rsp, 32` align RSP to 16 bytes before calling Win32 APIs (e.g. `ExitProcess`).
            let frame_base = (ctx.Rsp & !0xFu64).saturating_sub(0x80);
            ctx.Rsp = frame_base.saturating_sub(8);
            ctx.Rbp = frame_base;
            ctx.Rip = instance.code_base;
        }
        let initial_rsp = instance.last_ctx.0.Rsp;
        if let Some(stub_addr) = instance.ret_exit_stub {
            instance.write_remote(initial_rsp, &stub_addr.to_le_bytes())?;
        }
        instance.apply_context()?;

        Ok(instance)
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn code_base(&self) -> u64 {
        self.code_base
    }

    pub fn static_layout(&self) -> super::statics::StaticLayout {
        super::statics::StaticLayout {
            rodata_base: self.code_base + RODATA_OFFSET as u64,
            rodata_size: STATIC_SECTION_SIZE,
            data_base: self.code_base + DATA_OFFSET as u64,
            data_size: STATIC_SECTION_SIZE,
            bss_base: self.code_base + BSS_OFFSET as u64,
            bss_size: STATIC_SECTION_SIZE,
        }
    }

    pub fn write_static_mem(
        &self,
        section: super::statics::SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        if section == super::statics::SectionKind::Rodata {
            let ro_base = self.code_base + RODATA_OFFSET as u64;
            let mut old_prot = 0u32;
            // SAFETY: `ro_base` with length `STATIC_SECTION_SIZE` is a page-aligned subrange of our child arena.
            let ok_rw = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    ro_base as *const c_void,
                    STATIC_SECTION_SIZE,
                    PAGE_READWRITE,
                    &mut old_prot,
                )
            };
            if ok_rw == 0 {
                return Err(format!(
                    "VirtualProtectEx(.rodata -> RW) failed: {}",
                    last_win32_error_msg()
                ));
            }
            let write_res = self.write_remote(address, data);
            // SAFETY: Restores `.rodata` subrange of our child arena back to `PAGE_READONLY`.
            let ok_ro = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    ro_base as *const c_void,
                    STATIC_SECTION_SIZE,
                    PAGE_READONLY,
                    &mut old_prot,
                )
            };
            write_res?;
            if ok_ro == 0 {
                return Err(format!(
                    "VirtualProtectEx(.rodata -> RO) failed: {}",
                    last_win32_error_msg()
                ));
            }
            Ok(())
        } else {
            self.write_remote(address, data)
        }
    }

    pub fn teb_address(&self) -> Option<u64> {
        self.teb_address
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        &self.exports
    }

    pub fn trace_enabled(&self) -> bool {
        self.trace_enabled
    }

    pub fn set_trace_enabled(&mut self, enabled: bool) -> Result<(), String> {
        if self.trace_enabled == enabled {
            return Ok(());
        }
        if self.exited.is_none() && self.code_base != 0 && !self.exports.is_empty() {
            let trampoline_base = self.code_base + TRAMPOLINE_OFFSET as u64;
            let lead_byte = if enabled { 0xCCu8 } else { 0x90u8 };
            let mut old_prot = 0u32;
            // SAFETY: `trampoline_base` (`PAGE_SIZE` bytes) is a page-aligned subrange of our child arena.
            let ok_rw = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_READWRITE,
                    &mut old_prot,
                )
            };
            if ok_rw == 0 {
                return Err(format!(
                    "VirtualProtectEx(trampolines -> RW) failed: {}",
                    last_win32_error_msg()
                ));
            }
            let mut write_res = Ok(());
            for idx in 0..self.exports.len() {
                let slot_addr = trampoline_base + (idx * TRAMPOLINE_STRIDE) as u64;
                if let Err(e) = self.write_remote(slot_addr, &[lead_byte]) {
                    write_res = Err(e);
                    break;
                }
            }
            // SAFETY: Restores the trampoline page back to `PAGE_EXECUTE_READ` (W^X).
            let ok_rx = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_EXECUTE_READ,
                    &mut old_prot,
                )
            };
            // SAFETY: `self.process_handle` is our child process and the trampoline region is mapped executable memory.
            unsafe {
                FlushInstructionCache(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    self.exports.len() * TRAMPOLINE_STRIDE,
                );
            }
            write_res?;
            if ok_rx == 0 {
                return Err(format!(
                    "VirtualProtectEx(trampolines -> RX) failed: {}",
                    last_win32_error_msg()
                ));
            }
        }
        self.trace_enabled = enabled;
        Ok(())
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_traces)
    }

    pub fn iocp_notifier(&self) -> IocpNotifier {
        IocpNotifier {
            iocp: SendHandle(self.iocp),
        }
    }

    fn arm_stdout_read(&mut self) -> Result<(), String> {
        if self.stdout_ov.pending || self.stdout_read.is_null() {
            return Ok(());
        }
        // SAFETY: `OVERLAPPED` is a C POD struct zeroed before each new overlapped `ReadFile` submission.
        self.stdout_ov.overlapped = unsafe { zeroed() };
        // SAFETY: `self.stdout_ov` is heap-pinned in a `Box` whose address stays stable until cancelled/drained in `Drop` or completed via IOCP.
        let ok = unsafe {
            ReadFile(
                self.stdout_read,
                self.stdout_ov.buf.as_mut_ptr(),
                self.stdout_ov.buf.len() as u32,
                null_mut(),
                &raw mut self.stdout_ov.overlapped,
            )
        };
        if ok != 0 {
            // Even on synchronous completion, Windows posts the completion packet to IOCP.
            self.stdout_ov.pending = true;
            return Ok(());
        }
        let err = last_win32_err();
        if err == ERROR_IO_PENDING {
            self.stdout_ov.pending = true;
            Ok(())
        } else if err == ERROR_BROKEN_PIPE {
            self.stdout_ov.pending = false;
            Ok(())
        } else {
            Err(format!(
                "overlapped ReadFile(stdout) failed: {}",
                format_win32_error(err)
            ))
        }
    }

    /// Block on the Windows IOCP queue (`timeout_ms = INFINITE` for zero-polling Proactor wait).
    pub fn wait_iocp_event(&mut self, timeout_ms: u32) -> Option<IocpEvent> {
        loop {
            let mut bytes = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            // SAFETY: `self.iocp` is an open IOCP handle owned by `Self` and all out-pointers are valid stack locals.
            let ok = unsafe {
                GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, timeout_ms)
            };
            if ok == 0 && ov_ptr.is_null() {
                return None;
            }
            match key {
                IOCP_KEY_STDOUT => {
                    self.stdout_ov.pending = false;
                    if ok != 0 && bytes > 0 {
                        let chunk = self.stdout_ov.buf[..bytes as usize].to_vec();
                        let _ = self.arm_stdout_read();
                        return Some(IocpEvent::Stdout(chunk));
                    }
                    if timeout_ms == 0 {
                        return None;
                    }
                }
                IOCP_KEY_EXEC_DONE => {
                    let comp = self
                        .shared_completion
                        .lock()
                        .ok()
                        .and_then(|mut guard| guard.take());
                    if let Some(comp) = comp {
                        self.last_ctx = comp.ctx;
                        self.last_simd = comp.simd;
                        if comp.exited.is_some() {
                            self.exited = comp.exited;
                        }
                        self.pending_traces.extend(comp.traces);
                        return Some(IocpEvent::ExecDone(comp.result));
                    }
                    if timeout_ms == 0 {
                        return None;
                    }
                }
                IOCP_KEY_USER => return Some(IocpEvent::UserWakeup),
                _ => {
                    if timeout_ms == 0 {
                        return None;
                    }
                }
            }
        }
    }

    /// Non-blocking drain of all completed child stdout/stderr packets currently in the IOCP.
    pub fn drain_output(&mut self) -> Vec<u8> {
        let mut collected = std::mem::take(&mut self.pending_stdout);
        loop {
            let mut bytes = 0u32;
            let mut key = 0usize;
            let mut ov_ptr: *mut OVERLAPPED = null_mut();
            // SAFETY: `self.iocp` is an open IOCP handle owned by `Self`; timeout 0 performs a non-blocking dequeue.
            let ok = unsafe {
                GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, 0)
            };
            if ok == 0 && ov_ptr.is_null() {
                break;
            }
            match key {
                IOCP_KEY_STDOUT => {
                    self.stdout_ov.pending = false;
                    if ok != 0 && bytes > 0 {
                        collected.extend_from_slice(&self.stdout_ov.buf[..bytes as usize]);
                        let _ = self.arm_stdout_read();
                    }
                }
                IOCP_KEY_EXEC_DONE => {
                    // Re-post so async callers never miss an ExecDone notification.
                    // SAFETY: `self.iocp` is an open IOCP handle owned by `Self`.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_EXEC_DONE, null_mut());
                    }
                    break;
                }
                IOCP_KEY_USER => {
                    // SAFETY: `self.iocp` is an open IOCP handle owned by `Self`.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                    }
                    break;
                }
                _ => break,
            }
        }
        collected
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        if self.stdin_write.is_null() {
            return Err("child stdin pipe is not open".to_string());
        }
        if let Some(code) = self.exited {
            return Err(format!(
                "child process already exited (code {}); type ':reset' to restart",
                code
            ));
        }
        let mut total = 0usize;
        while total < data.len() {
            let chunk = &data[total..];
            let to_write = chunk.len().min(u32::MAX as usize) as u32;
            let mut written = 0u32;
            // SAFETY: `self.stdin_write` is an open pipe handle owned by `Self`, and `chunk` is readable for `to_write` bytes.
            let ok = unsafe {
                WriteFile(
                    self.stdin_write,
                    chunk.as_ptr(),
                    to_write,
                    &mut written,
                    null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "WriteFile(stdin) failed: {}",
                    last_win32_error_msg()
                ));
            }
            if written == 0 {
                break;
            }
            total += written as usize;
        }
        Ok(total)
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        resolve_symbols_in_asm(asm_line, &self.exports, &self.export_map)
    }

    pub fn write_code_at(&self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        if offset
            .checked_add(bytes.len())
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "code exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }
        self.write_code_slice(offset, bytes)
    }

    pub fn start_execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<u64, String> {
        if let Some(code) = self.exited {
            return Err(format!(
                "child process already exited (code {}); type ':reset' to restart",
                code
            ));
        }
        if offset
            .checked_add(bytes.len() + 1)
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "assembled instruction exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }

        // DEP + W^X: switch .text RW -> write bytes + int3 (0xCC) at offset -> switch RX -> flush icache.
        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC); // int3 sentinel

        self.write_code_slice(offset, &payload)?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_ctx.0.Rip = entry_rip;
        self.interrupt_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.shared_completion.lock() {
            *guard = None;
        }

        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "debugger thread is not running".to_string())?;
        tx.send(DebugCmd::Run {
            entry_rip,
            expected_bp,
            ctx: Box::new(self.last_ctx),
            simd: Box::new(self.last_simd.clone()),
            trace_enabled: self.trace_enabled,
            sync_done: None,
        })
        .map_err(|_| "debugger thread channel closed".to_string())?;

        Ok(expected_bp)
    }

    pub fn poll_execute(&mut self, _expected_bp: u64, wait_ms: u32) -> super::machine::ExecPoll {
        let deadline = Instant::now() + Duration::from_millis(u64::from(wait_ms));
        loop {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            match self.wait_iocp_event(remaining) {
                Some(IocpEvent::ExecDone(res)) => return super::machine::ExecPoll::Finished(res),
                Some(IocpEvent::Stdout(bytes)) => {
                    self.pending_stdout.extend_from_slice(&bytes);
                    if remaining == 0 {
                        return super::machine::ExecPoll::Running;
                    }
                }
                Some(IocpEvent::UserWakeup) => {
                    // Re-post user wakeup for the TUI event loop.
                    // SAFETY: `self.iocp` is an open IOCP handle owned by `Self`.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                    }
                    return super::machine::ExecPoll::Running;
                }
                None => return super::machine::ExecPoll::Running,
            }
        }
    }

    /// Trigger an asynchronous break into the running child (debugger thread posts `ExecDone` to IOCP).
    pub fn request_interrupt(&self) {
        self.interrupt_flag.store(true, Ordering::Release);
        if !self.process_handle.is_null() {
            // SAFETY: `self.process_handle` is our debugged child process; `DebugBreakProcess` injects a breakpoint exception safely.
            unsafe {
                DebugBreakProcess(self.process_handle);
            }
        }
    }

    /// Interrupt a running child and wait for the debugger thread to finish stopping it.
    pub fn interrupt_execute(&mut self) {
        self.request_interrupt();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u32;
            match self.wait_iocp_event(rem.min(200)) {
                Some(IocpEvent::ExecDone(_)) => return,
                Some(IocpEvent::Stdout(bytes)) => self.pending_stdout.extend_from_slice(&bytes),
                Some(IocpEvent::UserWakeup) => {
                    // SAFETY: `self.iocp` is an open IOCP handle owned by `Self`; re-post user wakeup for the TUI loop.
                    unsafe {
                        PostQueuedCompletionStatus(self.iocp, 0, IOCP_KEY_USER, null_mut());
                    }
                }
                None => {}
            }
        }
    }

    pub fn execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        if let Some(code) = self.exited {
            return Err(format!(
                "child process already exited (code {}); type ':reset' to restart",
                code
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if offset
            .checked_add(bytes.len() + 1)
            .is_none_or(|end| end > TEXT_SECTION_SIZE)
        {
            return Err(format!(
                "assembled instruction exceeds {} byte .text section",
                TEXT_SECTION_SIZE
            ));
        }

        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC);
        self.write_code_slice(offset, &payload)?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_ctx.0.Rip = entry_rip;
        self.interrupt_flag.store(false, Ordering::Release);

        let (done_tx, done_rx) = mpsc::channel::<ExecCompletion>();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "debugger thread is not running".to_string())?;
        tx.send(DebugCmd::Run {
            entry_rip,
            expected_bp,
            ctx: Box::new(self.last_ctx),
            simd: Box::new(self.last_simd.clone()),
            trace_enabled: self.trace_enabled,
            sync_done: Some(done_tx),
        })
        .map_err(|_| "debugger thread channel closed".to_string())?;

        match done_rx.recv_timeout(EXEC_TIMEOUT) {
            Ok(comp) => {
                self.last_ctx = comp.ctx;
                self.last_simd = comp.simd;
                if comp.exited.is_some() {
                    self.exited = comp.exited;
                }
                self.pending_traces.extend(comp.traces);
                comp.result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.request_interrupt();
                if let Ok(comp) = done_rx.recv_timeout(Duration::from_secs(2)) {
                    self.last_ctx = comp.ctx;
                    self.last_simd = comp.simd;
                    if comp.exited.is_some() {
                        self.exited = comp.exited;
                    }
                    self.pending_traces.extend(comp.traces);
                }
                Err("execution timed out (10s)".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("debugger thread exited unexpectedly".to_string())
            }
        }
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        let c = &self.last_ctx.0;
        let val = match reg_name {
            "rax" => c.Rax,
            "rbx" => c.Rbx,
            "rcx" => c.Rcx,
            "rdx" => c.Rdx,
            "rsi" => c.Rsi,
            "rdi" => c.Rdi,
            "r8" => c.R8,
            "r9" => c.R9,
            "r10" => c.R10,
            "r11" => c.R11,
            "r12" => c.R12,
            "r13" => c.R13,
            "r14" => c.R14,
            "r15" => c.R15,
            "rip" => c.Rip,
            "rbp" => c.Rbp,
            "rsp" => c.Rsp,
            "flags" => u64::from(c.EFlags),
            "fs" => u64::from(c.SegFs),
            "gs" => u64::from(c.SegGs),
            _ => return Err(format!("unsupported register: {}", reg_name)),
        };
        Ok(val)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        let c = &mut self.last_ctx.0;
        match reg_name {
            "rax" => c.Rax = value,
            "rbx" => c.Rbx = value,
            "rcx" => c.Rcx = value,
            "rdx" => c.Rdx = value,
            "rsi" => c.Rsi = value,
            "rdi" => c.Rdi = value,
            "r8" => c.R8 = value,
            "r9" => c.R9 = value,
            "r10" => c.R10 = value,
            "r11" => c.R11 = value,
            "r12" => c.R12 = value,
            "r13" => c.R13 = value,
            "r14" => c.R14 = value,
            "r15" => c.R15 = value,
            "rip" => c.Rip = value,
            "rbp" => c.Rbp = value,
            "rsp" => c.Rsp = value,
            "flags" => c.EFlags = value as u32,
            "mxcsr" => {
                c.MxCsr = value as u32;
                c.Anonymous.FltSave.MxCsr = value as u32;
            }
            _ => return Err(format!("cannot write register: {}", reg_name)),
        }
        self.apply_context()
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        let mut regs = [0u128; 16];
        // SAFETY: `self.last_ctx` was populated with `CONTEXT_FLOATING_POINT_AMD64`, so the `FltSave` union view is active.
        let flt = unsafe { &self.last_ctx.0.Anonymous.FltSave };
        for (i, slot) in regs.iter_mut().enumerate() {
            let m = flt.XmmRegisters[i];
            *slot = u128::from(m.Low) | (u128::from(m.High as u64) << 64);
        }
        let mxcsr = if self.last_ctx.0.MxCsr != 0 {
            self.last_ctx.0.MxCsr
        } else {
            flt.MxCsr
        };
        (regs, mxcsr)
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid xmm index: {}", idx));
        }
        // SAFETY: `idx < 16` is bounds-checked above and `FltSave` is the active union view in `self.last_ctx`.
        unsafe {
            let m = &mut self.last_ctx.0.Anonymous.FltSave.XmmRegisters[idx];
            m.Low = val as u64;
            m.High = (val >> 64) as u64 as i64;
        }
        self.last_simd.zmm[idx][0..16].copy_from_slice(&val.to_le_bytes());
        self.apply_context()
    }

    pub fn read_ymm(&self) -> ([[u8; 32]; 16], u32) {
        let mut regs = [[0u8; 32]; 16];
        for (i, slot) in regs.iter_mut().enumerate() {
            slot.copy_from_slice(&self.last_simd.zmm[i][0..32]);
        }
        let (_, mxcsr) = self.read_xmm();
        (regs, mxcsr)
    }

    pub fn write_ymm(&mut self, idx: usize, val: [u8; 32]) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid ymm index: {}", idx));
        }
        self.last_simd.zmm[idx][0..32].copy_from_slice(&val);
        // SAFETY: `idx < 16` is bounds-checked above and `FltSave` is the active union view in `self.last_ctx`.
        unsafe {
            let m = &mut self.last_ctx.0.Anonymous.FltSave.XmmRegisters[idx];
            m.Low = u64::from_le_bytes(val[0..8].try_into().unwrap());
            m.High = u64::from_le_bytes(val[8..16].try_into().unwrap()) as i64;
        }
        self.apply_context()
    }

    pub fn read_zmm(&self) -> ([[u8; 64]; 32], [u64; 8], u32) {
        let (_, mxcsr) = self.read_xmm();
        (self.last_simd.zmm, self.last_simd.k, mxcsr)
    }

    pub fn write_zmm(&mut self, idx: usize, val: [u8; 64]) -> Result<(), String> {
        if idx >= 32 {
            return Err(format!("invalid zmm index: {}", idx));
        }
        self.last_simd.zmm[idx] = val;
        if idx < 16 {
            // SAFETY: `idx < 16` is checked above and `FltSave` is the active union view in `self.last_ctx`.
            unsafe {
                let m = &mut self.last_ctx.0.Anonymous.FltSave.XmmRegisters[idx];
                m.Low = u64::from_le_bytes(val[0..8].try_into().unwrap());
                m.High = u64::from_le_bytes(val[8..16].try_into().unwrap()) as i64;
            }
        }
        self.apply_context()
    }

    pub fn write_k(&mut self, idx: usize, val: u64) -> Result<(), String> {
        if idx >= 8 {
            return Err(format!("invalid opmask k index: {}", idx));
        }
        self.last_simd.k[idx] = val;
        self.apply_context()
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.last_ctx.0.MxCsr = val;
        self.last_ctx.0.Anonymous.FltSave.MxCsr = val;
        self.apply_context()
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        // SAFETY: `self.process_handle` is our debugged child process, and `buf` has `size` writable bytes; remote `address` is validated by the kernel.
        let ok = unsafe {
            ReadProcessMemory(
                self.process_handle,
                address as *const c_void,
                buf.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        if ok == 0 || read < size {
            return Err(format!(
                "ReadProcessMemory(0x{:016x}, {}) failed (read={}): {}",
                address,
                size,
                read,
                last_win32_error_msg()
            ));
        }
        Ok(buf)
    }

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            Ok(())
        } else {
            self.write_remote(address, data)
        }
    }

    fn setup_exports(&mut self) -> Result<(), String> {
        let iat_base = self.code_base + IAT_OFFSET as u64;
        let trampoline_base = self.code_base + TRAMPOLINE_OFFSET as u64;

        // Preload search DLLs in the parent process; system DLLs share identical base addresses
        // across processes within the same Windows boot session.
        let mut dll_handles: Vec<(&'static str, *mut c_void)> = Vec::new();
        for &dll in SEARCH_DLLS {
            let cname = CString::new(dll).map_err(|e| e.to_string())?;
            // SAFETY: `cname` is a valid NUL-terminated ASCII DLL name (`kernel32.dll`, `kernelbase.dll`, `ntdll.dll`).
            let h = unsafe { LoadLibraryA(cname.as_ptr().cast()) };
            if !h.is_null() {
                dll_handles.push((dll, h));
            }
        }

        let mut iat_bytes = Vec::with_capacity(EXPORTED_FUNCTIONS.len() * 8);
        let mut tramp_bytes = Vec::with_capacity(EXPORTED_FUNCTIONS.len() * TRAMPOLINE_STRIDE);

        for &func_name in EXPORTED_FUNCTIONS {
            let cfunc = CString::new(func_name).map_err(|e| e.to_string())?;
            let mut resolved = None;
            for &(dll, hmod) in &dll_handles {
                // SAFETY: `hmod` is a non-null module handle returned by `LoadLibraryA` and `cfunc` is NUL-terminated.
                let proc = unsafe { GetProcAddress(hmod, cfunc.as_ptr().cast()) };
                if let Some(f) = proc {
                    resolved = Some((dll, f as usize as u64));
                    break;
                }
            }

            if let Some((dll, target_addr)) = resolved {
                let idx = self.exports.len();
                let iat_slot = iat_base + (idx * 8) as u64;
                let tramp_addr = trampoline_base + (idx * TRAMPOLINE_STRIDE) as u64;

                // Encode 1-byte trace hook (`0xCC` int3 when tracing is enabled, `0x90` nop when off),
                // followed by `jmp qword ptr [rip + rel32]` (FF 25 <rel32>) + 1 NOP padding.
                // RIP after the 6-byte jmp instruction is `tramp_addr + 1 + 6 = tramp_addr + 7`.
                let rel32 = (iat_slot as i64 - (tramp_addr as i64 + 7)) as i32;
                iat_bytes.extend_from_slice(&target_addr.to_le_bytes());
                tramp_bytes.push(if self.trace_enabled { 0xCC } else { 0x90 });
                tramp_bytes.push(0xFF);
                tramp_bytes.push(0x25);
                tramp_bytes.extend_from_slice(&rel32.to_le_bytes());
                tramp_bytes.push(0x90);

                self.export_map.insert(func_name, idx);
                self.exports.push(ExportedSymbol {
                    name: func_name,
                    dll,
                    target_addr,
                    trampoline_addr: tramp_addr,
                });
            }
        }

        // Append a top-level `ret` exit stub in the same RX trampoline page so returning from
        // top-level code (like `main` returning to `BaseThreadInitThunk`) exits cleanly with `eax`:
        //   mov ecx, eax        ; 89 C1       (exit code from EAX)
        //   sub rsp, 0x20       ; 48 83 EC 20 (shadow space; RSP is 16-byte aligned after `ret`)
        //   call ExitProcess    ; E8 <rel32>  (via local trampoline)
        //   int3                ; CC          (unreachable sentinel)
        if let Some(&exit_idx) = self.export_map.get("ExitProcess") {
            let exit_tramp = self.exports[exit_idx].trampoline_addr;
            let stub_addr = trampoline_base + tramp_bytes.len() as u64;
            let call_next_rip = stub_addr + 2 + 4 + 5;
            let call_rel32 = (exit_tramp as i64 - call_next_rip as i64) as i32;
            tramp_bytes.extend_from_slice(&[0x89, 0xC1]);
            tramp_bytes.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]);
            tramp_bytes.push(0xE8);
            tramp_bytes.extend_from_slice(&call_rel32.to_le_bytes());
            tramp_bytes.push(0xCC);
            self.ret_exit_stub = Some(stub_addr);
        }

        if !iat_bytes.is_empty() {
            self.write_remote(iat_base, &iat_bytes)?;
            let mut old_prot = 0u32;
            // SAFETY: `iat_base` (`PAGE_SIZE` bytes) is a page-aligned subrange of our child arena.
            let ok = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    iat_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_READONLY,
                    &mut old_prot,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "VirtualProtectEx(IAT -> RO) failed: {}",
                    last_win32_error_msg()
                ));
            }
        }

        if !tramp_bytes.is_empty() {
            self.write_remote(trampoline_base, &tramp_bytes)?;
            let mut old_prot = 0u32;
            // SAFETY: `trampoline_base` (`PAGE_SIZE` bytes) is a page-aligned subrange of our child arena.
            let ok = unsafe {
                VirtualProtectEx(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    PAGE_SIZE,
                    PAGE_EXECUTE_READ,
                    &mut old_prot,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "VirtualProtectEx(trampolines -> RX) failed: {}",
                    last_win32_error_msg()
                ));
            }
            // SAFETY: `self.process_handle` is our child process and `trampoline_base..+tramp_bytes.len()` is mapped executable memory.
            unsafe {
                FlushInstructionCache(
                    self.process_handle,
                    trampoline_base as *const c_void,
                    tramp_bytes.len(),
                );
            }
        }

        Ok(())
    }

    fn write_code_slice(&self, offset: usize, payload: &[u8]) -> Result<(), String> {
        let mut old_prot = 0u32;
        // SAFETY: `self.code_base` (`TEXT_SECTION_SIZE` bytes) is the page-aligned `.text` subrange of our child arena.
        let ok_rw = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                TEXT_SECTION_SIZE,
                PAGE_READWRITE,
                &mut old_prot,
            )
        };
        if ok_rw == 0 {
            return Err(format!(
                "VirtualProtectEx(.text -> RW) failed: {}",
                last_win32_error_msg()
            ));
        }

        let dest = self.code_base + offset as u64;
        let write_res = self.write_remote(dest, payload);

        // SAFETY: Restores the `.text` subrange of our child arena back to `PAGE_EXECUTE_READ` (W^X).
        let ok_rx = unsafe {
            VirtualProtectEx(
                self.process_handle,
                self.code_base as *const c_void,
                TEXT_SECTION_SIZE,
                PAGE_EXECUTE_READ,
                &mut old_prot,
            )
        };
        write_res?;
        if ok_rx == 0 {
            return Err(format!(
                "VirtualProtectEx(.text -> RX) failed: {}",
                last_win32_error_msg()
            ));
        }

        // SAFETY: `self.process_handle` is our child process and `dest..+payload.len()` is within `.text`.
        unsafe {
            FlushInstructionCache(self.process_handle, dest as *const c_void, payload.len());
        }
        Ok(())
    }

    fn write_remote(&self, address: u64, data: &[u8]) -> Result<(), String> {
        let mut written = 0usize;
        // SAFETY: `self.process_handle` is our debugged child process, and `data` is readable for `data.len()` bytes; remote `address` is validated by the kernel.
        let ok = unsafe {
            WriteProcessMemory(
                self.process_handle,
                address as *const c_void,
                data.as_ptr().cast(),
                data.len(),
                &mut written,
            )
        };
        if ok == 0 || written != data.len() {
            return Err(format!(
                "WriteProcessMemory(0x{:016x}, {}) failed (written={}): {}",
                address,
                data.len(),
                written,
                last_win32_error_msg()
            ));
        }
        Ok(())
    }

    fn apply_context(&mut self) -> Result<(), String> {
        write_thread_context_xstate(self.thread_handle, &self.last_ctx, &self.last_simd)
    }
}

#[allow(clippy::too_many_arguments)]
fn debugger_thread_main(
    app_wide: Vec<u16>,
    mut cmd_wide: Vec<u16>,
    stdout_write: SendHandle,
    stdin_read: SendHandle,
    iocp: SendHandle,
    cmd_rx: mpsc::Receiver<DebugCmd>,
    init_tx: mpsc::Sender<Result<SpawnInit, String>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
) {
    // SAFETY: `STARTUPINFOW` is a C POD struct where all-zero bits are valid before setting `cb` and handles.
    let mut si: STARTUPINFOW = unsafe { zeroed() };
    si.cb = size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = stdout_write.0;
    si.hStdError = stdout_write.0;
    si.hStdInput = stdin_read.0;
    // SAFETY: `PROCESS_INFORMATION` is a C POD output struct populated by `CreateProcessW`.
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    // SAFETY: `app_wide` and `cmd_wide` are NUL-terminated UTF-16 (`cmd_wide` is mutable as required by `CreateProcessW`), and `si`/`pi` are valid.
    let ok = unsafe {
        CreateProcessW(
            app_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            null(),
            null(),
            1, // inherit stdin/stdout/stderr pipe handles
            DEBUG_ONLY_THIS_PROCESS,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    // SAFETY: Child-side pipe handles have been inherited (or spawn failed) and are closed once in the parent.
    unsafe {
        CloseHandle(stdout_write.0);
        CloseHandle(stdin_read.0);
    }
    if ok == 0 {
        let _ = init_tx.send(Err(format!(
            "CreateProcessW failed: {}",
            last_win32_error_msg()
        )));
        return;
    }

    // SAFETY: Called on the debugger thread that owns the debugged child; ensures child terminates if debugger exits.
    unsafe {
        DebugSetProcessKillOnExit(1);
    }

    let pid = pi.dwProcessId;
    let main_tid = pi.dwThreadId;
    let mut last_event_tid = main_tid;

    // Wait for initial loader breakpoint using blocking kernel WaitForDebugEvent(INFINITE).
    let init_res = loop {
        // SAFETY: `DEBUG_EVENT` is a C POD output struct populated by `WaitForDebugEvent`.
        let mut ev: DEBUG_EVENT = unsafe { zeroed() };
        // SAFETY: Called on the debugger thread that created the child with `DEBUG_ONLY_THIS_PROCESS`.
        let got = unsafe { WaitForDebugEvent(&mut ev, INFINITE) };
        if got == 0 {
            break Err(format!(
                "WaitForDebugEvent(init) failed: {}",
                last_win32_error_msg()
            ));
        }
        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT`, so `ev.u.CreateProcessInfo` is the active union arm.
                let hfile = unsafe { ev.u.CreateProcessInfo.hFile };
                if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                    // SAFETY: Windows transfers ownership of `CreateProcessInfo.hFile` to the debugger, which must close it.
                    unsafe {
                        CloseHandle(hfile);
                    }
                }
                // SAFETY: Continues the debug event just received from `WaitForDebugEvent` on this debugger thread.
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
            }
            LOAD_DLL_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode == LOAD_DLL_DEBUG_EVENT`, so `ev.u.LoadDll` is the active union arm.
                let hfile = unsafe { ev.u.LoadDll.hFile };
                if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                    // SAFETY: Windows transfers ownership of `LoadDll.hFile` to the debugger, which must close it.
                    unsafe {
                        CloseHandle(hfile);
                    }
                }
                // SAFETY: Continues the debug event just received from `WaitForDebugEvent` on this debugger thread.
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
            }
            EXCEPTION_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode == EXCEPTION_DEBUG_EVENT`, so `ev.u.Exception` is the active union arm.
                let code = unsafe { ev.u.Exception.ExceptionRecord.ExceptionCode };
                if code == EXCEPTION_BREAKPOINT {
                    last_event_tid = ev.dwThreadId;
                    break Ok(());
                }
                // SAFETY: Passes non-breakpoint startup exception back to the debuggee's exception handler.
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
                }
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                // SAFETY: `dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT`, so `ev.u.ExitProcess` is the active union arm.
                let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                // SAFETY: Acknowledges the exit debug event on this debugger thread.
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
                break Err(format!(
                    "child process exited before initialization (code {})",
                    exit_code
                ));
            }
            _ => {
                // SAFETY: Continues any other debug event received from `WaitForDebugEvent` on this debugger thread.
                unsafe {
                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                }
            }
        }
    };

    if let Err(err) = init_res {
        // SAFETY: Initialization failed before transferring handles to `NativeWin64`; terminate child and close handles once.
        unsafe {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        let _ = init_tx.send(Err(err));
        return;
    }

    let (initial_ctx, initial_simd) = match read_thread_context_xstate(pi.hThread) {
        Ok(pair) => pair,
        Err(err) => {
            // SAFETY: Context read failed before transferring handles to `NativeWin64`; terminate child and close handles once.
            unsafe {
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            let _ = init_tx.send(Err(err));
            return;
        }
    };

    if init_tx
        .send(Ok(SpawnInit {
            pid,
            process_handle: SendHandle(pi.hProcess),
            thread_handle: SendHandle(pi.hThread),
            initial_ctx,
            initial_simd,
        }))
        .is_err()
    {
        return;
    }

    let mut trace_code_base = 0u64;
    let mut trace_trampoline_base = 0u64;
    let mut trace_export_names: Vec<&'static str> = Vec::new();
    let mut trace_teb: Option<u64> = None;

    // Event-driven debugger loop: sleeps in cmd_rx.recv() when idle,
    // and sleeps in WaitForDebugEvent(INFINITE) while child executes (0% polling).
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            DebugCmd::Shutdown => break,
            DebugCmd::ConfigureTrace {
                code_base,
                trampoline_base,
                export_names,
                teb_address,
            } => {
                trace_code_base = code_base;
                trace_trampoline_base = trampoline_base;
                trace_export_names = export_names;
                trace_teb = teb_address;
            }
            DebugCmd::Run {
                entry_rip,
                expected_bp,
                ctx,
                simd,
                trace_enabled,
                sync_done,
            } => {
                let mut ctx = *ctx;
                let simd = *simd;
                ctx.0.Rip = entry_rip;
                if let Err(err) = write_thread_context_xstate(pi.hThread, &ctx, &simd) {
                    let comp = ExecCompletion {
                        result: Err(err),
                        ctx,
                        simd,
                        exited: None,
                        traces: Vec::new(),
                    };
                    deliver_completion(comp, sync_done, &shared_completion, iocp);
                    continue;
                }

                // SAFETY: Resumes the stopped debuggee thread (`last_event_tid`) from this debugger thread.
                let cont = unsafe { ContinueDebugEvent(pid, last_event_tid, DBG_CONTINUE) };
                if cont == 0 {
                    let comp = ExecCompletion {
                        result: Err(format!(
                            "ContinueDebugEvent failed: {}",
                            last_win32_error_msg()
                        )),
                        ctx,
                        simd,
                        exited: None,
                        traces: Vec::new(),
                    };
                    deliver_completion(comp, sync_done, &shared_completion, iocp);
                    continue;
                }

                let trampoline_end =
                    trace_trampoline_base + (trace_export_names.len() * TRAMPOLINE_STRIDE) as u64;
                let text_end = trace_code_base + TEXT_SECTION_SIZE as u64;
                let mut pending_returns: Vec<PendingApiReturn> = Vec::new();
                let mut traces: Vec<String> = Vec::new();
                let mut truncated_traces: usize = 0;

                let comp = loop {
                    // SAFETY: `DEBUG_EVENT` is a C POD output struct populated by `WaitForDebugEvent`.
                    let mut ev: DEBUG_EVENT = unsafe { zeroed() };
                    // SAFETY: Called on the debugger thread that owns the debugged child process.
                    let got = unsafe { WaitForDebugEvent(&mut ev, INFINITE) };
                    if got == 0 {
                        restore_pending_returns(
                            pi.hProcess,
                            trace_code_base,
                            &mut pending_returns,
                            &mut traces,
                            &mut truncated_traces,
                            true,
                        );
                        finalize_traces(&mut traces, truncated_traces);
                        break ExecCompletion {
                            result: Err(format!(
                                "WaitForDebugEvent failed: {}",
                                last_win32_error_msg()
                            )),
                            ctx,
                            simd,
                            exited: None,
                            traces,
                        };
                    }
                    match ev.dwDebugEventCode {
                        EXCEPTION_DEBUG_EVENT => {
                            // SAFETY: `dwDebugEventCode == EXCEPTION_DEBUG_EVENT`, so `ev.u.Exception` is the active union arm.
                            let exc = unsafe { ev.u.Exception.ExceptionRecord };
                            let exc_code = exc.ExceptionCode;
                            let exc_addr = exc.ExceptionAddress as u64;
                            let was_interrupted = interrupt_flag.swap(false, Ordering::AcqRel);

                            if ev.dwThreadId == main_tid || was_interrupted {
                                last_event_tid = ev.dwThreadId;

                                // Fast-path intermediate Win32 API trampoline / one-shot return breakpoints
                                // without round-tripping full XSTATE until execution actually completes.
                                if !was_interrupted && exc_code == EXCEPTION_BREAKPOINT {
                                    let is_trampoline_hit = trace_enabled
                                        && trace_trampoline_base != 0
                                        && exc_addr >= trace_trampoline_base
                                        && exc_addr < trampoline_end
                                        && (exc_addr - trace_trampoline_base)
                                            .is_multiple_of(TRAMPOLINE_STRIDE as u64);

                                    if is_trampoline_hit {
                                        let idx = ((exc_addr - trace_trampoline_base)
                                            / TRAMPOLINE_STRIDE as u64)
                                            as usize;
                                        if let Ok(gpr_ctx) = read_thread_gpr_context(pi.hThread) {
                                            let name = trace_export_names[idx];
                                            let rsp = gpr_ctx.0.Rsp;
                                            let args = [
                                                gpr_ctx.0.Rcx,
                                                gpr_ctx.0.Rdx,
                                                gpr_ctx.0.R8,
                                                gpr_ctx.0.R9,
                                                read_remote_u64(
                                                    pi.hProcess,
                                                    rsp.wrapping_add(0x28),
                                                )
                                                .unwrap_or(0),
                                                read_remote_u64(
                                                    pi.hProcess,
                                                    rsp.wrapping_add(0x30),
                                                )
                                                .unwrap_or(0),
                                            ];
                                            let call =
                                                Win32CallEntry::capture(name, args, |a, n| {
                                                    read_remote_bytes(pi.hProcess, a, n)
                                                });
                                            if is_win32_noreturn(name) {
                                                push_trace(
                                                    &mut traces,
                                                    &mut truncated_traces,
                                                    call.format_entry_only(),
                                                );
                                            } else if let Some(ret_addr) =
                                                read_remote_u64(pi.hProcess, rsp)
                                                && trace_code_base != 0
                                                && ret_addr >= trace_code_base
                                                && ret_addr < text_end
                                            {
                                                if ret_addr == expected_bp
                                                    || pending_returns
                                                        .iter()
                                                        .any(|p| p.ret_addr == ret_addr)
                                                {
                                                    pending_returns.push(PendingApiReturn {
                                                        ret_addr,
                                                        patched_byte: None,
                                                        call,
                                                    });
                                                } else if let Some(orig) =
                                                    read_remote_bytes(pi.hProcess, ret_addr, 1)
                                                {
                                                    if orig[0] == 0xCC {
                                                        pending_returns.push(PendingApiReturn {
                                                            ret_addr,
                                                            patched_byte: None,
                                                            call,
                                                        });
                                                    } else if patch_text_byte(
                                                        pi.hProcess,
                                                        trace_code_base,
                                                        ret_addr,
                                                        0xCC,
                                                    )
                                                    .is_ok()
                                                    {
                                                        pending_returns.push(PendingApiReturn {
                                                            ret_addr,
                                                            patched_byte: Some(orig[0]),
                                                            call,
                                                        });
                                                    } else {
                                                        push_trace(
                                                            &mut traces,
                                                            &mut truncated_traces,
                                                            call.format_entry_only(),
                                                        );
                                                    }
                                                } else {
                                                    push_trace(
                                                        &mut traces,
                                                        &mut truncated_traces,
                                                        call.format_entry_only(),
                                                    );
                                                }
                                            } else {
                                                push_trace(
                                                    &mut traces,
                                                    &mut truncated_traces,
                                                    call.format_entry_only(),
                                                );
                                            }
                                        }

                                        if let Err(err) = set_thread_rip(pi.hThread, exc_addr + 1) {
                                            restore_pending_returns(
                                                pi.hProcess,
                                                trace_code_base,
                                                &mut pending_returns,
                                                &mut traces,
                                                &mut truncated_traces,
                                                true,
                                            );
                                            finalize_traces(&mut traces, truncated_traces);
                                            break ExecCompletion {
                                                result: Err(err),
                                                ctx,
                                                simd,
                                                exited: None,
                                                traces,
                                            };
                                        }
                                        // SAFETY: Continues past the trampoline `int3` into `jmp [rip+rel32]` on this debugger thread.
                                        unsafe {
                                            ContinueDebugEvent(
                                                ev.dwProcessId,
                                                ev.dwThreadId,
                                                DBG_CONTINUE,
                                            );
                                        }
                                        continue;
                                    }

                                    if let Some(pos) =
                                        pending_returns.iter().rposition(|p| p.ret_addr == exc_addr)
                                    {
                                        let ret_entry = pending_returns.remove(pos);
                                        if let Some(orig) = ret_entry.patched_byte
                                            && !pending_returns
                                                .iter()
                                                .any(|p| p.ret_addr == ret_entry.ret_addr)
                                        {
                                            let _ = patch_text_byte(
                                                pi.hProcess,
                                                trace_code_base,
                                                ret_entry.ret_addr,
                                                orig,
                                            );
                                        }

                                        if exc_addr != expected_bp {
                                            if let Ok(gpr_ctx) = read_thread_gpr_context(pi.hThread)
                                            {
                                                let last_err =
                                                    read_teb_last_error(pi.hProcess, trace_teb);
                                                let line = ret_entry.call.format_with_return(
                                                    gpr_ctx.0.Rax,
                                                    last_err,
                                                    |a, n| read_remote_bytes(pi.hProcess, a, n),
                                                );
                                                push_trace(
                                                    &mut traces,
                                                    &mut truncated_traces,
                                                    line,
                                                );
                                            }
                                            if let Err(err) = set_thread_rip(pi.hThread, exc_addr) {
                                                restore_pending_returns(
                                                    pi.hProcess,
                                                    trace_code_base,
                                                    &mut pending_returns,
                                                    &mut traces,
                                                    &mut truncated_traces,
                                                    true,
                                                );
                                                finalize_traces(&mut traces, truncated_traces);
                                                break ExecCompletion {
                                                    result: Err(err),
                                                    ctx,
                                                    simd,
                                                    exited: None,
                                                    traces,
                                                };
                                            }
                                            // SAFETY: Resumes at the restored instruction at `ret_addr` on this debugger thread.
                                            unsafe {
                                                ContinueDebugEvent(
                                                    ev.dwProcessId,
                                                    ev.dwThreadId,
                                                    DBG_CONTINUE,
                                                );
                                            }
                                            continue;
                                        }

                                        // `ret_addr == expected_bp`: complete the pending API trace AND end execution.
                                        let (mut fresh, fresh_simd) =
                                            match read_thread_context_xstate(pi.hThread) {
                                                Ok(pair) => pair,
                                                Err(err) => {
                                                    restore_pending_returns(
                                                        pi.hProcess,
                                                        trace_code_base,
                                                        &mut pending_returns,
                                                        &mut traces,
                                                        &mut truncated_traces,
                                                        true,
                                                    );
                                                    finalize_traces(&mut traces, truncated_traces);
                                                    break ExecCompletion {
                                                        result: Err(err),
                                                        ctx,
                                                        simd,
                                                        exited: None,
                                                        traces,
                                                    };
                                                }
                                            };
                                        let last_err = read_teb_last_error(pi.hProcess, trace_teb);
                                        let line = ret_entry.call.format_with_return(
                                            fresh.0.Rax,
                                            last_err,
                                            |a, n| read_remote_bytes(pi.hProcess, a, n),
                                        );
                                        push_trace(&mut traces, &mut truncated_traces, line);
                                        restore_pending_returns(
                                            pi.hProcess,
                                            trace_code_base,
                                            &mut pending_returns,
                                            &mut traces,
                                            &mut truncated_traces,
                                            true,
                                        );
                                        finalize_traces(&mut traces, truncated_traces);
                                        fresh.0.Rip = expected_bp;
                                        break ExecCompletion {
                                            result: Ok(()),
                                            ctx: fresh,
                                            simd: fresh_simd,
                                            exited: None,
                                            traces,
                                        };
                                    }
                                }

                                restore_pending_returns(
                                    pi.hProcess,
                                    trace_code_base,
                                    &mut pending_returns,
                                    &mut traces,
                                    &mut truncated_traces,
                                    true,
                                );
                                finalize_traces(&mut traces, truncated_traces);

                                let (mut fresh, fresh_simd) =
                                    match read_thread_context_xstate(pi.hThread) {
                                        Ok(pair) => pair,
                                        Err(err) => {
                                            break ExecCompletion {
                                                result: Err(err),
                                                ctx,
                                                simd,
                                                exited: None,
                                                traces,
                                            };
                                        }
                                    };
                                if was_interrupted {
                                    break ExecCompletion {
                                        result: Err("execution interrupted".to_string()),
                                        ctx: fresh,
                                        simd: fresh_simd,
                                        exited: None,
                                        traces,
                                    };
                                }
                                if exc_code == EXCEPTION_BREAKPOINT {
                                    fresh.0.Rip = if exc_addr == expected_bp {
                                        expected_bp
                                    } else {
                                        exc_addr
                                    };
                                    break ExecCompletion {
                                        result: Ok(()),
                                        ctx: fresh,
                                        simd: fresh_simd,
                                        exited: None,
                                        traces,
                                    };
                                }
                                let msg = format_win32_exception(
                                    exc_code,
                                    exc_addr,
                                    exc.NumberParameters,
                                    &exc.ExceptionInformation,
                                );
                                break ExecCompletion {
                                    result: Err(msg),
                                    ctx: fresh,
                                    simd: fresh_simd,
                                    exited: None,
                                    traces,
                                };
                            } else {
                                // Secondary thread (e.g., created via CreateThread): keep it running.
                                let status = if exc_code == EXCEPTION_BREAKPOINT {
                                    DBG_CONTINUE
                                } else {
                                    DBG_EXCEPTION_NOT_HANDLED
                                };
                                // SAFETY: Continues the debug event for the secondary thread on this debugger thread.
                                unsafe {
                                    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, status);
                                }
                            }
                        }
                        EXIT_PROCESS_DEBUG_EVENT => {
                            // SAFETY: `dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT`, so `ev.u.ExitProcess` is the active union arm.
                            let exit_code = unsafe { ev.u.ExitProcess.dwExitCode };
                            // SAFETY: Acknowledges the child exit debug event on this debugger thread.
                            unsafe {
                                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                            }
                            restore_pending_returns(
                                pi.hProcess,
                                trace_code_base,
                                &mut pending_returns,
                                &mut traces,
                                &mut truncated_traces,
                                false,
                            );
                            finalize_traces(&mut traces, truncated_traces);
                            let exit_msg = if exit_code >= 0x8000_0000 {
                                format!(
                                    "child process exited with code {} (0x{:08x}) (type ':reset' to restart)",
                                    exit_code, exit_code
                                )
                            } else {
                                format!(
                                    "child process exited with code {} (type ':reset' to restart)",
                                    exit_code
                                )
                            };
                            break ExecCompletion {
                                result: Err(exit_msg),
                                ctx,
                                simd,
                                exited: Some(exit_code),
                                traces,
                            };
                        }
                        LOAD_DLL_DEBUG_EVENT => {
                            // SAFETY: `dwDebugEventCode == LOAD_DLL_DEBUG_EVENT`, so `ev.u.LoadDll` is the active union arm.
                            let hfile = unsafe { ev.u.LoadDll.hFile };
                            if !hfile.is_null() && hfile != INVALID_HANDLE_VALUE {
                                // SAFETY: Windows transfers ownership of `LoadDll.hFile` to the debugger, which must close it.
                                unsafe {
                                    CloseHandle(hfile);
                                }
                            }
                            // SAFETY: Continues the `LOAD_DLL_DEBUG_EVENT` on this debugger thread.
                            unsafe {
                                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                            }
                        }
                        _ => {
                            // SAFETY: Continues any other debug event on this debugger thread.
                            unsafe {
                                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                            }
                        }
                    }
                };

                let child_exited = comp.exited.is_some();
                deliver_completion(comp, sync_done, &shared_completion, iocp);
                if child_exited {
                    break;
                }
            }
        }
    }
}

struct PendingApiReturn {
    ret_addr: u64,
    patched_byte: Option<u8>,
    call: Win32CallEntry,
}

fn push_trace(traces: &mut Vec<String>, truncated: &mut usize, line: String) {
    if traces.len() < MAX_TRACES_PER_EXEC {
        traces.push(line);
    } else {
        *truncated += 1;
    }
}

fn finalize_traces(traces: &mut Vec<String>, truncated: usize) {
    if truncated > 0 {
        traces.push(format!("... (+{} calls truncated)", truncated));
    }
}

fn restore_pending_returns(
    process_handle: HANDLE,
    code_base: u64,
    pending: &mut Vec<PendingApiReturn>,
    traces: &mut Vec<String>,
    truncated: &mut usize,
    child_alive: bool,
) {
    while let Some(ret_entry) = pending.pop() {
        if child_alive
            && let Some(orig) = ret_entry.patched_byte
            && !pending.iter().any(|p| p.ret_addr == ret_entry.ret_addr)
        {
            let _ = patch_text_byte(process_handle, code_base, ret_entry.ret_addr, orig);
        }
        push_trace(traces, truncated, ret_entry.call.format_entry_only());
    }
}

fn read_remote_bytes(process_handle: HANDLE, addr: u64, size: usize) -> Option<Vec<u8>> {
    if addr == 0 || size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size];
    let mut read = 0usize;
    // SAFETY: `process_handle` is our debugged child process and `buf` has `size` writable bytes; remote `addr` is validated by the kernel.
    let ok = unsafe {
        ReadProcessMemory(
            process_handle,
            addr as *const c_void,
            buf.as_mut_ptr().cast(),
            size,
            &mut read,
        )
    };
    if ok == 0 || read == 0 {
        None
    } else {
        buf.truncate(read);
        Some(buf)
    }
}

fn read_remote_u64(process_handle: HANDLE, addr: u64) -> Option<u64> {
    let bytes = read_remote_bytes(process_handle, addr, 8)?;
    let arr: [u8; 8] = bytes.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn read_teb_last_error(process_handle: HANDLE, teb_address: Option<u64>) -> Option<u32> {
    let teb = teb_address?;
    // On Windows x64, `TEB.LastErrorValue` is located at offset `0x68`.
    let bytes = read_remote_bytes(process_handle, teb.wrapping_add(0x68), 4)?;
    let arr: [u8; 4] = bytes.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_thread_gpr_context(thread_handle: HANDLE) -> Result<AlignedContext, String> {
    let mut ctx = AlignedContext::default();
    ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
    // SAFETY: `thread_handle` is our stopped debuggee thread and `&mut ctx.0` is 16-byte aligned with valid `ContextFlags`.
    if unsafe { GetThreadContext(thread_handle, &mut ctx.0) } == 0 {
        return Err(format!(
            "GetThreadContext(GPR) failed: {}",
            last_win32_error_msg()
        ));
    }
    Ok(ctx)
}

fn set_thread_rip(thread_handle: HANDLE, rip: u64) -> Result<(), String> {
    let mut ctx = AlignedContext::default();
    ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
    // SAFETY: `thread_handle` is our stopped debuggee thread and `&mut ctx.0` is 16-byte aligned with `CONTEXT_CONTROL_AMD64`.
    if unsafe { GetThreadContext(thread_handle, &mut ctx.0) } == 0 {
        return Err(format!(
            "GetThreadContext(RIP) failed: {}",
            last_win32_error_msg()
        ));
    }
    ctx.0.Rip = rip;
    // SAFETY: `thread_handle` is our stopped debuggee thread and `&ctx.0` is a valid initialized `CONTEXT`.
    if unsafe { SetThreadContext(thread_handle, &ctx.0) } == 0 {
        return Err(format!(
            "SetThreadContext(RIP) failed: {}",
            last_win32_error_msg()
        ));
    }
    Ok(())
}

fn patch_text_byte(
    process_handle: HANDLE,
    code_base: u64,
    addr: u64,
    byte: u8,
) -> Result<(), String> {
    let mut old_prot = 0u32;
    // SAFETY: `code_base` (`TEXT_SECTION_SIZE` bytes) is the page-aligned `.text` subrange of our child arena.
    if unsafe {
        VirtualProtectEx(
            process_handle,
            code_base as *const c_void,
            TEXT_SECTION_SIZE,
            PAGE_READWRITE,
            &mut old_prot,
        )
    } == 0
    {
        return Err(format!(
            "VirtualProtectEx(.text -> RW) failed: {}",
            last_win32_error_msg()
        ));
    }
    let mut written = 0usize;
    // SAFETY: `process_handle` is our debugged child process and `addr` is within `.text` with 1 writable byte.
    let write_ok = unsafe {
        WriteProcessMemory(
            process_handle,
            addr as *const c_void,
            (&raw const byte).cast(),
            1,
            &mut written,
        )
    };
    // SAFETY: Restores the `.text` subrange of our child arena back to `PAGE_EXECUTE_READ` (W^X).
    let rx_ok = unsafe {
        VirtualProtectEx(
            process_handle,
            code_base as *const c_void,
            TEXT_SECTION_SIZE,
            PAGE_EXECUTE_READ,
            &mut old_prot,
        )
    };
    // SAFETY: `process_handle` is our child process and `addr` is within mapped executable `.text`.
    unsafe {
        FlushInstructionCache(process_handle, addr as *const c_void, 1);
    }
    if write_ok == 0 || written != 1 {
        return Err(format!(
            "WriteProcessMemory(0x{:016x}, 1) failed: {}",
            addr,
            last_win32_error_msg()
        ));
    }
    if rx_ok == 0 {
        return Err(format!(
            "VirtualProtectEx(.text -> RX) failed: {}",
            last_win32_error_msg()
        ));
    }
    Ok(())
}

fn deliver_completion(
    comp: ExecCompletion,
    sync_done: Option<mpsc::Sender<ExecCompletion>>,
    shared_completion: &Arc<Mutex<Option<ExecCompletion>>>,
    iocp: SendHandle,
) {
    if let Some(tx) = sync_done {
        let _ = tx.send(comp);
    } else {
        if let Ok(mut guard) = shared_completion.lock() {
            *guard = Some(comp);
        }
        // SAFETY: `iocp.0` remains open until after `dbg_thread.join()` in `NativeWin64::drop`, and `PostQueuedCompletionStatus` is thread-safe.
        unsafe {
            PostQueuedCompletionStatus(iocp.0, 0, IOCP_KEY_EXEC_DONE, null_mut());
        }
    }
}

impl Drop for NativeWin64 {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(DebugCmd::Shutdown);
        }
        self.interrupt_flag.store(true, Ordering::Release);
        if self.code_base != 0 && self.exited.is_none() && !self.process_handle.is_null() {
            // SAFETY: `self.code_base` was allocated by `VirtualAllocEx` in `self.process_handle`; `MEM_RELEASE` with size 0 frees it.
            unsafe {
                VirtualFreeEx(
                    self.process_handle,
                    self.code_base as *mut c_void,
                    0,
                    MEM_RELEASE,
                );
            }
        }
        if self.exited.is_none() && !self.process_handle.is_null() {
            // SAFETY: `self.process_handle` is our debugged child process; terminating it wakes the debugger thread cleanly.
            unsafe {
                TerminateProcess(self.process_handle, 0);
            }
        }
        if let Some(handle) = self.dbg_thread.take() {
            let _ = handle.join();
        }
        // Cancel and drain any in-flight overlapped ReadFile via IOCP before dropping `stdout_ov`.
        if self.stdout_ov.pending && !self.stdout_read.is_null() {
            // SAFETY: `self.stdout_read` is an open overlapped pipe handle and `self.stdout_ov.overlapped` is the active in-flight `OVERLAPPED`.
            unsafe {
                CancelIoEx(self.stdout_read, &raw mut self.stdout_ov.overlapped);
            }
            let target_ov = (&raw mut self.stdout_ov.overlapped) as usize;
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                let mut bytes = 0u32;
                let mut key = 0usize;
                let mut ov_ptr: *mut OVERLAPPED = null_mut();
                // SAFETY: `self.iocp` is still open; draining ensures the kernel no longer references `self.stdout_ov` before deallocation.
                let ok = unsafe {
                    GetQueuedCompletionStatus(self.iocp, &mut bytes, &mut key, &mut ov_ptr, 100)
                };
                if ov_ptr as usize == target_ov {
                    break;
                }
                if ok == 0 && ov_ptr.is_null() {
                    break;
                }
            }
            self.stdout_ov.pending = false;
        }
        if !self.thread_handle.is_null() {
            // SAFETY: Owned child thread handle closed once after `dbg_thread` has joined.
            unsafe {
                CloseHandle(self.thread_handle);
            }
        }
        if !self.process_handle.is_null() {
            // SAFETY: Owned child process handle closed once after `dbg_thread` has joined.
            unsafe {
                CloseHandle(self.process_handle);
            }
        }
        if !self.job_handle.is_null() {
            // SAFETY: Owned Job Object handle closed once in `Drop`.
            unsafe {
                CloseHandle(self.job_handle);
            }
        }
        if !self.stdin_write.is_null() {
            // SAFETY: Owned child stdin pipe handle closed once in `Drop`.
            unsafe {
                CloseHandle(self.stdin_write);
            }
        }
        if !self.stdout_read.is_null() {
            // SAFETY: Owned child stdout pipe handle closed once after cancelling/draining overlapped I/O.
            unsafe {
                CloseHandle(self.stdout_read);
            }
        }
        if !self.iocp.is_null() {
            // SAFETY: Owned IOCP handle closed last after `dbg_thread` has joined and overlapped I/O is drained.
            unsafe {
                CloseHandle(self.iocp);
            }
        }
    }
}

fn create_kill_on_close_job(process: HANDLE) -> HANDLE {
    // SAFETY: `CreateJobObjectW` with null args creates an anonymous job; `info` is a valid initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`
    // passed with its exact byte size; `process` is our child process handle, and `job` is closed on any failure path.
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return null_mut();
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 || AssignProcessToJobObject(job, process) == 0 {
            CloseHandle(job);
            return null_mut();
        }
        job
    }
}

fn query_thread_teb(thread_handle: HANDLE) -> Option<u64> {
    let ntdll = CString::new("ntdll.dll").ok()?;
    let func = CString::new("NtQueryInformationThread").ok()?;
    // SAFETY: `ntdll` and `func` are NUL-terminated ASCII strings; `NtQueryInformationThread` in `ntdll.dll` has the exact
    // `NtQueryInformationThreadFn` ABI; `info` is a zeroed `ThreadBasicInformation` buffer passed with its exact byte size.
    unsafe {
        let hmod = LoadLibraryA(ntdll.as_ptr().cast());
        if hmod.is_null() {
            return None;
        }
        let proc = GetProcAddress(hmod, func.as_ptr().cast())?;
        let query_fn: NtQueryInformationThreadFn = std::mem::transmute(proc);
        let mut info: ThreadBasicInformation = zeroed();
        let status = query_fn(
            thread_handle,
            0, // ThreadBasicInformation
            (&raw mut info).cast(),
            size_of::<ThreadBasicInformation>() as u32,
            null_mut(),
        );
        if status == 0 && !info.teb_base_address.is_null() {
            Some(info.teb_base_address as usize as u64)
        } else {
            None
        }
    }
}

/// Replace exported Windows API symbol names inside an assembly line with hex addresses.
///
/// - Direct control transfers (`call Sym`, `jmp Sym`, etc.) use the local `trampoline_addr`
///   so x86-64 `rel32` encoding always succeeds regardless of ASLR distance.
/// - All other operands (e.g., `mov rax, Sym`) use the real DLL `target_addr`.
pub fn resolve_symbols_in_asm(
    asm_line: &str,
    exports: &[ExportedSymbol],
    export_map: &HashMap<&'static str, usize>,
) -> String {
    if exports.is_empty() {
        return asm_line.to_string();
    }

    asm_line
        .split('\n')
        .map(|line| {
            line.split(';')
                .map(|stmt| resolve_symbols_in_statement(stmt, exports, export_map))
                .collect::<Vec<_>>()
                .join(";")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn resolve_symbols_in_statement(
    stmt: &str,
    exports: &[ExportedSymbol],
    export_map: &HashMap<&'static str, usize>,
) -> String {
    let mut trimmed = stmt.trim_start();
    // Skip any leading label (`loop_start: call Sleep`) before checking the mnemonic.
    while let Some(colon) = trimmed.find(':') {
        let before = trimmed[..colon].trim();
        if !before.is_empty()
            && before
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            trimmed = trimmed[colon + 1..].trim_start();
        } else {
            break;
        }
    }
    let mnemonic = trimmed
        .split(|c: char| c.is_whitespace())
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let use_trampoline = matches!(
        mnemonic.as_str(),
        "call" | "callq" | "jmp" | "jmpq" | "je" | "jne" | "jz" | "jnz"
    );

    let mut out = String::with_capacity(stmt.len());
    let mut chars = stmt.char_indices().peekable();
    let mut in_quote: Option<char> = None;

    while let Some((start, ch)) = chars.next() {
        if let Some(q) = in_quote {
            out.push(ch);
            if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            in_quote = Some(ch);
            out.push(ch);
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let mut end = start + ch.len_utf8();
            while let Some(&(idx, next_ch)) = chars.peek() {
                if next_ch.is_ascii_alphanumeric() || next_ch == '_' {
                    end = idx + next_ch.len_utf8();
                    chars.next();
                } else {
                    break;
                }
            }
            let ident = &stmt[start..end];
            if let Some(&sym_idx) = export_map.get(ident) {
                let sym = &exports[sym_idx];
                let addr = if use_trampoline {
                    sym.trampoline_addr
                } else {
                    sym.target_addr
                };
                out.push_str(&format!("0x{:x}", addr));
            } else {
                out.push_str(ident);
            }
        } else {
            out.push(ch);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_symbols_trampoline_vs_target() {
        let exports = vec![
            ExportedSymbol {
                name: "VirtualAlloc",
                dll: "kernelbase.dll",
                target_addr: 0x7ff0_1234_5678,
                trampoline_addr: 0x0001_0000_2000,
            },
            ExportedSymbol {
                name: "Sleep",
                dll: "kernelbase.dll",
                target_addr: 0x7ff0_abcd_0000,
                trampoline_addr: 0x0001_0000_2008,
            },
        ];
        let mut map = HashMap::new();
        map.insert("VirtualAlloc", 0);
        map.insert("Sleep", 1);

        assert_eq!(
            resolve_symbols_in_asm("call VirtualAlloc", &exports, &map),
            "call 0x100002000"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rax, VirtualAlloc", &exports, &map),
            "mov rax, 0x7ff012345678"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rcx, 10; call Sleep", &exports, &map),
            "mov rcx, 10; call 0x100002008"
        );
        assert_eq!(
            resolve_symbols_in_asm("mov rax, rbx", &exports, &map),
            "mov rax, rbx"
        );
    }

    #[test]
    fn test_all_requested_exports_resolve_in_native_child() {
        let child = NativeWin64::spawn().expect("spawn native child");
        for &name in EXPORTED_FUNCTIONS {
            assert!(
                child.export_map.contains_key(name),
                "expected Windows API export '{}' to be resolved",
                name
            );
        }
        assert!(child.teb_address().is_some());
    }

    #[test]
    fn test_format_win32_error_and_exception_names() {
        let err5 = format_win32_error(5);
        assert!(err5.contains("os error 5"), "unexpected err5: {}", err5);

        let av_read = format_win32_exception(0xC000_0005u32 as i32, 0x1000, 2, &[0, 0xdead]);
        assert!(
            av_read.contains("ACCESS_VIOLATION")
                && av_read.contains("0xc0000005")
                && av_read.contains("read at 0x000000000000dead"),
            "unexpected av_read: {}",
            av_read
        );

        let av_dep = format_win32_exception(0xC000_0005u32 as i32, 0x2000, 2, &[8, 0x2000]);
        assert!(
            av_dep.contains("DEP/execute at 0x0000000000002000"),
            "unexpected av_dep: {}",
            av_dep
        );

        let div0 = format_win32_exception(0xC000_0094u32 as i32, 0x3000, 0, &[]);
        assert!(
            div0.contains("INT_DIVIDE_BY_ZERO (#DE)") && div0.contains("0xc0000094"),
            "unexpected div0: {}",
            div0
        );

        let ud = format_win32_exception(EXCEPTION_ILLEGAL_INSTRUCTION, 0x4000, 0, &[]);
        assert!(ud.contains("illegal instruction (#UD"));
    }
}
