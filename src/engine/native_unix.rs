use std::ffi::{CString, c_char, c_int, c_void};
use std::io::Error as IoError;
use std::mem::{size_of, zeroed};
use std::os::unix::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::trace::{LinuxSyscallEntry, MAX_TRACES_PER_EXEC, is_linux_syscall_noreturn};

const TEXT_SECTION_SIZE: usize = 0x10000; // 64 KiB persistent .text + scratch slot
const STATIC_SECTION_SIZE: usize = 0x10000;
const RODATA_OFFSET: usize = 0x20000;
const DATA_OFFSET: usize = 0x30000;
const BSS_OFFSET: usize = 0x40000;
const ARENA_SIZE: usize = BSS_OFFSET + STATIC_SECTION_SIZE; // 320 KiB total arena
const EXEC_TIMEOUT: Duration = Duration::from_secs(10);
const NT_PRSTATUS: usize = 1;
const NT_PRFPREG: usize = 2;
const NT_X86_XSTATE: usize = 0x202;

const EPOLL_TOKEN_STDOUT: u64 = 1;
const EPOLL_TOKEN_EXEC_DONE: u64 = 2;
const EPOLL_TOKEN_USER: u64 = 3;

unsafe extern "C" {
    static environ: *const *mut c_char;
}

/// Completion events delivered by the Linux `epoll` event loop (`epoll_wait`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EpollEvent {
    Stdout(Vec<u8>),
    ExecDone(Result<(), String>),
    UserWakeup,
}

struct EventFd(c_int);

impl EventFd {
    fn new() -> Result<Self, String> {
        // SAFETY: `eventfd` with valid flags (`EFD_NONBLOCK | EFD_CLOEXEC`) has no memory preconditions; return value < 0 is checked below.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(format!("eventfd failed: {}", IoError::last_os_error()));
        }
        Ok(Self(fd))
    }

    fn signal(&self) {
        let one: u64 = 1;
        // SAFETY: `self.0` is an open eventfd owned by `Self`, and `&raw const one` points to 8 readable bytes as required by eventfd(2).
        unsafe {
            let _ = libc::write(self.0, (&raw const one).cast(), size_of::<u64>());
        }
    }

    fn drain(&self) {
        let mut buf: u64 = 0;
        loop {
            // SAFETY: `self.0` is an open non-blocking eventfd owned by `Self`, and `&raw mut buf` points to 8 writable bytes.
            let n = unsafe { libc::read(self.0, (&raw mut buf).cast(), size_of::<u64>()) };
            if n <= 0 {
                break;
            }
        }
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned file descriptor closed once in `Drop`.
            unsafe {
                libc::close(self.0);
            }
        }
    }
}

/// Thread-safe handle for waking the Linux `epoll` event loop from a console input thread.
#[derive(Clone)]
pub struct EpollNotifier {
    user_eventfd: Arc<EventFd>,
}

impl EpollNotifier {
    pub fn notify(&self) {
        self.user_eventfd.signal();
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct XStateLayout {
    total_size: usize,
    avx_offset: Option<usize>,
    kmask_offset: Option<usize>,
    zmm_hi256_offset: Option<usize>,
    hi16_zmm_offset: Option<usize>,
}

impl XStateLayout {
    fn detect() -> Self {
        let has_avx = std::is_x86_feature_detected!("avx");
        let has_avx512 = std::is_x86_feature_detected!("avx512f");
        if !has_avx && !has_avx512 {
            return Self::default();
        }
        let leaf0 = std::arch::x86_64::__cpuid_count(0x0D, 0);
        let total_size = (leaf0.ebx as usize).max(576);
        let query_comp = |subleaf: u32, min_size: usize| -> Option<usize> {
            let res = std::arch::x86_64::__cpuid_count(0x0D, subleaf);
            let sz = res.eax as usize;
            let off = res.ebx as usize;
            if sz >= min_size && off >= 576 && off + min_size <= total_size {
                Some(off)
            } else {
                None
            }
        };
        Self {
            total_size,
            avx_offset: if has_avx { query_comp(2, 256) } else { None },
            kmask_offset: if has_avx512 { query_comp(5, 64) } else { None },
            zmm_hi256_offset: if has_avx512 { query_comp(6, 512) } else { None },
            hi16_zmm_offset: if has_avx512 {
                query_comp(7, 1024)
            } else {
                None
            },
        }
    }
}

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

struct ExecCompletion {
    result: Result<(), String>,
    regs: libc::user_regs_struct,
    fpregs: libc::user_fpregs_struct,
    xstate: Vec<u8>,
    simd: SimdState,
    exited: Option<i32>,
    traces: Vec<String>,
}

enum TracerCmd {
    WriteMem {
        address: u64,
        data: Vec<u8>,
        reply: mpsc::Sender<Result<(), String>>,
    },
    ApplyRegs {
        regs: Box<libc::user_regs_struct>,
        reply: mpsc::Sender<Result<(), String>>,
    },
    ApplySimd {
        fpregs: Box<libc::user_fpregs_struct>,
        xstate: Vec<u8>,
        reply: mpsc::Sender<Result<(), String>>,
    },
    Run {
        entry_rip: u64,
        expected_bp: u64,
        regs: Box<libc::user_regs_struct>,
        trace_enabled: bool,
        sync_done: Option<mpsc::Sender<ExecCompletion>>,
    },
    Shutdown,
}

struct SpawnInit {
    child_pid: libc::pid_t,
    stdin_write_fd: c_int,
    stdout_read_fd: c_int,
    code_base: u64,
    initial_regs: libc::user_regs_struct,
    initial_fpregs: libc::user_fpregs_struct,
    initial_xstate: Vec<u8>,
    initial_simd: SimdState,
}

/// Entry point for the internal child stub process (`--internal-stub <pipe_fd>`)
/// spawned via `posix_spawn`.
pub fn run_stub(pipe_fd: c_int) -> ! {
    // SAFETY: Runs exclusively in the dedicated single-threaded child stub process.
    // `mmap` allocates a page-aligned `ARENA_SIZE` anonymous region checked against `MAP_FAILED`;
    // `mprotect` sub-ranges (`0..TEXT_SECTION_SIZE`, `RODATA_OFFSET..+STATIC_SECTION_SIZE`) are page-aligned and within the mapping;
    // `addr_bytes` is a valid stack slice written to the inherited `pipe_fd`, followed by `ptrace(PTRACE_TRACEME)` and `SIGSTOP`.
    unsafe {
        // Terminate child automatically if parent exits unexpectedly.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);

        // Allocate a 320 KiB arena:
        // - +0x00000 (64K): .text (PROT_READ | PROT_EXEC, DEP & W^X safe)
        // - +0x20000 (64K): .rodata (PROT_READ, true read-only)
        // - +0x30000 (64K): .data (PROT_READ | PROT_WRITE)
        // - +0x40000 (64K): .bss (PROT_READ | PROT_WRITE, zero-initialized)
        let code_ptr = libc::mmap(
            null_mut(),
            ARENA_SIZE,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if code_ptr == libc::MAP_FAILED {
            libc::_exit(1);
        }
        if libc::mprotect(
            code_ptr,
            TEXT_SECTION_SIZE,
            libc::PROT_READ | libc::PROT_EXEC,
        ) != 0
        {
            libc::_exit(1);
        }
        if libc::mprotect(
            code_ptr.cast::<u8>().add(RODATA_OFFSET).cast(),
            STATIC_SECTION_SIZE,
            libc::PROT_READ,
        ) != 0
        {
            libc::_exit(1);
        }

        let addr_bytes = (code_ptr as usize as u64).to_le_bytes();
        let mut written = 0usize;
        while written < addr_bytes.len() {
            let n = libc::write(
                pipe_fd,
                addr_bytes[written..].as_ptr().cast(),
                addr_bytes.len() - written,
            );
            if n <= 0 {
                libc::_exit(1);
            }
            written += n as usize;
        }
        libc::close(pipe_fd);

        if libc::ptrace(
            libc::PTRACE_TRACEME,
            0 as libc::pid_t,
            null_mut::<c_void>(),
            null_mut::<c_void>(),
        ) < 0
        {
            libc::_exit(1);
        }

        libc::raise(libc::SIGSTOP);
        loop {
            libc::pause();
        }
    }
}

pub struct NativeUnix64 {
    child_pid: libc::pid_t,
    stdin_write_fd: c_int,
    stdout_read_fd: c_int,
    stdout_registered: bool,
    epoll_fd: c_int,
    exec_eventfd: Arc<EventFd>,
    user_eventfd: Arc<EventFd>,
    pending_stdout: Vec<u8>,
    cmd_tx: Option<mpsc::Sender<TracerCmd>>,
    tracer_thread: Option<JoinHandle<()>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
    code_base: u64,
    last_regs: libc::user_regs_struct,
    last_fpregs: libc::user_fpregs_struct,
    xstate_layout: XStateLayout,
    last_xstate: Vec<u8>,
    last_simd: SimdState,
    exited: Option<i32>,
    trace_enabled: bool,
    pending_traces: Vec<String>,
}

impl NativeUnix64 {
    pub fn spawn() -> Result<Self, String> {
        let exe_path = std::env::current_exe()
            .map_err(|e| format!("failed to locate current executable: {}", e))?;
        let exe_cstr = CString::new(exe_path.as_os_str().as_bytes())
            .map_err(|e| format!("invalid executable path: {}", e))?;

        // SAFETY: `epoll_create1` with `EPOLL_CLOEXEC` has no pointer preconditions; negative fd is checked below.
        let epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_fd < 0 {
            return Err(format!(
                "epoll_create1 failed: {}",
                IoError::last_os_error()
            ));
        }
        let exec_eventfd = match EventFd::new() {
            Ok(fd) => Arc::new(fd),
            Err(err) => {
                // SAFETY: `epoll_fd` is a valid owned fd not yet stored in `Self`, closed on error path.
                unsafe {
                    libc::close(epoll_fd);
                }
                return Err(err);
            }
        };
        let user_eventfd = match EventFd::new() {
            Ok(fd) => Arc::new(fd),
            Err(err) => {
                // SAFETY: `epoll_fd` is a valid owned fd not yet stored in `Self`, closed on error path.
                unsafe {
                    libc::close(epoll_fd);
                }
                return Err(err);
            }
        };

        let xstate_layout = XStateLayout::detect();
        let (cmd_tx, cmd_rx) = mpsc::channel::<TracerCmd>();
        let (init_tx, init_rx) = mpsc::channel::<Result<SpawnInit, String>>();
        let shared_completion: Arc<Mutex<Option<ExecCompletion>>> = Arc::new(Mutex::new(None));
        let interrupt_flag = Arc::new(AtomicBool::new(false));

        let dbg_completion = Arc::clone(&shared_completion);
        let dbg_interrupt = Arc::clone(&interrupt_flag);
        let dbg_exec_eventfd = Arc::clone(&exec_eventfd);

        let tracer_thread = thread::Builder::new()
            .name("unix64-tracer".to_string())
            .spawn(move || {
                tracer_thread_main(
                    exe_cstr,
                    xstate_layout,
                    dbg_exec_eventfd,
                    cmd_rx,
                    init_tx,
                    dbg_completion,
                    dbg_interrupt,
                );
            })
            .map_err(|e| {
                // SAFETY: `epoll_fd` is a valid owned fd not yet stored in `Self`, closed on error path.
                unsafe {
                    libc::close(epoll_fd);
                }
                format!("failed to spawn tracer thread: {}", e)
            })?;

        let init = match init_rx.recv() {
            Ok(Ok(init)) => init,
            Ok(Err(err)) => {
                let _ = tracer_thread.join();
                // SAFETY: `epoll_fd` is a valid owned fd not yet stored in `Self`, closed on error path.
                unsafe {
                    libc::close(epoll_fd);
                }
                return Err(err);
            }
            Err(_) => {
                let _ = tracer_thread.join();
                // SAFETY: `epoll_fd` is a valid owned fd not yet stored in `Self`, closed on error path.
                unsafe {
                    libc::close(epoll_fd);
                }
                return Err("tracer thread exited during startup".to_string());
            }
        };

        let mut instance = Self {
            child_pid: init.child_pid,
            stdin_write_fd: init.stdin_write_fd,
            stdout_read_fd: init.stdout_read_fd,
            stdout_registered: false,
            epoll_fd,
            exec_eventfd,
            user_eventfd,
            pending_stdout: Vec::new(),
            cmd_tx: Some(cmd_tx),
            tracer_thread: Some(tracer_thread),
            shared_completion,
            interrupt_flag,
            code_base: init.code_base,
            last_regs: init.initial_regs,
            last_fpregs: init.initial_fpregs,
            xstate_layout,
            last_xstate: init.initial_xstate,
            last_simd: init.initial_simd,
            exited: None,
            trace_enabled: true,
            pending_traces: Vec::new(),
        };

        epoll_add(
            instance.epoll_fd,
            instance.stdout_read_fd,
            EPOLL_TOKEN_STDOUT,
        )?;
        instance.stdout_registered = true;
        epoll_add(
            instance.epoll_fd,
            instance.exec_eventfd.0,
            EPOLL_TOKEN_EXEC_DONE,
        )?;
        epoll_add(instance.epoll_fd, instance.user_eventfd.0, EPOLL_TOKEN_USER)?;

        Ok(instance)
    }

    pub fn epoll_notifier(&self) -> EpollNotifier {
        EpollNotifier {
            user_eventfd: Arc::clone(&self.user_eventfd),
        }
    }

    /// Block in `epoll_wait` until child stdout arrives, execution completes, or user input wakes it.
    /// Pass `timeout_ms = -1` for zero-polling infinite wait.
    pub fn wait_epoll_event(&mut self, timeout_ms: i32) -> Option<EpollEvent> {
        if !self.pending_stdout.is_empty() {
            return Some(EpollEvent::Stdout(std::mem::take(&mut self.pending_stdout)));
        }

        let deadline = if timeout_ms > 0 {
            Some(Instant::now() + Duration::from_millis(timeout_ms as u64))
        } else {
            None
        };

        loop {
            let cur_timeout = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now()).as_millis();
                    rem.min(i32::MAX as u128) as i32
                }
                None => timeout_ms,
            };

            // SAFETY: `libc::epoll_event` is a C POD struct where all-zero bits are a valid representation.
            let mut events: [libc::epoll_event; 4] = unsafe { zeroed() };
            // SAFETY: `self.epoll_fd` is an open epoll fd owned by `Self`, and `events` has capacity `events.len()`.
            let n = unsafe {
                libc::epoll_wait(
                    self.epoll_fd,
                    events.as_mut_ptr(),
                    events.len() as c_int,
                    cur_timeout,
                )
            };
            if n < 0 {
                if IoError::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return None;
            }
            if n == 0 {
                return None;
            }

            let mut out_event: Option<EpollEvent> = None;
            for ev in events.iter().take(n as usize) {
                match ev.u64 {
                    EPOLL_TOKEN_STDOUT => {
                        let bytes = self.drain_stdout_fd();
                        if bytes.is_empty() {
                            if (ev.events & (libc::EPOLLHUP as u32 | libc::EPOLLERR as u32)) != 0
                                && self.stdout_registered
                            {
                                epoll_del(self.epoll_fd, self.stdout_read_fd);
                                self.stdout_registered = false;
                            }
                        } else if out_event.is_none() {
                            out_event = Some(EpollEvent::Stdout(bytes));
                        } else {
                            self.pending_stdout.extend_from_slice(&bytes);
                        }
                    }
                    EPOLL_TOKEN_EXEC_DONE => {
                        self.exec_eventfd.drain();
                        let comp = self
                            .shared_completion
                            .lock()
                            .ok()
                            .and_then(|mut guard| guard.take());
                        if let Some(mut comp) = comp {
                            self.apply_completion_state(&mut comp);
                            if out_event.is_none() {
                                out_event = Some(EpollEvent::ExecDone(comp.result));
                            } else {
                                if let Ok(mut guard) = self.shared_completion.lock() {
                                    *guard = Some(comp);
                                }
                                self.exec_eventfd.signal();
                            }
                        }
                    }
                    EPOLL_TOKEN_USER => {
                        self.user_eventfd.drain();
                        if out_event.is_none() {
                            out_event = Some(EpollEvent::UserWakeup);
                        } else {
                            self.user_eventfd.signal();
                        }
                    }
                    _ => {}
                }
            }

            if out_event.is_some() {
                return out_event;
            }
            if timeout_ms == 0 {
                return None;
            }
        }
    }

    pub fn pid(&self) -> u32 {
        self.child_pid as u32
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
        _section: super::statics::SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let (reply_tx, reply_rx) = mpsc::channel();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "tracer thread is not running".to_string())?;
        tx.send(TracerCmd::WriteMem {
            address,
            data: data.to_vec(),
            reply: reply_tx,
        })
        .map_err(|_| "tracer thread channel closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "tracer thread disconnected".to_string())?
    }

    pub fn fs_base(&self) -> u64 {
        self.last_regs.fs_base
    }

    pub fn trace_enabled(&self) -> bool {
        self.trace_enabled
    }

    pub fn set_trace_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.trace_enabled = enabled;
        Ok(())
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_traces)
    }

    fn drain_stdout_fd(&self) -> Vec<u8> {
        let mut collected = Vec::new();
        if self.stdout_read_fd < 0 {
            return collected;
        }
        let mut chunk = [0u8; 4096];
        loop {
            // SAFETY: `self.stdout_read_fd` is a valid non-blocking pipe fd owned by `Self`, and `chunk` is a writable 4096-byte buffer.
            let n =
                unsafe { libc::read(self.stdout_read_fd, chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            collected.extend_from_slice(&chunk[..n as usize]);
        }
        collected
    }

    pub fn drain_output(&mut self) -> Vec<u8> {
        let mut collected = std::mem::take(&mut self.pending_stdout);
        collected.extend_from_slice(&self.drain_stdout_fd());
        collected
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        if self.stdin_write_fd < 0 {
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
            // SAFETY: `self.stdin_write_fd` is an open pipe fd owned by `Self`, and `&data[total..]` is valid for `data.len() - total` bytes.
            let n = unsafe {
                libc::write(
                    self.stdin_write_fd,
                    data[total..].as_ptr().cast(),
                    data.len() - total,
                )
            };
            if n < 0 {
                return Err(format!("write(stdin) failed: {}", IoError::last_os_error()));
            }
            if n == 0 {
                break;
            }
            total += n as usize;
        }
        Ok(total)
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
        self.write_static_mem(
            super::statics::SectionKind::Text,
            self.code_base + offset as u64,
            bytes,
        )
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

        // Write instruction + int3 (0xCC) at code_base + offset via PTRACE_POKEDATA
        // (uses kernel FOLL_FORCE; .text stays strictly PROT_READ | PROT_EXEC).
        let mut payload = Vec::with_capacity(bytes.len() + 1);
        payload.extend_from_slice(bytes);
        payload.push(0xCC);
        self.write_static_mem(
            super::statics::SectionKind::Text,
            self.code_base + offset as u64,
            &payload,
        )?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_regs.rip = entry_rip;
        self.last_regs.orig_rax = u64::MAX;
        self.interrupt_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.shared_completion.lock() {
            *guard = None;
        }

        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "tracer thread is not running".to_string())?;
        tx.send(TracerCmd::Run {
            entry_rip,
            expected_bp,
            regs: Box::new(self.last_regs),
            trace_enabled: self.trace_enabled,
            sync_done: None,
        })
        .map_err(|_| "tracer thread channel closed".to_string())?;

        Ok(expected_bp)
    }

    pub fn poll_execute(&mut self, _expected_bp: u64, wait_ms: u32) -> super::machine::ExecPoll {
        let deadline = Instant::now() + Duration::from_millis(u64::from(wait_ms));
        loop {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(i32::MAX as u128) as i32;
            match self.wait_epoll_event(remaining) {
                Some(EpollEvent::ExecDone(res)) => return super::machine::ExecPoll::Finished(res),
                Some(EpollEvent::Stdout(bytes)) => {
                    self.pending_stdout.extend_from_slice(&bytes);
                    if remaining == 0 {
                        return super::machine::ExecPoll::Running;
                    }
                }
                Some(EpollEvent::UserWakeup) => {
                    self.user_eventfd.signal();
                    return super::machine::ExecPoll::Running;
                }
                None => return super::machine::ExecPoll::Running,
            }
        }
    }

    pub fn request_interrupt(&self) {
        self.interrupt_flag.store(true, Ordering::Release);
        if self.child_pid > 0 {
            // SAFETY: `self.child_pid > 0` is the PID of our traced child process; sending `SIGSTOP` is async-signal-safe and causes `waitpid` to stop.
            unsafe {
                libc::kill(self.child_pid, libc::SIGSTOP);
            }
        }
    }

    pub fn interrupt_execute(&mut self) {
        self.request_interrupt();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(200) as i32;
            match self.wait_epoll_event(rem) {
                Some(EpollEvent::ExecDone(_)) => return,
                Some(EpollEvent::Stdout(bytes)) => self.pending_stdout.extend_from_slice(&bytes),
                Some(EpollEvent::UserWakeup) => self.user_eventfd.signal(),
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
        self.write_static_mem(
            super::statics::SectionKind::Text,
            self.code_base + offset as u64,
            &payload,
        )?;

        let entry_rip = self.code_base + offset as u64;
        let expected_bp = entry_rip + bytes.len() as u64;
        self.last_regs.rip = entry_rip;
        self.last_regs.orig_rax = u64::MAX;
        self.interrupt_flag.store(false, Ordering::Release);

        let (done_tx, done_rx) = mpsc::channel::<ExecCompletion>();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "tracer thread is not running".to_string())?;
        tx.send(TracerCmd::Run {
            entry_rip,
            expected_bp,
            regs: Box::new(self.last_regs),
            trace_enabled: self.trace_enabled,
            sync_done: Some(done_tx),
        })
        .map_err(|_| "tracer thread channel closed".to_string())?;

        match done_rx.recv_timeout(EXEC_TIMEOUT) {
            Ok(mut comp) => {
                self.apply_completion_state(&mut comp);
                comp.result
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.request_interrupt();
                if let Ok(mut comp) = done_rx.recv_timeout(Duration::from_secs(2)) {
                    self.apply_completion_state(&mut comp);
                }
                Err("execution timed out (10s)".to_string())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err("tracer thread disconnected during execution".to_string())
            }
        }
    }

    fn apply_completion_state(&mut self, comp: &mut ExecCompletion) {
        self.last_regs = comp.regs;
        self.last_fpregs = comp.fpregs;
        self.last_xstate = comp.xstate.clone();
        self.last_simd = comp.simd.clone();
        if comp.exited.is_some() {
            self.exited = comp.exited;
        }
        self.pending_traces.extend(std::mem::take(&mut comp.traces));
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        let r = &self.last_regs;
        let val = match reg_name {
            "rax" => r.rax,
            "rbx" => r.rbx,
            "rcx" => r.rcx,
            "rdx" => r.rdx,
            "rsi" => r.rsi,
            "rdi" => r.rdi,
            "r8" => r.r8,
            "r9" => r.r9,
            "r10" => r.r10,
            "r11" => r.r11,
            "r12" => r.r12,
            "r13" => r.r13,
            "r14" => r.r14,
            "r15" => r.r15,
            "rip" => r.rip,
            "rbp" => r.rbp,
            "rsp" => r.rsp,
            "flags" => r.eflags,
            "fs" => r.fs,
            "gs" => r.gs,
            _ => return Err(format!("unsupported register: {}", reg_name)),
        };
        Ok(val)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        let r = &mut self.last_regs;
        match reg_name {
            "rax" => r.rax = value,
            "rbx" => r.rbx = value,
            "rcx" => r.rcx = value,
            "rdx" => r.rdx = value,
            "rsi" => r.rsi = value,
            "rdi" => r.rdi = value,
            "r8" => r.r8 = value,
            "r9" => r.r9 = value,
            "r10" => r.r10 = value,
            "r11" => r.r11 = value,
            "r12" => r.r12 = value,
            "r13" => r.r13 = value,
            "r14" => r.r14 = value,
            "r15" => r.r15 = value,
            "rip" => r.rip = value,
            "rbp" => r.rbp = value,
            "rsp" => r.rsp = value,
            "flags" => r.eflags = value,
            _ => return Err(format!("cannot write register: {}", reg_name)),
        }
        self.apply_regs()
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        read_remote_mem(self.child_pid, address, size)
    }

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        self.write_static_mem(super::statics::SectionKind::Data, address, data)
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        read_xmm_from_fpregs(&self.last_fpregs)
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid xmm index: {}", idx));
        }
        let bytes = val.to_le_bytes();
        let base = idx * 4;
        self.last_fpregs.xmm_space[base] = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 1] = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 2] = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 3] =
            u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        self.last_simd.zmm[idx][0..16].copy_from_slice(&bytes);
        self.apply_simd()
    }

    pub fn read_ymm(&self) -> ([[u8; 32]; 16], u32) {
        let mut regs = [[0u8; 32]; 16];
        for (i, slot) in regs.iter_mut().enumerate() {
            slot.copy_from_slice(&self.last_simd.zmm[i][0..32]);
        }
        (regs, self.last_fpregs.mxcsr)
    }

    pub fn write_ymm(&mut self, idx: usize, val: [u8; 32]) -> Result<(), String> {
        if idx >= 16 {
            return Err(format!("invalid ymm index: {}", idx));
        }
        self.last_simd.zmm[idx][0..32].copy_from_slice(&val);
        let base = idx * 4;
        self.last_fpregs.xmm_space[base] = u32::from_le_bytes(val[0..4].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 1] = u32::from_le_bytes(val[4..8].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 2] = u32::from_le_bytes(val[8..12].try_into().unwrap());
        self.last_fpregs.xmm_space[base + 3] = u32::from_le_bytes(val[12..16].try_into().unwrap());
        self.apply_simd()
    }

    pub fn read_zmm(&self) -> ([[u8; 64]; 32], [u64; 8], u32) {
        (self.last_simd.zmm, self.last_simd.k, self.last_fpregs.mxcsr)
    }

    pub fn write_zmm(&mut self, idx: usize, val: [u8; 64]) -> Result<(), String> {
        if idx >= 32 {
            return Err(format!("invalid zmm index: {}", idx));
        }
        self.last_simd.zmm[idx] = val;
        if idx < 16 {
            let base = idx * 4;
            self.last_fpregs.xmm_space[base] = u32::from_le_bytes(val[0..4].try_into().unwrap());
            self.last_fpregs.xmm_space[base + 1] =
                u32::from_le_bytes(val[4..8].try_into().unwrap());
            self.last_fpregs.xmm_space[base + 2] =
                u32::from_le_bytes(val[8..12].try_into().unwrap());
            self.last_fpregs.xmm_space[base + 3] =
                u32::from_le_bytes(val[12..16].try_into().unwrap());
        }
        self.apply_simd()
    }

    pub fn write_k(&mut self, idx: usize, val: u64) -> Result<(), String> {
        if idx >= 8 {
            return Err(format!("invalid opmask k index: {}", idx));
        }
        self.last_simd.k[idx] = val;
        self.apply_simd()
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.last_fpregs.mxcsr = val;
        self.apply_simd()
    }

    fn apply_regs(&mut self) -> Result<(), String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "tracer thread is not running".to_string())?;
        tx.send(TracerCmd::ApplyRegs {
            regs: Box::new(self.last_regs),
            reply: reply_tx,
        })
        .map_err(|_| "tracer thread channel closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "tracer thread disconnected".to_string())?
    }

    fn apply_simd(&mut self) -> Result<(), String> {
        sync_simd_into_xstate(
            &self.last_fpregs,
            &self.last_simd,
            &self.xstate_layout,
            &mut self.last_xstate,
        );
        let (reply_tx, reply_rx) = mpsc::channel();
        let tx = self
            .cmd_tx
            .as_ref()
            .ok_or_else(|| "tracer thread is not running".to_string())?;
        tx.send(TracerCmd::ApplySimd {
            fpregs: Box::new(self.last_fpregs),
            xstate: self.last_xstate.clone(),
            reply: reply_tx,
        })
        .map_err(|_| "tracer thread channel closed".to_string())?;
        reply_rx
            .recv()
            .map_err(|_| "tracer thread disconnected".to_string())?
    }
}

impl Drop for NativeUnix64 {
    fn drop(&mut self) {
        self.request_interrupt();
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(TracerCmd::Shutdown);
        }
        if let Some(handle) = self.tracer_thread.take() {
            let _ = handle.join();
        }
        if self.epoll_fd >= 0 {
            // SAFETY: `self.epoll_fd` is owned by `Self` and closed once in `Drop` after the tracer thread has joined.
            unsafe {
                libc::close(self.epoll_fd);
            }
        }
        if self.stdin_write_fd >= 0 {
            // SAFETY: `self.stdin_write_fd` is owned by `Self` and closed once in `Drop`.
            unsafe {
                libc::close(self.stdin_write_fd);
            }
        }
        if self.stdout_read_fd >= 0 {
            // SAFETY: `self.stdout_read_fd` is owned by `Self` and closed once in `Drop`.
            unsafe {
                libc::close(self.stdout_read_fd);
            }
        }
    }
}

fn epoll_add(epoll_fd: c_int, fd: c_int, token: u64) -> Result<(), String> {
    let mut ev = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: token,
    };
    // SAFETY: `epoll_fd` and `fd` are open fds owned by the caller, and `&mut ev` is a valid initialized `epoll_event`.
    let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &mut ev) };
    if rc < 0 {
        return Err(format!(
            "epoll_ctl(ADD, fd={}) failed: {}",
            fd,
            IoError::last_os_error()
        ));
    }
    Ok(())
}

fn epoll_del(epoll_fd: c_int, fd: c_int) {
    // SAFETY: `epoll_fd` and `fd` are open fds; `EPOLL_CTL_DEL` ignores the event pointer on Linux >= 2.6.9.
    unsafe {
        let _ = libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_DEL, fd, null_mut());
    }
}

fn read_remote_mem_partial(
    child_pid: libc::pid_t,
    address: u64,
    max_size: usize,
) -> Option<Vec<u8>> {
    if address == 0 || max_size == 0 {
        return None;
    }
    let mut buf = vec![0u8; max_size];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: max_size,
    };
    let remote_iov = libc::iovec {
        iov_base: address as usize as *mut c_void,
        iov_len: max_size,
    };
    // SAFETY: `local_iov` points to `buf` which has `max_size` writable bytes; `remote_iov` is validated by the kernel in `child_pid`'s address space.
    let n = unsafe { libc::process_vm_readv(child_pid, &local_iov, 1, &remote_iov, 1, 0) };
    if n <= 0 {
        None
    } else {
        buf.truncate(n as usize);
        Some(buf)
    }
}

fn ptrace_get_gpr_regs(child_pid: libc::pid_t) -> Result<libc::user_regs_struct, String> {
    // SAFETY: `libc::user_regs_struct` is a C POD struct where all-zero bits are valid.
    let mut regs: libc::user_regs_struct = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: (&raw mut regs).cast(),
        iov_len: size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `iov` points to `regs` with its exact byte size.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            child_pid,
            NT_PRSTATUS as *mut c_void,
            (&raw mut iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!(
            "PTRACE_GETREGSET failed: {}",
            IoError::last_os_error()
        ));
    }
    Ok(regs)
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
        traces.push(format!("... (+{} syscalls truncated)", truncated));
    }
}

fn read_remote_mem(child_pid: libc::pid_t, address: u64, size: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; size];
    let local_iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: size,
    };
    let remote_iov = libc::iovec {
        iov_base: address as usize as *mut c_void,
        iov_len: size,
    };
    // SAFETY: `local_iov` points to `buf` which has `size` writable bytes; `remote_iov` is validated by the kernel in `child_pid`'s address space.
    let n = unsafe { libc::process_vm_readv(child_pid, &local_iov, 1, &remote_iov, 1, 0) };
    if n < 0 || (n as usize) < size {
        return Err(format!(
            "process_vm_readv(0x{:016x}, {}) failed: {}",
            address,
            size,
            IoError::last_os_error()
        ));
    }
    Ok(buf)
}

fn ptrace_write_mem(child_pid: libc::pid_t, address: u64, data: &[u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < data.len() {
        let cur_addr = address + offset as u64;
        let aligned_addr = cur_addr & !7u64;
        let byte_off = (cur_addr - aligned_addr) as usize;
        let copy_len = (8 - byte_off).min(data.len() - offset);

        let mut word_bytes = if copy_len == 8 {
            [0u8; 8]
        } else {
            let existing = read_remote_mem(child_pid, aligned_addr, 8)?;
            existing.try_into().unwrap()
        };
        word_bytes[byte_off..byte_off + copy_len].copy_from_slice(&data[offset..offset + copy_len]);
        let word = u64::from_le_bytes(word_bytes) as usize;

        // SAFETY: Called from the tracer thread while `child_pid` is ptrace-stopped; `aligned_addr` is 8-byte aligned in the child address space.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_POKEDATA,
                child_pid,
                aligned_addr as *mut c_void,
                word as *mut c_void,
            )
        };
        if rc < 0 {
            return Err(format!(
                "PTRACE_POKEDATA(0x{:016x}) failed: {}",
                aligned_addr,
                IoError::last_os_error()
            ));
        }
        offset += copy_len;
    }
    Ok(())
}

fn read_xmm_from_fpregs(fpregs: &libc::user_fpregs_struct) -> ([u128; 16], u32) {
    let mut regs = [0u128; 16];
    for (i, slot) in regs.iter_mut().enumerate() {
        let base = i * 4;
        let mut bytes = [0u8; 16];
        bytes[0..4].copy_from_slice(&fpregs.xmm_space[base].to_le_bytes());
        bytes[4..8].copy_from_slice(&fpregs.xmm_space[base + 1].to_le_bytes());
        bytes[8..12].copy_from_slice(&fpregs.xmm_space[base + 2].to_le_bytes());
        bytes[12..16].copy_from_slice(&fpregs.xmm_space[base + 3].to_le_bytes());
        *slot = u128::from_le_bytes(bytes);
    }
    (regs, fpregs.mxcsr)
}

fn sync_simd_into_xstate(
    fpregs: &libc::user_fpregs_struct,
    simd: &SimdState,
    layout: &XStateLayout,
    xstate: &mut [u8],
) {
    if layout.total_size < 576 || xstate.len() < 576 {
        return;
    }
    xstate[24..28].copy_from_slice(&fpregs.mxcsr.to_le_bytes());
    for (i, reg) in simd.zmm.iter().take(16).enumerate() {
        xstate[160 + i * 16..160 + (i + 1) * 16].copy_from_slice(&reg[0..16]);
    }
    let mut xstate_bv = u64::from_le_bytes(xstate[512..520].try_into().unwrap()) | (1u64 << 1);
    if let Some(off) = layout.avx_offset
        && off + 256 <= xstate.len()
    {
        for (i, reg) in simd.zmm.iter().take(16).enumerate() {
            xstate[off + i * 16..off + (i + 1) * 16].copy_from_slice(&reg[16..32]);
        }
        xstate_bv |= 1u64 << 2;
    }
    if let Some(off) = layout.kmask_offset
        && off + 64 <= xstate.len()
    {
        for (i, &kval) in simd.k.iter().enumerate() {
            xstate[off + i * 8..off + (i + 1) * 8].copy_from_slice(&kval.to_le_bytes());
        }
        xstate_bv |= 1u64 << 5;
    }
    if let Some(off) = layout.zmm_hi256_offset
        && off + 512 <= xstate.len()
    {
        for (i, reg) in simd.zmm.iter().take(16).enumerate() {
            xstate[off + i * 32..off + (i + 1) * 32].copy_from_slice(&reg[32..64]);
        }
        xstate_bv |= 1u64 << 6;
    }
    if let Some(off) = layout.hi16_zmm_offset
        && off + 1024 <= xstate.len()
    {
        for (i, reg) in simd.zmm[16..32].iter().enumerate() {
            xstate[off + i * 64..off + (i + 1) * 64].copy_from_slice(&reg[0..64]);
        }
        xstate_bv |= 1u64 << 7;
    }
    xstate[512..520].copy_from_slice(&xstate_bv.to_le_bytes());
}

type LinuxRegSnapshot = (
    libc::user_regs_struct,
    libc::user_fpregs_struct,
    Vec<u8>,
    SimdState,
);

fn ptrace_get_all_regs(
    child_pid: libc::pid_t,
    layout: &XStateLayout,
) -> Result<LinuxRegSnapshot, String> {
    // SAFETY: `libc::user_regs_struct` is a C POD struct where all-zero bits are valid.
    let mut regs: libc::user_regs_struct = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: (&raw mut regs).cast(),
        iov_len: size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `iov` points to `regs` with its exact byte size.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET,
            child_pid,
            NT_PRSTATUS as *mut c_void,
            (&raw mut iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!(
            "PTRACE_GETREGSET failed: {}",
            IoError::last_os_error()
        ));
    }

    // SAFETY: `libc::user_fpregs_struct` is a C POD struct where all-zero bits are valid.
    let mut fpregs: libc::user_fpregs_struct = unsafe { zeroed() };
    let mut fp_iov = libc::iovec {
        iov_base: (&raw mut fpregs).cast(),
        iov_len: size_of::<libc::user_fpregs_struct>(),
    };
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `fp_iov` points to `fpregs` with its exact byte size.
    unsafe {
        let _ = libc::ptrace(
            libc::PTRACE_GETREGSET,
            child_pid,
            NT_PRFPREG as *mut c_void,
            (&raw mut fp_iov).cast::<c_void>(),
        );
    }

    let mut simd = SimdState::default();
    let (xmm_regs, _) = read_xmm_from_fpregs(&fpregs);
    for (slot, val) in simd.zmm.iter_mut().zip(xmm_regs.iter()) {
        slot[0..16].copy_from_slice(&val.to_le_bytes());
    }

    let mut xstate = vec![0u8; layout.total_size];
    if layout.total_size >= 576 {
        let mut xs_iov = libc::iovec {
            iov_base: xstate.as_mut_ptr().cast(),
            iov_len: xstate.len(),
        };
        // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `xs_iov` points to writable `xstate` buffer of `xstate.len()` bytes.
        let xs_rc = unsafe {
            libc::ptrace(
                libc::PTRACE_GETREGSET,
                child_pid,
                NT_X86_XSTATE as *mut c_void,
                (&raw mut xs_iov).cast::<c_void>(),
            )
        };
        if xs_rc == 0 && xs_iov.iov_len >= 520 {
            let len = xs_iov.iov_len;
            let xstate_bv = u64::from_le_bytes(xstate[512..520].try_into().unwrap());
            if (xstate_bv & (1u64 << 2)) != 0
                && let Some(off) = layout.avx_offset
                && off + 256 <= len
            {
                for (i, slot) in simd.zmm.iter_mut().take(16).enumerate() {
                    slot[16..32].copy_from_slice(&xstate[off + i * 16..off + (i + 1) * 16]);
                }
            }
            if (xstate_bv & (1u64 << 5)) != 0
                && let Some(off) = layout.kmask_offset
                && off + 64 <= len
            {
                for (i, slot) in simd.k.iter_mut().enumerate() {
                    *slot = u64::from_le_bytes(
                        xstate[off + i * 8..off + (i + 1) * 8].try_into().unwrap(),
                    );
                }
            }
            if (xstate_bv & (1u64 << 6)) != 0
                && let Some(off) = layout.zmm_hi256_offset
                && off + 512 <= len
            {
                for (i, slot) in simd.zmm.iter_mut().take(16).enumerate() {
                    slot[32..64].copy_from_slice(&xstate[off + i * 32..off + (i + 1) * 32]);
                }
            }
            if (xstate_bv & (1u64 << 7)) != 0
                && let Some(off) = layout.hi16_zmm_offset
                && off + 1024 <= len
            {
                for (i, slot) in simd.zmm[16..32].iter_mut().enumerate() {
                    slot[0..64].copy_from_slice(&xstate[off + i * 64..off + (i + 1) * 64]);
                }
            }
        }
    }

    Ok((regs, fpregs, xstate, simd))
}

fn ptrace_set_regs(child_pid: libc::pid_t, regs: &libc::user_regs_struct) -> Result<(), String> {
    let mut copy = *regs;
    let mut iov = libc::iovec {
        iov_base: (&raw mut copy).cast(),
        iov_len: size_of::<libc::user_regs_struct>(),
    };
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `iov` points to initialized `copy` with its exact byte size.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            child_pid,
            NT_PRSTATUS as *mut c_void,
            (&raw mut iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!(
            "PTRACE_SETREGSET failed: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}

fn ptrace_set_simd(
    child_pid: libc::pid_t,
    fpregs: &libc::user_fpregs_struct,
    xstate: &[u8],
    layout: &XStateLayout,
) -> Result<(), String> {
    if layout.total_size >= 576 && xstate.len() >= 576 {
        let mut copy = xstate.to_vec();
        let mut xs_iov = libc::iovec {
            iov_base: copy.as_mut_ptr().cast(),
            iov_len: copy.len(),
        };
        // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `xs_iov` points to valid `copy` of `copy.len()` bytes.
        let rc = unsafe {
            libc::ptrace(
                libc::PTRACE_SETREGSET,
                child_pid,
                NT_X86_XSTATE as *mut c_void,
                (&raw mut xs_iov).cast::<c_void>(),
            )
        };
        if rc == 0 {
            return Ok(());
        }
    }
    let mut copy = *fpregs;
    let mut fp_iov = libc::iovec {
        iov_base: (&raw mut copy).cast(),
        iov_len: size_of::<libc::user_fpregs_struct>(),
    };
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread, and `fp_iov` points to initialized `copy` with its exact byte size.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETREGSET,
            child_pid,
            NT_PRFPREG as *mut c_void,
            (&raw mut fp_iov).cast::<c_void>(),
        )
    };
    if rc < 0 {
        return Err(format!(
            "PTRACE_SETREGSET(NT_PRFPREG) failed: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}

fn deliver_completion(
    comp: ExecCompletion,
    sync_done: Option<mpsc::Sender<ExecCompletion>>,
    shared_completion: &Arc<Mutex<Option<ExecCompletion>>>,
    exec_eventfd: &EventFd,
) {
    if let Some(tx) = sync_done {
        let _ = tx.send(comp);
    } else {
        if let Ok(mut guard) = shared_completion.lock() {
            *guard = Some(comp);
        }
        exec_eventfd.signal();
    }
}

fn spawn_child_in_tracer(exe_cstr: &CString, layout: &XStateLayout) -> Result<SpawnInit, String> {
    let mut pipe_fds: [c_int; 2] = [0; 2];
    // SAFETY: `pipe_fds` is a valid 2-element `c_int` array writable by `libc::pipe`.
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", IoError::last_os_error()));
    }
    let read_fd = pipe_fds[0];
    let write_fd = pipe_fds[1];

    let mut out_fds: [c_int; 2] = [0; 2];
    // SAFETY: `out_fds` is a valid 2-element `c_int` array writable by `libc::pipe`.
    if unsafe { libc::pipe(out_fds.as_mut_ptr()) } != 0 {
        // SAFETY: `read_fd` and `write_fd` are open fds owned by this function, closed on error path.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
        }
        return Err(format!("stdout pipe failed: {}", IoError::last_os_error()));
    }
    let out_read_fd = out_fds[0];
    let out_write_fd = out_fds[1];

    let mut in_fds: [c_int; 2] = [0; 2];
    // SAFETY: `in_fds` is a valid 2-element `c_int` array writable by `libc::pipe`.
    if unsafe { libc::pipe(in_fds.as_mut_ptr()) } != 0 {
        // SAFETY: All 4 fds are open and owned by this function, closed on error path.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
            libc::close(out_read_fd);
            libc::close(out_write_fd);
        }
        return Err(format!("stdin pipe failed: {}", IoError::last_os_error()));
    }
    let in_read_fd = in_fds[0];
    let in_write_fd = in_fds[1];

    // SAFETY: `posix_spawn_file_actions_t` is initialized immediately below by `posix_spawn_file_actions_init`.
    let mut file_actions: libc::posix_spawn_file_actions_t = unsafe { zeroed() };
    // SAFETY: `&mut file_actions` is a valid uninitialized/zeroed `posix_spawn_file_actions_t`.
    let rc_init = unsafe { libc::posix_spawn_file_actions_init(&mut file_actions) };
    if rc_init != 0 {
        // SAFETY: All 6 pipe fds are open and owned by this function, closed on error path.
        unsafe {
            libc::close(read_fd);
            libc::close(write_fd);
            libc::close(out_read_fd);
            libc::close(out_write_fd);
            libc::close(in_read_fd);
            libc::close(in_write_fd);
        }
        return Err(format!(
            "posix_spawn_file_actions_init failed: {}",
            IoError::from_raw_os_error(rc_init)
        ));
    }

    // SAFETY: `file_actions` was successfully initialized above and all fds are valid open pipe descriptors.
    let actions_ok = unsafe {
        libc::posix_spawn_file_actions_addclose(&mut file_actions, read_fd) == 0
            && libc::posix_spawn_file_actions_addclose(&mut file_actions, out_read_fd) == 0
            && libc::posix_spawn_file_actions_addclose(&mut file_actions, in_write_fd) == 0
            && libc::posix_spawn_file_actions_adddup2(&mut file_actions, in_read_fd, 0) == 0
            && libc::posix_spawn_file_actions_addclose(&mut file_actions, in_read_fd) == 0
            && libc::posix_spawn_file_actions_adddup2(&mut file_actions, out_write_fd, 1) == 0
            && libc::posix_spawn_file_actions_adddup2(&mut file_actions, out_write_fd, 2) == 0
            && libc::posix_spawn_file_actions_addclose(&mut file_actions, out_write_fd) == 0
    };
    if !actions_ok {
        // SAFETY: `file_actions` was initialized above and all 6 pipe fds are open; destroyed/closed on error path.
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut file_actions);
            libc::close(read_fd);
            libc::close(write_fd);
            libc::close(out_read_fd);
            libc::close(out_write_fd);
            libc::close(in_read_fd);
            libc::close(in_write_fd);
        }
        return Err("posix_spawn_file_actions setup failed".to_string());
    }

    let flag_cstr = CString::new("--internal-stub").map_err(|e| e.to_string())?;
    let fd_cstr = CString::new(write_fd.to_string()).map_err(|e| e.to_string())?;
    let mut argv: [*mut c_char; 4] = [
        exe_cstr.as_ptr().cast_mut(),
        flag_cstr.as_ptr().cast_mut(),
        fd_cstr.as_ptr().cast_mut(),
        null_mut(),
    ];

    let mut child_pid: libc::pid_t = 0;
    // SAFETY: `exe_cstr`, `argv` (null-terminated with pointers valid for the call), `file_actions`, and `environ` are all valid.
    let rc_spawn = unsafe {
        libc::posix_spawn(
            &mut child_pid,
            exe_cstr.as_ptr(),
            &file_actions,
            null(),
            argv.as_mut_ptr(),
            environ,
        )
    };
    // SAFETY: `file_actions` is destroyed once after `posix_spawn`, and the child-side pipe ends are closed in the parent.
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut file_actions);
        libc::close(write_fd);
        libc::close(out_write_fd);
        libc::close(in_read_fd);
    }
    if rc_spawn != 0 {
        // SAFETY: Remaining parent-side pipe fds are open and closed on spawn failure.
        unsafe {
            libc::close(read_fd);
            libc::close(out_read_fd);
            libc::close(in_write_fd);
        }
        return Err(format!(
            "posix_spawn failed: {}",
            IoError::from_raw_os_error(rc_spawn)
        ));
    }

    // SAFETY: `out_read_fd` is an open pipe fd owned by this function; setting `O_NONBLOCK` is safe for epoll draining.
    unsafe {
        let flags = libc::fcntl(out_read_fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(out_read_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let mut addr_buf = [0u8; 8];
    let mut read_total = 0usize;
    while read_total < addr_buf.len() {
        // SAFETY: `read_fd` is an open pipe fd and `&mut addr_buf[read_total..]` has `addr_buf.len() - read_total` writable bytes.
        let n = unsafe {
            libc::read(
                read_fd,
                addr_buf[read_total..].as_mut_ptr().cast(),
                addr_buf.len() - read_total,
            )
        };
        if n <= 0 {
            // SAFETY: Cleanup on stub handshake failure: close open fds and terminate/reap the spawned `child_pid`.
            unsafe {
                libc::close(read_fd);
                libc::close(out_read_fd);
                libc::close(in_write_fd);
                libc::kill(child_pid, libc::SIGKILL);
                let mut st = 0;
                libc::waitpid(child_pid, &mut st, 0);
            }
            return Err("failed to read code_base from child stub".to_string());
        }
        read_total += n as usize;
    }
    // SAFETY: `read_fd` is no longer needed after reading `code_base` and is closed once.
    unsafe {
        libc::close(read_fd);
    }
    let code_base = u64::from_le_bytes(addr_buf);

    let mut status: c_int = 0;
    // SAFETY: `child_pid` is our spawned child process and `&mut status` is a valid writable `c_int`.
    let waited = unsafe { libc::waitpid(child_pid, &mut status, 0) };
    if waited < 0 {
        // SAFETY: Cleanup on `waitpid` failure: close open fds and terminate/reap `child_pid`.
        unsafe {
            libc::close(out_read_fd);
            libc::close(in_write_fd);
            libc::kill(child_pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(child_pid, &mut st, 0);
        }
        return Err(format!("waitpid failed: {}", IoError::last_os_error()));
    }
    if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGSTOP {
        // SAFETY: Cleanup on unexpected child status: close open fds and terminate/reap `child_pid`.
        unsafe {
            libc::close(out_read_fd);
            libc::close(in_write_fd);
            libc::kill(child_pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(child_pid, &mut st, 0);
        }
        return Err(format!(
            "child did not stop with SIGSTOP as expected (status=0x{:x})",
            status
        ));
    }

    // Set PTRACE_O_TRACESYSGOOD so PTRACE_SYSCALL stops report `SIGTRAP | 0x80`,
    // cleanly distinguishing syscall entry/exit from `int3` (`SIGTRAP`).
    // SAFETY: `child_pid` is ptrace-stopped by this tracer thread and `PTRACE_O_TRACESYSGOOD` is a valid ptrace option flag.
    let opt_rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            child_pid,
            null_mut::<c_void>(),
            (libc::PTRACE_O_TRACESYSGOOD as usize) as *mut c_void,
        )
    };
    if opt_rc < 0 {
        // SAFETY: Cleanup on `PTRACE_SETOPTIONS` failure: close open fds and terminate/reap `child_pid`.
        unsafe {
            libc::close(out_read_fd);
            libc::close(in_write_fd);
            libc::kill(child_pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(child_pid, &mut st, 0);
        }
        return Err(format!(
            "PTRACE_SETOPTIONS(TRACESYSGOOD) failed: {}",
            IoError::last_os_error()
        ));
    }

    let (mut initial_regs, initial_fpregs, initial_xstate, initial_simd) =
        ptrace_get_all_regs(child_pid, layout)?;
    initial_regs.rax = 0;
    initial_regs.rbx = 0;
    initial_regs.rcx = 0;
    initial_regs.rdx = 0;
    initial_regs.rsi = 0;
    initial_regs.rdi = 0;
    initial_regs.r8 = 0;
    initial_regs.r9 = 0;
    initial_regs.r10 = 0;
    initial_regs.r11 = 0;
    initial_regs.r12 = 0;
    initial_regs.r13 = 0;
    initial_regs.r14 = 0;
    initial_regs.r15 = 0;
    // Follow System V AMD64 function-entry ABI (`RSP % 16 == 8`, matching entry to `main`
    // after a `call`) so standard prologues align RSP to 16 bytes before calling functions.
    let frame_base = (initial_regs.rsp & !0xFu64).saturating_sub(0x80);
    initial_regs.rsp = frame_base.saturating_sub(8);
    initial_regs.rbp = frame_base;
    initial_regs.rip = code_base;
    initial_regs.orig_rax = u64::MAX;
    ptrace_set_regs(child_pid, &initial_regs)?;

    Ok(SpawnInit {
        child_pid,
        stdin_write_fd: in_write_fd,
        stdout_read_fd: out_read_fd,
        code_base,
        initial_regs,
        initial_fpregs,
        initial_xstate,
        initial_simd,
    })
}

fn tracer_thread_main(
    exe_cstr: CString,
    layout: XStateLayout,
    exec_eventfd: Arc<EventFd>,
    cmd_rx: mpsc::Receiver<TracerCmd>,
    init_tx: mpsc::Sender<Result<SpawnInit, String>>,
    shared_completion: Arc<Mutex<Option<ExecCompletion>>>,
    interrupt_flag: Arc<AtomicBool>,
) {
    let init = match spawn_child_in_tracer(&exe_cstr, &layout) {
        Ok(init) => init,
        Err(err) => {
            let _ = init_tx.send(Err(err));
            return;
        }
    };
    let child_pid = init.child_pid;
    let mut last_regs = init.initial_regs;
    let mut last_fpregs = init.initial_fpregs;
    let mut last_xstate = init.initial_xstate.clone();
    let mut last_simd = init.initial_simd.clone();
    let mut child_exited = false;

    if init_tx.send(Ok(init)).is_err() {
        // SAFETY: Parent dropped receiver before receiving `init`; terminate and reap our spawned `child_pid`.
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(child_pid, &mut st, 0);
        }
        return;
    }

    // Event-driven tracer loop: sleeps in cmd_rx.recv() when idle,
    // and sleeps in blocking waitpid(child_pid, ..., 0) while child runs (0% polling).
    while let Ok(cmd) = cmd_rx.recv() {
        match cmd {
            TracerCmd::Shutdown => break,
            TracerCmd::WriteMem {
                address,
                data,
                reply,
            } => {
                let res = ptrace_write_mem(child_pid, address, &data);
                let _ = reply.send(res);
            }
            TracerCmd::ApplyRegs { regs, reply } => {
                let res = ptrace_set_regs(child_pid, &regs);
                if res.is_ok() {
                    last_regs = *regs;
                }
                let _ = reply.send(res);
            }
            TracerCmd::ApplySimd {
                fpregs,
                xstate,
                reply,
            } => {
                let res = ptrace_set_simd(child_pid, &fpregs, &xstate, &layout);
                if res.is_ok() {
                    last_fpregs = *fpregs;
                    last_xstate = xstate;
                }
                let _ = reply.send(res);
            }
            TracerCmd::Run {
                entry_rip,
                expected_bp,
                mut regs,
                trace_enabled,
                sync_done,
            } => {
                regs.rip = entry_rip;
                regs.orig_rax = u64::MAX;
                if let Err(err) = ptrace_set_regs(child_pid, &regs) {
                    let comp = ExecCompletion {
                        result: Err(err),
                        regs: *regs,
                        fpregs: last_fpregs,
                        xstate: last_xstate.clone(),
                        simd: last_simd.clone(),
                        exited: None,
                        traces: Vec::new(),
                    };
                    deliver_completion(comp, sync_done, &shared_completion, &exec_eventfd);
                    continue;
                }

                let cont_req = if trace_enabled {
                    libc::PTRACE_SYSCALL
                } else {
                    libc::PTRACE_CONT
                };
                // SAFETY: `child_pid` is ptrace-stopped by this tracer thread; null addr/data resumes without delivering a signal.
                if unsafe {
                    libc::ptrace(
                        cont_req,
                        child_pid,
                        null_mut::<c_void>(),
                        null_mut::<c_void>(),
                    )
                } < 0
                {
                    let comp = ExecCompletion {
                        result: Err(format!(
                            "ptrace({}) failed: {}",
                            if trace_enabled {
                                "PTRACE_SYSCALL"
                            } else {
                                "PTRACE_CONT"
                            },
                            IoError::last_os_error()
                        )),
                        regs: *regs,
                        fpregs: last_fpregs,
                        xstate: last_xstate.clone(),
                        simd: last_simd.clone(),
                        exited: None,
                        traces: Vec::new(),
                    };
                    deliver_completion(comp, sync_done, &shared_completion, &exec_eventfd);
                    continue;
                }

                let mut in_syscall: Option<LinuxSyscallEntry> = None;
                let mut traces: Vec<String> = Vec::new();
                let mut truncated_traces: usize = 0;

                let comp = loop {
                    let mut status: c_int = 0;
                    let waited = loop {
                        // SAFETY: `child_pid` is our traced child process and `&mut status` is a valid writable `c_int`.
                        let w = unsafe { libc::waitpid(child_pid, &mut status, 0) };
                        if w < 0 && IoError::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break w;
                    };

                    if waited < 0 {
                        if let Some(pending) = in_syscall.take() {
                            push_trace(
                                &mut traces,
                                &mut truncated_traces,
                                pending.format_entry_only(),
                            );
                        }
                        finalize_traces(&mut traces, truncated_traces);
                        break ExecCompletion {
                            result: Err(format!("waitpid failed: {}", IoError::last_os_error())),
                            regs: *regs,
                            fpregs: last_fpregs,
                            xstate: last_xstate.clone(),
                            simd: last_simd.clone(),
                            exited: None,
                            traces,
                        };
                    } else if libc::WIFSTOPPED(status) {
                        let sig = libc::WSTOPSIG(status);
                        let was_interrupted = interrupt_flag.swap(false, Ordering::AcqRel);

                        if trace_enabled && !was_interrupted && sig == (libc::SIGTRAP | 0x80) {
                            if let Ok(sc_regs) = ptrace_get_gpr_regs(child_pid) {
                                if let Some(pending) = in_syscall.take() {
                                    let line = pending
                                        .format_with_return(sc_regs.rax as i64, |addr, len| {
                                            read_remote_mem_partial(child_pid, addr, len)
                                        });
                                    push_trace(&mut traces, &mut truncated_traces, line);
                                } else {
                                    let args = [
                                        sc_regs.rdi,
                                        sc_regs.rsi,
                                        sc_regs.rdx,
                                        sc_regs.r10,
                                        sc_regs.r8,
                                        sc_regs.r9,
                                    ];
                                    let entry = LinuxSyscallEntry::capture(
                                        sc_regs.orig_rax,
                                        args,
                                        |addr, len| read_remote_mem_partial(child_pid, addr, len),
                                    );
                                    if is_linux_syscall_noreturn(sc_regs.orig_rax) {
                                        push_trace(
                                            &mut traces,
                                            &mut truncated_traces,
                                            entry.format_entry_only(),
                                        );
                                    } else {
                                        in_syscall = Some(entry);
                                    }
                                }
                            }
                            // SAFETY: `child_pid` is at a syscall stop; resume with `PTRACE_SYSCALL` to catch exit or next stop.
                            if unsafe {
                                libc::ptrace(
                                    libc::PTRACE_SYSCALL,
                                    child_pid,
                                    null_mut::<c_void>(),
                                    null_mut::<c_void>(),
                                )
                            } < 0
                            {
                                if let Some(pending) = in_syscall.take() {
                                    push_trace(
                                        &mut traces,
                                        &mut truncated_traces,
                                        pending.format_entry_only(),
                                    );
                                }
                                finalize_traces(&mut traces, truncated_traces);
                                break ExecCompletion {
                                    result: Err(format!(
                                        "PTRACE_SYSCALL failed: {}",
                                        IoError::last_os_error()
                                    )),
                                    regs: last_regs,
                                    fpregs: last_fpregs,
                                    xstate: last_xstate.clone(),
                                    simd: last_simd.clone(),
                                    exited: None,
                                    traces,
                                };
                            }
                            continue;
                        }

                        if let Some(pending) = in_syscall.take() {
                            push_trace(
                                &mut traces,
                                &mut truncated_traces,
                                pending.format_entry_only(),
                            );
                        }
                        finalize_traces(&mut traces, truncated_traces);

                        break match ptrace_get_all_regs(child_pid, &layout) {
                            Ok((mut fresh_regs, fresh_fpregs, fresh_xstate, fresh_simd)) => {
                                let res = if was_interrupted {
                                    Err("execution interrupted".to_string())
                                } else if sig == libc::SIGTRAP {
                                    if fresh_regs.rip == expected_bp + 1 {
                                        fresh_regs.rip = expected_bp;
                                    }
                                    Ok(())
                                } else if sig == libc::SIGILL {
                                    Err(format!(
                                        "illegal instruction (SIGILL / #UD) at 0x{:016x} — host CPU/OS may not support this ISA extension (AVX/YMM requires x86-64-v3, AVX-512/ZMM requires x86-64-v4)",
                                        fresh_regs.rip
                                    ))
                                } else {
                                    Err(format!(
                                        "signal {} at 0x{:016x}",
                                        format_unix_signal(sig),
                                        fresh_regs.rip
                                    ))
                                };
                                last_regs = fresh_regs;
                                last_fpregs = fresh_fpregs;
                                last_xstate = fresh_xstate.clone();
                                last_simd = fresh_simd.clone();
                                ExecCompletion {
                                    result: res,
                                    regs: fresh_regs,
                                    fpregs: fresh_fpregs,
                                    xstate: fresh_xstate,
                                    simd: fresh_simd,
                                    exited: None,
                                    traces,
                                }
                            }
                            Err(err) => ExecCompletion {
                                result: Err(err),
                                regs: last_regs,
                                fpregs: last_fpregs,
                                xstate: last_xstate.clone(),
                                simd: last_simd.clone(),
                                exited: None,
                                traces,
                            },
                        };
                    } else if libc::WIFEXITED(status) {
                        let code = libc::WEXITSTATUS(status);
                        child_exited = true;
                        if let Some(pending) = in_syscall.take() {
                            push_trace(
                                &mut traces,
                                &mut truncated_traces,
                                pending.format_entry_only(),
                            );
                        }
                        finalize_traces(&mut traces, truncated_traces);
                        break ExecCompletion {
                            result: Err(format!(
                                "child process exited with code {} (type ':reset' to restart)",
                                code
                            )),
                            regs: last_regs,
                            fpregs: last_fpregs,
                            xstate: last_xstate.clone(),
                            simd: last_simd.clone(),
                            exited: Some(code),
                            traces,
                        };
                    } else if libc::WIFSIGNALED(status) {
                        let sig = libc::WTERMSIG(status);
                        child_exited = true;
                        if let Some(pending) = in_syscall.take() {
                            push_trace(
                                &mut traces,
                                &mut truncated_traces,
                                pending.format_entry_only(),
                            );
                        }
                        finalize_traces(&mut traces, truncated_traces);
                        break ExecCompletion {
                            result: Err(format!(
                                "child process terminated by signal {} (type ':reset' to restart)",
                                format_unix_signal(sig)
                            )),
                            regs: last_regs,
                            fpregs: last_fpregs,
                            xstate: last_xstate.clone(),
                            simd: last_simd.clone(),
                            exited: Some(128 + sig),
                            traces,
                        };
                    } else {
                        if let Some(pending) = in_syscall.take() {
                            push_trace(
                                &mut traces,
                                &mut truncated_traces,
                                pending.format_entry_only(),
                            );
                        }
                        finalize_traces(&mut traces, truncated_traces);
                        break ExecCompletion {
                            result: Err(format!("unexpected waitpid status 0x{:x}", status)),
                            regs: last_regs,
                            fpregs: last_fpregs,
                            xstate: last_xstate.clone(),
                            simd: last_simd.clone(),
                            exited: None,
                            traces,
                        };
                    }
                };

                deliver_completion(comp, sync_done, &shared_completion, &exec_eventfd);
                if child_exited {
                    break;
                }
            }
        }
    }

    if !child_exited && child_pid > 0 {
        // SAFETY: Tracer loop is exiting while `child_pid` is still alive; send `SIGKILL` and reap it to prevent zombies.
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(child_pid, &mut st, 0);
        }
    }
}

fn format_unix_signal(sig: c_int) -> String {
    let name = match sig {
        libc::SIGSEGV => Some("SIGSEGV (segmentation fault / #PF/#GP)"),
        libc::SIGFPE => Some("SIGFPE (arithmetic exception / #DE)"),
        libc::SIGBUS => Some("SIGBUS (bus error / alignment)"),
        libc::SIGILL => Some("SIGILL (illegal instruction / #UD)"),
        libc::SIGTRAP => Some("SIGTRAP (breakpoint / #DB)"),
        libc::SIGABRT => Some("SIGABRT (aborted)"),
        libc::SIGSYS => Some("SIGSYS (bad system call)"),
        libc::SIGPIPE => Some("SIGPIPE (broken pipe)"),
        libc::SIGKILL => Some("SIGKILL"),
        libc::SIGTERM => Some("SIGTERM"),
        _ => None,
    };
    match name {
        Some(label) => format!("{} ({})", label, sig),
        None => sig.to_string(),
    }
}
