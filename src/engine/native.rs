use super::machine::ExecPoll;
use super::statics::{SectionKind, StaticLayout};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use super::native_unix::{EpollEvent, EpollNotifier, NativeUnix64};
#[cfg(all(windows, target_arch = "x86_64"))]
use super::native_win::{IocpEvent, IocpNotifier, NativeWin64};

#[cfg(all(windows, target_arch = "x86_64"))]
pub use super::native_win::ExportedSymbol;

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct ExportedSymbol {
    pub name: &'static str,
    pub dll: &'static str,
    pub target_addr: u64,
    pub trampoline_addr: u64,
}

#[cfg(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64")
))]
pub const NATIVE_SUPPORTED: bool = true;

#[cfg(not(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64")
)))]
pub const NATIVE_SUPPORTED: bool = false;

/// Completion events delivered by the native OS event loop (Windows IOCP or Linux epoll).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeEvent {
    Stdout(Vec<u8>),
    ExecDone(Result<(), String>),
    UserWakeup,
}

/// Thread-safe handle for waking the native OS event loop from a console input thread.
#[derive(Clone)]
pub struct NativeNotifier {
    #[cfg(all(windows, target_arch = "x86_64"))]
    inner: IocpNotifier,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    inner: EpollNotifier,
}

impl NativeNotifier {
    pub fn notify(&self) {
        #[cfg(any(
            all(windows, target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64")
        ))]
        self.inner.notify();
    }
}

/// Unified native x86-64 execution backend (`NativeWin64` on Windows, `NativeUnix64` on Linux, stub elsewhere).
pub struct NativeEngine {
    #[cfg(all(windows, target_arch = "x86_64"))]
    inner: NativeWin64,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    inner: NativeUnix64,
}

#[cfg(all(windows, target_arch = "x86_64"))]
impl NativeEngine {
    pub fn spawn() -> Result<Self, String> {
        NativeWin64::spawn().map(|inner| Self { inner })
    }

    pub fn pid(&self) -> u32 {
        self.inner.pid()
    }

    pub fn code_base(&self) -> u64 {
        self.inner.code_base()
    }

    pub fn static_layout(&self) -> StaticLayout {
        self.inner.static_layout()
    }

    pub fn write_static_mem(
        &self,
        section: SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        self.inner.write_static_mem(section, address, data)
    }

    pub fn teb_address(&self) -> Option<u64> {
        self.inner.teb_address()
    }

    pub fn fs_base(&self) -> Option<u64> {
        None
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        self.inner.exports()
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        self.inner.resolve_symbols(asm_line)
    }

    pub fn notifier(&self) -> NativeNotifier {
        NativeNotifier {
            inner: self.inner.iocp_notifier(),
        }
    }

    pub fn wait_event(&mut self, timeout_ms: Option<u32>) -> Option<NativeEvent> {
        self.inner
            .wait_iocp_event(timeout_ms.unwrap_or(u32::MAX))
            .map(|ev| match ev {
                IocpEvent::Stdout(b) => NativeEvent::Stdout(b),
                IocpEvent::ExecDone(r) => NativeEvent::ExecDone(r),
                IocpEvent::UserWakeup => NativeEvent::UserWakeup,
            })
    }

    pub fn drain_output(&mut self) -> Vec<u8> {
        self.inner.drain_output()
    }

    pub fn trace_enabled(&self) -> bool {
        self.inner.trace_enabled()
    }

    pub fn set_trace_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.inner.set_trace_enabled(enabled)
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        self.inner.drain_traces()
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        self.inner.write_stdin(data)
    }

    pub fn write_code_at(&self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        self.inner.write_code_at(offset, bytes)
    }

    pub fn start_execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<u64, String> {
        self.inner.start_execute_at(offset, bytes)
    }

    pub fn poll_execute(&mut self, expected_bp: u64, wait_ms: u32) -> ExecPoll {
        self.inner.poll_execute(expected_bp, wait_ms)
    }

    pub fn request_interrupt(&self) {
        self.inner.request_interrupt()
    }

    pub fn interrupt_execute(&mut self) {
        self.inner.interrupt_execute()
    }

    pub fn execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        self.inner.execute_at(offset, bytes)
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        self.inner.reg_read(reg_name)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        self.inner.reg_write(reg_name, value)
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        self.inner.read_xmm()
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        self.inner.write_xmm(idx, val)
    }

    pub fn read_ymm(&self) -> ([[u8; 32]; 16], u32) {
        self.inner.read_ymm()
    }

    pub fn write_ymm(&mut self, idx: usize, val: [u8; 32]) -> Result<(), String> {
        self.inner.write_ymm(idx, val)
    }

    pub fn read_zmm(&self) -> ([[u8; 64]; 32], [u64; 8], u32) {
        self.inner.read_zmm()
    }

    pub fn write_zmm(&mut self, idx: usize, val: [u8; 64]) -> Result<(), String> {
        self.inner.write_zmm(idx, val)
    }

    pub fn write_k(&mut self, idx: usize, val: u64) -> Result<(), String> {
        self.inner.write_k(idx, val)
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.inner.write_mxcsr(val)
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        self.inner.read_mem(address, size)
    }

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        self.inner.write_mem(address, data)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl NativeEngine {
    pub fn spawn() -> Result<Self, String> {
        NativeUnix64::spawn().map(|inner| Self { inner })
    }

    pub fn pid(&self) -> u32 {
        self.inner.pid()
    }

    pub fn code_base(&self) -> u64 {
        self.inner.code_base()
    }

    pub fn static_layout(&self) -> StaticLayout {
        self.inner.static_layout()
    }

    pub fn write_static_mem(
        &self,
        section: SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        self.inner.write_static_mem(section, address, data)
    }

    pub fn teb_address(&self) -> Option<u64> {
        None
    }

    pub fn fs_base(&self) -> Option<u64> {
        Some(self.inner.fs_base())
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        &[]
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        asm_line.to_string()
    }

    pub fn notifier(&self) -> NativeNotifier {
        NativeNotifier {
            inner: self.inner.epoll_notifier(),
        }
    }

    pub fn wait_event(&mut self, timeout_ms: Option<u32>) -> Option<NativeEvent> {
        let ms = timeout_ms.map_or(-1, |v| v.min(i32::MAX as u32) as i32);
        self.inner.wait_epoll_event(ms).map(|ev| match ev {
            EpollEvent::Stdout(b) => NativeEvent::Stdout(b),
            EpollEvent::ExecDone(r) => NativeEvent::ExecDone(r),
            EpollEvent::UserWakeup => NativeEvent::UserWakeup,
        })
    }

    pub fn drain_output(&mut self) -> Vec<u8> {
        self.inner.drain_output()
    }

    pub fn trace_enabled(&self) -> bool {
        self.inner.trace_enabled()
    }

    pub fn set_trace_enabled(&mut self, enabled: bool) -> Result<(), String> {
        self.inner.set_trace_enabled(enabled)
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        self.inner.drain_traces()
    }

    pub fn write_stdin(&self, data: &[u8]) -> Result<usize, String> {
        self.inner.write_stdin(data)
    }

    pub fn write_code_at(&self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        self.inner.write_code_at(offset, bytes)
    }

    pub fn start_execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<u64, String> {
        self.inner.start_execute_at(offset, bytes)
    }

    pub fn poll_execute(&mut self, expected_bp: u64, wait_ms: u32) -> ExecPoll {
        self.inner.poll_execute(expected_bp, wait_ms)
    }

    pub fn request_interrupt(&self) {
        self.inner.request_interrupt()
    }

    pub fn interrupt_execute(&mut self) {
        self.inner.interrupt_execute()
    }

    pub fn execute_at(&mut self, offset: usize, bytes: &[u8]) -> Result<(), String> {
        self.inner.execute_at(offset, bytes)
    }

    pub fn reg_read(&self, reg_name: &str) -> Result<u64, String> {
        self.inner.reg_read(reg_name)
    }

    pub fn reg_write(&mut self, reg_name: &str, value: u64) -> Result<(), String> {
        self.inner.reg_write(reg_name, value)
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        self.inner.read_xmm()
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), String> {
        self.inner.write_xmm(idx, val)
    }

    pub fn read_ymm(&self) -> ([[u8; 32]; 16], u32) {
        self.inner.read_ymm()
    }

    pub fn write_ymm(&mut self, idx: usize, val: [u8; 32]) -> Result<(), String> {
        self.inner.write_ymm(idx, val)
    }

    pub fn read_zmm(&self) -> ([[u8; 64]; 32], [u64; 8], u32) {
        self.inner.read_zmm()
    }

    pub fn write_zmm(&mut self, idx: usize, val: [u8; 64]) -> Result<(), String> {
        self.inner.write_zmm(idx, val)
    }

    pub fn write_k(&mut self, idx: usize, val: u64) -> Result<(), String> {
        self.inner.write_k(idx, val)
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), String> {
        self.inner.write_mxcsr(val)
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, String> {
        self.inner.read_mem(address, size)
    }

    pub fn write_mem(&self, address: u64, data: &[u8]) -> Result<(), String> {
        self.inner.write_mem(address, data)
    }
}

#[cfg(not(any(
    all(windows, target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "x86_64")
)))]
#[allow(dead_code)]
impl NativeEngine {
    pub fn spawn() -> Result<Self, String> {
        Err("native backend is only supported on Windows x64 and Linux x64".to_string())
    }

    pub fn pid(&self) -> u32 {
        0
    }

    pub fn code_base(&self) -> u64 {
        0
    }

    pub fn static_layout(&self) -> StaticLayout {
        StaticLayout {
            rodata_base: 0,
            rodata_size: 0,
            data_base: 0,
            data_size: 0,
            bss_base: 0,
            bss_size: 0,
        }
    }

    pub fn write_static_mem(
        &self,
        _section: SectionKind,
        _address: u64,
        _data: &[u8],
    ) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn teb_address(&self) -> Option<u64> {
        None
    }

    pub fn fs_base(&self) -> Option<u64> {
        None
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        &[]
    }

    pub fn resolve_symbols(&self, asm_line: &str) -> String {
        asm_line.to_string()
    }

    pub fn notifier(&self) -> NativeNotifier {
        NativeNotifier {}
    }

    pub fn wait_event(&mut self, _timeout_ms: Option<u32>) -> Option<NativeEvent> {
        None
    }

    pub fn drain_output(&mut self) -> Vec<u8> {
        Vec::new()
    }

    pub fn trace_enabled(&self) -> bool {
        false
    }

    pub fn set_trace_enabled(&mut self, _enabled: bool) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        Vec::new()
    }

    pub fn write_stdin(&self, _data: &[u8]) -> Result<usize, String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn write_code_at(&self, _offset: usize, _bytes: &[u8]) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn start_execute_at(&mut self, _offset: usize, _bytes: &[u8]) -> Result<u64, String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn poll_execute(&mut self, _expected_bp: u64, _wait_ms: u32) -> ExecPoll {
        ExecPoll::Finished(Err(
            "native backend is not supported on this platform".to_string()
        ))
    }

    pub fn request_interrupt(&self) {}

    pub fn interrupt_execute(&mut self) {}

    pub fn execute_at(&mut self, _offset: usize, _bytes: &[u8]) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn reg_read(&self, _reg_name: &str) -> Result<u64, String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn reg_write(&mut self, _reg_name: &str, _value: u64) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn read_xmm(&self) -> ([u128; 16], u32) {
        ([0; 16], 0x1f80)
    }

    pub fn write_xmm(&mut self, _idx: usize, _val: u128) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn read_ymm(&self) -> ([[u8; 32]; 16], u32) {
        ([[0; 32]; 16], 0x1f80)
    }

    pub fn write_ymm(&mut self, _idx: usize, _val: [u8; 32]) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn read_zmm(&self) -> ([[u8; 64]; 32], [u64; 8], u32) {
        ([[0; 64]; 32], [0; 8], 0x1f80)
    }

    pub fn write_zmm(&mut self, _idx: usize, _val: [u8; 64]) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn write_k(&mut self, _idx: usize, _val: u64) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn write_mxcsr(&mut self, _val: u32) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn read_mem(&self, _address: u64, _size: usize) -> Result<Vec<u8>, String> {
        Err("native backend is not supported on this platform".to_string())
    }

    pub fn write_mem(&self, _address: u64, _data: &[u8]) -> Result<(), String> {
        Err("native backend is not supported on this platform".to_string())
    }
}
