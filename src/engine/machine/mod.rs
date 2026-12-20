mod assemble;
mod inspect;
mod simd;
mod snapshot;
#[cfg(test)]
mod tests;

use nu_ansi_term::Color::Yellow;
use std::collections::HashMap;
use unicorn_engine::Unicorn;
use unicorn_engine::unicorn_const::{Prot, SECOND_SCALE, uc_error};

use super::cpu;
use super::nasm_file::{
    StaticFileOp, build_whole_text_source, parse_nasm_file, select_entry_label,
};
use super::native::{ExportedSymbol, NativeEngine, NativeEvent, NativeNotifier};
use super::statics::{
    DirectiveOutcome, SectionKind, StaticLayout, StaticManager, StaticSymbolKind,
    block_ends_with_ret, join_block_lines, leading_label_name,
};

pub use assemble::VerifiedAsm;
pub use inspect::{
    FlagEntry, RegEntry, RegisterSnapshot, StackRow, StackSnapshot, StackWord, WatchValue,
};
pub use simd::{
    HostSimdSupport, KMaskEntry, XmmEntry, XmmSnapshot, YmmEntry, YmmSnapshot, ZmmEntry,
    ZmmSnapshot, ZmmState, format_vec_hex,
};
pub use snapshot::MachineSnapshot;

const UNICORN_TEXT_SIZE: usize = 0x10000;
const UNICORN_RODATA_BASE: u64 = 0x2000_0000;
const UNICORN_DATA_BASE: u64 = 0x2001_0000;
const UNICORN_BSS_BASE: u64 = 0x2002_0000;
const UNICORN_STATIC_SIZE: usize = 0x10000;

#[derive(Debug)]
pub struct NasmFileResult {
    pub entry_label: Option<String>,
    pub entry_address: u64,
    pub code_address: u64,
    pub bytes_len: usize,
    pub exec_error: Option<String>,
}

pub enum StartNasmFileResult {
    Immediate(NasmFileResult),
    Running {
        entry_label: Option<String>,
        entry_address: u64,
        code_address: u64,
        bytes_len: usize,
        handle: RunningExecution,
    },
}

struct PreparedNasmProgram {
    entry_label: Option<String>,
    entry_address: u64,
    code_address: u64,
    bytes: Vec<u8>,
    next_cursor: usize,
}

#[derive(Debug)]
pub enum BlockResult {
    DefinedFunction {
        name: String,
        address: u64,
        bytes_len: usize,
        hex: String,
    },
    Executed {
        label: Option<String>,
        address: u64,
        hex: String,
        exec_error: Option<String>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Unicorn,
    Native,
}

pub enum ExecutionEngine {
    Unicorn(Unicorn<'static, ()>),
    Native(Box<NativeEngine>),
}

#[derive(Debug)]
pub enum MachineError {
    Unsupported,
    Keystone(keystone::Error),
    Unicorn(uc_error),
    Native(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecPoll {
    Running,
    Finished(Result<(), String>),
}

/// Handle for an in-flight non-blocking native execution (used by interactive TUI for live stdin/stdout).
#[derive(Clone, Debug)]
pub struct RunningExecution {
    expected_bp: u64,
    label_to_commit: Option<(String, u64, usize, usize)>,
}

pub enum StartExecResult {
    /// Execution finished synchronously (Unicorn, empty bytes, or completed within fast-path).
    Immediate(Result<(), String>),
    /// Native child process is still running asynchronously; poll with `poll_execution`.
    Running(RunningExecution),
}

pub enum StartBlockResult {
    DefinedFunction {
        name: String,
        address: u64,
        bytes_len: usize,
        hex: String,
    },
    Immediate {
        label: Option<String>,
        address: u64,
        hex: String,
        exec_error: Option<String>,
    },
    Running {
        label: Option<String>,
        address: u64,
        hex: String,
        handle: RunningExecution,
    },
}

pub struct Machine<'a> {
    pub register_map: HashMap<&'a str, i32>,
    pub assembler: keystone::Keystone,
    pub engine: ExecutionEngine,
    pub statics: StaticManager,
    pub text_cursor: usize,
    pub sorted_reg_names: Vec<&'a str>,
    pub byte_size: usize,
    pub previous_reg_value: HashMap<&'a str, u64>,
    previous_xmm: [u128; 16],
    previous_ymm: [[u8; 32]; 16],
    previous_zmm: [[u8; 64]; 32],
    previous_k: [u64; 8],
    previous_mxcsr: u32,
    pub cpu: (cpu::Arch, cpu::Mode),
    pub sp: i32, // stack pointer
    pub fp: i32, // stack frame
    pub sp_name: &'static str,
    pub fp_name: &'static str,
    arch_name: String,
    undo_stack: Vec<MachineSnapshot>,
    unicorn_init: Option<(u64, u64, u64, u64, Prot)>,
    keystone_syntax: Option<String>,
    last_exec_warning: Option<String>,
}

impl<'a> Machine<'a> {
    pub fn new(arch: cpu::Arch, mode: cpu::Mode) -> Result<Self, MachineError> {
        Self::new_with_backend(arch, mode, Backend::Unicorn)
    }

    pub fn new_with_backend(
        arch: cpu::Arch,
        mode: cpu::Mode,
        backend: Backend,
    ) -> Result<Self, MachineError> {
        let assembler = Self::init_keystone(arch, mode)?;
        assembler
            .option(
                keystone::OptionType::SYNTAX,
                keystone::OptionValue::SYNTAX_NASM,
            )
            .map_err(MachineError::Keystone)?;
        let arch_meta = Self::get_arch_meta(arch, mode)?;

        let register_map = arch_meta.register_map();
        let sorted_reg_names = arch_meta.sorted_reg_names();
        let (sp_name, fp_name) = match mode {
            cpu::Mode::Mode32 => ("esp", "ebp"),
            cpu::Mode::Mode64 => ("rsp", "rbp"),
        };

        let (engine, prev_reg_value, static_layout) = match backend {
            Backend::Unicorn => {
                let mut emu = Self::init_unicorn(arch, mode)?;
                // Map static sections (.rodata RO, .data RW, .bss RW) outside default 512 MiB.
                emu.mem_map(UNICORN_RODATA_BASE, UNICORN_STATIC_SIZE as u64, Prot::READ)
                    .map_err(MachineError::Unicorn)?;
                emu.mem_map(
                    UNICORN_DATA_BASE,
                    UNICORN_STATIC_SIZE as u64,
                    Prot::READ | Prot::WRITE,
                )
                .map_err(MachineError::Unicorn)?;
                emu.mem_map(
                    UNICORN_BSS_BASE,
                    UNICORN_STATIC_SIZE as u64,
                    Prot::READ | Prot::WRITE,
                )
                .map_err(MachineError::Unicorn)?;
                let prev = arch_meta.dump_registers(&emu);
                let layout = StaticLayout {
                    rodata_base: UNICORN_RODATA_BASE,
                    rodata_size: UNICORN_STATIC_SIZE,
                    data_base: UNICORN_DATA_BASE,
                    data_size: UNICORN_STATIC_SIZE,
                    bss_base: UNICORN_BSS_BASE,
                    bss_size: UNICORN_STATIC_SIZE,
                };
                (ExecutionEngine::Unicorn(emu), prev, layout)
            }
            Backend::Native => {
                if !matches!((arch, mode), (cpu::Arch::X86, cpu::Mode::Mode64)) {
                    return Err(MachineError::Unsupported);
                }
                let native = NativeEngine::spawn().map_err(MachineError::Native)?;
                let mut prev = HashMap::new();
                for &reg_name in &sorted_reg_names {
                    if reg_name == "end" {
                        continue;
                    }
                    let val = native.reg_read(reg_name).map_err(MachineError::Native)?;
                    prev.insert(reg_name, val);
                }
                let layout = native.static_layout();
                (ExecutionEngine::Native(Box::new(native)), prev, layout)
            }
        };

        let arch_name = Self::get_arch_name(arch, mode)?.to_string();
        let mut machine = Self {
            engine,
            assembler,
            statics: StaticManager::new(static_layout),
            text_cursor: 0,

            register_map,
            sorted_reg_names,
            byte_size: arch_meta.int_size(),
            previous_reg_value: prev_reg_value,
            previous_xmm: [0; 16],
            previous_ymm: [[0; 32]; 16],
            previous_zmm: [[0; 64]; 32],
            previous_k: [0; 8],
            previous_mxcsr: 0x1f80,
            cpu: arch_meta.cpu(),

            sp: arch_meta.sp_reg(),
            fp: arch_meta.fp_reg(),
            sp_name,
            fp_name,
            arch_name,
            undo_stack: Vec::new(),
            unicorn_init: None,
            keystone_syntax: Some("nasm".to_string()),
            last_exec_warning: None,
        };
        if let Ok((xmm, mxcsr)) = machine.read_xmm_state() {
            machine.previous_xmm = xmm;
            machine.previous_mxcsr = mxcsr;
        }
        if machine.supports_ymm()
            && let Ok((ymm, _)) = machine.read_ymm_state()
        {
            machine.previous_ymm = ymm;
        }
        if machine.supports_zmm()
            && let Ok((zmm, k, _)) = machine.read_zmm_state()
        {
            machine.previous_zmm = zmm;
            machine.previous_k = k;
        }
        Ok(machine)
    }

    pub fn new_from_arch(arch_name: &str) -> Result<Self, MachineError> {
        Self::new_from_arch_with_backend(arch_name, Backend::Unicorn)
    }

    pub fn new_from_arch_with_backend(
        arch_name: &str,
        backend: Backend,
    ) -> Result<Self, MachineError> {
        let arch_meta = Self::get_arch_meta_from_name(arch_name)?;
        let cpu = arch_meta.cpu();
        Self::new_with_backend(cpu.0, cpu.1, backend)
    }

    pub fn backend(&self) -> Backend {
        match self.engine {
            ExecutionEngine::Unicorn(_) => Backend::Unicorn,
            ExecutionEngine::Native(_) => Backend::Native,
        }
    }

    pub fn text_base(&self) -> u64 {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => 0,
            ExecutionEngine::Native(native) => native.code_base(),
        }
    }

    pub fn code_address(&self) -> u64 {
        self.text_base() + self.text_cursor as u64
    }

    pub fn mem_map(&mut self, begin: u64, size: u64, prot: Prot) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_map(begin, size, prot)
                .map_err(MachineError::Unicorn),
            ExecutionEngine::Native(_) => Ok(()),
        }
    }

    pub fn reg_read_by_name(&self, reg_name: &str) -> Result<u64, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let &uc_reg = self
                    .register_map
                    .get(reg_name)
                    .ok_or(MachineError::Unsupported)?;
                emu.reg_read(uc_reg).map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => {
                native.reg_read(reg_name).map_err(MachineError::Native)
            }
        }
    }

    pub fn configure_unicorn(
        &mut self,
        sp: u64,
        fp: u64,
        mem_begin: u64,
        mem_size: u64,
        prot: Prot,
    ) -> Result<(), MachineError> {
        self.set_sp(sp)?;
        self.set_fp(fp)?;
        self.mem_map(mem_begin, mem_size, prot)?;
        self.unicorn_init = Some((sp, fp, mem_begin, mem_size, prot));
        Ok(())
    }

    pub fn syntax_name(&self) -> &str {
        self.keystone_syntax.as_deref().unwrap_or("intel")
    }

    pub fn set_syntax_by_name(&mut self, name: &str) -> Result<(), MachineError> {
        let lower = name.to_ascii_lowercase();
        let val = match lower.as_str() {
            "intel" => {
                self.assembler = Self::init_keystone(self.cpu.0, self.cpu.1)?;
                self.keystone_syntax = None;
                return Ok(());
            }
            "att" => keystone::OptionValue::SYNTAX_ATT,
            "gas" => keystone::OptionValue::SYNTAX_GAS,
            "masm" => keystone::OptionValue::SYNTAX_MASM,
            "nasm" => keystone::OptionValue::SYNTAX_NASM,
            _ => return Err(MachineError::Unsupported),
        };
        self.assembler
            .option(keystone::OptionType::SYNTAX, val)
            .map_err(MachineError::Keystone)?;
        self.keystone_syntax = Some(lower);
        Ok(())
    }

    pub fn reg_write_by_name(&mut self, reg_name: &str, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let &uc_reg = self
                    .register_map
                    .get(reg_name)
                    .ok_or(MachineError::Unsupported)?;
                emu.reg_write(uc_reg, value).map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => native
                .reg_write(reg_name, value)
                .map_err(MachineError::Native),
        }
    }

    pub fn read_mem(&self, address: u64, size: usize) -> Result<Vec<u8>, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_read_as_vec(address, size)
                .map_err(MachineError::Unicorn),
            ExecutionEngine::Native(native) => {
                native.read_mem(address, size).map_err(MachineError::Native)
            }
        }
    }

    pub fn write_mem(&mut self, address: u64, data: &[u8]) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.mem_write(address, data).map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => native
                .write_mem(address, data)
                .map_err(MachineError::Native),
        }
    }

    pub fn exports(&self) -> &[ExportedSymbol] {
        match &self.engine {
            ExecutionEngine::Native(native) => native.exports(),
            ExecutionEngine::Unicorn(_) => &[],
        }
    }

    pub fn native_notifier(&self) -> Option<NativeNotifier> {
        match &self.engine {
            ExecutionEngine::Native(native) => Some(native.notifier()),
            ExecutionEngine::Unicorn(_) => None,
        }
    }

    pub fn wait_native_event(&mut self, timeout_ms: Option<u32>) -> Option<NativeEvent> {
        match &mut self.engine {
            ExecutionEngine::Native(native) => native.wait_event(timeout_ms),
            ExecutionEngine::Unicorn(_) => None,
        }
    }

    pub fn drain_child_output(&mut self) -> Vec<u8> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => Vec::new(),
            ExecutionEngine::Native(native) => native.drain_output(),
        }
    }

    pub fn trace_enabled(&self) -> bool {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => false,
            ExecutionEngine::Native(native) => native.trace_enabled(),
        }
    }

    pub fn set_trace_enabled(&mut self, enabled: bool) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => {
                Err("API/syscall tracing is only supported on the native backend".to_string())
            }
            ExecutionEngine::Native(native) => native.set_trace_enabled(enabled),
        }
    }

    pub fn drain_traces(&mut self) -> Vec<String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => Vec::new(),
            ExecutionEngine::Native(native) => native.drain_traces(),
        }
    }

    pub fn write_child_stdin(&self, data: &[u8]) -> Result<usize, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(_) => Err(MachineError::Unsupported),
            ExecutionEngine::Native(native) => {
                native.write_stdin(data).map_err(MachineError::Native)
            }
        }
    }

    pub fn status_summary(&self) -> String {
        let mut s = format!(
            "{:?} {:?} | {:?} | [{}]",
            self.cpu.0,
            self.cpu.1,
            self.backend(),
            self.statics.active_section().label()
        );
        if let ExecutionEngine::Native(native) = &self.engine {
            s.push_str(&format!(
                " (PID {}) | code=0x{:x}",
                native.pid(),
                native.code_base()
            ));
            if let Some(teb) = native.teb_address() {
                s.push_str(&format!(" | TEB(gs)=0x{:x}", teb));
            }
            if let Some(fs_base) = native.fs_base() {
                s.push_str(&format!(" | fs_base=0x{:x}", fs_base));
            }
            s.push_str(&format!(" | SIMD: {}", HostSimdSupport::detect().label()));
            if !native.exports().is_empty() {
                s.push_str(&format!(" | {} APIs", native.exports().len()));
            }
        }
        s
    }

    pub fn write_static_mem(
        &mut self,
        section: SectionKind,
        address: u64,
        data: &[u8],
    ) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .mem_write(address, data)
                .map_err(|e| format!("unicorn mem_write failed: {:?}", e)),
            ExecutionEngine::Native(native) => native.write_static_mem(section, address, data),
        }
    }

    pub fn apply_directive(&mut self, line: &str) -> Result<DirectiveOutcome, String> {
        let outcome = self.statics.try_apply_directive(line)?;
        match &outcome {
            DirectiveOutcome::AllocatedData {
                section,
                address,
                bytes,
                ..
            } => {
                self.write_static_mem(*section, *address, bytes)?;
            }
            DirectiveOutcome::ReservedBss { address, size, .. } => {
                let zeros = vec![0u8; *size];
                self.write_static_mem(SectionKind::Bss, *address, &zeros)?;
            }
            DirectiveOutcome::NotDirective
            | DirectiveOutcome::SectionChanged(_)
            | DirectiveOutcome::DefinedConst { .. } => {}
        }
        Ok(outcome)
    }

    pub fn format_statics(&self) -> Vec<String> {
        let layout = self.statics.layout();
        let mut lines = vec![
            format!(
                "sections: {} = 0x{:016x} (RO) | .data = 0x{:016x} (RW) | .bss = 0x{:016x} (RW)",
                SectionKind::Rodata.label(),
                layout.rodata_base,
                layout.data_base,
                layout.bss_base
            ),
            format!("active  : {}", self.statics.active_section().label()),
        ];
        for sym in self.statics.symbols() {
            match sym.kind {
                StaticSymbolKind::SectionData {
                    section,
                    address,
                    size,
                } => {
                    lines.push(format!(
                        "{:<24} {:<8} addr=0x{:016x} size={} (0x{:x})",
                        sym.name,
                        section.label(),
                        address,
                        size,
                        size
                    ));
                }
                StaticSymbolKind::Constant(val) => {
                    if val < 0 {
                        lines.push(format!(
                            "{:<24} {:<8} value={} (-0x{:x})",
                            sym.name,
                            "equ",
                            val,
                            val.unsigned_abs()
                        ));
                    } else {
                        lines.push(format!(
                            "{:<24} {:<8} value={} (0x{:x})",
                            sym.name, "equ", val, val as u64
                        ));
                    }
                }
            }
        }
        lines
    }

    pub fn print_statics(&self) {
        println!(
            "{}",
            Yellow.paint("----------------- static symbols -----------------")
        );
        for line in self.format_statics() {
            println!("{}", line);
        }
        println!();
    }

    pub(crate) fn init_unicorn(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<Unicorn<'static, ()>, MachineError> {
        Unicorn::new(arch.into(), mode.into()).map_err(MachineError::Unicorn)
    }

    pub(crate) fn init_keystone(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<keystone::Keystone, MachineError> {
        // Serialize Keystone initialization process-wide:
        // 1. Upstream `InitKs()` (`ks.cpp`) uses an unsynchronized `static bool initialized`
        //    to register targets in LLVM's global `TargetRegistry::FirstTarget` linked list.
        //    Concurrent `Keystone::new()` calls at startup race and create a cycle in
        //    `FirstTarget`, causing `GetTarget()` to loop forever.
        // 2. Upstream `MCAsmInfo::MCAsmInfo()` leaves `MCAsmInfo::Radix` uninitialized.
        //    After another `Keystone` instance sets radix=16 via `ks_option` and is dropped,
        //    the allocator can recycle that chunk for a new `MCAsmInfo`, causing a fresh
        //    Intel-mode instance to inherit radix=16. Probe with `mov eax, 10` (`b8 0a ...`
        //    in decimal vs `b8 10 ...` in hex) while holding poisoned instances until a clean
        //    one is allocated.
        static KEYSTONE_INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = KEYSTONE_INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let mut poisoned = Vec::new();
        for _ in 0..64 {
            let ks = keystone::Keystone::new(arch.into(), mode.into())
                .map_err(MachineError::Keystone)?;
            if let Ok(probe) = ks.asm("mov eax, 10".to_string(), 0)
                && probe.bytes == [0xb8, 0x0a, 0x00, 0x00, 0x00]
            {
                return Ok(ks);
            }
            poisoned.push(ks);
        }
        keystone::Keystone::new(arch.into(), mode.into()).map_err(MachineError::Keystone)
    }

    pub(crate) fn get_arch_name(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<&'static str, MachineError> {
        match arch {
            cpu::Arch::X86 => match mode {
                cpu::Mode::Mode32 => Ok("x32"),
                cpu::Mode::Mode64 => Ok("x64"),
                // _ => Err(MachineError::Unsupported),
            },
            // _ => Err(MachineError::Unsupported),
        }
    }

    pub(crate) fn get_arch_meta(
        arch: cpu::Arch,
        mode: cpu::Mode,
    ) -> Result<Box<dyn cpu::ArchMeta>, MachineError> {
        let arch_name = Self::get_arch_name(arch, mode)?;
        Self::get_arch_meta_from_name(arch_name)
    }

    pub(crate) fn get_arch_meta_from_name(
        arch_name: &str,
    ) -> Result<Box<dyn cpu::ArchMeta>, MachineError> {
        match arch_name {
            "x32" => Ok(Box::new(cpu::X32::new(cpu::Arch::X86))),
            "x64" => Ok(Box::new(cpu::X64::new(cpu::Arch::X86))),
            _ => Err(MachineError::Unsupported),
        }
    }

    pub fn set_sp(&mut self, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.reg_write(self.sp, value).map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => native
                .reg_write(self.sp_name, value)
                .map_err(MachineError::Native),
        }
    }
    pub fn set_fp(&mut self, value: u64) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                emu.reg_write(self.fp, value).map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => native
                .reg_write(self.fp_name, value)
                .map_err(MachineError::Native),
        }
    }
}

impl<'a> Machine<'a> {
    pub fn take_exec_warning(&mut self) -> Option<String> {
        self.last_exec_warning.take()
    }

    pub fn write_code_at(&mut self, offset: usize, byte_arr: &[u8]) -> Result<(), String> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                if offset
                    .checked_add(byte_arr.len())
                    .is_none_or(|end| end > UNICORN_TEXT_SIZE)
                {
                    return Err(format!(
                        "code exceeds {} byte .text section",
                        UNICORN_TEXT_SIZE
                    ));
                }
                emu.mem_write(offset as u64, byte_arr)
                    .map_err(|e| format!("unicorn mem_write failed: {:?}", e))
            }
            ExecutionEngine::Native(native) => native.write_code_at(offset, byte_arr),
        }
    }

    pub fn execute_instruction(&mut self, byte_arr: Vec<u8>) -> Result<(), String> {
        self.last_exec_warning = None;
        if byte_arr.is_empty() {
            return Ok(());
        }
        let offset = self.text_cursor;
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let address = offset as u64;
                let end = address + byte_arr.len() as u64;
                emu.mem_write(address, &byte_arr)
                    .map_err(|e| format!("unicorn mem_write failed: {:?}", e))?;
                emu.emu_start(address, end, 10 * SECOND_SCALE, 1000)
                    .map_err(|e| format!("unicorn emulation error: {:?}", e))?;
                if let Ok(pc) = emu.pc_read()
                    && pc != end
                {
                    self.last_exec_warning = Some(format!(
                        "stopped before end at 0x{:x} (target 0x{:x}; hit 1000-instruction / 10s limit or jumped out of range)",
                        pc, end
                    ));
                }
                Ok(())
            }
            ExecutionEngine::Native(native) => native.execute_at(offset, &byte_arr),
        }
    }

    /// Start executing an instruction with a 20ms fast-path.
    /// Fast instructions complete immediately; blocking calls (e.g. `ReadFile` on stdin) return `Running`.
    pub fn start_execute_instruction(&mut self, byte_arr: Vec<u8>) -> StartExecResult {
        if byte_arr.is_empty() {
            self.last_exec_warning = None;
            return StartExecResult::Immediate(Ok(()));
        }
        let offset = self.text_cursor;
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => {
                StartExecResult::Immediate(self.execute_instruction(byte_arr))
            }
            ExecutionEngine::Native(native) => match native.start_execute_at(offset, &byte_arr) {
                Ok(expected_bp) => match native.poll_execute(expected_bp, 20) {
                    ExecPoll::Finished(res) => StartExecResult::Immediate(res),
                    ExecPoll::Running => StartExecResult::Running(RunningExecution {
                        expected_bp,
                        label_to_commit: None,
                    }),
                },
                Err(err) => StartExecResult::Immediate(Err(err)),
            },
        }
    }

    /// Non-blocking poll of an in-flight native execution.
    pub fn poll_execution(&mut self, handle: &RunningExecution, wait_ms: u32) -> ExecPoll {
        let poll = match &mut self.engine {
            ExecutionEngine::Unicorn(_) => ExecPoll::Finished(Ok(())),
            ExecutionEngine::Native(native) => native.poll_execute(handle.expected_bp, wait_ms),
        };
        if matches!(poll, ExecPoll::Finished(_)) {
            self.commit_running_label(handle);
        }
        poll
    }

    /// Interrupt an in-flight native execution (e.g. Ctrl-C during ReadFile or infinite loop).
    pub fn interrupt_execution(&mut self, handle: &RunningExecution) {
        if let ExecutionEngine::Native(native) = &mut self.engine {
            native.interrupt_execute();
        }
        self.commit_running_label(handle);
    }

    pub fn commit_running_label(&mut self, handle: &RunningExecution) {
        if let Some((ref name, entry_addr, len, next_cursor)) = handle.label_to_commit {
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = next_cursor;
        }
    }

    /// Non-blocking variant of `run_text_block` for the interactive TUI.
    pub fn start_text_block(&mut self, lines: &[String]) -> Result<StartBlockResult, String> {
        let source = join_block_lines(lines);
        let primary_label = leading_label_name(lines);
        let is_function = block_ends_with_ret(lines);

        let entry_offset = self.text_cursor;
        let entry_addr = self.code_address();
        let encoded = self.asm_verified(&source, entry_addr)?;
        let hex = encoded.hex;

        if is_function && let Some(name) = primary_label {
            let len = encoded.bytes.len();
            if let Err(err) = self.write_code_at(entry_offset, &encoded.bytes) {
                return Ok(StartBlockResult::Immediate {
                    label: Some(name),
                    address: entry_addr,
                    hex,
                    exec_error: Some(err),
                });
            }
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = (entry_offset + len + 15) & !15;
            Ok(StartBlockResult::DefinedFunction {
                name,
                address: entry_addr,
                bytes_len: len,
                hex,
            })
        } else {
            let len = encoded.bytes.len();
            let next_cursor = (entry_offset + len + 1 + 15) & !15;
            match self.start_execute_instruction(encoded.bytes) {
                StartExecResult::Immediate(res) => {
                    if let Some(ref name) = primary_label {
                        self.statics
                            .define_text_label(name.clone(), entry_addr, len);
                        self.text_cursor = next_cursor;
                    }
                    Ok(StartBlockResult::Immediate {
                        label: primary_label,
                        address: entry_addr,
                        hex,
                        exec_error: res.err(),
                    })
                }
                StartExecResult::Running(mut handle) => {
                    if let Some(ref name) = primary_label {
                        handle.label_to_commit = Some((name.clone(), entry_addr, len, next_cursor));
                    }
                    Ok(StartBlockResult::Running {
                        label: primary_label,
                        address: entry_addr,
                        hex,
                        handle,
                    })
                }
            }
        }
    }

    /// Assemble and either store (function ending in `ret`) or store + execute a multi-line `.text` block.
    pub fn run_text_block(&mut self, lines: &[String]) -> Result<BlockResult, String> {
        let source = join_block_lines(lines);
        let primary_label = leading_label_name(lines);
        let is_function = block_ends_with_ret(lines);

        let entry_offset = self.text_cursor;
        let entry_addr = self.code_address();
        let encoded = self.asm_verified(&source, entry_addr)?;
        let hex = encoded.hex;

        if is_function && let Some(name) = primary_label {
            let len = encoded.bytes.len();
            if let Err(err) = self.write_code_at(entry_offset, &encoded.bytes) {
                return Ok(BlockResult::Executed {
                    label: Some(name),
                    address: entry_addr,
                    hex,
                    exec_error: Some(err),
                });
            }
            self.statics
                .define_text_label(name.clone(), entry_addr, len);
            self.text_cursor = (entry_offset + len + 15) & !15;
            Ok(BlockResult::DefinedFunction {
                name,
                address: entry_addr,
                bytes_len: len,
                hex,
            })
        } else {
            let len = encoded.bytes.len();
            let exec_error = self.execute_instruction(encoded.bytes).err();
            if let Some(ref name) = primary_label {
                self.statics
                    .define_text_label(name.clone(), entry_addr, len);
                self.text_cursor = (entry_offset + len + 1 + 15) & !15;
            }
            Ok(BlockResult::Executed {
                label: primary_label,
                address: entry_addr,
                hex,
                exec_error,
            })
        }
    }

    pub fn write_instruction(&mut self, byte_arr: Vec<u8>) {
        if let Err(err) = self.execute_instruction(byte_arr) {
            println!("execution error: {}", err);
        } else if let Some(warn) = self.take_exec_warning() {
            println!("execution warning: {}", warn);
        }
    }

    fn prepare_nasm_file(
        &mut self,
        source: &str,
        entry_override: Option<&str>,
    ) -> Result<PreparedNasmProgram, String> {
        let parsed = parse_nasm_file(source)?;
        let expected_bits = (self.byte_size * 8) as u32;
        if let Some(bits) = parsed.bits
            && bits != expected_bits
        {
            return Err(format!(
                "file specifies 'bits {}', but machine is {}-bit (pass --arch {})",
                bits,
                expected_bits,
                if bits == 32 { "x32" } else { "x64" }
            ));
        }

        // Apply static section operations (align, standalone labels, directives) before assembling .text.
        let saved_section = self.statics.active_section();
        let static_res = (|| -> Result<(), String> {
            for op in &parsed.static_ops {
                match op {
                    StaticFileOp::SetSection(sec) => {
                        self.statics.set_active_section(*sec);
                    }
                    StaticFileOp::Align { section, align } => {
                        let base_before = match section {
                            SectionKind::Rodata => self
                                .statics
                                .define_section_label(*section, "__align_tmp__".to_string()),
                            SectionKind::Data => self
                                .statics
                                .define_section_label(*section, "__align_tmp__".to_string()),
                            SectionKind::Bss => self
                                .statics
                                .define_section_label(*section, "__align_tmp__".to_string()),
                            SectionKind::Text => 0,
                        };
                        let pad = self.statics.align_section(*section, *align)?;
                        if pad > 0 && *section != SectionKind::Text {
                            let zeros = vec![0u8; pad];
                            self.write_static_mem(*section, base_before, &zeros)?;
                        }
                    }
                    StaticFileOp::StandaloneLabel { section, name } => {
                        self.statics.define_section_label(*section, name.clone());
                    }
                    StaticFileOp::Directive { line, line_no } => match self.apply_directive(line) {
                        Ok(DirectiveOutcome::NotDirective) => {
                            return Err(format!(
                                "unsupported static directive on line {}: '{}'",
                                line_no, line
                            ));
                        }
                        Ok(_) => {}
                        Err(err) => {
                            return Err(format!("line {}: {}", line_no, err));
                        }
                    },
                }
            }
            Ok(())
        })();
        self.statics.set_active_section(SectionKind::Text);
        if let Err(err) = static_res {
            self.statics.set_active_section(saved_section);
            return Err(err);
        }

        // Validate extern symbols after statics are populated.
        let joined_text = parsed.text_lines.join("\n");
        for ext in &parsed.externs {
            let defined_in_text = parsed.text_labels.iter().any(|l| l == ext);
            let defined_in_statics = self.statics.lookup_symbol_u64(ext).is_some();
            let defined_in_exports = self.exports().iter().any(|e| e.name == ext.as_str());
            if !defined_in_text
                && !defined_in_statics
                && !defined_in_exports
                && contains_ident(&joined_text, ext)
            {
                return Err(format!(
                    "unresolved extern symbol '{}' (not exported in current backend)",
                    ext
                ));
            }
        }

        let entry_label = select_entry_label(&parsed, entry_override)?;
        if parsed.text_lines.is_empty() {
            return Ok(PreparedNasmProgram {
                entry_label,
                entry_address: self.code_address(),
                code_address: self.code_address(),
                bytes: Vec::new(),
                next_cursor: self.text_cursor,
            });
        }

        let whole_source =
            build_whole_text_source(&parsed, entry_label.as_deref(), self.byte_size == 8);
        let entry_offset = self.text_cursor;
        let code_address = self.code_address();

        // Temporarily switch to NASM syntax if user is currently in Intel/ATT/GAS.
        let prev_syntax = self.syntax_name().to_string();
        let switched_syntax = if prev_syntax != "nasm" {
            self.set_syntax_by_name("nasm")
                .map_err(|e| format!("failed to switch syntax to nasm: {:?}", e))?;
            true
        } else {
            false
        };
        let encoded_res = self.asm_verified(&whole_source, code_address);
        if switched_syntax {
            let _ = self.set_syntax_by_name(&prev_syntax);
        }
        let encoded = encoded_res?;

        let entry_address = if entry_label.is_some() {
            find_first_call_target(&encoded.bytes, code_address, (self.byte_size * 8) as u32)
                .unwrap_or(code_address)
        } else {
            code_address
        };
        let len = encoded.bytes.len();
        let next_cursor = (entry_offset + len + 1 + 15) & !15;

        Ok(PreparedNasmProgram {
            entry_label,
            entry_address,
            code_address,
            bytes: encoded.bytes,
            next_cursor,
        })
    }

    /// Assemble and execute a whole NASM `.asm` file synchronously.
    pub fn run_nasm_file(
        &mut self,
        source: &str,
        entry_override: Option<&str>,
    ) -> Result<NasmFileResult, String> {
        let prep = self.prepare_nasm_file(source, entry_override)?;
        let bytes_len = prep.bytes.len();
        if bytes_len == 0 {
            return Ok(NasmFileResult {
                entry_label: prep.entry_label,
                entry_address: prep.entry_address,
                code_address: prep.code_address,
                bytes_len: 0,
                exec_error: None,
            });
        }
        let exec_error = self.execute_instruction(prep.bytes).err();
        if let Some(ref name) = prep.entry_label {
            self.statics
                .define_text_label(name.clone(), prep.entry_address, bytes_len);
        }
        self.text_cursor = prep.next_cursor;
        Ok(NasmFileResult {
            entry_label: prep.entry_label,
            entry_address: prep.entry_address,
            code_address: prep.code_address,
            bytes_len,
            exec_error,
        })
    }

    /// Assemble and start executing a whole NASM `.asm` file (non-blocking for interactive TUI).
    pub fn start_nasm_file(
        &mut self,
        source: &str,
        entry_override: Option<&str>,
    ) -> Result<StartNasmFileResult, String> {
        let prep = self.prepare_nasm_file(source, entry_override)?;
        let bytes_len = prep.bytes.len();
        if bytes_len == 0 {
            return Ok(StartNasmFileResult::Immediate(NasmFileResult {
                entry_label: prep.entry_label,
                entry_address: prep.entry_address,
                code_address: prep.code_address,
                bytes_len: 0,
                exec_error: None,
            }));
        }
        match self.start_execute_instruction(prep.bytes) {
            StartExecResult::Immediate(res) => {
                if let Some(ref name) = prep.entry_label {
                    self.statics
                        .define_text_label(name.clone(), prep.entry_address, bytes_len);
                }
                self.text_cursor = prep.next_cursor;
                Ok(StartNasmFileResult::Immediate(NasmFileResult {
                    entry_label: prep.entry_label,
                    entry_address: prep.entry_address,
                    code_address: prep.code_address,
                    bytes_len,
                    exec_error: res.err(),
                }))
            }
            StartExecResult::Running(mut handle) => {
                if let Some(ref name) = prep.entry_label {
                    handle.label_to_commit = Some((
                        name.clone(),
                        prep.entry_address,
                        bytes_len,
                        prep.next_cursor,
                    ));
                }
                Ok(StartNasmFileResult::Running {
                    entry_label: prep.entry_label,
                    entry_address: prep.entry_address,
                    code_address: prep.code_address,
                    bytes_len,
                    handle,
                })
            }
        }
    }
}

fn contains_ident(haystack: &str, ident: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = ident.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + needle.len() == bytes.len()
                || !(bytes[i + needle.len()].is_ascii_alphanumeric()
                    || bytes[i + needle.len()] == b'_');
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn find_first_call_target(bytes: &[u8], base_addr: u64, bitness: u32) -> Option<u64> {
    use iced_x86::{Decoder, DecoderOptions, Mnemonic};
    let mut decoder = Decoder::with_ip(bitness, bytes, base_addr, DecoderOptions::NONE);
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.mnemonic() == Mnemonic::Call {
            return Some(instr.near_branch_target());
        }
    }
    None
}
