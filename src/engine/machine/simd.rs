use iced_x86::{EncodingKind, OpKind};
use nu_ansi_term::Color::{Blue, Yellow};
use unicorn_engine::RegisterX86;

use super::{Backend, ExecutionEngine, Machine, MachineError};

#[derive(Clone, Debug)]
pub struct XmmEntry {
    pub name: &'static str,
    pub value: u128,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct XmmSnapshot {
    pub regs: Vec<XmmEntry>,
    pub mxcsr: u32,
    pub mxcsr_changed: bool,
}

#[derive(Clone, Debug)]
pub struct YmmEntry {
    pub name: &'static str,
    pub value: [u8; 32],
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct YmmSnapshot {
    pub regs: Vec<YmmEntry>,
    pub mxcsr: u32,
    pub mxcsr_changed: bool,
}

#[derive(Clone, Debug)]
pub struct ZmmEntry {
    pub name: &'static str,
    pub value: [u8; 64],
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct KMaskEntry {
    pub name: &'static str,
    pub value: u64,
    pub changed: bool,
}

pub type ZmmState = ([[u8; 64]; 32], [u64; 8], u32);

#[derive(Clone, Debug)]
pub struct ZmmSnapshot {
    pub regs: Vec<ZmmEntry>,
    pub k_regs: Vec<KMaskEntry>,
    pub mxcsr: u32,
    pub mxcsr_changed: bool,
}

pub(super) const YMM_NAMES: [&str; 16] = [
    "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7", "ymm8", "ymm9", "ymm10",
    "ymm11", "ymm12", "ymm13", "ymm14", "ymm15",
];

pub(super) const ZMM_NAMES: [&str; 32] = [
    "zmm0", "zmm1", "zmm2", "zmm3", "zmm4", "zmm5", "zmm6", "zmm7", "zmm8", "zmm9", "zmm10",
    "zmm11", "zmm12", "zmm13", "zmm14", "zmm15", "zmm16", "zmm17", "zmm18", "zmm19", "zmm20",
    "zmm21", "zmm22", "zmm23", "zmm24", "zmm25", "zmm26", "zmm27", "zmm28", "zmm29", "zmm30",
    "zmm31",
];

pub(super) const K_NAMES: [&str; 8] = ["k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"];

const UNICORN_YMM_REGS: [RegisterX86; 16] = [
    RegisterX86::YMM0,
    RegisterX86::YMM1,
    RegisterX86::YMM2,
    RegisterX86::YMM3,
    RegisterX86::YMM4,
    RegisterX86::YMM5,
    RegisterX86::YMM6,
    RegisterX86::YMM7,
    RegisterX86::YMM8,
    RegisterX86::YMM9,
    RegisterX86::YMM10,
    RegisterX86::YMM11,
    RegisterX86::YMM12,
    RegisterX86::YMM13,
    RegisterX86::YMM14,
    RegisterX86::YMM15,
];

const UNICORN_ZMM_REGS: [RegisterX86; 32] = [
    RegisterX86::ZMM0,
    RegisterX86::ZMM1,
    RegisterX86::ZMM2,
    RegisterX86::ZMM3,
    RegisterX86::ZMM4,
    RegisterX86::ZMM5,
    RegisterX86::ZMM6,
    RegisterX86::ZMM7,
    RegisterX86::ZMM8,
    RegisterX86::ZMM9,
    RegisterX86::ZMM10,
    RegisterX86::ZMM11,
    RegisterX86::ZMM12,
    RegisterX86::ZMM13,
    RegisterX86::ZMM14,
    RegisterX86::ZMM15,
    RegisterX86::ZMM16,
    RegisterX86::ZMM17,
    RegisterX86::ZMM18,
    RegisterX86::ZMM19,
    RegisterX86::ZMM20,
    RegisterX86::ZMM21,
    RegisterX86::ZMM22,
    RegisterX86::ZMM23,
    RegisterX86::ZMM24,
    RegisterX86::ZMM25,
    RegisterX86::ZMM26,
    RegisterX86::ZMM27,
    RegisterX86::ZMM28,
    RegisterX86::ZMM29,
    RegisterX86::ZMM30,
    RegisterX86::ZMM31,
];

/// Format a little-endian SIMD register byte slice as big-endian hex grouped in 128-bit lanes (`_`).
pub fn format_vec_hex(bytes_le: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes_le.len() * 2 + bytes_le.len() / 16);
    out.push_str("0x");
    let lanes = bytes_le.len() / 16;
    for lane_idx in (0..lanes).rev() {
        if lane_idx + 1 < lanes {
            out.push('_');
        }
        let lane = &bytes_le[lane_idx * 16..(lane_idx + 1) * 16];
        for &b in lane.iter().rev() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{:02x}", b);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSimdSupport {
    pub avx: bool,
    pub avx512: bool,
}

impl HostSimdSupport {
    pub fn detect() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            Self {
                avx: std::is_x86_feature_detected!("avx"),
                avx512: std::is_x86_feature_detected!("avx512f"),
            }
        }
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        {
            Self {
                avx: false,
                avx512: false,
            }
        }
    }

    pub fn label(self) -> &'static str {
        if self.avx512 {
            "AVX-512"
        } else if self.avx {
            "AVX"
        } else {
            "SSE2"
        }
    }
}

pub(super) const XMM_NAMES: [&str; 16] = [
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10",
    "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
];

const UNICORN_XMM_REGS: [RegisterX86; 16] = [
    RegisterX86::XMM0,
    RegisterX86::XMM1,
    RegisterX86::XMM2,
    RegisterX86::XMM3,
    RegisterX86::XMM4,
    RegisterX86::XMM5,
    RegisterX86::XMM6,
    RegisterX86::XMM7,
    RegisterX86::XMM8,
    RegisterX86::XMM9,
    RegisterX86::XMM10,
    RegisterX86::XMM11,
    RegisterX86::XMM12,
    RegisterX86::XMM13,
    RegisterX86::XMM14,
    RegisterX86::XMM15,
];

impl<'a> Machine<'a> {
    pub fn xmm_count(&self) -> usize {
        if self.byte_size == 8 { 16 } else { 8 }
    }

    pub fn supports_ymm(&self) -> bool {
        match self.backend() {
            Backend::Unicorn => true,
            Backend::Native => HostSimdSupport::detect().avx,
        }
    }

    pub fn supports_zmm(&self) -> bool {
        match self.backend() {
            Backend::Unicorn => self.byte_size == 8,
            Backend::Native => HostSimdSupport::detect().avx512,
        }
    }

    pub fn read_ymm_state(&self) -> Result<([[u8; 32]; 16], u32), MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let mut regs = [[0u8; 32]; 16];
                let count = self.xmm_count();
                for (i, reg) in UNICORN_YMM_REGS.iter().take(count).enumerate() {
                    let raw = emu.reg_read_long(*reg).map_err(MachineError::Unicorn)?;
                    let n = raw.len().min(32);
                    regs[i][..n].copy_from_slice(&raw[..n]);
                }
                let mxcsr = emu
                    .reg_read(RegisterX86::MXCSR)
                    .map_err(MachineError::Unicorn)? as u32;
                Ok((regs, mxcsr))
            }
            ExecutionEngine::Native(native) => Ok(native.read_ymm()),
        }
    }

    pub fn write_ymm(&mut self, idx: usize, val: [u8; 32]) -> Result<(), MachineError> {
        if idx >= self.xmm_count() || !self.supports_ymm() {
            return Err(MachineError::Unsupported);
        }
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .reg_write_long(UNICORN_YMM_REGS[idx], &val)
                .map_err(MachineError::Unicorn),
            ExecutionEngine::Native(native) => {
                native.write_ymm(idx, val).map_err(MachineError::Native)
            }
        }
    }

    pub fn read_zmm_state(&self) -> Result<ZmmState, MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let mut regs = [[0u8; 64]; 32];
                for (i, reg) in UNICORN_ZMM_REGS.iter().enumerate() {
                    let raw = emu.reg_read_long(*reg).map_err(MachineError::Unicorn)?;
                    let n = raw.len().min(64);
                    regs[i][..n].copy_from_slice(&raw[..n]);
                }
                let mxcsr = emu
                    .reg_read(RegisterX86::MXCSR)
                    .map_err(MachineError::Unicorn)? as u32;
                Ok((regs, [0u64; 8], mxcsr))
            }
            ExecutionEngine::Native(native) => Ok(native.read_zmm()),
        }
    }

    pub fn write_zmm(&mut self, idx: usize, val: [u8; 64]) -> Result<(), MachineError> {
        if idx >= 32 || !self.supports_zmm() {
            return Err(MachineError::Unsupported);
        }
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .reg_write_long(UNICORN_ZMM_REGS[idx], &val)
                .map_err(MachineError::Unicorn),
            ExecutionEngine::Native(native) => {
                native.write_zmm(idx, val).map_err(MachineError::Native)
            }
        }
    }

    pub fn write_k(&mut self, idx: usize, val: u64) -> Result<(), MachineError> {
        if idx >= 8 || !self.supports_zmm() {
            return Err(MachineError::Unsupported);
        }
        match &mut self.engine {
            ExecutionEngine::Unicorn(_) => Err(MachineError::Unsupported),
            ExecutionEngine::Native(native) => {
                native.write_k(idx, val).map_err(MachineError::Native)
            }
        }
    }

    pub fn capture_ymm(&mut self) -> YmmSnapshot {
        let count = self.xmm_count();
        let (vals, mxcsr) = self.read_ymm_state().unwrap_or(([[0; 32]; 16], 0));
        let mut regs = Vec::with_capacity(count);
        for i in 0..count {
            let value = vals[i];
            let changed = self.previous_ymm[i] != value;
            regs.push(YmmEntry {
                name: YMM_NAMES[i],
                value,
                changed,
            });
        }
        let mxcsr_changed = self.previous_mxcsr != mxcsr;
        self.previous_ymm = vals;
        self.previous_mxcsr = mxcsr;
        YmmSnapshot {
            regs,
            mxcsr,
            mxcsr_changed,
        }
    }

    pub fn print_ymm(&mut self) {
        if let Some(msg) = self.unsupported_simd_command_message(":ymm") {
            println!("{}", msg);
            return;
        }
        let snap = self.capture_ymm();
        println!(
            "{}",
            Yellow.paint("----------------- avx / ymm context -----------------")
        );
        for entry in &snap.regs {
            let val_str = format_vec_hex(&entry.value);
            if entry.changed {
                println!("{:<5} : {}", entry.name, Blue.paint(val_str));
            } else {
                println!("{:<5} : {}", entry.name, val_str);
            }
        }
        let mxcsr_str = format!("0x{:08x}", snap.mxcsr);
        if snap.mxcsr_changed {
            print!("mxcsr : {}  ", Blue.paint(mxcsr_str));
        } else {
            print!("mxcsr : {}  ", mxcsr_str);
        }
        for (name, bit) in [
            ("ie", 0),
            ("de", 1),
            ("ze", 2),
            ("oe", 3),
            ("ue", 4),
            ("pe", 5),
        ] {
            let set = (snap.mxcsr >> bit) & 1;
            if set == 1 {
                print!("{} ", Blue.paint(format!("{}(1)", name)));
            } else {
                print!("{}(0) ", name);
            }
        }
        println!("\n");
    }

    pub fn capture_zmm(&mut self) -> ZmmSnapshot {
        let (vals, k_vals, mxcsr) = self.read_zmm_state().unwrap_or(([[0; 64]; 32], [0; 8], 0));
        let mut regs = Vec::with_capacity(32);
        for i in 0..32 {
            let value = vals[i];
            let changed = self.previous_zmm[i] != value;
            regs.push(ZmmEntry {
                name: ZMM_NAMES[i],
                value,
                changed,
            });
        }
        let mut k_regs = Vec::with_capacity(8);
        for i in 0..8 {
            let value = k_vals[i];
            let changed = self.previous_k[i] != value;
            k_regs.push(KMaskEntry {
                name: K_NAMES[i],
                value,
                changed,
            });
        }
        let mxcsr_changed = self.previous_mxcsr != mxcsr;
        self.previous_zmm = vals;
        self.previous_k = k_vals;
        self.previous_mxcsr = mxcsr;
        ZmmSnapshot {
            regs,
            k_regs,
            mxcsr,
            mxcsr_changed,
        }
    }

    pub fn print_zmm(&mut self) {
        if let Some(msg) = self.unsupported_simd_command_message(":zmm") {
            println!("{}", msg);
            return;
        }
        let snap = self.capture_zmm();
        println!(
            "{}",
            Yellow.paint("----------------- avx-512 / zmm context -----------------")
        );
        for entry in &snap.regs {
            let val_str = format_vec_hex(&entry.value);
            if entry.changed {
                println!("{:<5} : {}", entry.name, Blue.paint(val_str));
            } else {
                println!("{:<5} : {}", entry.name, val_str);
            }
        }
        for k in &snap.k_regs {
            let val_str = format!("0x{:016x}", k.value);
            if k.changed {
                print!("{} : {}  ", k.name, Blue.paint(val_str));
            } else {
                print!("{} : {}  ", k.name, val_str);
            }
        }
        println!();
        let mxcsr_str = format!("0x{:08x}", snap.mxcsr);
        if snap.mxcsr_changed {
            print!("mxcsr : {}  ", Blue.paint(mxcsr_str));
        } else {
            print!("mxcsr : {}  ", mxcsr_str);
        }
        for (name, bit) in [
            ("ie", 0),
            ("de", 1),
            ("ze", 2),
            ("oe", 3),
            ("ue", 4),
            ("pe", 5),
        ] {
            let set = (snap.mxcsr >> bit) & 1;
            if set == 1 {
                print!("{} ", Blue.paint(format!("{}(1)", name)));
            } else {
                print!("{}(0) ", name);
            }
        }
        println!("\n");
    }

    pub fn read_xmm_state(&self) -> Result<([u128; 16], u32), MachineError> {
        match &self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let mut regs = [0u128; 16];
                let count = self.xmm_count();
                for (i, reg) in UNICORN_XMM_REGS.iter().take(count).enumerate() {
                    let raw = emu.reg_read_long(*reg).map_err(MachineError::Unicorn)?;
                    let mut buf = [0u8; 16];
                    let n = raw.len().min(16);
                    buf[..n].copy_from_slice(&raw[..n]);
                    regs[i] = u128::from_le_bytes(buf);
                }
                let mxcsr = emu
                    .reg_read(RegisterX86::MXCSR)
                    .map_err(MachineError::Unicorn)? as u32;
                Ok((regs, mxcsr))
            }
            ExecutionEngine::Native(native) => Ok(native.read_xmm()),
        }
    }

    pub fn write_xmm(&mut self, idx: usize, val: u128) -> Result<(), MachineError> {
        if idx >= self.xmm_count() {
            return Err(MachineError::Unsupported);
        }
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => {
                let buf = val.to_le_bytes();
                emu.reg_write_long(UNICORN_XMM_REGS[idx], &buf)
                    .map_err(MachineError::Unicorn)
            }
            ExecutionEngine::Native(native) => {
                native.write_xmm(idx, val).map_err(MachineError::Native)
            }
        }
    }

    pub fn write_mxcsr(&mut self, val: u32) -> Result<(), MachineError> {
        match &mut self.engine {
            ExecutionEngine::Unicorn(emu) => emu
                .reg_write(RegisterX86::MXCSR, val as u64)
                .map_err(MachineError::Unicorn),
            ExecutionEngine::Native(native) => {
                native.write_mxcsr(val).map_err(MachineError::Native)
            }
        }
    }

    pub fn capture_xmm(&mut self) -> XmmSnapshot {
        let count = self.xmm_count();
        let (vals, mxcsr) = self.read_xmm_state().unwrap_or(([0; 16], 0));
        let mut regs = Vec::with_capacity(count);
        for i in 0..count {
            let value = vals[i];
            let changed = self.previous_xmm[i] != value;
            regs.push(XmmEntry {
                name: XMM_NAMES[i],
                value,
                changed,
            });
        }
        let mxcsr_changed = self.previous_mxcsr != mxcsr;
        self.previous_xmm = vals;
        self.previous_mxcsr = mxcsr;
        XmmSnapshot {
            regs,
            mxcsr,
            mxcsr_changed,
        }
    }

    pub fn print_xmm(&mut self) {
        let snap = self.capture_xmm();
        println!(
            "{}",
            Yellow.paint("----------------- sse / xmm context -----------------")
        );
        for pair in snap.regs.chunks(2) {
            for entry in pair {
                let val_str = format!("0x{:032x}", entry.value);
                if entry.changed {
                    print!("{:<5} : {}  ", entry.name, Blue.paint(val_str));
                } else {
                    print!("{:<5} : {}  ", entry.name, val_str);
                }
            }
            println!();
        }
        let mxcsr_str = format!("0x{:08x}", snap.mxcsr);
        if snap.mxcsr_changed {
            print!("mxcsr : {}  ", Blue.paint(mxcsr_str));
        } else {
            print!("mxcsr : {}  ", mxcsr_str);
        }
        for (name, bit) in [
            ("ie", 0),
            ("de", 1),
            ("ze", 2),
            ("oe", 3),
            ("ue", 4),
            ("pe", 5),
        ] {
            let set = (snap.mxcsr >> bit) & 1;
            if set == 1 {
                print!("{} ", Blue.paint(format!("{}(1)", name)));
            } else {
                print!("{}(0) ", name);
            }
        }
        println!("\n");
    }

    pub fn unsupported_simd_command_message(&self, cmd: &str) -> Option<String> {
        let lower = cmd.to_ascii_lowercase();
        if lower == ":ymm" && !self.supports_ymm() {
            return Some(
                "':ymm' requires x86-64-v3 / AVX, which is not supported by this host CPU/OS in native backend; use ':xmm' or --backend unicorn"
                    .to_string(),
            );
        }
        if lower == ":zmm" && !self.supports_zmm() {
            return Some(
                "':zmm' requires x86-64-v4 / AVX-512 (x64), which is not supported by this host CPU/OS in native backend; use ':xmm' or --backend unicorn"
                    .to_string(),
            );
        }
        None
    }
}

pub(super) fn parse_vec_literal<const N: usize>(token: &str) -> Result<[u8; N], String> {
    let t = token.trim();
    if t.is_empty() {
        return Err(format!("empty {}-bit literal", N * 8));
    }
    let clean = t.replace('_', "");
    let lower = clean.to_ascii_lowercase();
    let hex_str = if let Some(h) = lower.strip_prefix("0x") {
        h.to_string()
    } else if let Ok(v) = clean.parse::<u128>() {
        format!("{:x}", v)
    } else {
        return Err(format!(
            "invalid {}-bit literal '{}' (use 0x... hex)",
            N * 8,
            token
        ));
    };
    if hex_str.is_empty() || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid {}-bit hex value '{}'", N * 8, token));
    }
    if hex_str.len() > N * 2 {
        return Err(format!(
            "hex value '{}' exceeds {} bits ({} hex digits)",
            token,
            N * 8,
            N * 2
        ));
    }
    let padded = if hex_str.len() % 2 == 1 {
        format!("0{}", hex_str)
    } else {
        hex_str
    };
    let raw_be =
        hex::decode(&padded).map_err(|_| format!("invalid {}-bit hex value '{}'", N * 8, token))?;
    let mut out = [0u8; N];
    // Convert big-endian parsed bytes into little-endian fixed array.
    for (i, &b) in raw_be.iter().rev().enumerate() {
        out[i] = b;
    }
    Ok(out)
}

pub(super) fn parse_u128_literal(token: &str) -> Result<u128, String> {
    let t = token.trim();
    if t.is_empty() {
        return Err("empty 128-bit literal".to_string());
    }
    let clean = t.replace('_', "");
    let lower = clean.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return u128::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid 128-bit hex value '{}'", token));
    }
    clean
        .parse::<u128>()
        .map_err(|_| format!("invalid 128-bit value '{}'", token))
}

pub(super) fn check_native_simd_support(
    instr: &iced_x86::Instruction,
    simd: HostSimdSupport,
) -> Result<(), String> {
    let mut uses_zmm_or_evex = instr.encoding() == EncodingKind::EVEX;
    let mut uses_ymm_or_vex = instr.encoding() == EncodingKind::VEX;
    for i in 0..instr.op_count() {
        if instr.op_kind(i) == OpKind::Register {
            let reg = instr.op_register(i);
            if reg.is_zmm() || reg.is_k() {
                uses_zmm_or_evex = true;
            }
            if reg.is_ymm() {
                uses_ymm_or_vex = true;
            }
        }
    }
    if uses_zmm_or_evex && !simd.avx512 {
        return Err(
            "instruction requires AVX-512/ZMM (x86-64-v4), which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate"
                .to_string(),
        );
    }
    if uses_ymm_or_vex && !simd.avx {
        return Err(
            "instruction requires AVX/YMM (x86-64-v3), which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate"
                .to_string(),
        );
    }
    Ok(())
}
