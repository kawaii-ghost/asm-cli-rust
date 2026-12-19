use std::collections::HashMap;

use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use nu_ansi_term::Color::{Blue, Purple, Yellow};

use super::super::native::ExportedSymbol;
use super::super::statics::{SectionKind, StaticSymbolKind};
use super::simd::{
    HostSimdSupport, K_NAMES, XMM_NAMES, YMM_NAMES, ZMM_NAMES, format_vec_hex, parse_u128_literal,
    parse_vec_literal,
};
use super::{Backend, ExecutionEngine, Machine, UNICORN_TEXT_SIZE};

#[derive(Clone, Debug)]
pub struct RegEntry {
    pub name: String,
    pub value: u64,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct FlagEntry {
    pub name: &'static str,
    pub set: bool,
}

#[derive(Clone, Debug)]
pub struct RegisterSnapshot {
    pub rows: Vec<Vec<RegEntry>>,
    pub flags: Vec<FlagEntry>,
    pub byte_size: usize,
}

#[derive(Clone, Debug)]
pub struct WatchValue {
    pub expr: String,
    pub display: String,
    pub raw: Option<u64>,
    pub changed: bool,
}

#[derive(Clone, Debug)]
pub struct StackWord {
    pub hex: String,
    pub is_sp: bool,
    pub is_bp: bool,
}

#[derive(Clone, Debug)]
pub struct StackRow {
    pub address: u64,
    pub has_sp: bool,
    pub has_bp: bool,
    pub words: Vec<StackWord>,
    pub annotations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct StackSnapshot {
    pub rows: Vec<StackRow>,
    pub byte_size: usize,
    pub error: Option<String>,
}

impl<'a> Machine<'a> {
    pub fn evaluate_watch_expr(&self, expr: &str) -> Result<(u64, String), String> {
        let t = expr.trim();
        if t.is_empty() {
            return Err("empty watch expression".to_string());
        }
        let val = if let Some(inner) = t
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .or_else(|| t.strip_prefix('*'))
        {
            let addr = self.resolve_expr_u64(inner)?;
            let bytes = self
                .read_mem(addr, self.byte_size)
                .map_err(|e| format!("failed to read memory at 0x{:x}: {:?}", addr, e))?;
            match self.byte_size {
                4 => u32::from_le_bytes(bytes.try_into().map_err(|_| "short read".to_string())?)
                    as u64,
                8 => u64::from_le_bytes(bytes.try_into().map_err(|_| "short read".to_string())?),
                _ => return Err("unsupported word size".to_string()),
            }
        } else {
            self.resolve_expr_u64(t)?
        };
        let hex_val = match self.byte_size {
            4 => format!("0x{:08x}", val),
            _ => format!("0x{:016x}", val),
        };
        let display = if let Some(ann) = self.annotate_address(val) {
            format!("{} ({})", hex_val, ann)
        } else {
            hex_val
        };
        Ok((val, display))
    }

    pub fn resolve_expr_u64(&self, token: &str) -> Result<u64, String> {
        let t = token.trim();
        if t.is_empty() {
            return Err("empty expression".to_string());
        }
        let lower = t.to_ascii_lowercase();
        if self.register_map.contains_key(lower.as_str()) {
            return self
                .reg_read_by_name(&lower)
                .map_err(|e| format!("failed to read register {}: {:?}", lower, e));
        }
        if let Some(val) = self.statics.lookup_symbol_u64(t) {
            return Ok(val);
        }
        if let Some(sym) = self.exports().iter().find(|s| s.name == t) {
            return Ok(sym.target_addr);
        }
        let clean = t.replace('_', "");
        let lower_clean = clean.to_ascii_lowercase();
        if let Some(hex) = lower_clean.strip_prefix("0x") {
            return u64::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid hex value '{}'", token));
        }
        if let Ok(v) = clean.parse::<i64>() {
            return Ok(v as u64);
        }
        if let Ok(v) = clean.parse::<u64>() {
            return Ok(v);
        }
        Err(format!("unknown symbol or invalid address '{}'", token))
    }

    pub fn annotate_address(&self, addr: u64) -> Option<String> {
        if addr == 0 {
            return None;
        }
        for sym in self.statics.symbols() {
            if let StaticSymbolKind::SectionData { address, size, .. } = sym.kind {
                if addr == address {
                    return Some(sym.name.clone());
                }
                if addr > address && addr < address + size as u64 {
                    return Some(format!("{}+0x{:x}", sym.name, addr - address));
                }
            }
        }
        {
            let exports = self.exports();
            if !exports.is_empty() {
                if let Some(sym) = exports.iter().find(|s| s.trampoline_addr == addr) {
                    return Some(format!("stub!{}", sym.name));
                }
                let mut best: Option<(&ExportedSymbol, u64)> = None;
                for sym in exports {
                    if sym.target_addr <= addr {
                        let off = addr - sym.target_addr;
                        if off <= 0x4000 && best.is_none_or(|(_, b)| off < b) {
                            best = Some((sym, off));
                        }
                    }
                }
                if let Some((sym, off)) = best {
                    let dll = sym.dll.trim_end_matches(".dll");
                    if off == 0 {
                        return Some(format!("{}!{}", dll, sym.name));
                    }
                    return Some(format!("{}!{}+0x{:x}", dll, sym.name, off));
                }
            }
        }
        let text_base = self.text_base();
        let text_size = if self.backend() == Backend::Unicorn {
            UNICORN_TEXT_SIZE as u64
        } else {
            0x10000
        };
        if addr >= text_base && addr < text_base + text_size {
            return Some(format!("[.text+0x{:x}]", addr - text_base));
        }
        let layout = self.statics.layout();
        for (label, base, size) in [
            (
                SectionKind::Rodata.label(),
                layout.rodata_base,
                layout.rodata_size as u64,
            ),
            (".data", layout.data_base, layout.data_size as u64),
            (".bss", layout.bss_base, layout.bss_size as u64),
        ] {
            if addr >= base && addr < base + size {
                return Some(format!("[{}+0x{:x}]", label, addr - base));
            }
        }
        if let Ok(sp) = self.reg_read_by_name(self.sp_name) {
            let diff = addr.abs_diff(sp);
            if diff <= 0x2000 {
                return Some("[stack]".to_string());
            }
        }
        None
    }

    pub fn format_mem_dump(&self, addr: u64, len: usize) -> Result<Vec<String>, String> {
        let len = len.clamp(1, 1024);
        let data = self
            .read_mem(addr, len)
            .map_err(|e| format!("failed to read memory at 0x{:016x}: {:?}", addr, e))?;
        let mut lines = Vec::new();
        let header_ann = self
            .annotate_address(addr)
            .map(|a| format!("  ; {}", a))
            .unwrap_or_default();
        lines.push(format!(
            "mem @ 0x{:016x} ({} bytes){}",
            addr, len, header_ann
        ));
        for (row_idx, chunk) in data.chunks(16).enumerate() {
            let row_addr = addr + (row_idx * 16) as u64;
            let mut hex_part = String::with_capacity(48);
            let mut ascii_part = String::with_capacity(16);
            for i in 0..16 {
                if let Some(&b) = chunk.get(i) {
                    hex_part.push_str(&format!("{:02x} ", b));
                    let ch = if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    };
                    ascii_part.push(ch);
                } else {
                    hex_part.push_str("   ");
                }
            }
            lines.push(format!(
                "0x{:016x}: {} |{}|",
                row_addr, hex_part, ascii_part
            ));
        }
        Ok(lines)
    }

    pub fn format_disasm(&self, addr: u64, count: usize) -> Result<Vec<String>, String> {
        let count = count.clamp(1, 64);
        let max_bytes = (count * 15).min(1024);
        let mut data = None;
        for try_size in [max_bytes, 256, 64, 16] {
            let sz = try_size.min(max_bytes);
            if let Ok(buf) = self.read_mem(addr, sz) {
                data = Some(buf);
                break;
            }
        }
        let Some(bytes) = data else {
            return Err(format!("failed to read memory at 0x{:016x}", addr));
        };
        let bitness = (self.byte_size * 8) as u32;
        let mut decoder = Decoder::with_ip(bitness, &bytes, addr, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut lines = Vec::new();
        for _ in 0..count {
            if !decoder.can_decode() {
                break;
            }
            let instr = decoder.decode();
            let ip = instr.ip();
            let start = (ip - addr) as usize;
            let end = (start + instr.len()).min(bytes.len());
            let hex_bytes = hex::encode(&bytes[start..end]);
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            let ann = self
                .annotate_address(ip)
                .map(|a| format!("  ; {}", a))
                .unwrap_or_default();
            lines.push(format!("0x{:016x}  {:<22}  {}{}", ip, hex_bytes, text, ann));
            if instr.is_invalid() {
                break;
            }
        }
        Ok(lines)
    }

    pub fn write_reg_from_str(&mut self, name: &str, value_str: &str) -> Result<String, String> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("xmm") {
            let idx: usize = rest
                .parse()
                .map_err(|_| format!("unknown xmm register '{}'", name))?;
            if idx >= self.xmm_count() {
                return Err(format!(
                    "register '{}' not available in current architecture",
                    lower
                ));
            }
            let val = parse_u128_literal(value_str)?;
            self.write_xmm(idx, val)
                .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
            return Ok(format!("{} = 0x{:032x}", lower, val));
        }
        if let Some(rest) = lower.strip_prefix("ymm") {
            if !self.supports_ymm() {
                return Err(format!(
                    "register '{}' requires x86-64-v3 / AVX, which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate",
                    lower
                ));
            }
            let idx: usize = rest
                .parse()
                .map_err(|_| format!("unknown ymm register '{}'", name))?;
            if idx >= self.xmm_count() {
                return Err(format!(
                    "register '{}' not available in current architecture",
                    lower
                ));
            }
            let val = parse_vec_literal::<32>(value_str)?;
            self.write_ymm(idx, val)
                .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
            return Ok(format!("{} = {}", lower, format_vec_hex(&val)));
        }
        if let Some(rest) = lower.strip_prefix("zmm") {
            if !self.supports_zmm() {
                return Err(format!(
                    "register '{}' requires x86-64-v4 / AVX-512, which is not supported by this host CPU/OS in native backend; use --backend unicorn to emulate",
                    lower
                ));
            }
            let idx: usize = rest
                .parse()
                .map_err(|_| format!("unknown zmm register '{}'", name))?;
            if idx >= 32 {
                return Err(format!("unknown zmm register '{}'", name));
            }
            let val = parse_vec_literal::<64>(value_str)?;
            self.write_zmm(idx, val)
                .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
            return Ok(format!("{} = {}", lower, format_vec_hex(&val)));
        }
        if let Some(rest) = lower.strip_prefix('k')
            && rest.len() == 1
            && rest.as_bytes()[0].is_ascii_digit()
        {
            if !self.supports_zmm() {
                return Err(format!(
                    "register '{}' requires x86-64-v4 / AVX-512, which is not supported by this host CPU/OS in native backend",
                    lower
                ));
            }
            let idx: usize = rest
                .parse()
                .map_err(|_| format!("unknown opmask register '{}'", name))?;
            if idx >= 8 {
                return Err(format!("unknown opmask register '{}'", name));
            }
            let val = self.resolve_expr_u64(value_str)?;
            self.write_k(idx, val)
                .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
            return Ok(format!("{} = 0x{:016x}", lower, val));
        }
        if lower == "mxcsr" {
            let val = self.resolve_expr_u64(value_str)? as u32;
            self.write_mxcsr(val)
                .map_err(|e| format!("failed to write mxcsr: {:?}", e))?;
            return Ok(format!("mxcsr = 0x{:08x}", val));
        }
        let val = self.resolve_expr_u64(value_str)?;
        self.reg_write_by_name(&lower, val)
            .map_err(|e| format!("failed to write {}: {:?}", lower, e))?;
        Ok(format!("{} = 0x{:016x}", lower, val))
    }

    pub fn completion_candidates(&self) -> Vec<String> {
        let mut out: Vec<String> = self.register_map.keys().map(|s| (*s).to_string()).collect();
        for name in XMM_NAMES.iter().take(self.xmm_count()) {
            out.push((*name).to_string());
        }
        if self.supports_ymm() {
            for name in YMM_NAMES.iter().take(self.xmm_count()) {
                out.push((*name).to_string());
            }
        }
        if self.supports_zmm() {
            for name in ZMM_NAMES {
                out.push(name.to_string());
            }
            for name in K_NAMES {
                out.push(name.to_string());
            }
        }
        out.push("mxcsr".to_string());
        for sym in self.statics.symbols() {
            out.push(sym.name.clone());
        }
        for sym in self.exports() {
            out.push(sym.name.to_string());
        }
        out
    }

    pub fn print_machine(&self) {
        println!(
            "arch: {:?} mode: {:?} backend: {:?}",
            self.cpu.0,
            self.cpu.1,
            self.backend()
        );
        if let ExecutionEngine::Native(native) = &self.engine {
            print!(
                "child pid: {} code_base: 0x{:016x}",
                native.pid(),
                native.code_base()
            );
            if let Some(teb) = native.teb_address() {
                print!(" gs_base(TEB): 0x{:016x}", teb);
            }
            if let Some(fs_base) = native.fs_base() {
                print!(" fs_base: 0x{:016x}", fs_base);
            }
            println!();
            if !native.exports().is_empty() {
                println!(
                    "SIMD: {} | exported Win32 APIs: {} (type ':exports' to list)",
                    HostSimdSupport::detect().label(),
                    native.exports().len()
                );
            } else {
                println!("SIMD: {}", HostSimdSupport::detect().label());
            }
        }
    }

    pub fn print_exports(&self) {
        let exports = self.exports();
        if exports.is_empty() {
            println!("no exported Win32 APIs in current backend");
            return;
        }
        println!(
            "{}",
            Yellow.paint("----------------- exported Win32 APIs -----------------")
        );
        for sym in exports {
            println!(
                "{:<32} {:<15} addr=0x{:016x} stub=0x{:016x}",
                sym.name, sym.dll, sym.target_addr, sym.trampoline_addr
            );
        }
        println!();
    }

    pub fn print_register(&mut self) {
        println!(
            "{}",
            Yellow.paint("----------------- cpu context -----------------")
        );

        let mut current_reg_val_map = HashMap::new();
        for &reg_name in &self.sorted_reg_names {
            if reg_name == "end" {
                println!();
                continue;
            }

            // pad reg_name to 3 bytes
            let mut padded_reg_name = reg_name.to_string();
            while padded_reg_name.len() < 3 {
                padded_reg_name.push(' ');
            }

            let reg_val = self.reg_read_by_name(reg_name).unwrap_or(0);
            let previous_reg_val = self
                .previous_reg_value
                .get(reg_name)
                .copied()
                .unwrap_or(reg_val);

            let reg_val_str = match self.byte_size {
                4 => format!("0x{:08x}", reg_val),
                8 => format!("0x{:016x}", reg_val),
                _ => unreachable!(),
            };

            if previous_reg_val != reg_val {
                print!("{} : {} ", padded_reg_name, Blue.paint(reg_val_str));
            } else {
                print!("{} : {} ", padded_reg_name, reg_val_str);
            }
            current_reg_val_map.insert(reg_name, reg_val);
            if reg_name == "flags" {
                self.print_flags(reg_val);
            }
        }
        self.previous_reg_value = current_reg_val_map;
    }

    pub fn capture_registers(&mut self) -> RegisterSnapshot {
        let mut current_reg_val_map = HashMap::new();
        let mut rows = Vec::new();
        let mut current_row = Vec::new();
        let mut flags_val = 0u64;

        for &reg_name in &self.sorted_reg_names {
            if reg_name == "end" {
                if !current_row.is_empty() {
                    rows.push(std::mem::take(&mut current_row));
                }
                continue;
            }

            let reg_val = self.reg_read_by_name(reg_name).unwrap_or(0);
            let previous_reg_val = *self.previous_reg_value.get(reg_name).unwrap_or(&reg_val);

            current_row.push(RegEntry {
                name: reg_name.to_string(),
                value: reg_val,
                changed: previous_reg_val != reg_val,
            });
            current_reg_val_map.insert(reg_name, reg_val);
            if reg_name == "flags" {
                flags_val = reg_val;
            }
        }
        if !current_row.is_empty() {
            rows.push(current_row);
        }
        self.previous_reg_value = current_reg_val_map;

        let flag_bits: [(&'static str, u32); 10] = [
            ("cf", 0),
            ("pf", 2),
            ("af", 4),
            ("zf", 6),
            ("sf", 7),
            ("tf", 8),
            ("if", 9),
            ("df", 10),
            ("of", 11),
            ("ac", 18),
        ];
        let flags = flag_bits
            .iter()
            .map(|&(name, bit)| FlagEntry {
                name,
                set: ((flags_val >> bit) & 1) == 1,
            })
            .collect();

        RegisterSnapshot {
            rows,
            flags,
            byte_size: self.byte_size,
        }
    }

    pub fn capture_stack(&self, row_count: usize) -> StackSnapshot {
        let cur_sp_val = match self.reg_read_by_name(self.sp_name) {
            Ok(v) => v,
            Err(e) => {
                return StackSnapshot {
                    rows: Vec::new(),
                    byte_size: self.byte_size,
                    error: Some(format!("failed to read stack pointer: {:?}", e)),
                };
            }
        };

        let cur_bp_val = self.reg_read_by_name(self.fp_name).ok();
        let row_bytes = (4 * self.byte_size) as u64;
        let aligned_sp = cur_sp_val - (cur_sp_val % row_bytes);
        let rows_before = (row_count / 2) as u64;
        let start_address = aligned_sp.saturating_sub(rows_before * row_bytes);
        let mem_data = match self.read_mem(start_address, self.byte_size * 4 * row_count) {
            Ok(data) => data,
            Err(e) => {
                return StackSnapshot {
                    rows: Vec::new(),
                    byte_size: self.byte_size,
                    error: Some(format!(
                        "failed to read stack at 0x{:x}: {:?}",
                        start_address, e
                    )),
                };
            }
        };

        let mut rows = Vec::with_capacity(row_count);
        for idx in (0..mem_data.len()).step_by(4 * self.byte_size) {
            let row_addr = start_address + idx as u64;
            let mut words = Vec::with_capacity(4);
            let mut has_sp = false;
            let mut has_bp = false;
            let mut annotations: Vec<String> = Vec::new();
            for offset in 0..4 {
                let start_pos = idx + offset * self.byte_size;
                let end_pos = start_pos + self.byte_size;
                let raw = &mem_data[start_pos..end_pos];
                let mut cur = raw.to_vec();
                cur.reverse();
                let word_val = if self.byte_size == 8 {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(raw);
                    u64::from_le_bytes(arr)
                } else {
                    let mut arr = [0u8; 4];
                    arr.copy_from_slice(raw);
                    u64::from(u32::from_le_bytes(arr))
                };
                if word_val != 0
                    && annotations.len() < 2
                    && let Some(ann) = self.annotate_address(word_val)
                    && !annotations.contains(&ann)
                {
                    annotations.push(ann);
                }
                let word_addr = start_address + start_pos as u64;
                let is_sp = word_addr == cur_sp_val;
                let is_bp = cur_bp_val == Some(word_addr);
                has_sp |= is_sp;
                has_bp |= is_bp;
                words.push(StackWord {
                    hex: hex::encode(cur),
                    is_sp,
                    is_bp,
                });
            }
            rows.push(StackRow {
                address: row_addr,
                has_sp,
                has_bp,
                words,
                annotations,
            });
        }

        StackSnapshot {
            rows,
            byte_size: self.byte_size,
            error: None,
        }
    }

    pub fn print_stack(&self) {
        println!(
            "{}",
            Purple.paint("----------------- stack context -----------------")
        );
        let cur_sp_val = match self.reg_read_by_name(self.sp_name) {
            Ok(v) => v,
            Err(e) => {
                println!("failed to read stack pointer: {:?}\n", e);
                return;
            }
        };

        let row_bytes = (4 * self.byte_size) as u64;
        let aligned_sp = cur_sp_val - (cur_sp_val % row_bytes);
        let start_address = aligned_sp.saturating_sub(2 * row_bytes);
        let mem_data = match self.read_mem(start_address, self.byte_size * 4 * 5) {
            Ok(data) => data,
            Err(e) => {
                println!("failed to read stack at 0x{:x}: {:?}\n", start_address, e);
                return;
            }
        };

        // 8 个字节打印一次
        (0..mem_data.len())
            .step_by(4 * self.byte_size)
            .for_each(|idx| {
                match self.byte_size {
                    4 => print!("{:08x} : ", start_address + idx as u64),
                    8 => print!("{:016x} : ", start_address + idx as u64),
                    _ => unreachable!(),
                }

                (0..4).for_each(|offset| {
                    let (start_pos, end_pos) = (
                        idx + offset * self.byte_size,
                        idx + offset * self.byte_size + self.byte_size,
                    );
                    let mut cur = mem_data[start_pos..end_pos].to_vec();
                    cur.reverse();
                    if (start_address + start_pos as u64) == cur_sp_val {
                        print!("{} ", Blue.paint(hex::encode(cur)));
                    } else {
                        print!("{} ", hex::encode(cur));
                    }
                });
                println!();
            });
        println!();
    }

    fn print_flags(&self, flag_val: u64) {
        const FLAGS: &[(&str, u64)] = &[
            ("cf", 0),
            ("pf", 2),
            ("af", 4),
            ("zf", 6),
            ("sf", 7),
            ("tf", 8),
            ("if", 9),
            ("df", 10),
            ("of", 11),
            ("ac", 18),
        ];

        for &(flag_name, bit_pos) in FLAGS {
            let flag_val = (flag_val >> bit_pos) & 1;
            match flag_val {
                0 => print!("{}({}) ", flag_name, flag_val),
                1 => print!("{} ", Blue.paint(format!("{}({})", flag_name, flag_val))),
                _ => unreachable!(),
            }
        }
    }
}
