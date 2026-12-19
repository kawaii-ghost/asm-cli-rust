use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter, OpKind};
use keystone::{AsmResult, Error};

use super::super::statics::{collect_defined_labels, has_instruction_content};
use super::simd::{HostSimdSupport, check_native_simd_support};
use super::{Backend, ExecutionEngine, Machine};

#[derive(Clone, Debug)]
pub struct VerifiedAsm {
    pub bytes: Vec<u8>,
    pub hex: String,
    pub disassembly: String,
    pub warning: Option<String>,
}

impl<'a> Machine<'a> {
    pub fn asm(&self, str: String, address: u64) -> Result<AsmResult, Error> {
        if has_leading_colon_statement(&str) {
            return Err(Error::ASM_INVALIDOPERAND);
        }
        let local_labels = collect_defined_labels(&str);
        let resolved_statics = self
            .statics
            .resolve_symbols_in_asm_skip(&str, &local_labels);
        let input = match &self.engine {
            ExecutionEngine::Native(native) => native.resolve_symbols(&resolved_statics),
            ExecutionEngine::Unicorn(_) => resolved_statics,
        };

        self.assembler.asm(input, address)
    }

    /// Assemble with Keystone, reject silent 0-byte failures, and round-trip decode via `iced-x86`.
    pub fn asm_verified(&self, src: &str, address: u64) -> Result<VerifiedAsm, String> {
        if has_leading_colon_statement(src) {
            return Err(
                "invalid syntax: statement cannot start with ':' (if this is a REPL command, check spelling)"
                    .to_string(),
            );
        }
        let encoded = self
            .asm(src.to_string(), address)
            .map_err(|e| format_keystone_error(e, self.syntax_name()))?;
        let hex = encoded.to_string();

        if encoded.bytes.is_empty() {
            if has_instruction_content(src) {
                return Err(
                    "assembler produced 0 bytes for non-empty instruction (check syntax, e.g. Intel requires 'qword ptr [rsp+32]')"
                        .to_string(),
                );
            }
            return Ok(VerifiedAsm {
                bytes: Vec::new(),
                hex,
                disassembly: String::new(),
                warning: None,
            });
        }

        let bitness = (self.byte_size * 8) as u32;
        let mut decoder = Decoder::with_ip(bitness, &encoded.bytes, address, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut decoded_len = 0usize;
        let mut formatted_list = Vec::new();
        let mut decoded_mnemonics = Vec::new();
        let mut decoded_vals = Vec::new();

        while decoder.can_decode() {
            let instr = decoder.decode();
            if instr.is_invalid() {
                return Err(format!(
                    "round-trip decode failed at +0x{:x} (bytes: {})",
                    decoded_len, hex
                ));
            }
            if self.backend() == Backend::Native {
                check_native_simd_support(&instr, HostSimdSupport::detect())?;
            }
            if self.keystone_syntax.is_some() {
                collect_decoded_operand_values(&instr, &mut decoded_vals);
            }
            decoded_len += instr.len();
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            decoded_mnemonics.push(extract_mnemonic(&text, false));
            formatted_list.push(text);
        }

        if decoded_len != encoded.bytes.len() {
            return Err(format!(
                "round-trip decode length mismatch: decoded {} of {} bytes ({})",
                decoded_len,
                encoded.bytes.len(),
                hex
            ));
        }

        if let Some(ref syntax) = self.keystone_syntax {
            check_non_intel_radix_trap(src, &decoded_vals, syntax)?;
        }

        let mut warning = None;
        if !src.contains('\n') {
            let input_mnemonics: Vec<String> = src
                .split(';')
                .map(|stmt| extract_mnemonic(stmt, true))
                .filter(|m| !m.is_empty())
                .collect();
            if !input_mnemonics.is_empty() && input_mnemonics.len() == decoded_mnemonics.len() {
                for (raw_in, raw_dec) in input_mnemonics.iter().zip(decoded_mnemonics.iter()) {
                    if !mnemonics_match(raw_in, raw_dec) {
                        warning = Some(format!(
                            "mnemonic mismatch: input '{}' decoded as '{}'",
                            raw_in, raw_dec
                        ));
                        break;
                    }
                }
            }
        }

        Ok(VerifiedAsm {
            bytes: encoded.bytes,
            hex,
            disassembly: formatted_list.join("; "),
            warning,
        })
    }
}

fn format_keystone_error(err: keystone::Error, syntax: &str) -> String {
    let hint = match err {
        Error::ASM_INVALIDOPERAND => {
            if syntax == "intel" {
                "operand tidak valid (di sintaks Intel, ukuran memori butuh e.g. 'qword ptr [rsp+32]')"
            } else {
                "operand tidak valid untuk instruksi atau mode saat ini"
            }
        }
        Error::ASM_MNEMONICFAIL => "mnemonic instruksi tidak dikenal atau tidak valid di mode ini",
        Error::ASM_SYMBOL_MISSING => {
            "simbol atau label belum terdefinisi (tambahkan bagian static / label lebih dulu)"
        }
        Error::ASM_EXPR_TOKEN | Error::ASM_TOKEN_INVALID => {
            "token atau ekspresi tidak valid (periksa sintaks / tanda kutip / literal hex 0x..)"
        }
        Error::ASM_EXPR_BRACKET | Error::ASM_RPAREN => {
            "kurung memori `[` / `]` atau `(` / `)` tidak seimbang atau tidak valid"
        }
        Error::ASM_VARIANT_INVALID => "varian instruksi tidak didukung pada arsitektur ini",
        _ => return format!("{:?}", err),
    };
    format!("{} ({:?})", hint, err)
}

fn extract_mnemonic(text: &str, strip_labels: bool) -> String {
    let mut s = text.trim();
    if strip_labels {
        while let Some(colon) = s.find(':') {
            let candidate = s[..colon].trim();
            if !candidate.is_empty()
                && candidate
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            {
                s = s[colon + 1..].trim_start();
            } else {
                break;
            }
        }
    }
    for token in s.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "lock" | "rep" | "repe" | "repz" | "repne" | "repnz"
        ) {
            continue;
        }
        return lower;
    }
    String::new()
}

fn normalize_mnemonic(m: &str) -> &str {
    match m {
        "jz" => "je",
        "jnz" => "jne",
        "jc" | "jnae" => "jb",
        "jnc" | "jnb" => "jae",
        "jna" => "jbe",
        "jnbe" => "ja",
        "jnge" => "jl",
        "jnl" => "jge",
        "jng" => "jle",
        "jnle" => "jg",
        "jpe" => "jp",
        "jpo" => "jnp",
        "sal" => "shl",
        "retn" | "retq" => "ret",
        "movabs" => "mov",
        "int3" => "int",
        "cmovz" => "cmove",
        "cmovnz" => "cmovne",
        "setz" => "sete",
        "setnz" => "setne",
        "loopz" => "loope",
        "loopnz" => "loopne",
        other => other,
    }
}

pub(super) fn has_leading_colon_statement(src: &str) -> bool {
    src.split(['\n', ';'])
        .any(|stmt| stmt.trim_start().starts_with(':'))
}

fn mask_to_bits(val: u64, bits: u32) -> u64 {
    if bits >= 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    }
}

fn extract_plain_decimal_literals(src: &str, syntax: &str) -> Vec<(bool, String)> {
    let bytes = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b'"' | b'\'' | b'`') {
            let quote = b;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == quote {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if (syntax == "att" || syntax == "gas") && b == b'#' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let prev_invalid = start > 0 && {
                let p = bytes[start - 1];
                p.is_ascii_alphanumeric() || matches!(p, b'_' | b'.' | b'%')
            };
            let next_is_dot = i < bytes.len() && bytes[i] == b'.';
            if prev_invalid || next_is_dot {
                continue;
            }
            let token = &src[start..i];
            let lower = token.to_ascii_lowercase();
            if lower.starts_with("0x")
                || lower.starts_with("0b")
                || lower.starts_with("0o")
                || !token.bytes().all(|c| c.is_ascii_digit())
                || token.len() < 2
            {
                continue;
            }
            let neg = start > 0 && bytes[start - 1] == b'-';
            out.push((neg, token.to_string()));
            continue;
        }
        i += 1;
    }
    out
}

fn collect_decoded_operand_values(instr: &iced_x86::Instruction, out: &mut Vec<(u64, u32)>) {
    for i in 0..instr.op_count() {
        match instr.op_kind(i) {
            OpKind::Immediate8 | OpKind::Immediate8_2nd => out.push((instr.immediate(i), 8)),
            OpKind::Immediate16 | OpKind::Immediate8to16 => out.push((instr.immediate(i), 16)),
            OpKind::Immediate32 | OpKind::Immediate8to32 => out.push((instr.immediate(i), 32)),
            OpKind::Immediate64 | OpKind::Immediate8to64 | OpKind::Immediate32to64 => {
                out.push((instr.immediate(i), 64))
            }
            OpKind::Memory if instr.memory_displ_size() > 0 => {
                let bits = (instr.memory_displ_size() * 8).min(64);
                out.push((instr.memory_displacement64(), bits));
            }
            _ => {}
        }
    }
}

fn check_non_intel_radix_trap(
    src: &str,
    decoded_vals: &[(u64, u32)],
    syntax: &str,
) -> Result<(), String> {
    for (neg, digits) in extract_plain_decimal_literals(src, syntax) {
        let Ok(dec) = digits.parse::<u64>() else {
            continue;
        };
        let Ok(hex) = u64::from_str_radix(&digits, 16) else {
            continue;
        };
        if dec == hex {
            continue;
        }
        let dec_u64 = if neg { dec.wrapping_neg() } else { dec };
        let hex_u64 = if neg { hex.wrapping_neg() } else { hex };
        let has_dec = decoded_vals
            .iter()
            .any(|&(v, b)| mask_to_bits(v, b) == mask_to_bits(dec_u64, b));
        let has_hex = decoded_vals
            .iter()
            .any(|&(v, b)| mask_to_bits(v, b) == mask_to_bits(hex_u64, b));
        if has_hex && !has_dec {
            if neg {
                return Err(format!(
                    "Keystone membaca -{digits} sebagai -0x{digits} di sintaks {syntax}, pakai -0x{dec:02X}"
                ));
            }
            return Err(format!(
                "Keystone membaca {digits} sebagai 0x{digits} di sintaks {syntax}, pakai 0x{dec:02X}"
            ));
        }
    }
    Ok(())
}

fn mnemonics_match(input: &str, decoded: &str) -> bool {
    let norm_in = normalize_mnemonic(input);
    let norm_dec = normalize_mnemonic(decoded);
    if norm_in == norm_dec {
        return true;
    }
    // Allow AT&T size suffixes (b/w/l/q) when stripping matches the decoded mnemonic.
    if let Some(stripped) = input.strip_suffix(['b', 'w', 'l', 'q']) {
        return normalize_mnemonic(stripped) == norm_dec;
    }
    false
}
