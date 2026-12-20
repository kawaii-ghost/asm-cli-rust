use std::collections::{HashMap, HashSet};

use super::statics::{SectionKind, strip_nasm_comment};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaticFileOp {
    SetSection(SectionKind),
    Align { section: SectionKind, align: usize },
    StandaloneLabel { section: SectionKind, name: String },
    Directive { line: String, line_no: usize },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedNasmFile {
    pub bits: Option<u32>,
    pub default_rel: bool,
    pub globals: Vec<String>,
    pub externs: Vec<String>,
    pub static_ops: Vec<StaticFileOp>,
    pub text_lines: Vec<String>,
    pub text_labels: Vec<String>,
}

/// Parse a whole NASM-style `.asm` file (without `%` preprocessor macros) into
/// ordered static section operations and normalized `.text` lines.
pub fn parse_nasm_file(source: &str) -> Result<ParsedNasmFile, String> {
    let mut parsed = ParsedNasmFile::default();
    let mut active_section = SectionKind::Text;
    let mut pending_static_label: Option<(SectionKind, String)> = None;
    let mut current_scope: Option<String> = None;
    let mut raw_text_lines: Vec<(Option<String>, String)> = Vec::new();
    let mut local_label_map: HashMap<(String, String), String> = HashMap::new();
    let mut seen_text_labels: HashSet<String> = HashSet::new();

    for (idx, raw_line) in source.lines().enumerate() {
        let line_no = idx + 1;
        let stripped = strip_nasm_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }

        // Explicitly reject NASM preprocessor directives (`%define`, `%macro`, `%include`, etc.).
        if stripped.starts_with('%') {
            return Err(format!(
                "NASM preprocessor directives ('%...') are not supported in built-in file mode (line {}: {})",
                line_no, stripped
            ));
        }

        // Handle bracketed or unbracketed header directives (`[bits 64]`, `bits 64`, `default rel`, etc.).
        let inner = strip_outer_brackets(stripped);
        let (kw, rest) = split_first_word(inner);
        let kw_lower = kw.to_ascii_lowercase();

        if kw_lower == "bits" {
            let b = rest.trim().parse::<u32>().map_err(|_| {
                format!("invalid bits directive on line {}: '{}'", line_no, stripped)
            })?;
            if b != 32 && b != 64 {
                return Err(format!(
                    "unsupported bits {} on line {} (supported: 32, 64)",
                    b, line_no
                ));
            }
            parsed.bits = Some(b);
            continue;
        }

        if kw_lower == "default" {
            match rest.trim().to_ascii_lowercase().as_str() {
                "rel" => parsed.default_rel = true,
                "abs" => parsed.default_rel = false,
                other => {
                    return Err(format!(
                        "unsupported default mode '{}' on line {} (supported: rel, abs)",
                        other, line_no
                    ));
                }
            }
            continue;
        }

        if kw_lower == "global" {
            for sym in split_symbol_list(rest) {
                let name = sym.split(':').next().unwrap_or(sym).trim();
                if !name.is_empty() && !parsed.globals.iter().any(|g| g == name) {
                    parsed.globals.push(name.to_string());
                }
            }
            continue;
        }

        if kw_lower == "extern" {
            for sym in split_symbol_list(rest) {
                let name = sym.trim();
                if !name.is_empty() && !parsed.externs.iter().any(|e| e == name) {
                    parsed.externs.push(name.to_string());
                }
            }
            continue;
        }

        if let Some(sec) = parse_section_kind(inner, line_no)? {
            if let Some((prev_sec, prev_label)) = pending_static_label.take() {
                parsed.static_ops.push(StaticFileOp::StandaloneLabel {
                    section: prev_sec,
                    name: prev_label,
                });
            }
            active_section = sec;
            if sec != SectionKind::Text {
                parsed.static_ops.push(StaticFileOp::SetSection(sec));
            }
            continue;
        }

        if kw_lower == "align" || kw_lower == "alignb" {
            let align_val = parse_simple_int(rest.trim()).ok_or_else(|| {
                format!("invalid align value '{}' on line {}", rest.trim(), line_no)
            })?;
            if align_val == 0 || !align_val.is_power_of_two() {
                return Err(format!(
                    "align value must be a non-zero power of two on line {}: {}",
                    line_no, align_val
                ));
            }
            if active_section != SectionKind::Text {
                if let Some((prev_sec, prev_label)) = pending_static_label.take() {
                    parsed.static_ops.push(StaticFileOp::StandaloneLabel {
                        section: prev_sec,
                        name: prev_label,
                    });
                }
                parsed.static_ops.push(StaticFileOp::Align {
                    section: active_section,
                    align: align_val as usize,
                });
            }
            // In `.text`, accept `align` as a no-op so it does not error Keystone.
            continue;
        }

        if active_section != SectionKind::Text {
            // Standalone label line in `.rdata`/`.rodata`/`.data`/`.bss` (e.g. `msg:` on its own line).
            if let Some(label_name) = parse_standalone_label(stripped) {
                if let Some((prev_sec, prev_label)) = pending_static_label.take() {
                    parsed.static_ops.push(StaticFileOp::StandaloneLabel {
                        section: prev_sec,
                        name: prev_label,
                    });
                }
                pending_static_label = Some((active_section, label_name.to_string()));
                continue;
            }

            let line_to_emit = if let Some((prev_sec, prev_label)) = pending_static_label.take() {
                if prev_sec == active_section && starts_with_data_or_res_keyword(stripped) {
                    format!("{} {}", prev_label, stripped)
                } else {
                    parsed.static_ops.push(StaticFileOp::StandaloneLabel {
                        section: prev_sec,
                        name: prev_label,
                    });
                    stripped.to_string()
                }
            } else {
                stripped.to_string()
            };

            parsed.static_ops.push(StaticFileOp::Directive {
                line: line_to_emit,
                line_no,
            });
            continue;
        }

        // `.text` section: track top-level scopes & collect local labels before rewriting.
        let (leading_labels, remainder) = split_leading_labels(stripped);
        let mut rewritten_labels = Vec::new();
        for lbl in leading_labels {
            if lbl.starts_with('.') {
                if let Some(ref scope) = current_scope {
                    let mangled = mangle_local_label(scope, lbl);
                    local_label_map.insert((scope.clone(), lbl.to_string()), mangled.clone());
                    rewritten_labels.push(format!("{}:", mangled));
                } else {
                    rewritten_labels.push(format!("{}:", lbl));
                }
            } else {
                current_scope = Some(lbl.to_string());
                if seen_text_labels.insert(lbl.to_string()) {
                    parsed.text_labels.push(lbl.to_string());
                }
                rewritten_labels.push(format!("{}:", lbl));
            }
        }

        let normalized_instr = if remainder.is_empty() {
            String::new()
        } else {
            normalize_nasm_instruction_line(remainder)
        };
        let combined = match (rewritten_labels.is_empty(), normalized_instr.is_empty()) {
            (true, true) => String::new(),
            (true, false) => normalized_instr,
            (false, true) => rewritten_labels.join(" "),
            (false, false) => format!("{} {}", rewritten_labels.join(" "), normalized_instr),
        };
        if !combined.is_empty() {
            raw_text_lines.push((current_scope.clone(), combined));
        }
    }

    if let Some((prev_sec, prev_label)) = pending_static_label.take() {
        parsed.static_ops.push(StaticFileOp::StandaloneLabel {
            section: prev_sec,
            name: prev_label,
        });
    }

    // Second pass over `.text` to rewrite local label references (`.loop` and `func.loop`).
    for (scope, line) in raw_text_lines {
        let rewritten = rewrite_local_label_refs(&line, scope.as_deref(), &local_label_map);
        parsed.text_lines.push(rewritten);
    }

    Ok(parsed)
}

/// Choose the entry label for a parsed NASM file.
/// Priority: explicit `--entry` -> global `main` -> global `_start` -> first global in `.text`
/// -> label `main` -> label `_start` -> `None` (run flat from start of `.text`).
pub fn select_entry_label(
    parsed: &ParsedNasmFile,
    explicit_entry: Option<&str>,
) -> Result<Option<String>, String> {
    let has_label = |name: &str| parsed.text_labels.iter().any(|l| l == name);

    if let Some(entry) = explicit_entry {
        let trimmed = entry.trim();
        if has_label(trimmed) {
            return Ok(Some(trimmed.to_string()));
        }
        return Err(format!("entry label '{}' not found in .text", trimmed));
    }

    if parsed.globals.iter().any(|g| g == "main") && has_label("main") {
        return Ok(Some("main".to_string()));
    }
    if parsed.globals.iter().any(|g| g == "_start") && has_label("_start") {
        return Ok(Some("_start".to_string()));
    }
    for g in &parsed.globals {
        if has_label(g) {
            return Ok(Some(g.clone()));
        }
    }
    if has_label("main") {
        return Ok(Some("main".to_string()));
    }
    if has_label("_start") {
        return Ok(Some("_start".to_string()));
    }
    Ok(None)
}

/// Build the complete `.text` source passed to Keystone in a single pass.
/// When an entry label is selected, prepend a tiny trampoline stub that preserves
/// ABI stack alignment (`RSP % 16 == 8` inside `entry` on x64) without clobbering `RFLAGS`.
pub fn build_whole_text_source(
    parsed: &ParsedNasmFile,
    entry_label: Option<&str>,
    is_64bit: bool,
) -> String {
    let body = parsed.text_lines.join("\n");
    let Some(entry) = entry_label else {
        return body;
    };
    if is_64bit {
        format!(
            "lea rsp, [rsp - 8]\ncall {entry}\nlea rsp, [rsp + 8]\njmp __asm_cli_entry_done\n{body}\n__asm_cli_entry_done:"
        )
    } else {
        format!("call {entry}\njmp __asm_cli_entry_done\n{body}\n__asm_cli_entry_done:")
    }
}

/// Normalize NASM-only instruction syntax so Keystone's NASM mode can assemble it reliably:
/// - Suffix hex (`10h`, `0ffh`) -> `0x10`, `0xff`
/// - Binary (`1010b`, `0b1010_0101`) & octal (`77o`, `77q`, `0o77`) -> `0x...`
/// - Underscores inside numeric literals (`1_000`, `0xDEAD_BEEF`) -> stripped
/// - Single-quoted char constants (`'A'`, `'AB'`) -> little-endian hex integer
/// - Segment override `[gs:0x60]` -> `gs:[0x60]`
pub fn normalize_nasm_instruction_line(line: &str) -> String {
    let seg_fixed = rewrite_segment_overrides(line);
    let bytes = seg_fixed.as_bytes();
    let mut out = String::with_capacity(seg_fixed.len() + 8);
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        // Double-quoted or backtick strings pass through verbatim.
        if b == b'"' || b == b'`' {
            let start = i;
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
            out.push_str(&seg_fixed[start..i]);
            continue;
        }

        // Single-quoted char constant (`'A'`, `'AB'`) -> little-endian hex literal.
        if b == b'\'' {
            let start = i;
            i += 1;
            let mut val = 0u64;
            let mut count = 0usize;
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    closed = true;
                    break;
                }
                if count < 8 {
                    val |= u64::from(bytes[i]) << (count * 8);
                }
                count += 1;
                i += 1;
            }
            if closed && count > 0 && count <= 8 {
                out.push_str(&format!("0x{:x}", val));
            } else {
                out.push_str(&seg_fixed[start..i]);
            }
            continue;
        }

        // Numeric literals starting with ASCII digit `0-9`.
        if b.is_ascii_digit() {
            let prev_is_ident = i > 0 && {
                let p = bytes[i - 1];
                p.is_ascii_alphanumeric() || matches!(p, b'_' | b'.' | b'%')
            };
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let token = &seg_fixed[start..i];
            if prev_is_ident {
                out.push_str(token);
            } else if let Some(converted) = convert_nasm_number(token) {
                out.push_str(&converted);
            } else {
                out.push_str(token);
            }
            continue;
        }

        let ch_len = seg_fixed[i..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(1);
        out.push_str(&seg_fixed[i..i + ch_len]);
        i += ch_len;
    }

    out
}

fn rewrite_segment_overrides(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'[' && i + 4 <= bytes.len() && bytes[i + 3] == b':' {
            let seg = &line[i + 1..i + 3];
            let seg_lower = seg.to_ascii_lowercase();
            if matches!(seg_lower.as_str(), "gs" | "fs" | "cs" | "ds" | "es" | "ss") {
                out.push_str(&seg_lower);
                out.push_str(":[");
                i += 4;
                continue;
            }
        }
        let ch_len = line[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }

    out
}

fn convert_nasm_number(token: &str) -> Option<String> {
    let clean: String = token.chars().filter(|&c| c != '_').collect();
    let lower = clean.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        if !hex.is_empty() && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Some(format!("0x{}", hex));
        }
        return None;
    }
    if let Some(bin) = lower.strip_prefix("0b") {
        if let Ok(val) = u64::from_str_radix(bin, 2) {
            return Some(format!("0x{:x}", val));
        }
        return None;
    }
    if let Some(oct) = lower.strip_prefix("0o") {
        if let Ok(val) = u64::from_str_radix(oct, 8) {
            return Some(format!("0x{:x}", val));
        }
        return None;
    }
    if let Some(hex) = lower.strip_suffix('h') {
        if !hex.is_empty()
            && hex.bytes().all(|c| c.is_ascii_hexdigit())
            && let Ok(val) = u64::from_str_radix(hex, 16)
        {
            return Some(format!("0x{:x}", val));
        }
        return None;
    }
    if let Some(bin) = lower.strip_suffix('b')
        && !bin.is_empty()
        && bin.bytes().all(|c| c == b'0' || c == b'1')
        && let Ok(val) = u64::from_str_radix(bin, 2)
    {
        return Some(format!("0x{:x}", val));
    }
    if let Some(oct) = lower.strip_suffix(['o', 'q'])
        && !oct.is_empty()
        && oct.bytes().all(|c| matches!(c, b'0'..=b'7'))
        && let Ok(val) = u64::from_str_radix(oct, 8)
    {
        return Some(format!("0x{:x}", val));
    }
    if clean != token && clean.bytes().all(|c| c.is_ascii_digit()) {
        return Some(clean);
    }
    None
}

fn parse_simple_int(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if let Some(conv) = convert_nasm_number(trimmed) {
        if let Some(hex) = conv.strip_prefix("0x") {
            return u64::from_str_radix(hex, 16).ok();
        }
        return conv.parse::<u64>().ok();
    }
    trimmed.parse::<u64>().ok()
}

fn mangle_local_label(scope: &str, local: &str) -> String {
    let suffix = local.strip_prefix('.').unwrap_or(local);
    format!("__nasmlocal_{}__{}", scope, suffix)
}

fn rewrite_local_label_refs(
    line: &str,
    scope: Option<&str>,
    local_map: &HashMap<(String, String), String>,
) -> String {
    if local_map.is_empty() {
        return line.to_string();
    }
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            in_quote = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if b == b'.'
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let local_tok = &line[start..i];
            if !prev_is_ident
                && let Some(sc) = scope
                && let Some(mangled) = local_map.get(&(sc.to_string(), local_tok.to_string()))
            {
                out.push_str(mangled);
                continue;
            }
            out.push_str(local_tok);
            continue;
        }
        let ch_len = line[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        out.push_str(&line[i..i + ch_len]);
        i += ch_len;
    }

    out
}

fn strip_outer_brackets(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        inner.trim()
    } else {
        trimmed
    }
}

fn split_first_word(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(|c: char| c.is_whitespace()) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn split_symbol_list(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c == ',' || c.is_whitespace())
        .filter(|part| !part.is_empty())
}

fn parse_section_kind(line: &str, line_no: usize) -> Result<Option<SectionKind>, String> {
    let (kw, rest) = split_first_word(line);
    if !kw.eq_ignore_ascii_case("section") && !kw.eq_ignore_ascii_case("segment") {
        return Ok(None);
    }
    let name = rest.split_whitespace().next().unwrap_or("");
    match name.to_ascii_lowercase().as_str() {
        ".text" | "text" => Ok(Some(SectionKind::Text)),
        ".rodata" | ".rdata" | "rodata" | "rdata" => Ok(Some(SectionKind::Rodata)),
        ".data" | "data" => Ok(Some(SectionKind::Data)),
        ".bss" | "bss" => Ok(Some(SectionKind::Bss)),
        "" => Err(format!(
            "section directive requires a name on line {}",
            line_no
        )),
        other => Err(format!(
            "unsupported section '{}' on line {} (supported: .text, .rodata, .rdata, .data, .bss)",
            other, line_no
        )),
    }
}

fn parse_standalone_label(s: &str) -> Option<&str> {
    let name = s.strip_suffix(':')?.trim();
    if !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        Some(name)
    } else {
        None
    }
}

fn starts_with_data_or_res_keyword(s: &str) -> bool {
    let (kw, _) = split_first_word(s);
    matches!(
        kw.to_ascii_lowercase().as_str(),
        "db" | "dw" | "dd" | "dq" | "resb" | "resw" | "resd" | "resq" | "times"
    )
}

fn split_leading_labels(s: &str) -> (Vec<&str>, &str) {
    let mut labels = Vec::new();
    let mut rest = s.trim_start();
    while let Some(colon) = rest.find(':') {
        let candidate = rest[..colon].trim();
        let valid = !candidate.is_empty()
            && candidate
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
            && candidate
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        // Do not confuse segment override `gs:[...]` with a label definition.
        let lower = candidate.to_ascii_lowercase();
        let is_seg = matches!(lower.as_str(), "gs" | "fs" | "cs" | "ds" | "es" | "ss")
            && rest[colon + 1..].trim_start().starts_with('[');
        if valid && !is_seg {
            labels.push(candidate);
            rest = rest[colon + 1..].trim_start();
        } else {
            break;
        }
    }
    (labels, rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rejects_percent_preprocessor() {
        let err = parse_nasm_file("bits 64\n%define FOO 1\n").unwrap_err();
        assert!(err.contains("preprocessor") && err.contains("line 2"));
    }

    #[test]
    fn test_parse_headers_comments_align_and_standalone_labels() {
        let src = r#"
[bits 64]
default rel ; RIP-relative by default
global main
extern GetStdHandle, WriteFile ; Win32 APIs

section .rdata
    align 16
msg:
    db `Hi;there\n\0` ; keep semicolon inside string
msg_len equ $ - msg - 1

section .text
main:
    mov eax, 10h
    mov ebx, 0b1010_0001
    mov ecx, 'A'
    mov rdx, [gs:0x60]
.loop:
    dec eax
    jnz .loop
    call helper
    ret

helper:
.loop:
    xor eax, eax
    jmp .done
.done:
    ret
"#;
        let parsed = parse_nasm_file(src).unwrap();
        assert_eq!(parsed.bits, Some(64));
        assert!(parsed.default_rel);
        assert_eq!(parsed.globals, vec!["main"]);
        assert_eq!(parsed.externs, vec!["GetStdHandle", "WriteFile"]);
        assert_eq!(parsed.text_labels, vec!["main", "helper"]);
        assert!(parsed.static_ops.iter().any(|op| matches!(
            op,
            StaticFileOp::Align {
                section: SectionKind::Rodata,
                align: 16
            }
        )));
        assert!(parsed.static_ops.iter().any(|op| matches!(
            op,
            StaticFileOp::Directive { line, .. } if line == "msg db `Hi;there\\n\\0`"
        )));
        let joined = parsed.text_lines.join("\n");
        assert!(joined.contains("mov eax, 0x10"));
        assert!(joined.contains("mov ebx, 0xa1"));
        assert!(joined.contains("mov ecx, 0x41"));
        assert!(joined.contains("mov rdx, gs:[0x60]"));
        assert!(joined.contains("__nasmlocal_main__loop:"));
        assert!(joined.contains("jnz __nasmlocal_main__loop"));
        assert!(joined.contains("__nasmlocal_helper__loop:"));
        assert!(joined.contains("jmp __nasmlocal_helper__done"));

        assert_eq!(
            select_entry_label(&parsed, None).unwrap(),
            Some("main".to_string())
        );
        assert_eq!(
            select_entry_label(&parsed, Some("helper")).unwrap(),
            Some("helper".to_string())
        );
        assert!(select_entry_label(&parsed, Some("missing")).is_err());
    }

    #[test]
    fn test_normalize_does_not_corrupt_registers() {
        assert_eq!(
            normalize_nasm_instruction_line("mov ah, 0ffh"),
            "mov ah, 0xff"
        );
        assert_eq!(
            normalize_nasm_instruction_line("mov bh, 1010b"),
            "mov bh, 0xa"
        );
        assert_eq!(
            normalize_nasm_instruction_line("mov r8b, 1_000"),
            "mov r8b, 1000"
        );
        assert_eq!(
            normalize_nasm_instruction_line("mov eax, 77o"),
            "mov eax, 0x3f"
        );
    }

    #[test]
    fn test_entry_selection_priority() {
        let mut p = ParsedNasmFile {
            text_labels: vec![
                "helper".to_string(),
                "_start".to_string(),
                "main".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            select_entry_label(&p, None).unwrap(),
            Some("main".to_string())
        );
        p.globals = vec!["_start".to_string()];
        assert_eq!(
            select_entry_label(&p, None).unwrap(),
            Some("_start".to_string())
        );
        p.globals = vec!["helper".to_string()];
        assert_eq!(
            select_entry_label(&p, None).unwrap(),
            Some("helper".to_string())
        );
    }
}
