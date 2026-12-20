use std::io::{self, BufRead, IsTerminal, Write};

use crate::engine::machine::{Backend, BlockResult, Machine, MachineError};
use crate::engine::native::NATIVE_SUPPORTED;
use crate::engine::statics::{
    BlockLineAction, DirectiveOutcome, PendingBlock, SectionKind, SectionLineAction, SectionScope,
    parse_stdin_command, starts_multiline_block,
};
use clap::Parser;
use nu_ansi_term::Color::{Cyan, Red};
use unicorn_engine::unicorn_const::Prot;

pub mod engine;
mod tui;

#[derive(clap::ValueEnum, Clone, Debug, PartialEq)]
#[allow(clippy::upper_case_acronyms)]
enum AssemblerSyntax {
    INTEL,
    ATT,
    GAS,
    MASM,
    NASM,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum BackendArg {
    Native,
    Unicorn,
}

#[derive(clap::Parser, Debug)]
struct Args {
    #[arg(short, long)]
    arch: Option<String>,

    #[arg(short, long, value_enum)]
    syntax: Option<AssemblerSyntax>,

    #[arg(short, long, value_enum)]
    backend: Option<BackendArg>,

    #[arg(long)]
    no_tui: bool,

    /// Path to a NASM .asm file to assemble and execute as a whole program
    file: Option<std::path::PathBuf>,

    /// Entry label to execute when running a .asm file (default: global/main/_start)
    #[arg(long)]
    entry: Option<String>,

    /// Enter interactive REPL/TUI after running a .asm file
    #[arg(short = 'i', long)]
    interactive: bool,

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[arg(long, hide = true)]
    internal_stub: bool,

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[arg(long, hide = true)]
    internal_stub: Option<i32>,

    #[arg(long, default_value_t = 0x01300000)]
    initial_sp: u64,
    #[arg(long, default_value_t = 0x10000000)]
    initial_fp: u64,

    #[arg(long, default_value_t = 0)]
    initial_mem_begin: u64,
    #[arg(long, default_value_t = 0x20000000)]
    initial_mem_size: u64,

    #[arg(long, default_value_t = String::from("ALL"))]
    initial_mem_prot: String,
}

fn get_machine(arch_name: &str, backend: Backend) -> Result<Machine<'static>, MachineError> {
    Machine::new_from_arch_with_backend(arch_name, backend)
}

fn parse_permission(prot: &str) -> Prot {
    match prot {
        "READ" => Prot::READ,
        "WRITE" => Prot::WRITE,
        "EXEC" => Prot::EXEC,
        "NONE" => Prot::NONE,
        _ => Prot::ALL,
    }
}

fn flush_plain_block(m: &mut Machine<'_>, lines: &[String], stdout: &mut io::Stdout) {
    m.push_undo_snapshot();
    match m.run_text_block(lines) {
        Ok(BlockResult::DefinedFunction {
            name,
            address,
            bytes_len,
            hex,
        }) => {
            println!(
                "[.text] defined function '{}' @ 0x{:016x} ({} bytes: {})",
                name, address, bytes_len, hex
            );
        }
        Ok(BlockResult::Executed {
            label,
            address,
            hex,
            exec_error,
        }) => {
            if let Some(name) = label {
                println!(
                    "[.text] {} @ 0x{:016x} {} : {}",
                    name,
                    address,
                    Red.paint("hex"),
                    hex
                );
            } else {
                println!("[block] {} : {}", Red.paint("hex"), hex);
            }
            for trace_line in m.drain_traces() {
                println!("{} {}", Cyan.paint("[trace]"), trace_line);
            }
            if let Some(err) = exec_error {
                println!("execution error: {}", err);
            } else if let Some(warn) = m.take_exec_warning() {
                println!("execution warning: {}", warn);
            }
            let out = m.drain_child_output();
            if !out.is_empty() {
                print!("{}", String::from_utf8_lossy(&out));
                let _ = stdout.flush();
            }
            m.print_register();
            m.print_stack();
        }
        Err(e) => println!("failed to assemble block, err: {}", e),
    }
}

fn parse_reg_assignment(rest: &str) -> Result<(String, String), String> {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return Err("usage: :reg <name>=<val>".to_string());
    }
    if let Some((k, v)) = trimmed.split_once('=') {
        let name = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if name.is_empty() || val.is_empty() {
            return Err("usage: :reg <name>=<val>".to_string());
        }
        return Ok((name, val));
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() == 2 {
        return Ok((parts[0].to_ascii_lowercase(), parts[1].to_string()));
    }
    Err("usage: :reg <name>=<val>".to_string())
}

/// Process a single top-level line in the plain REPL. Returns `true` if the REPL should exit.
#[allow(clippy::too_many_arguments)]
fn handle_plain_top_level_line(
    m: &mut Machine<'_>,
    line: &str,
    pending_block: &mut Option<PendingBlock>,
    section_scope: &mut Option<SectionScope>,
    session_lines: &mut Vec<String>,
    watches: &mut Vec<String>,
    allow_load: bool,
    stdout: &mut io::Stdout,
) -> bool {
    if let Some(mut scope) = section_scope.take() {
        match scope.check_line(line) {
            SectionLineAction::Stay { .. } | SectionLineAction::StayFlat => {
                *section_scope = Some(scope);
            }
            SectionLineAction::ExitToText => {
                m.statics.set_active_section(SectionKind::Text);
                println!("[section] active section -> .text");
                return false;
            }
            SectionLineAction::ExitToTextAndReplay => {
                m.statics.set_active_section(SectionKind::Text);
                println!("[section] active section -> .text");
            }
        }
    }

    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with(';') {
        return false;
    }

    if let Some(stdin_res) = parse_stdin_command(trimmed) {
        match stdin_res {
            Ok(bytes) => match m.write_child_stdin(&bytes) {
                Ok(n) => println!("[stdin] queued {} bytes ({})", n, hex::encode(&bytes)),
                Err(e) => println!("stdin error: {:?}", e),
            },
            Err(err) => println!("stdin syntax error: {}", err),
        }
        return false;
    }

    if trimmed == ":xmm" {
        m.print_xmm();
        return false;
    }
    if trimmed == ":ymm" {
        m.print_ymm();
        return false;
    }
    if trimmed == ":zmm" {
        m.print_zmm();
        return false;
    }
    if trimmed == ":undo" {
        match m.undo() {
            Ok(left) => {
                println!("[undo] restored snapshot ({} left)", left);
                m.print_register();
                m.print_stack();
            }
            Err(err) => println!("undo error: {}", err),
        }
        return false;
    }
    if trimmed == ":reset" {
        match m.reset() {
            Ok(()) => {
                *pending_block = None;
                *section_scope = None;
                session_lines.clear();
                watches.clear();
                println!("[reset] session restarted");
                m.print_register();
                m.print_stack();
            }
            Err(e) => println!("reset error: {:?}", e),
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":mem")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.is_empty() {
            println!("usage: :mem <addr|reg|sym> [len]");
        } else {
            match m.resolve_expr_u64(parts[0]) {
                Ok(addr) => {
                    let len = parts
                        .get(1)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(64);
                    match m.format_mem_dump(addr, len) {
                        Ok(lines) => {
                            for l in lines {
                                println!("{}", l);
                            }
                        }
                        Err(err) => println!("{}", err),
                    }
                }
                Err(err) => println!("{}", err),
            }
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":dis")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        let addr_res = if let Some(target) = parts.first() {
            m.resolve_expr_u64(target)
        } else {
            let ip_reg = if m.byte_size == 8 { "rip" } else { "eip" };
            m.resolve_expr_u64(ip_reg)
        };
        match addr_res {
            Ok(addr) => {
                let count = parts
                    .get(1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(8);
                match m.format_disasm(addr, count) {
                    Ok(lines) => {
                        for l in lines {
                            println!("{}", l);
                        }
                    }
                    Err(err) => println!("{}", err),
                }
            }
            Err(err) => println!("{}", err),
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":reg")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        match parse_reg_assignment(rest) {
            Ok((name, val_str)) => {
                m.push_undo_snapshot();
                match m.write_reg_from_str(&name, &val_str) {
                    Ok(summary) => {
                        println!("[reg] {}", summary);
                        let lower = name.trim().to_ascii_lowercase();
                        if lower.starts_with("zmm")
                            || (lower.starts_with('k')
                                && lower.len() == 2
                                && lower.as_bytes()[1].is_ascii_digit())
                        {
                            m.print_zmm();
                        } else if lower.starts_with("ymm") {
                            m.print_ymm();
                        } else if lower.starts_with("xmm") || lower == "mxcsr" {
                            m.print_xmm();
                        } else {
                            m.print_register();
                        }
                    }
                    Err(err) => {
                        let _ = m.undo();
                        println!("reg error: {}", err);
                    }
                }
            }
            Err(err) => println!("{}", err),
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":save")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let path = rest.trim();
        if path.is_empty() {
            println!("usage: :save <path>");
        } else {
            let content = format!("{}\n", session_lines.join("\n"));
            match std::fs::write(path, content) {
                Ok(()) => println!("[save] wrote {} lines to {}", session_lines.len(), path),
                Err(e) => println!("save error: {}", e),
            }
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":load")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        if !allow_load {
            println!("nested :load is not allowed");
            return false;
        }
        let path = rest.trim();
        if path.is_empty() {
            println!("usage: :load <path>");
        } else {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    println!("[load] running {}", path);
                    for file_line in content.lines() {
                        if let Some(mut block) = pending_block.take() {
                            match block.feed_line(file_line) {
                                BlockLineAction::Continue { .. } => {
                                    *pending_block = Some(block);
                                }
                                BlockLineAction::Finish(block_lines) => {
                                    session_lines.extend(block_lines.iter().cloned());
                                    session_lines.push(String::new());
                                    flush_plain_block(m, &block_lines, stdout);
                                }
                                BlockLineAction::FinishAndReplay(block_lines) => {
                                    session_lines.extend(block_lines.iter().cloned());
                                    session_lines.push(String::new());
                                    flush_plain_block(m, &block_lines, stdout);
                                    if handle_plain_top_level_line(
                                        m,
                                        file_line,
                                        pending_block,
                                        section_scope,
                                        session_lines,
                                        watches,
                                        false,
                                        stdout,
                                    ) {
                                        return true;
                                    }
                                }
                                BlockLineAction::IndentationError(msg) => {
                                    println!("IndentationError: {}", msg);
                                }
                            }
                            continue;
                        }
                        if handle_plain_top_level_line(
                            m,
                            file_line,
                            pending_block,
                            section_scope,
                            session_lines,
                            watches,
                            false,
                            stdout,
                        ) {
                            return true;
                        }
                    }
                    if let Some(block) = pending_block.take() {
                        match block.finish_eof() {
                            Ok(block_lines) => {
                                session_lines.extend(block_lines.iter().cloned());
                                session_lines.push(String::new());
                                flush_plain_block(m, &block_lines, stdout);
                            }
                            Err(msg) => println!("IndentationError: {}", msg),
                        }
                    }
                }
                Err(e) => println!("load error: {}", e),
            }
        }
        return false;
    }

    if trimmed == ":exports" {
        m.print_exports();
        return false;
    }
    if matches!(trimmed, ":statics" | ":sections") {
        m.print_statics();
        return false;
    }
    if matches!(trimmed, ":q" | ":quit" | ":exit") {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix(":syntax")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let name = rest.trim();
        if name.is_empty() {
            println!(
                "[syntax] current: {} (options: intel, nasm, att, gas, masm)",
                m.syntax_name()
            );
        } else {
            match m.set_syntax_by_name(name) {
                Ok(()) => println!("[syntax] switched to {}", m.syntax_name()),
                Err(e) => println!(
                    "syntax error ('{}'): {:?} (options: intel, nasm, att, gas, masm)",
                    name, e
                ),
            }
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":watch")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let expr = rest.trim();
        if expr.is_empty() {
            if watches.is_empty() {
                println!(
                    "usage: :watch <reg|sym|addr|[addr]|*reg> (remove with :unwatch <expr|all>)"
                );
            } else {
                for w in watches.iter() {
                    match m.evaluate_watch_expr(w) {
                        Ok((_, display)) => println!("[watch] {} = {}", w, display),
                        Err(err) => println!("[watch] {} = <err: {}>", w, err),
                    }
                }
            }
        } else {
            match m.evaluate_watch_expr(expr) {
                Ok((_, display)) => {
                    if !watches.iter().any(|e| e == expr) {
                        watches.push(expr.to_string());
                    }
                    println!("[watch] {} = {}", expr, display);
                }
                Err(err) => println!("watch error: {}", err),
            }
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":unwatch")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let target = rest.trim();
        if target.is_empty() {
            println!("usage: :unwatch <expr|all>");
        } else if target.eq_ignore_ascii_case("all") {
            watches.clear();
            println!("[unwatch] cleared all watches");
        } else {
            let before = watches.len();
            watches.retain(|e| e != target);
            if watches.len() < before {
                println!("[unwatch] removed '{}'", target);
            } else {
                println!("watch '{}' not found", target);
            }
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":trace")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let arg = rest.trim().to_ascii_lowercase();
        match arg.as_str() {
            "" => {
                let state = if m.trace_enabled() { "ON" } else { "OFF" };
                println!(
                    "[trace] currently {} (usage: :trace on | :trace off | :trace toggle)",
                    state
                );
            }
            "on" | "1" | "true" => match m.set_trace_enabled(true) {
                Ok(()) => println!("[trace] API/syscall tracing ON"),
                Err(e) => println!("trace error: {}", e),
            },
            "off" | "0" | "false" => match m.set_trace_enabled(false) {
                Ok(()) => println!("[trace] API/syscall tracing OFF"),
                Err(e) => println!("trace error: {}", e),
            },
            "toggle" => {
                let next = !m.trace_enabled();
                match m.set_trace_enabled(next) {
                    Ok(()) => println!(
                        "[trace] API/syscall tracing {}",
                        if next { "ON" } else { "OFF" }
                    ),
                    Err(e) => println!("trace error: {}", e),
                }
            }
            _ => println!("usage: :trace [on|off|toggle]"),
        }
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix(":run")
        && (rest.is_empty() || rest.starts_with(char::is_whitespace))
    {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if let Some(path) = parts.first() {
            let entry = parts.get(1).copied();
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    m.push_undo_snapshot();
                    match m.run_nasm_file(&content, entry) {
                        Ok(res) => {
                            let label = res.entry_label.as_deref().unwrap_or("<start>");
                            println!(
                                "[run] {} (entry: {} @ 0x{:016x}, {} bytes)",
                                path, label, res.entry_address, res.bytes_len
                            );
                            for trace_line in m.drain_traces() {
                                println!("{} {}", Cyan.paint("[trace]"), trace_line);
                            }
                            if let Some(err) = res.exec_error {
                                println!("execution error: {}", err);
                            } else if let Some(warn) = m.take_exec_warning() {
                                println!("execution warning: {}", warn);
                            }
                            let out = m.drain_child_output();
                            if !out.is_empty() {
                                print!("{}", String::from_utf8_lossy(&out));
                                let _ = stdout.flush();
                            }
                            m.print_register();
                            m.print_stack();
                        }
                        Err(err) => {
                            let _ = m.undo();
                            println!("run error: {}", err);
                        }
                    }
                }
                Err(e) => println!("run error: {}", e),
            }
        } else {
            println!("usage: :run <path> [entry]");
        }
        return false;
    }
    if trimmed.starts_with(':') {
        let cmd = trimmed.split_whitespace().next().unwrap_or(trimmed);
        let msg = m.unsupported_simd_command_message(cmd).unwrap_or_else(|| {
            format!(
                "unknown command '{}' (available: :xmm, :ymm, :zmm, :syntax, :trace, :watch, :unwatch, :mem, :dis, :reg, :undo, :reset, :run, :save, :load, :stdin, :statics, :exports, :q)",
                cmd
            )
        });
        println!("{}", msg);
        return false;
    }

    if m.statics.active_section() == SectionKind::Text && starts_multiline_block(trimmed) {
        let (block, _) = PendingBlock::start(line);
        *pending_block = Some(block);
        return false;
    }

    match m.apply_directive(line) {
        Ok(DirectiveOutcome::NotDirective) => {}
        Ok(DirectiveOutcome::SectionChanged(sec)) => {
            session_lines.push(line.trim_end().to_string());
            println!("[section] active section -> {}", sec.label());
            if sec == SectionKind::Text {
                *section_scope = None;
            } else {
                *section_scope = Some(SectionScope::start(line).0);
            }
            return false;
        }
        Ok(DirectiveOutcome::DefinedConst { name, value }) => {
            session_lines.push(line.trim_end().to_string());
            println!("[equ] {} = {} (0x{:x})", name, value, value as u64);
            return false;
        }
        Ok(DirectiveOutcome::AllocatedData {
            section,
            name,
            address,
            bytes,
        }) => {
            session_lines.push(line.trim_end().to_string());
            println!(
                "[{}] {} @ 0x{:016x} ({} bytes: {})",
                section.label(),
                name.as_deref().unwrap_or("<anon>"),
                address,
                bytes.len(),
                hex::encode(&bytes)
            );
            return false;
        }
        Ok(DirectiveOutcome::ReservedBss {
            name,
            address,
            size,
        }) => {
            session_lines.push(line.trim_end().to_string());
            println!(
                "[.bss] {} @ 0x{:016x} ({} bytes zeroed)",
                name.as_deref().unwrap_or("<anon>"),
                address,
                size
            );
            return false;
        }
        Err(err) => {
            println!("directive error: {}", err);
            return false;
        }
    }

    if m.statics.active_section() != SectionKind::Text {
        println!(
            "section error: cannot execute instructions in {} (only .text is executable); dedent or switch to section .text",
            m.statics.active_section().label()
        );
        return false;
    }

    match m.asm_verified(trimmed, m.code_address()) {
        Ok(r) => {
            if r.disassembly.is_empty() {
                println!(
                    "{} : {} {} : {}",
                    Red.paint("mnemonic"),
                    trimmed,
                    Red.paint("hex"),
                    r.hex
                );
            } else {
                println!(
                    "{} : {} {} : {} (= {})",
                    Red.paint("mnemonic"),
                    trimmed,
                    Red.paint("hex"),
                    r.hex,
                    r.disassembly
                );
            }
            if let Some(w) = r.warning {
                println!("decode warning: {}", w);
            }
            m.push_undo_snapshot();
            session_lines.push(trimmed.to_string());
            m.write_instruction(r.bytes);
            for trace_line in m.drain_traces() {
                println!("{} {}", Cyan.paint("[trace]"), trace_line);
            }
            let out = m.drain_child_output();
            if !out.is_empty() {
                print!("{}", String::from_utf8_lossy(&out));
                let _ = stdout.flush();
            }
            m.print_register();
            m.print_stack();
            if !watches.is_empty() {
                let mut parts = Vec::with_capacity(watches.len());
                for w in watches.iter() {
                    match m.evaluate_watch_expr(w) {
                        Ok((_, display)) => parts.push(format!("{}={}", w, display)),
                        Err(err) => parts.push(format!("{}=<err: {}>", w, err)),
                    }
                }
                println!("[watch] {}", parts.join("  "));
            }
        }
        Err(e) => println!("failed to assemble, err: {}", e),
    }
    false
}

fn run_plain_repl(m: &mut Machine<'_>) {
    m.print_machine();
    m.print_register();
    m.print_stack();

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut pending_block: Option<PendingBlock> = None;
    let mut section_scope: Option<SectionScope> = None;
    let mut session_lines: Vec<String> = Vec::new();
    let mut watches: Vec<String> = Vec::new();
    for line_res in stdin.lock().lines() {
        let prompt = if pending_block.is_some() || section_scope.is_some() {
            "... "
        } else {
            ">> "
        };
        let _ = write!(stdout, "{}", Red.paint(prompt));
        let _ = stdout.flush();
        match line_res {
            Ok(line) => {
                if let Some(mut block) = pending_block.take() {
                    match block.feed_line(&line) {
                        BlockLineAction::Continue { .. } => {
                            pending_block = Some(block);
                        }
                        BlockLineAction::Finish(block_lines) => {
                            session_lines.extend(block_lines.iter().cloned());
                            session_lines.push(String::new());
                            flush_plain_block(m, &block_lines, &mut stdout);
                        }
                        BlockLineAction::FinishAndReplay(block_lines) => {
                            session_lines.extend(block_lines.iter().cloned());
                            session_lines.push(String::new());
                            flush_plain_block(m, &block_lines, &mut stdout);
                            if handle_plain_top_level_line(
                                m,
                                &line,
                                &mut pending_block,
                                &mut section_scope,
                                &mut session_lines,
                                &mut watches,
                                true,
                                &mut stdout,
                            ) {
                                break;
                            }
                        }
                        BlockLineAction::IndentationError(msg) => {
                            println!("IndentationError: {}", msg);
                        }
                    }
                    continue;
                }

                if handle_plain_top_level_line(
                    m,
                    &line,
                    &mut pending_block,
                    &mut section_scope,
                    &mut session_lines,
                    &mut watches,
                    true,
                    &mut stdout,
                ) {
                    break;
                }
            }
            Err(err) => {
                println!("Error: {:?}", err);
                break;
            }
        }
    }
    if let Some(block) = pending_block.take() {
        match block.finish_eof() {
            Ok(block_lines) => flush_plain_block(m, &block_lines, &mut stdout),
            Err(msg) => println!("IndentationError: {}", msg),
        }
    }
}

#[cfg(windows)]
struct ConsoleUtf8Guard {
    prev_input_cp: Option<u32>,
    prev_output_cp: Option<u32>,
}

#[cfg(windows)]
impl ConsoleUtf8Guard {
    fn enable() -> Self {
        use windows_sys::Win32::System::Console::{
            GetConsoleCP, GetConsoleOutputCP, SetConsoleCP, SetConsoleOutputCP,
        };

        const CP_UTF8: u32 = 65001;

        // SAFETY: `GetConsoleCP` and `GetConsoleOutputCP` take no arguments and have no memory safety preconditions.
        let prev_in = unsafe { GetConsoleCP() };
        // SAFETY: `GetConsoleOutputCP` takes no arguments and has no memory safety preconditions.
        let prev_out = unsafe { GetConsoleOutputCP() };

        let prev_input_cp = if prev_in != 0 && prev_in != CP_UTF8 {
            // SAFETY: `SetConsoleCP` takes a plain integer code page value and has no memory safety preconditions.
            if unsafe { SetConsoleCP(CP_UTF8) } != 0 {
                Some(prev_in)
            } else {
                None
            }
        } else {
            None
        };

        let prev_output_cp = if prev_out != 0 && prev_out != CP_UTF8 {
            // SAFETY: `SetConsoleOutputCP` takes a plain integer code page value and has no memory safety preconditions.
            if unsafe { SetConsoleOutputCP(CP_UTF8) } != 0 {
                Some(prev_out)
            } else {
                None
            }
        } else {
            None
        };

        Self {
            prev_input_cp,
            prev_output_cp,
        }
    }
}

#[cfg(windows)]
impl Drop for ConsoleUtf8Guard {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};

        if let Some(cp) = self.prev_input_cp {
            // SAFETY: `SetConsoleCP` takes a previously queried integer code page value and has no memory safety preconditions.
            let _ = unsafe { SetConsoleCP(cp) };
        }
        if let Some(cp) = self.prev_output_cp {
            // SAFETY: `SetConsoleOutputCP` takes a previously queried integer code page value and has no memory safety preconditions.
            let _ = unsafe { SetConsoleOutputCP(cp) };
        }
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(all(windows, target_arch = "x86_64"))]
    if std::env::args().any(|a| a == "--internal-stub") {
        crate::engine::native_win::run_stub();
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let mut raw_args = std::env::args().skip(1);
        while let Some(arg) = raw_args.next() {
            if arg == "--internal-stub" {
                let fd: i32 = raw_args
                    .next()
                    .and_then(|v| v.parse().ok())
                    .expect("missing pipe fd for --internal-stub");
                crate::engine::native_unix::run_stub(fd);
            }
        }
    }

    #[cfg(windows)]
    let _ = nu_ansi_term::enable_ansi_support();

    // let args: Vec<String> = env::args().collect();
    let args = Args::parse();

    #[cfg(windows)]
    let _console_cp_guard = ConsoleUtf8Guard::enable();

    let arch_name = match args.arch {
        Some(r) => r,
        None => "x64".to_string(),
    };

    let backend = match args.backend {
        Some(BackendArg::Native) => Backend::Native,
        Some(BackendArg::Unicorn) => Backend::Unicorn,
        None => {
            if NATIVE_SUPPORTED && arch_name == "x64" {
                Backend::Native
            } else {
                Backend::Unicorn
            }
        }
    };

    let syntax = args.syntax.unwrap_or(AssemblerSyntax::NASM);

    let mut m: Machine = match get_machine(&arch_name, backend) {
        Ok(machine) => machine,
        Err(err) => {
            eprintln!(
                "failed to initialize machine (arch={}, backend={:?}): {:?}",
                arch_name, backend, err
            );
            return std::process::ExitCode::FAILURE;
        }
    };

    // machine init
    if m.backend() == Backend::Unicorn {
        let mem_prot = parse_permission(&args.initial_mem_prot);
        m.configure_unicorn(
            args.initial_sp,
            args.initial_fp,
            args.initial_mem_begin,
            args.initial_mem_size,
            mem_prot,
        )
        .expect("failed to configure unicorn");
    }

    // `Machine` defaults to NASM syntax (with automatic decimal-to-hex literal rewriting
    // to counter Keystone's `ks_option` radix-16 quirk). Only switch if another syntax was requested.
    if syntax != AssemblerSyntax::NASM {
        let syntax_name = match syntax {
            AssemblerSyntax::INTEL => "intel",
            AssemblerSyntax::ATT => "att",
            AssemblerSyntax::GAS => "gas",
            AssemblerSyntax::MASM => "masm",
            AssemblerSyntax::NASM => unreachable!(),
        };
        m.set_syntax_by_name(syntax_name)
            .expect("failed to change assembler syntax");
    }

    // If a .asm file path was provided, assemble & execute it as a whole NASM program.
    if let Some(ref file_path) = args.file {
        let source = match std::fs::read_to_string(file_path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("failed to read '{}': {}", file_path.display(), err);
                return std::process::ExitCode::FAILURE;
            }
        };
        let mut exit_code = std::process::ExitCode::SUCCESS;
        match m.run_nasm_file(&source, args.entry.as_deref()) {
            Ok(res) => {
                let label = res.entry_label.as_deref().unwrap_or("<start>");
                println!(
                    "[nasm] {} (entry: {} @ 0x{:016x}, {} bytes)",
                    file_path.display(),
                    label,
                    res.entry_address,
                    res.bytes_len
                );
                for trace_line in m.drain_traces() {
                    println!("{} {}", Cyan.paint("[trace]"), trace_line);
                }
                let out = m.drain_child_output();
                if !out.is_empty() {
                    print!("{}", String::from_utf8_lossy(&out));
                    let _ = io::stdout().flush();
                }
                if let Some(err) = res.exec_error {
                    if err.contains("child process exited with code 0") {
                        println!("{}", err);
                    } else {
                        eprintln!("execution error: {}", err);
                        exit_code = std::process::ExitCode::FAILURE;
                    }
                } else if let Some(warn) = m.take_exec_warning() {
                    eprintln!("execution warning: {}", warn);
                }
                m.print_register();
                m.print_stack();
            }
            Err(err) => {
                eprintln!("error: {}", err);
                return std::process::ExitCode::FAILURE;
            }
        }
        if !args.interactive {
            return exit_code;
        }
    }

    let use_tui = !args.no_tui && io::stdin().is_terminal() && io::stdout().is_terminal();
    if use_tui {
        if let Err(err) = tui::run_tui(&mut m, format!("{:?}", syntax)) {
            eprintln!("TUI error: {}", err);
            return std::process::ExitCode::FAILURE;
        }
    } else {
        println!("ass_syntax: {:?}", syntax);
        if m.backend() == Backend::Unicorn {
            println!("initial: sp={:?} fp={:?}", args.initial_sp, args.initial_fp);
            println!("permission: {:?}", parse_permission(&args.initial_mem_prot));
        }
        run_plain_repl(&mut m);
    }

    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_permission() {
        assert_eq!(parse_permission("READ"), Prot::READ);
        assert_eq!(parse_permission("WRITE"), Prot::WRITE);
        assert_eq!(parse_permission("EXEC"), Prot::EXEC);
        assert_eq!(parse_permission("NONE"), Prot::NONE);
        assert_eq!(parse_permission("ALL"), Prot::ALL);
        assert_eq!(parse_permission("OTHER"), Prot::ALL);
    }

    #[cfg(windows)]
    #[test]
    fn test_console_utf8_guard_restores_code_pages() {
        use windows_sys::Win32::System::Console::{GetConsoleCP, GetConsoleOutputCP};

        // SAFETY: `GetConsoleCP` takes no arguments and has no memory safety preconditions.
        let before_in = unsafe { GetConsoleCP() };
        // SAFETY: `GetConsoleOutputCP` takes no arguments and has no memory safety preconditions.
        let before_out = unsafe { GetConsoleOutputCP() };

        {
            let guard = ConsoleUtf8Guard::enable();
            if before_in != 0 {
                // SAFETY: `GetConsoleCP` takes no arguments and has no memory safety preconditions.
                assert_eq!(unsafe { GetConsoleCP() }, 65001);
            } else {
                assert!(guard.prev_input_cp.is_none());
            }
            if before_out != 0 {
                // SAFETY: `GetConsoleOutputCP` takes no arguments and has no memory safety preconditions.
                assert_eq!(unsafe { GetConsoleOutputCP() }, 65001);
            } else {
                assert!(guard.prev_output_cp.is_none());
            }
        }

        // SAFETY: `GetConsoleCP` takes no arguments and has no memory safety preconditions.
        assert_eq!(unsafe { GetConsoleCP() }, before_in);
        // SAFETY: `GetConsoleOutputCP` takes no arguments and has no memory safety preconditions.
        assert_eq!(unsafe { GetConsoleOutputCP() }, before_out);
    }
}
