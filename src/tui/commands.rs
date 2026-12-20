use crate::engine::machine::{
    ExecPoll, Machine, StartBlockResult, StartExecResult, StartNasmFileResult,
};
use crate::engine::statics::{
    BlockLineAction, DirectiveOutcome, PendingBlock, SectionKind, SectionLineAction, SectionScope,
    parse_stdin_command, starts_multiline_block,
};

use super::{ConsoleKind, LogKind, SimdView, TuiApp};

impl TuiApp {
    pub(super) fn complete_token(&mut self, machine: &Machine<'_>) {
        let before = &self.input[..self.cursor];
        let start = before
            .rfind(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '=' | '+' | '-'))
            .map(|idx| idx + before[idx..].chars().next().map_or(1, char::len_utf8))
            .unwrap_or(0);
        let prefix = &self.input[start..self.cursor];
        if prefix.is_empty() {
            self.input.insert_str(self.cursor, "    ");
            self.cursor += 4;
            return;
        }
        let lower_prefix = prefix.to_ascii_lowercase();
        const COMMANDS: &[&str] = &[
            ":exports",
            ":statics",
            ":sections",
            ":stdin",
            ":mem",
            ":dis",
            ":reg",
            ":xmm",
            ":ymm",
            ":zmm",
            ":syntax",
            ":trace",
            ":watch",
            ":unwatch",
            ":undo",
            ":reset",
            ":run",
            ":save",
            ":load",
            ":clear",
            ":quit",
            ":end",
        ];
        const MNEMONICS: &[&str] = &[
            "mov", "movzx", "movsx", "lea", "add", "sub", "mul", "imul", "div", "idiv", "inc",
            "dec", "and", "or", "xor", "not", "neg", "shl", "shr", "sar", "cmp", "test", "jmp",
            "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle", "ja", "jae", "jb", "jbe", "call",
            "ret", "push", "pop", "nop", "syscall", "int", "section", "db", "dw", "dd", "dq",
            "resb", "resw", "resd", "resq", "equ", "times",
        ];

        let mut matches: Vec<String> = Vec::new();
        for &cmd in COMMANDS {
            if cmd.starts_with(&lower_prefix) {
                matches.push(cmd.to_string());
            }
        }
        if !prefix.starts_with(':') {
            for &m in MNEMONICS {
                if m.starts_with(&lower_prefix) {
                    matches.push(m.to_string());
                }
            }
            for cand in machine.completion_candidates() {
                if cand.to_ascii_lowercase().starts_with(&lower_prefix) {
                    matches.push(cand);
                }
            }
        }
        matches.sort();
        matches.dedup();

        match matches.len() {
            0 => {}
            1 => {
                let replacement = &matches[0];
                self.input.replace_range(start..self.cursor, replacement);
                self.cursor = start + replacement.len();
                self.history_idx = None;
            }
            _ => {
                let lcp = longest_common_prefix(&matches);
                if lcp.len() > prefix.len() {
                    self.input.replace_range(start..self.cursor, &lcp);
                    self.cursor = start + lcp.len();
                    self.history_idx = None;
                }
                let shown: Vec<&str> = matches.iter().take(12).map(String::as_str).collect();
                let suffix = if matches.len() > 12 { " ..." } else { "" };
                self.push_log(
                    LogKind::Info,
                    format!("[complete] {}{}", shown.join("  "), suffix),
                );
            }
        }
    }

    pub(super) fn submit_line(&mut self, line: String, machine: &mut Machine<'_>) {
        self.submit_line_inner(line, machine, true);
    }

    fn submit_line_inner(&mut self, line: String, machine: &mut Machine<'_>, allow_load: bool) {
        let trimmed = line.trim();

        // Strict Python-style indentation continuation mode (`...`).
        if let Some(mut block) = self.pending_block.take() {
            match block.feed_line(&line) {
                BlockLineAction::Continue { next_indent } => {
                    if !trimmed.starts_with(';')
                        && self.history.last().is_none_or(|last| last != trimmed)
                    {
                        self.history.push(trimmed.to_string());
                    }
                    self.push_log(LogKind::Command, format!("... {}", line.trim_end()));
                    self.pending_block = Some(block);
                    self.input = " ".repeat(next_indent);
                    self.cursor = self.input.len();
                }
                BlockLineAction::Finish(block_lines) => {
                    self.finish_block(block_lines, machine);
                }
                BlockLineAction::FinishAndReplay(block_lines) => {
                    self.finish_block(block_lines, machine);
                    if self.active_run.is_some() {
                        self.queued_replay = Some(line);
                    } else {
                        self.submit_line(line, machine);
                    }
                }
                BlockLineAction::IndentationError(msg) => {
                    self.push_log(LogKind::Error, format!("IndentationError: {}", msg));
                }
            }
            return;
        }

        // Non-`.text` indented section scope: blank line or dedent automatically returns to `.text`.
        let mut section_next_indent: Option<usize> = None;
        if let Some(mut scope) = self.section_scope.take() {
            match scope.check_line(&line) {
                SectionLineAction::Stay { next_indent } => {
                    self.section_scope = Some(scope);
                    section_next_indent = Some(next_indent);
                }
                SectionLineAction::StayFlat => {
                    self.section_scope = Some(scope);
                }
                SectionLineAction::ExitToText => {
                    machine.statics.set_active_section(SectionKind::Text);
                    self.push_log(LogKind::Info, "[section] active section -> .text");
                    return;
                }
                SectionLineAction::ExitToTextAndReplay => {
                    machine.statics.set_active_section(SectionKind::Text);
                    self.push_log(LogKind::Info, "[section] active section -> .text");
                }
            }
        }

        if trimmed.is_empty() || trimmed.starts_with(';') {
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if self.history.last().is_none_or(|last| last != trimmed) {
            self.history.push(trimmed.to_string());
        }

        if let Some(stdin_res) = parse_stdin_command(trimmed) {
            self.push_log(LogKind::Command, format!(">> {}", trimmed));
            match stdin_res {
                Ok(bytes) => match machine.write_child_stdin(&bytes) {
                    Ok(n) => {
                        self.push_log(
                            LogKind::Info,
                            format!("[stdin] queued {} bytes ({})", n, hex::encode(&bytes)),
                        );
                        let text = String::from_utf8_lossy(&bytes).replace('\0', "");
                        for s in text.lines() {
                            self.push_console(ConsoleKind::Input, format!("> {}", s));
                        }
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("stdin error: {:?}", e)),
                },
                Err(err) => self.push_log(LogKind::Error, format!("stdin syntax error: {}", err)),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        match trimmed {
            ":q" | ":quit" | ":exit" => {
                self.should_quit = true;
                return;
            }
            ":undo" => {
                match machine.undo() {
                    Ok(left) => {
                        self.refresh_snapshots(machine);
                        self.push_log(
                            LogKind::Info,
                            format!("[undo] restored snapshot ({} left)", left),
                        );
                    }
                    Err(err) => self.push_log(LogKind::Error, format!("undo error: {}", err)),
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":xmm" => {
                self.simd_view = if self.simd_view == SimdView::Xmm {
                    SimdView::None
                } else {
                    SimdView::Xmm
                };
                self.xmm = machine.capture_xmm();
                self.push_log(
                    LogKind::Info,
                    if self.simd_view == SimdView::Xmm {
                        "[xmm] SSE/XMM panel shown"
                    } else {
                        "[xmm] SSE/XMM panel hidden"
                    },
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":ymm" => {
                if let Some(err) = machine.unsupported_simd_command_message(":ymm") {
                    self.push_log(LogKind::Error, err);
                } else {
                    self.simd_view = if self.simd_view == SimdView::Ymm {
                        SimdView::None
                    } else {
                        SimdView::Ymm
                    };
                    self.ymm = machine.capture_ymm();
                    self.push_log(
                        LogKind::Info,
                        if self.simd_view == SimdView::Ymm {
                            "[ymm] AVX/YMM panel shown"
                        } else {
                            "[ymm] AVX/YMM panel hidden"
                        },
                    );
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":zmm" => {
                if let Some(err) = machine.unsupported_simd_command_message(":zmm") {
                    self.push_log(LogKind::Error, err);
                } else {
                    self.simd_view = if self.simd_view == SimdView::Zmm {
                        SimdView::None
                    } else {
                        SimdView::Zmm
                    };
                    self.zmm = machine.capture_zmm();
                    self.push_log(
                        LogKind::Info,
                        if self.simd_view == SimdView::Zmm {
                            "[zmm] AVX-512/ZMM panel shown"
                        } else {
                            "[zmm] AVX-512/ZMM panel hidden"
                        },
                    );
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":reset" => {
                match machine.reset() {
                    Ok(()) => {
                        if let (Some(shared), Some(new_notifier)) =
                            (&self.native_notifier, machine.native_notifier())
                            && let Ok(mut guard) = shared.lock()
                        {
                            *guard = new_notifier;
                        }
                        self.pending_block = None;
                        self.section_scope = None;
                        self.active_run = None;
                        self.queued_replay = None;
                        self.session_lines.clear();
                        self.console_lines.clear();
                        self.watches.clear();
                        self.refresh_snapshots(machine);
                        self.push_log(LogKind::Info, "[reset] session restarted");
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("reset error: {:?}", e)),
                }
                return;
            }
            ":clear" => {
                self.logs.clear();
                self.console_lines.clear();
                self.log_scroll_from_bottom = 0;
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":statics" | ":sections" => {
                self.push_log(LogKind::Info, "--- Static Sections & Symbols ---");
                for entry in machine.format_statics() {
                    self.push_log(LogKind::Info, entry);
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            ":exports" => {
                let exports = machine.exports();
                if exports.is_empty() {
                    self.push_log(LogKind::Info, "No exported Win32 APIs in current backend");
                } else {
                    self.push_log(
                        LogKind::Info,
                        format!("--- Exported Win32 APIs ({}) ---", exports.len()),
                    );
                    for sym in exports {
                        self.push_log(
                            LogKind::Info,
                            format!(
                                "{:<30} {:<14} 0x{:016x} (stub 0x{:016x})",
                                sym.name, sym.dll, sym.target_addr, sym.trampoline_addr
                            ),
                        );
                    }
                }
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            _ => {}
        }

        if let Some(rest) = trimmed.strip_prefix(":mem")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.is_empty() {
                self.push_log(LogKind::Error, "usage: :mem <addr|reg|sym> [len]");
            } else {
                match machine.resolve_expr_u64(parts[0]) {
                    Ok(addr) => {
                        let len = parts
                            .get(1)
                            .and_then(|s| s.parse::<usize>().ok())
                            .unwrap_or(64);
                        match machine.format_mem_dump(addr, len) {
                            Ok(lines) => {
                                for l in lines {
                                    self.push_log(LogKind::Info, l);
                                }
                            }
                            Err(err) => self.push_log(LogKind::Error, err),
                        }
                    }
                    Err(err) => self.push_log(LogKind::Error, err),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":dis")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            let addr_res = if let Some(target) = parts.first() {
                machine.resolve_expr_u64(target)
            } else {
                let ip_reg = if machine.byte_size == 8 { "rip" } else { "eip" };
                machine.resolve_expr_u64(ip_reg)
            };
            match addr_res {
                Ok(addr) => {
                    let count = parts
                        .get(1)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(8);
                    match machine.format_disasm(addr, count) {
                        Ok(lines) => {
                            for l in lines {
                                self.push_log(LogKind::Info, l);
                            }
                        }
                        Err(err) => self.push_log(LogKind::Error, err),
                    }
                }
                Err(err) => self.push_log(LogKind::Error, err),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":reg")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            match parse_reg_assignment(rest) {
                Ok((name, val_str)) => {
                    machine.push_undo_snapshot();
                    match machine.write_reg_from_str(&name, &val_str) {
                        Ok(summary) => {
                            self.refresh_snapshots(machine);
                            self.push_log(LogKind::Info, format!("[reg] {}", summary));
                        }
                        Err(err) => {
                            let _ = machine.undo();
                            self.push_log(LogKind::Error, format!("reg error: {}", err));
                        }
                    }
                }
                Err(err) => self.push_log(LogKind::Error, err),
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":save")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let path = rest.trim();
            if path.is_empty() {
                self.push_log(LogKind::Error, "usage: :save <path>");
            } else {
                let content = format!("{}\n", self.session_lines.join("\n"));
                match std::fs::write(path, content) {
                    Ok(()) => self.push_log(
                        LogKind::Info,
                        format!(
                            "[save] wrote {} lines to {}",
                            self.session_lines.len(),
                            path
                        ),
                    ),
                    Err(e) => self.push_log(LogKind::Error, format!("save error: {}", e)),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":run")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if let Some(path) = parts.first() {
                let entry = parts.get(1).copied();
                match std::fs::read_to_string(path) {
                    Ok(content) => {
                        machine.push_undo_snapshot();
                        match machine.start_nasm_file(&content, entry) {
                            Ok(StartNasmFileResult::Immediate(res)) => {
                                let label = res.entry_label.as_deref().unwrap_or("<start>");
                                self.push_log(
                                    LogKind::Info,
                                    format!(
                                        "[run] {} (entry: {} @ 0x{:016x}, {} bytes)",
                                        path, label, res.entry_address, res.bytes_len
                                    ),
                                );
                                self.drain_and_log_traces(machine);
                                if let Some(err) = res.exec_error {
                                    self.push_log(
                                        LogKind::Error,
                                        format!("execution error: {}", err),
                                    );
                                } else if let Some(warn) = machine.take_exec_warning() {
                                    self.push_log(
                                        LogKind::Error,
                                        format!("execution warning: {}", warn),
                                    );
                                }
                                self.drain_and_log_stdout(machine);
                                self.refresh_snapshots(machine);
                            }
                            Ok(StartNasmFileResult::Running {
                                entry_label,
                                entry_address,
                                bytes_len,
                                handle,
                                ..
                            }) => {
                                let label = entry_label.as_deref().unwrap_or("<start>");
                                self.push_log(
                                    LogKind::Info,
                                    format!(
                                        "[run] {} (entry: {} @ 0x{:016x}, {} bytes)",
                                        path, label, entry_address, bytes_len
                                    ),
                                );
                                self.drain_and_log_stdout(machine);
                                self.active_run = Some(handle);
                            }
                            Err(err) => {
                                let _ = machine.undo();
                                self.push_log(LogKind::Error, format!("run error: {}", err));
                            }
                        }
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("run error: {}", e)),
                }
            } else {
                self.push_log(LogKind::Error, "usage: :run <path> [entry]");
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":load")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            if !allow_load {
                self.push_log(LogKind::Error, "nested :load is not allowed");
                return;
            }
            let path = rest.trim();
            if path.is_empty() {
                self.push_log(LogKind::Error, "usage: :load <path>");
            } else {
                match std::fs::read_to_string(path) {
                    Ok(content) => {
                        self.push_log(LogKind::Info, format!("[load] running {}", path));
                        for file_line in content.lines() {
                            self.submit_line_inner(file_line.to_string(), machine, false);
                            if self.should_quit {
                                break;
                            }
                        }
                    }
                    Err(e) => self.push_log(LogKind::Error, format!("load error: {}", e)),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":syntax")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let name = rest.trim();
            if name.is_empty() {
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[syntax] current: {} (options: intel, nasm, att, gas, masm)",
                        machine.syntax_name()
                    ),
                );
            } else {
                match machine.set_syntax_by_name(name) {
                    Ok(()) => {
                        self.syntax_label = machine.syntax_name().to_ascii_uppercase();
                        self.push_log(
                            LogKind::Info,
                            format!("[syntax] switched to {}", machine.syntax_name()),
                        );
                    }
                    Err(e) => {
                        self.push_log(
                            LogKind::Error,
                            format!(
                                "syntax error ('{}'): {:?} (options: intel, nasm, att, gas, masm)",
                                name, e
                            ),
                        );
                    }
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":trace")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let arg = rest.trim().to_ascii_lowercase();
            match arg.as_str() {
                "" => {
                    let state = if machine.trace_enabled() { "ON" } else { "OFF" };
                    self.push_log(
                        LogKind::Info,
                        format!(
                            "[trace] currently {} (usage: :trace on | :trace off | :trace toggle)",
                            state
                        ),
                    );
                }
                "on" | "1" | "true" => match machine.set_trace_enabled(true) {
                    Ok(()) => self.push_log(LogKind::Info, "[trace] API/syscall tracing ON"),
                    Err(e) => self.push_log(LogKind::Error, format!("trace error: {}", e)),
                },
                "off" | "0" | "false" => match machine.set_trace_enabled(false) {
                    Ok(()) => self.push_log(LogKind::Info, "[trace] API/syscall tracing OFF"),
                    Err(e) => self.push_log(LogKind::Error, format!("trace error: {}", e)),
                },
                "toggle" => {
                    let next = !machine.trace_enabled();
                    match machine.set_trace_enabled(next) {
                        Ok(()) => self.push_log(
                            LogKind::Info,
                            format!(
                                "[trace] API/syscall tracing {}",
                                if next { "ON" } else { "OFF" }
                            ),
                        ),
                        Err(e) => self.push_log(LogKind::Error, format!("trace error: {}", e)),
                    }
                }
                _ => {
                    self.push_log(LogKind::Error, "usage: :trace [on|off|toggle]");
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":watch")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let expr = rest.trim();
            if expr.is_empty() {
                if self.watch_display.is_empty() {
                    self.push_log(
                        LogKind::Info,
                        "usage: :watch <reg|sym|addr|[addr]|*reg> (remove with :unwatch <expr|all>)",
                    );
                } else {
                    let lines: Vec<String> = self
                        .watch_display
                        .iter()
                        .map(|w| format!("[watch] {} = {}", w.expr, w.display))
                        .collect();
                    for line in lines {
                        self.push_log(LogKind::Info, line);
                    }
                }
            } else {
                match machine.evaluate_watch_expr(expr) {
                    Ok((val, display)) => {
                        if let Some(existing) = self.watches.iter_mut().find(|(e, _)| e == expr) {
                            existing.1 = Some(val);
                        } else {
                            self.watches.push((expr.to_string(), Some(val)));
                        }
                        self.refresh_snapshots(machine);
                        self.push_log(LogKind::Info, format!("[watch] {} = {}", expr, display));
                    }
                    Err(err) => self.push_log(LogKind::Error, format!("watch error: {}", err)),
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if let Some(rest) = trimmed.strip_prefix(":unwatch")
            && (rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            let target = rest.trim();
            if target.is_empty() {
                self.push_log(LogKind::Error, "usage: :unwatch <expr|all>");
            } else if target.eq_ignore_ascii_case("all") {
                self.watches.clear();
                self.refresh_snapshots(machine);
                self.push_log(LogKind::Info, "[unwatch] cleared all watches");
            } else {
                let before = self.watches.len();
                self.watches.retain(|(e, _)| e != target);
                self.refresh_snapshots(machine);
                if self.watches.len() < before {
                    self.push_log(LogKind::Info, format!("[unwatch] removed '{}'", target));
                } else {
                    self.push_log(LogKind::Error, format!("watch '{}' not found", target));
                }
            }
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        if trimmed.starts_with(':') {
            let cmd = trimmed.split_whitespace().next().unwrap_or(trimmed);
            let msg = machine
                .unsupported_simd_command_message(cmd)
                .unwrap_or_else(|| {
                    format!(
                        "unknown command '{}' (available: :xmm, :ymm, :zmm, :syntax, :trace, :watch, :unwatch, :mem, :dis, :reg, :undo, :reset, :run, :save, :load, :stdin, :statics, :exports, :clear, :q)",
                        cmd
                    )
                });
            self.push_log(LogKind::Error, msg);
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        // Start strict Python-style indented block when a `.text` line ends with `:` or `\`.
        if machine.statics.active_section() == SectionKind::Text && starts_multiline_block(trimmed)
        {
            self.push_log(LogKind::Command, format!(">> {}", line.trim_end()));
            let (block, next_indent) = PendingBlock::start(&line);
            self.pending_block = Some(block);
            self.input = " ".repeat(next_indent);
            self.cursor = self.input.len();
            return;
        }

        match machine.apply_directive(trimmed) {
            Ok(DirectiveOutcome::NotDirective) => {}
            Ok(DirectiveOutcome::SectionChanged(sec)) => {
                self.session_lines.push(line.trim_end().to_string());
                self.push_log(
                    LogKind::Info,
                    format!("[section] active section -> {}", sec.label()),
                );
                if sec == SectionKind::Text {
                    self.section_scope = None;
                } else {
                    let (scope, next_indent) = SectionScope::start(&line);
                    self.section_scope = Some(scope);
                    self.input = " ".repeat(next_indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::DefinedConst { name, value }) => {
                self.session_lines.push(line.trim_end().to_string());
                self.push_log(
                    LogKind::Info,
                    format!("[equ] {} = {} (0x{:x})", name, value, value as u64),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::AllocatedData {
                section,
                name,
                address,
                bytes,
            }) => {
                self.session_lines.push(line.trim_end().to_string());
                let sym = name.as_deref().unwrap_or("<anon>");
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[{}] {} @ 0x{:016x} ({} bytes: {})",
                        section.label(),
                        sym,
                        address,
                        bytes.len(),
                        hex::encode(&bytes)
                    ),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Ok(DirectiveOutcome::ReservedBss {
                name,
                address,
                size,
            }) => {
                self.session_lines.push(line.trim_end().to_string());
                let sym = name.as_deref().unwrap_or("<anon>");
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[.bss] {} @ 0x{:016x} ({} bytes zeroed)",
                        sym, address, size
                    ),
                );
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
            Err(err) => {
                self.push_log(LogKind::Error, format!("directive error: {}", err));
                if let Some(indent) = section_next_indent {
                    self.input = " ".repeat(indent);
                    self.cursor = self.input.len();
                }
                return;
            }
        }

        if machine.statics.active_section() != SectionKind::Text {
            self.push_log(
                LogKind::Error,
                format!(
                    "section error: cannot execute instructions in {} (only .text is executable); dedent or switch to section .text",
                    machine.statics.active_section().label()
                ),
            );
            if let Some(indent) = section_next_indent {
                self.input = " ".repeat(indent);
                self.cursor = self.input.len();
            }
            return;
        }

        match machine.asm_verified(trimmed, machine.code_address()) {
            Ok(verified) => {
                if verified.disassembly.is_empty() {
                    self.push_log(
                        LogKind::Command,
                        format!(">> {}  [{}]", trimmed, verified.hex),
                    );
                } else {
                    self.push_log(
                        LogKind::Command,
                        format!(
                            ">> {}  [{}]  (= {})",
                            trimmed, verified.hex, verified.disassembly
                        ),
                    );
                }
                if let Some(w) = verified.warning {
                    self.push_log(LogKind::Error, format!("decode warning: {}", w));
                }
                machine.push_undo_snapshot();
                self.session_lines.push(trimmed.to_string());
                match machine.start_execute_instruction(verified.bytes) {
                    StartExecResult::Immediate(res) => {
                        self.drain_and_log_traces(machine);
                        if let Err(err) = res {
                            self.push_log(LogKind::Error, format!("execution error: {}", err));
                        } else if let Some(warn) = machine.take_exec_warning() {
                            self.push_log(LogKind::Error, format!("execution warning: {}", warn));
                        }
                        self.drain_and_log_stdout(machine);
                        self.refresh_snapshots(machine);
                    }
                    StartExecResult::Running(handle) => {
                        self.drain_and_log_stdout(machine);
                        self.active_run = Some(handle);
                    }
                }
            }
            Err(e) => {
                self.push_log(
                    LogKind::Error,
                    format!("assemble error ({}): {}", trimmed, e),
                );
            }
        }
    }

    pub(super) fn log_stdout_bytes(&mut self, out: &[u8]) {
        if !out.is_empty() {
            let text = String::from_utf8_lossy(out).replace('\0', "");
            for out_line in text.lines() {
                self.push_console(ConsoleKind::Output, out_line);
            }
        }
    }

    pub(super) fn drain_and_log_stdout(&mut self, machine: &mut Machine<'_>) {
        let out = machine.drain_child_output();
        self.log_stdout_bytes(&out);
    }

    pub(super) fn drain_and_log_traces(&mut self, machine: &mut Machine<'_>) {
        for trace_line in machine.drain_traces() {
            self.push_log(LogKind::Trace, format!("[trace] {}", trace_line));
        }
    }

    pub(super) fn on_async_exec_finished(
        &mut self,
        res: Result<(), String>,
        machine: &mut Machine<'_>,
    ) {
        if let Some(handle) = self.active_run.take() {
            machine.commit_running_label(&handle);
        }
        self.drain_and_log_traces(machine);
        if let Err(err) = res {
            self.push_log(LogKind::Error, format!("execution error: {}", err));
        }
        self.drain_and_log_stdout(machine);
        self.refresh_snapshots(machine);
        if let Some(replay) = self.queued_replay.take() {
            self.submit_line(replay, machine);
        }
    }

    pub(super) fn send_live_stdin(&mut self, line: String, machine: &mut Machine<'_>) {
        let mut bytes = line.as_bytes().to_vec();
        bytes.push(b'\n');
        match machine.write_child_stdin(&bytes) {
            Ok(_) => {
                self.push_console(ConsoleKind::Input, format!("> {}", line));
            }
            Err(err) => {
                self.push_log(LogKind::Error, format!("stdin error: {:?}", err));
            }
        }
        self.poll_active_run(machine, 20);
    }

    fn poll_active_run(&mut self, machine: &mut Machine<'_>, wait_ms: u32) {
        self.drain_and_log_stdout(machine);
        let Some(handle) = self.active_run.clone() else {
            return;
        };
        match machine.poll_execution(&handle, wait_ms) {
            ExecPoll::Running => {
                self.drain_and_log_stdout(machine);
            }
            ExecPoll::Finished(res) => {
                self.on_async_exec_finished(res, machine);
            }
        }
    }

    fn finish_block(&mut self, lines: Vec<String>, machine: &mut Machine<'_>) {
        machine.push_undo_snapshot();
        match machine.start_text_block(&lines) {
            Ok(StartBlockResult::DefinedFunction {
                name,
                address,
                bytes_len,
                hex,
            }) => {
                self.session_lines.extend(lines.iter().cloned());
                self.session_lines.push(String::new());
                self.push_log(
                    LogKind::Info,
                    format!(
                        "[.text] defined function '{}' @ 0x{:016x} ({} bytes: {})",
                        name, address, bytes_len, hex
                    ),
                );
            }
            Ok(StartBlockResult::Immediate {
                label,
                address,
                hex,
                exec_error,
            }) => {
                self.session_lines.extend(lines.iter().cloned());
                self.session_lines.push(String::new());
                if let Some(name) = label {
                    self.push_log(
                        LogKind::Info,
                        format!("[.text] {} @ 0x{:016x} [{}]", name, address, hex),
                    );
                } else {
                    self.push_log(LogKind::Info, format!("[block] [{}]", hex));
                }
                self.drain_and_log_traces(machine);
                if let Some(err) = exec_error {
                    self.push_log(LogKind::Error, format!("execution error: {}", err));
                } else if let Some(warn) = machine.take_exec_warning() {
                    self.push_log(LogKind::Error, format!("execution warning: {}", warn));
                }
                self.drain_and_log_stdout(machine);
                self.refresh_snapshots(machine);
            }
            Ok(StartBlockResult::Running {
                label,
                address,
                hex,
                handle,
            }) => {
                if let Some(name) = label {
                    self.push_log(
                        LogKind::Info,
                        format!("[.text] {} @ 0x{:016x} [{}]", name, address, hex),
                    );
                } else {
                    self.push_log(LogKind::Info, format!("[block] [{}]", hex));
                }
                self.drain_and_log_stdout(machine);
                self.active_run = Some(handle);
            }
            Err(e) => {
                self.push_log(LogKind::Error, format!("assemble block error: {}", e));
            }
        }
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

fn longest_common_prefix(items: &[String]) -> String {
    let Some(first) = items.first() else {
        return String::new();
    };
    let mut len = first.len();
    for item in &items[1..] {
        len = first
            .chars()
            .zip(item.chars())
            .take_while(|(a, b)| a.eq_ignore_ascii_case(b))
            .map(|(a, _)| a.len_utf8())
            .sum::<usize>()
            .min(len);
    }
    first[..len].to_string()
}
