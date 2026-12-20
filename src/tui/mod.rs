mod commands;
mod render;

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::thread;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::engine::machine::{
    Machine, RegisterSnapshot, RunningExecution, StackSnapshot, WatchValue, XmmSnapshot,
    YmmSnapshot, ZmmSnapshot,
};
use crate::engine::native::{NativeEvent, NativeNotifier};
use crate::engine::statics::{PendingBlock, SectionKind, SectionScope};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    Command,
    Info,
    Trace,
    Error,
}

#[derive(Clone, Debug)]
struct LogLine {
    kind: LogKind,
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsoleKind {
    Output,
    Input,
}

#[derive(Clone, Debug)]
struct ConsoleLine {
    kind: ConsoleKind,
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SimdView {
    None,
    Xmm,
    Ymm,
    Zmm,
}

struct TuiApp {
    syntax_label: String,
    regs: RegisterSnapshot,
    xmm: XmmSnapshot,
    ymm: YmmSnapshot,
    zmm: ZmmSnapshot,
    simd_view: SimdView,
    watches: Vec<(String, Option<u64>)>,
    watch_display: Vec<WatchValue>,
    stack: StackSnapshot,
    logs: Vec<LogLine>,
    log_scroll_from_bottom: usize,
    console_lines: Vec<ConsoleLine>,
    input: String,
    cursor: usize,
    pending_block: Option<PendingBlock>,
    section_scope: Option<SectionScope>,
    active_run: Option<RunningExecution>,
    queued_replay: Option<String>,
    session_lines: Vec<String>,
    native_notifier: Option<Arc<Mutex<NativeNotifier>>>,
    history: Vec<String>,
    history_idx: Option<usize>,
    saved_draft: String,
    should_quit: bool,
}

impl TuiApp {
    fn new(machine: &mut Machine<'_>, syntax_label: String) -> Self {
        let regs = machine.capture_registers();
        let xmm = machine.capture_xmm();
        let ymm = machine.capture_ymm();
        let zmm = machine.capture_zmm();
        let stack = machine.capture_stack(8);
        let mut logs = vec![LogLine {
            kind: LogKind::Info,
            text: format!(
                "Ready ({}) | syntax: {}",
                machine.status_summary(),
                syntax_label
            ),
        }];
        if !machine.exports().is_empty() {
            logs.push(LogLine {
                kind: LogKind::Info,
                text: format!(
                    "Loaded {} Win32 API exports (type ':exports' to list)",
                    machine.exports().len()
                ),
            });
        }

        Self {
            syntax_label,
            regs,
            xmm,
            ymm,
            zmm,
            simd_view: SimdView::None,
            watches: Vec::new(),
            watch_display: Vec::new(),
            stack,
            logs,
            log_scroll_from_bottom: 0,
            console_lines: Vec::new(),
            input: String::new(),
            cursor: 0,
            pending_block: None,
            section_scope: None,
            active_run: None,
            queued_replay: None,
            session_lines: Vec::new(),
            native_notifier: None,
            history: Vec::new(),
            history_idx: None,
            saved_draft: String::new(),
            should_quit: false,
        }
    }

    fn refresh_snapshots(&mut self, machine: &mut Machine<'_>) {
        self.regs = machine.capture_registers();
        self.xmm = machine.capture_xmm();
        if machine.supports_ymm() {
            self.ymm = machine.capture_ymm();
        }
        if machine.supports_zmm() {
            self.zmm = machine.capture_zmm();
        }
        let mut watch_display = Vec::with_capacity(self.watches.len());
        for (expr, prev_raw) in &mut self.watches {
            match machine.evaluate_watch_expr(expr) {
                Ok((val, display)) => {
                    let changed = prev_raw.is_some_and(|p| p != val);
                    *prev_raw = Some(val);
                    watch_display.push(WatchValue {
                        expr: expr.clone(),
                        display,
                        raw: Some(val),
                        changed,
                    });
                }
                Err(err) => {
                    *prev_raw = None;
                    watch_display.push(WatchValue {
                        expr: expr.clone(),
                        display: format!("<err: {}>", err),
                        raw: None,
                        changed: false,
                    });
                }
            }
        }
        self.watch_display = watch_display;
        self.stack = machine.capture_stack(8);
    }

    fn push_log(&mut self, kind: LogKind, text: impl Into<String>) {
        self.logs.push(LogLine {
            kind,
            text: text.into(),
        });
        if self.logs.len() > 2000 {
            let overflow = self.logs.len() - 2000;
            self.logs.drain(0..overflow);
        }
        self.log_scroll_from_bottom = 0;
    }

    fn push_console(&mut self, kind: ConsoleKind, text: impl Into<String>) {
        self.console_lines.push(ConsoleLine {
            kind,
            text: text.into(),
        });
        if self.console_lines.len() > 2000 {
            let overflow = self.console_lines.len() - 2000;
            self.console_lines.drain(0..overflow);
        }
    }

    fn handle_key(&mut self, key: KeyEvent, machine: &mut Machine<'_>) {
        // Ignore key release/repeat on Windows so characters are not duplicated.
        if key.kind == KeyEventKind::Release {
            return;
        }

        match (key.code, key.modifiers) {
            (KeyCode::Char('c'), KeyModifiers::CONTROL) => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                    self.drain_and_log_traces(machine);
                    self.drain_and_log_stdout(machine);
                    self.push_log(LogKind::Error, "[execution interrupted (Ctrl-C)]");
                    self.refresh_snapshots(machine);
                    self.queued_replay = None;
                    self.input.clear();
                    self.cursor = 0;
                } else if self.pending_block.is_some() {
                    self.pending_block = None;
                    self.input.clear();
                    self.cursor = 0;
                    self.push_log(LogKind::Info, "[block cancelled]");
                } else {
                    self.should_quit = true;
                }
            }
            (KeyCode::Esc, _) if self.active_run.is_some() => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                    self.drain_and_log_traces(machine);
                    self.drain_and_log_stdout(machine);
                    self.push_log(LogKind::Error, "[execution interrupted (Esc)]");
                    self.refresh_snapshots(machine);
                    self.queued_replay = None;
                    self.input.clear();
                    self.cursor = 0;
                }
            }
            (KeyCode::Esc, _) if self.pending_block.is_some() => {
                self.pending_block = None;
                self.input.clear();
                self.cursor = 0;
                self.push_log(LogKind::Info, "[block cancelled]");
            }
            (KeyCode::Esc, _) if self.section_scope.is_some() => {
                self.section_scope = None;
                machine.statics.set_active_section(SectionKind::Text);
                self.input.clear();
                self.cursor = 0;
                self.push_log(LogKind::Info, "[section] active section -> .text");
            }
            (KeyCode::Char('d'), KeyModifiers::CONTROL) => {
                if let Some(handle) = self.active_run.take() {
                    machine.interrupt_execution(&handle);
                }
                self.should_quit = true;
            }
            (KeyCode::Char('u'), KeyModifiers::CONTROL) => {
                self.input.clear();
                self.cursor = 0;
                self.history_idx = None;
            }
            (KeyCode::Enter, _) => {
                let line = std::mem::take(&mut self.input);
                self.cursor = 0;
                self.history_idx = None;
                self.saved_draft.clear();
                if self.active_run.is_some() {
                    self.send_live_stdin(line, machine);
                } else {
                    self.submit_line(line, machine);
                }
            }
            (KeyCode::Tab, _) => {
                if self.input[..self.cursor].bytes().all(|b| b == b' ') {
                    self.input.insert_str(self.cursor, "    ");
                    self.cursor += 4;
                    self.history_idx = None;
                } else {
                    self.complete_token(machine);
                }
            }
            (KeyCode::BackTab, _) => {
                let leading_spaces = self.input.bytes().take_while(|&b| b == b' ').count();
                let remove = leading_spaces.min(4);
                if remove > 0 {
                    self.input.drain(0..remove);
                    self.cursor = self.cursor.saturating_sub(remove);
                }
            }
            (KeyCode::Backspace, _) => {
                if self.cursor > 0 {
                    if self.input[..self.cursor].bytes().all(|b| b == b' ') {
                        let remove = ((self.cursor - 1) % 4) + 1;
                        let start = self.cursor - remove;
                        self.input.drain(start..self.cursor);
                        self.cursor = start;
                    } else {
                        let prev = prev_char_boundary(&self.input, self.cursor);
                        self.input.drain(prev..self.cursor);
                        self.cursor = prev;
                    }
                }
            }
            (KeyCode::Delete, _) => {
                if self.cursor < self.input.len() {
                    let next = next_char_boundary(&self.input, self.cursor);
                    self.input.drain(self.cursor..next);
                }
            }
            (KeyCode::Left, _) => {
                if self.cursor > 0 {
                    self.cursor = prev_char_boundary(&self.input, self.cursor);
                }
            }
            (KeyCode::Right, _) => {
                if self.cursor < self.input.len() {
                    self.cursor = next_char_boundary(&self.input, self.cursor);
                }
            }
            (KeyCode::Home, _) => {
                self.cursor = 0;
            }
            (KeyCode::End, _) => {
                self.cursor = self.input.len();
            }
            (KeyCode::Up, _) => {
                self.history_prev();
            }
            (KeyCode::Down, _) => {
                self.history_next();
            }
            (KeyCode::PageUp, _) => {
                self.log_scroll_from_bottom = self
                    .log_scroll_from_bottom
                    .saturating_add(5)
                    .min(self.logs.len());
            }
            (KeyCode::PageDown, _) => {
                self.log_scroll_from_bottom = self.log_scroll_from_bottom.saturating_sub(5);
            }
            (KeyCode::Char(c), KeyModifiers::NONE | KeyModifiers::SHIFT) => {
                self.input.insert(self.cursor, c);
                self.cursor += c.len_utf8();
                self.history_idx = None;
            }
            _ => {}
        }
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_idx {
            None => {
                self.saved_draft = self.input.clone();
                self.history.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.history_idx = Some(next_idx);
        self.input = self.history[next_idx].clone();
        self.cursor = self.input.len();
    }

    fn history_next(&mut self) {
        let Some(curr) = self.history_idx else {
            return;
        };
        if curr + 1 < self.history.len() {
            let next_idx = curr + 1;
            self.history_idx = Some(next_idx);
            self.input = self.history[next_idx].clone();
            self.cursor = self.input.len();
        } else {
            self.history_idx = None;
            self.input = std::mem::take(&mut self.saved_draft);
            self.cursor = self.input.len();
        }
    }
}

enum InputEvent {
    Key(KeyEvent),
    Resize,
}

fn spawn_input_thread<F>(notify: F) -> Arc<Mutex<VecDeque<InputEvent>>>
where
    F: Fn() + Send + 'static,
{
    let input_queue: Arc<Mutex<VecDeque<InputEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let tx_queue = Arc::clone(&input_queue);
    let _ = thread::Builder::new()
        .name("tui-console-input".to_string())
        .spawn(move || {
            while let Ok(ev) = event::read() {
                let queued = match ev {
                    Event::Key(key) => Some(InputEvent::Key(key)),
                    Event::Resize(_, _) => Some(InputEvent::Resize),
                    _ => None,
                };
                if let Some(item) = queued {
                    if let Ok(mut q) = tx_queue.lock() {
                        q.push_back(item);
                    }
                    notify();
                }
            }
        });
    input_queue
}

fn drain_input_queue(
    input_queue: &Arc<Mutex<VecDeque<InputEvent>>>,
    app: &mut TuiApp,
    machine: &mut Machine<'_>,
) {
    loop {
        let next = input_queue.lock().ok().and_then(|mut q| q.pop_front());
        let Some(item) = next else {
            break;
        };
        match item {
            InputEvent::Key(key) => {
                app.handle_key(key, machine);
                if app.should_quit {
                    break;
                }
            }
            InputEvent::Resize => {}
        }
    }
}

pub fn run_tui(machine: &mut Machine<'_>, syntax_label: String) -> io::Result<()> {
    let mut app = TuiApp::new(machine, syntax_label);

    // Native OS event loop: zero-polling Windows IOCP Proactor or Linux epoll Reactor.
    if let Some(notifier) = machine.native_notifier() {
        let shared_notifier = Arc::new(Mutex::new(notifier));
        app.native_notifier = Some(Arc::clone(&shared_notifier));
        let tx_notifier = Arc::clone(&shared_notifier);
        let input_queue = spawn_input_thread(move || {
            if let Ok(n) = tx_notifier.lock() {
                n.notify();
            }
        });

        return ratatui::run(|terminal| {
            loop {
                terminal.draw(|frame| app.draw(frame, machine))?;
                if app.should_quit {
                    break Ok(());
                }
                match machine.wait_native_event(None) {
                    Some(NativeEvent::Stdout(bytes)) => {
                        app.log_stdout_bytes(&bytes);
                    }
                    Some(NativeEvent::ExecDone(res)) => {
                        app.on_async_exec_finished(res, machine);
                    }
                    Some(NativeEvent::UserWakeup) => {
                        drain_input_queue(&input_queue, &mut app, machine);
                    }
                    None => {}
                }
                if app.should_quit {
                    break Ok(());
                }
            }
        });
    }

    // Synchronous Unicorn event loop.
    ratatui::run(|terminal| {
        loop {
            terminal.draw(|frame| app.draw(frame, machine))?;
            if let Event::Key(key) = event::read()? {
                app.handle_key(key, machine);
            }
            if app.should_quit {
                break Ok(());
            }
        }
    })
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.saturating_sub(1);
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx + 1;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i.min(s.len())
}

#[cfg(test)]
mod tests {
    use super::render::wrap_text;
    use super::*;

    #[test]
    fn test_char_boundary_helpers() {
        let s = "mov rax, 1";
        assert_eq!(prev_char_boundary(s, 3), 2);
        assert_eq!(next_char_boundary(s, 2), 3);
        assert_eq!(prev_char_boundary(s, 0), 0);
        assert_eq!(next_char_boundary(s, s.len()), s.len());
    }

    #[test]
    fn test_wrap_text_exact_chunks() {
        assert_eq!(wrap_text("abcdefg", 3), vec!["abc", "def", "g"]);
        assert_eq!(wrap_text("", 5), vec![""]);
    }
}
