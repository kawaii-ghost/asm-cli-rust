use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Position};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::engine::machine::{Machine, format_vec_hex};
use crate::engine::statics::SectionKind;

use super::{ConsoleKind, LogKind, SimdView, TuiApp};

impl TuiApp {
    pub(super) fn draw(&self, frame: &mut Frame<'_>, machine: &Machine<'_>) {
        let area = frame.area();
        let watch_extra = u16::from(!self.watch_display.is_empty());
        let reg_height = (self.regs.rows.len() as u16 + 3 + watch_extra).clamp(6, 13);
        let xmm_cols = if area.width >= 170 { 4 } else { 2 };
        let ymm_cols = if area.width >= 160 { 2 } else { 1 };
        let max_simd_height = area.height.saturating_sub(reg_height + 12);
        let simd_height = match self.simd_view {
            SimdView::None => 0,
            SimdView::Xmm => {
                let rows = self.xmm.regs.len().div_ceil(xmm_cols) as u16;
                (rows + 3).min(max_simd_height)
            }
            SimdView::Ymm => {
                let rows = self.ymm.regs.len().div_ceil(ymm_cols) as u16;
                (rows + 3).min(max_simd_height)
            }
            SimdView::Zmm => {
                let rows = self.zmm.regs.len() as u16;
                (rows + 4).min(max_simd_height)
            }
        };

        let (header_area, reg_area, simd_area, middle_area, input_area) = if simd_height > 0 {
            let outer = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),           // Header
                    Constraint::Length(reg_height),  // CPU Registers (in-place)
                    Constraint::Length(simd_height), // SIMD Context (:xmm / :ymm / :zmm)
                    Constraint::Min(7),              // Stack + Log/Output
                    Constraint::Length(3),           // Input box
                ])
                .split(area);
            (outer[0], outer[1], Some(outer[2]), outer[3], outer[4])
        } else {
            let outer = Layout::default()
                .direction(Direction::Vertical)
                .constraints([
                    Constraint::Length(3),          // Header
                    Constraint::Length(reg_height), // CPU Registers (in-place)
                    Constraint::Min(7),             // Stack + Log/Output
                    Constraint::Length(3),          // Input box
                ])
                .split(area);
            (outer[0], outer[1], None, outer[2], outer[3])
        };

        // 1. Header
        let header_text = format!(
            " {} | syntax: {} ",
            machine.status_summary(),
            self.syntax_label
        );
        let header = Paragraph::new(Line::from(Span::styled(
            header_text,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" asm-cli-rust "),
        );
        frame.render_widget(header, header_area);

        // 2. CPU Registers + Flags (updated in-place)
        let mut reg_lines: Vec<Line<'_>> = Vec::with_capacity(self.regs.rows.len() + 1);
        for row in &self.regs.rows {
            let mut spans: Vec<Span<'_>> = Vec::new();
            for entry in row {
                let padded = format!("{:<5}", entry.name);
                let val_str = match self.regs.byte_size {
                    4 => format!("0x{:08x}", entry.value),
                    8 => format!("0x{:016x}", entry.value),
                    _ => format!("0x{:x}", entry.value),
                };
                spans.push(Span::styled(padded, Style::default().fg(Color::DarkGray)));
                spans.push(Span::raw(": "));
                let val_style = if entry.changed {
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                spans.push(Span::styled(val_str, val_style));
                spans.push(Span::raw("  "));
            }
            reg_lines.push(Line::from(spans));
        }

        // Flags line
        let mut flag_spans = vec![Span::styled("flags: ", Style::default().fg(Color::Yellow))];
        for f in &self.regs.flags {
            let text = format!("{}({}) ", f.name, usize::from(f.set));
            let style = if f.set {
                Style::default()
                    .fg(Color::LightCyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            flag_spans.push(Span::styled(text, style));
        }
        reg_lines.push(Line::from(flag_spans));

        if !self.watch_display.is_empty() {
            let mut watch_spans = vec![Span::styled("watch: ", Style::default().fg(Color::Yellow))];
            for w in &self.watch_display {
                let val_style = if w.changed {
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD)
                } else if w.raw.is_none() {
                    Style::default().fg(Color::LightRed)
                } else {
                    Style::default().fg(Color::White)
                };
                watch_spans.push(Span::styled(
                    format!("{}=", w.expr),
                    Style::default().fg(Color::DarkGray),
                ));
                watch_spans.push(Span::styled(format!("{}  ", w.display), val_style));
            }
            reg_lines.push(Line::from(watch_spans));
        }

        let regs_widget =
            Paragraph::new(reg_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" CPU Context ", Style::default().fg(Color::Yellow)),
            ));
        frame.render_widget(regs_widget, reg_area);

        // 2b. Optional SIMD Context panel (:xmm / :ymm / :zmm toggle)
        if let Some(s_area) = simd_area {
            let build_mxcsr_line = |mxcsr: u32, mxcsr_changed: bool| -> Line<'static> {
                let mxcsr_style = if mxcsr_changed {
                    Style::default()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                let mut mx_spans = vec![
                    Span::styled("mxcsr: ", Style::default().fg(Color::Yellow)),
                    Span::styled(format!("0x{:08x}  ", mxcsr), mxcsr_style),
                ];
                for (name, bit) in [
                    ("ie", 0),
                    ("de", 1),
                    ("ze", 2),
                    ("oe", 3),
                    ("ue", 4),
                    ("pe", 5),
                ] {
                    let set = ((mxcsr >> bit) & 1) == 1;
                    let style = if set {
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    mx_spans.push(Span::styled(
                        format!("{}({}) ", name, usize::from(set)),
                        style,
                    ));
                }
                Line::from(mx_spans)
            };

            let (title, simd_lines): (&str, Vec<Line<'_>>) = match self.simd_view {
                SimdView::Xmm => {
                    let mut lines = Vec::new();
                    for chunk in self.xmm.regs.chunks(xmm_cols) {
                        let mut spans: Vec<Span<'_>> = Vec::new();
                        for entry in chunk {
                            spans.push(Span::styled(
                                format!("{:<5}", entry.name),
                                Style::default().fg(Color::DarkGray),
                            ));
                            spans.push(Span::raw(": "));
                            let val_style = if entry.changed {
                                Style::default()
                                    .fg(Color::LightCyan)
                                    .add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(Color::White)
                            };
                            spans.push(Span::styled(format!("0x{:032x}", entry.value), val_style));
                            spans.push(Span::raw("  "));
                        }
                        lines.push(Line::from(spans));
                    }
                    lines.push(build_mxcsr_line(self.xmm.mxcsr, self.xmm.mxcsr_changed));
                    (" SSE / XMM Context (:xmm) ", lines)
                }
                SimdView::Ymm => {
                    let mut lines = Vec::new();
                    for chunk in self.ymm.regs.chunks(ymm_cols) {
                        let mut spans: Vec<Span<'_>> = Vec::new();
                        for entry in chunk {
                            spans.push(Span::styled(
                                format!("{:<5}", entry.name),
                                Style::default().fg(Color::DarkGray),
                            ));
                            spans.push(Span::raw(": "));
                            let val_style = if entry.changed {
                                Style::default()
                                    .fg(Color::LightCyan)
                                    .add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(Color::White)
                            };
                            spans.push(Span::styled(format_vec_hex(&entry.value), val_style));
                            spans.push(Span::raw("  "));
                        }
                        lines.push(Line::from(spans));
                    }
                    lines.push(build_mxcsr_line(self.ymm.mxcsr, self.ymm.mxcsr_changed));
                    (" AVX / YMM Context (:ymm) ", lines)
                }
                SimdView::Zmm => {
                    let mut lines = Vec::new();
                    for entry in &self.zmm.regs {
                        let val_style = if entry.changed {
                            Style::default()
                                .fg(Color::LightCyan)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(Color::White)
                        };
                        lines.push(Line::from(vec![
                            Span::styled(
                                format!("{:<5}", entry.name),
                                Style::default().fg(Color::DarkGray),
                            ),
                            Span::raw(": "),
                            Span::styled(format_vec_hex(&entry.value), val_style),
                        ]));
                    }
                    let mut k_spans: Vec<Span<'_>> = Vec::new();
                    for k in &self.zmm.k_regs {
                        let k_style = if k.changed {
                            Style::default()
                                .fg(Color::LightCyan)
                                .add_modifier(Modifier::BOLD)
                        } else {
                            Style::default().fg(Color::White)
                        };
                        k_spans.push(Span::styled(
                            format!("{}:", k.name),
                            Style::default().fg(Color::DarkGray),
                        ));
                        k_spans.push(Span::styled(format!("0x{:x} ", k.value), k_style));
                    }
                    lines.push(Line::from(k_spans));
                    lines.push(build_mxcsr_line(self.zmm.mxcsr, self.zmm.mxcsr_changed));
                    (" AVX-512 / ZMM Context (:zmm) ", lines)
                }
                SimdView::None => ("", Vec::new()),
            };

            let simd_widget = Paragraph::new(simd_lines).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(Span::styled(title, Style::default().fg(Color::Yellow))),
            );
            frame.render_widget(simd_widget, s_area);
        }

        // 3. Middle split: Stack | Log/Output
        let middle = if area.width >= 108 {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
                .split(middle_area)
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
                .split(middle_area)
        };

        // 3a. Stack panel
        let mut stack_lines: Vec<Line<'_>> = Vec::new();
        if let Some(err) = &self.stack.error {
            stack_lines.push(Line::from(Span::styled(
                err.clone(),
                Style::default().fg(Color::Red),
            )));
        } else {
            for row in &self.stack.rows {
                let (marker, marker_style) = if row.has_sp && row.has_bp {
                    (
                        "←sp/bp ",
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD),
                    )
                } else if row.has_sp {
                    (
                        "←rsp   ",
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD),
                    )
                } else if row.has_bp {
                    (
                        "←rbp   ",
                        Style::default()
                            .fg(Color::LightMagenta)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    ("       ", Style::default().fg(Color::DarkGray))
                };
                let addr_str = match self.stack.byte_size {
                    4 => format!("{:08x} : ", row.address),
                    8 => format!("{:016x} : ", row.address),
                    _ => format!("{:x} : ", row.address),
                };
                let mut spans = vec![
                    Span::styled(marker, marker_style),
                    Span::styled(addr_str, Style::default().fg(Color::DarkGray)),
                ];
                for word in &row.words {
                    let style = if word.is_sp {
                        Style::default()
                            .fg(Color::LightCyan)
                            .add_modifier(Modifier::BOLD)
                    } else if word.is_bp {
                        Style::default()
                            .fg(Color::LightMagenta)
                            .add_modifier(Modifier::BOLD)
                    } else {
                        Style::default().fg(Color::White)
                    };
                    spans.push(Span::styled(format!("{} ", word.hex), style));
                }
                if !row.annotations.is_empty() {
                    spans.push(Span::styled(
                        format!("; {}", row.annotations.join(", ")),
                        Style::default().fg(Color::DarkGray),
                    ));
                }
                stack_lines.push(Line::from(spans));
            }
        }
        let stack_widget =
            Paragraph::new(stack_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" Stack Context ", Style::default().fg(Color::Magenta)),
            ));
        frame.render_widget(stack_widget, middle[0]);

        // 3b. Right side split vertically: Log (top) + dynamic Console panel (bottom)
        let is_running = self.active_run.is_some();
        let total_h = middle[1].height;
        let console_height = if total_h < 10 {
            (total_h / 2).max(3)
        } else {
            let extra = if is_running { 3 } else { 2 };
            let desired_console = (self.console_lines.len() as u16 + extra).max(6);
            let min_console = (total_h * 38 / 100).max(6);
            let max_console = (total_h * 58 / 100).max(min_console);
            desired_console
                .clamp(min_console, max_console)
                .min(total_h.saturating_sub(4))
        };
        let right_panels = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(3), Constraint::Length(console_height)])
            .split(middle[1]);

        // Log panel (commands, info, errors; auto-scrolls to bottom by exact wrapped visual lines)
        let log_inner_width = right_panels[0].width.saturating_sub(2).max(1) as usize;
        let log_inner_height = right_panels[0].height.saturating_sub(2) as usize;

        let mut wrapped_lines: Vec<Line<'_>> = Vec::new();
        for entry in &self.logs {
            let style = match entry.kind {
                LogKind::Command => Style::default().fg(Color::White),
                LogKind::Info => Style::default().fg(Color::DarkGray),
                LogKind::Error => Style::default().fg(Color::LightRed),
            };
            for chunk in wrap_text(&entry.text, log_inner_width) {
                wrapped_lines.push(Line::from(Span::styled(chunk, style)));
            }
        }
        let total_visual_lines = wrapped_lines.len();
        let max_scroll = total_visual_lines.saturating_sub(log_inner_height);
        let top_idx = max_scroll.saturating_sub(self.log_scroll_from_bottom.min(max_scroll));
        let end_idx = (top_idx + log_inner_height).min(total_visual_lines);

        let visible_lines = wrapped_lines[top_idx..end_idx].to_vec();
        let log_widget =
            Paragraph::new(visible_lines).block(Block::default().borders(Borders::ALL).title(
                Span::styled(" Log (PgUp/PgDn) ", Style::default().fg(Color::Cyan)),
            ));
        frame.render_widget(log_widget, right_panels[0]);

        // Dedicated small Console panel (stdin/stdout/stderr) below Log
        let console_inner_width = right_panels[1].width.saturating_sub(2).max(1) as usize;
        let console_inner_height = right_panels[1].height.saturating_sub(2) as usize;
        let output_style = Style::default()
            .fg(Color::LightGreen)
            .add_modifier(Modifier::BOLD);
        let input_style = Style::default().fg(Color::LightYellow);
        let mut wrapped_console: Vec<Line<'_>> = Vec::new();
        for entry in &self.console_lines {
            let style = match entry.kind {
                ConsoleKind::Output => output_style,
                ConsoleKind::Input => input_style,
            };
            for chunk in wrap_text(&entry.text, console_inner_width) {
                wrapped_console.push(Line::from(Span::styled(chunk, style)));
            }
        }
        let console_total = wrapped_console.len();
        let console_start = console_total.saturating_sub(console_inner_height);
        let (console_title, console_border_style) = if is_running {
            (
                Span::styled(
                    " Console ",
                    Style::default()
                        .fg(Color::LightYellow)
                        .add_modifier(Modifier::BOLD),
                ),
                Style::default().fg(Color::LightYellow),
            )
        } else {
            (
                Span::styled(" Console ", Style::default().fg(Color::Green)),
                Style::default(),
            )
        };
        let console_widget = Paragraph::new(wrapped_console[console_start..console_total].to_vec())
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .border_style(console_border_style)
                    .title(console_title),
            );
        frame.render_widget(console_widget, right_panels[1]);

        // 4. Input bar
        let help_hint = if is_running {
            " Child running — type stdin & press Enter to send | Ctrl-C/Esc: interrupt "
        } else if self.pending_block.is_some() {
            " Tab/Shift-Tab: indent | Empty Enter or dedent: finish | Ctrl-C/Esc: cancel "
        } else if self.section_scope.is_some() {
            " Tab/Shift-Tab: indent | Empty Enter, dedent, or Esc: return to .text "
        } else if cfg!(all(windows, target_arch = "x86_64")) {
            " Enter: run | Tab: complete | :xmm :mem :dis :reg :undo :reset :save :load :exports | :q "
        } else {
            " Enter: run | Tab: complete | :xmm :mem :dis :reg :undo :reset :save :load :statics | :q "
        };
        let active_sec = machine.statics.active_section();
        let prompt_prefix = if is_running {
            "[stdin] > ".to_string()
        } else if self.pending_block.is_some() {
            "... ".to_string()
        } else if active_sec == SectionKind::Text {
            ">> ".to_string()
        } else if self.section_scope.is_some() {
            format!("[{}] ... ", active_sec.label())
        } else {
            format!("[{}] >> ", active_sec.label())
        };
        let prompt_color = if is_running {
            Color::LightYellow
        } else {
            Color::LightRed
        };
        let input_title = if is_running {
            Span::styled(
                " Stdin (child running) ",
                Style::default()
                    .fg(Color::LightYellow)
                    .add_modifier(Modifier::BOLD),
            )
        } else {
            Span::raw(" Assembly ")
        };
        let input_line = Line::from(vec![
            Span::styled(
                prompt_prefix.as_str(),
                Style::default()
                    .fg(prompt_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(self.input.as_str()),
        ]);
        let input_widget = Paragraph::new(input_line).block(
            Block::default()
                .borders(Borders::ALL)
                .title(input_title)
                .title_bottom(Line::from(Span::styled(
                    help_hint,
                    Style::default().fg(Color::DarkGray),
                ))),
        );
        frame.render_widget(input_widget, input_area);

        // Position blinking cursor inside the input box
        let cursor_cols = self.input[..self.cursor].chars().count() as u16;
        let max_x = input_area.x + input_area.width.saturating_sub(2);
        let cursor_x = (input_area.x + 1 + prompt_prefix.len() as u16 + cursor_cols).min(max_x);
        let cursor_y = input_area.y + 1;
        frame.set_cursor_position(Position::new(cursor_x, cursor_y));
    }
}

pub(super) fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let w = width.max(1);
    if text.is_empty() {
        return vec![String::new()];
    }
    let mut out = Vec::new();
    let mut current = String::new();
    let mut count = 0usize;
    for ch in text.chars() {
        if count >= w {
            out.push(std::mem::take(&mut current));
            count = 0;
        }
        current.push(ch);
        count += 1;
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}
