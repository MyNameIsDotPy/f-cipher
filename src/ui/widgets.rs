use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph};

// ── Input fields ─────────────────────────────────────────────────────────────

/// Renders an editable input field with a border and label.
/// Focused fields have a cyan background; masked fields show asterisks.
pub fn render_field(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    focused: bool,
    masked: bool,
) {
    let display = if masked {
        "*".repeat(value.chars().count())
    } else {
        value.to_string()
    };

    let style = if focused {
        Style::default().fg(Color::Black).bg(Color::Cyan)
    } else {
        Style::default()
    };

    let block = Block::default().borders(Borders::ALL).title(label);
    let paragraph = Paragraph::new(Line::from(display))
        .style(style)
        .block(block);
    frame.render_widget(paragraph, area);
}

/// Renders a read-only field with a dimmed border and cyan value.
/// The DarkGray border visually distinguishes it from editable fields.
pub fn render_readonly_field(frame: &mut Frame, area: Rect, label: &str, value: &str) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Span::styled(label, Style::default().fg(Color::DarkGray)));
    let paragraph = Paragraph::new(Line::from(vec![Span::styled(
        value,
        Style::default().fg(Color::Cyan),
    )]))
    .block(block);
    frame.render_widget(paragraph, area);
}

/// Renders a single-line labelled info row without a border.
/// Used for compact read-only values (e.g. "Default output: file.fcph").
pub fn render_hint_line(frame: &mut Frame, area: Rect, label: &str, value: &str) {
    let line = Line::from(vec![
        Span::raw(" "),
        Span::styled(
            format!("{label}: "),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(value, Style::default().fg(Color::DarkGray)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

// ── Chrome ───────────────────────────────────────────────────────────────────

/// Renders a one-line title bar for the current screen.
/// Style: black text on cyan background, bold.
pub fn render_screen_header(frame: &mut Frame, area: Rect, title: &str) {
    let paragraph = Paragraph::new(format!(" {title}")).style(
        Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );
    frame.render_widget(paragraph, area);
}

/// Renders a thin `─────` separator followed by dimmed hint text.
/// Consumes **2 lines** (pass a `Constraint::Length(2)` slot).
pub fn render_footer(frame: &mut Frame, area: Rect, hints: &str) {
    let [sep, text] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);

    frame.render_widget(
        Block::default()
            .borders(Borders::TOP)
            .border_style(Style::default().fg(Color::DarkGray)),
        sep,
    );
    frame.render_widget(
        Paragraph::new(format!(" {hints}"))
            .style(Style::default().fg(Color::DarkGray)),
        text,
    );
}

/// Renders a one-line mode/status indicator with styled label and value.
///
/// Example output:  `Mode:` (dim)  `folder: archive`  `  (F2 to cycle)` (dim)
pub fn render_mode_line(
    frame: &mut Frame,
    area: Rect,
    label: &str,
    value: &str,
    hint: &str,
) {
    let line = Line::from(vec![
        Span::raw(" "),
        Span::styled(
            format!("{label}: "),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(value, Style::default().fg(Color::White)),
        Span::styled(
            format!("  {hint}"),
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

// ── Status messages ───────────────────────────────────────────────────────────

/// Renders a status / feedback message with colour coding:
/// - Yellow  → operation in progress (message ends with `...`)
/// - Red     → validation error or failure
/// - Green   → success
pub fn render_status_message(frame: &mut Frame, area: Rect, message: &str) {
    let style = message_style(message);
    let icon = message_icon(message);
    frame.render_widget(
        Paragraph::new(format!(" {icon} {message}")).style(style),
        area,
    );
}

/// Returns the appropriate [`Style`] for a status message string.
pub fn message_style(message: &str) -> Style {
    if message.ends_with("...") {
        Style::default().fg(Color::Yellow)
    } else if is_error_message(message) {
        Style::default().fg(Color::Red)
    } else {
        Style::default().fg(Color::Green)
    }
}

fn message_icon(message: &str) -> &'static str {
    if message.ends_with("...") {
        "◌"
    } else if is_error_message(message) {
        "✗"
    } else {
        "✓"
    }
}

fn is_error_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.starts_with("error:")
        || lower.contains(" required")
        || lower.contains("do not match")
        || lower.contains("must be")
        || lower.starts_with("invalid")
        || lower.starts_with("not trusted")
        || lower.contains("type yes")
}

// ── Progress ──────────────────────────────────────────────────────────────────

/// Renders a cyan progress gauge filling `area` (use `Constraint::Length(1)`).
/// `ratio` must be in `0.0..=1.0`.
pub fn render_progress_bar(frame: &mut Frame, area: Rect, ratio: f64) {
    let gauge = Gauge::default()
        .label(format!("{:.0}%", ratio * 100.0))
        .ratio(ratio.clamp(0.0, 1.0))
        .gauge_style(Style::default().fg(Color::Cyan).bg(Color::DarkGray));
    frame.render_widget(gauge, area);
}
