use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::EncryptField;

use super::widgets::{
    render_field, render_footer, render_hint_line, render_mode_line, render_progress_bar,
    render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.encrypt_form;

    // ── Layout ────────────────────────────────────────────────────────────────
    //
    //  [1] header bar
    //  [1] mode indicator
    //  [3] ┌─ Input path ──────────┐  ┌─ Output path ──────────┐
    //      │                       │  │                        │
    //      └───────────────────────┘  └────────────────────────┘
    //  [1] default output hint (shown when output field is blank)
    //  [3] password
    //  [3] confirm password
    //  [1] status message
    //  [2] footer
    //
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // mode
            Constraint::Length(3), // paths row
            Constraint::Length(1), // default output hint
            Constraint::Length(3), // password
            Constraint::Length(3), // confirm password
            Constraint::Length(1), // status
            Constraint::Length(2), // footer
        ])
        .split(area);

    // ── Header ────────────────────────────────────────────────────────────────
    render_screen_header(frame, chunks[0], app.screen.title());

    // ── Mode indicator ────────────────────────────────────────────────────────
    render_mode_line(frame, chunks[1], "Mode", form.folder_mode.label(), "");

    // ── Input / Output paths — horizontal split ───────────────────────────────
    let [path_left, path_right] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .areas(chunks[2]);

    let input_label = match form.folder_mode {
        crate::forms::FolderMode::SingleFile => "Input file",
        crate::forms::FolderMode::Archive | crate::forms::FolderMode::PerFile => "Input folder",
    };
    render_field(
        frame,
        path_left,
        input_label,
        &form.input_path,
        form.focus == EncryptField::InputPath,
        false,
    );
    render_field(
        frame,
        path_right,
        "Output file (optional)",
        &form.output_path,
        form.focus == EncryptField::OutputPath,
        false,
    );

    // ── Default output hint ───────────────────────────────────────────────────
    if form.output_path.is_empty() {
        render_hint_line(
            frame,
            chunks[3],
            "Default output",
            &form.effective_output_path(),
        );
    }

    // ── Password fields ───────────────────────────────────────────────────────
    render_field(
        frame,
        chunks[4],
        "Password",
        &form.password,
        form.focus == EncryptField::Password,
        true,
    );

    // Show a match/mismatch indicator in the confirm label.
    let confirm_label = if form.password.is_empty() || form.confirm_password.is_empty() {
        "Confirm password".to_string()
    } else if form.password == form.confirm_password {
        "Confirm password  ✓".to_string()
    } else {
        "Confirm password  ✗ mismatch".to_string()
    };
    render_field(
        frame,
        chunks[5],
        &confirm_label,
        &form.confirm_password,
        form.focus == EncryptField::ConfirmPassword,
        true,
    );

    // ── Status message ────────────────────────────────────────────────────────
    if let Some(p) = form.progress {
        render_progress_bar(frame, chunks[6], p);
    } else if let Some(message) = &form.message {
        render_status_message(frame, chunks[6], message);
    } else if form.focus == EncryptField::Password && !form.password.is_empty() {
        // Show a password strength hint when the field is active.
        let strength = password_strength(&form.password);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" Strength: "),
                Span::styled(strength.0, Style::default().fg(strength.1).add_modifier(Modifier::BOLD)),
            ])),
            chunks[6],
        );
    }

    // ── Footer ────────────────────────────────────────────────────────────────
    render_footer(
        frame,
        chunks[7],
        "Tab/↑↓: field   F2: mode   Enter: encrypt   Ctrl+F: picker   Esc: back",
    );
}

/// Returns a (label, colour) pair describing the strength of a password.
fn password_strength(pw: &str) -> (&'static str, Color) {
    let len = pw.chars().count();
    let has_lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = pw.chars().any(|c| c.is_ascii_digit());
    let has_symbol = pw.chars().any(|c| !c.is_alphanumeric());
    let variety = [has_lower, has_upper, has_digit, has_symbol]
        .iter()
        .filter(|&&v| v)
        .count();

    if len >= 20 && variety >= 3 {
        ("strong", Color::Green)
    } else if len >= 12 && variety >= 2 {
        ("moderate", Color::Yellow)
    } else {
        ("weak", Color::Red)
    }
}
