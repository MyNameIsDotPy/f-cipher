use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::EncryptAsymmetricField;

use super::widgets::{
    render_field, render_footer, render_hint_line, render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.encrypt_asymmetric_form;

    // ── Layout ────────────────────────────────────────────────────────────────
    //
    //  [1] header bar
    //  [3] ┌─ Input path ──────────┐  ┌─ Output path ──────────┐
    //      │                       │  │                        │
    //      └───────────────────────┘  └────────────────────────┘
    //  [1] default output hint
    //  [3] recipient public key
    //  [1] "Your public key:" label  (dimmed)
    //  [1] key value                 (cyan)
    //  [1] status
    //  [2] footer
    //
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(3), // paths row
            Constraint::Length(1), // default output hint
            Constraint::Length(3), // recipient key
            Constraint::Length(1), // own key label
            Constraint::Length(1), // own key value
            Constraint::Length(1), // status
            Constraint::Length(2), // footer
        ])
        .split(area);

    // ── Header ────────────────────────────────────────────────────────────────
    render_screen_header(frame, chunks[0], app.screen.title());

    // ── Input / Output paths — horizontal split ───────────────────────────────
    let [path_left, path_right] =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .areas(chunks[1]);

    render_field(
        frame,
        path_left,
        "Input file",
        &form.input_path,
        form.focus == EncryptAsymmetricField::InputPath,
        false,
    );
    render_field(
        frame,
        path_right,
        "Output file (optional)",
        &form.output_path,
        form.focus == EncryptAsymmetricField::OutputPath,
        false,
    );

    // ── Default output hint ───────────────────────────────────────────────────
    if form.output_path.is_empty() {
        render_hint_line(
            frame,
            chunks[2],
            "Default output",
            &form.effective_output_path(),
        );
    }

    // ── Recipient public key ──────────────────────────────────────────────────
    render_field(
        frame,
        chunks[3],
        "Recipient public key (64 hex chars)",
        &form.recipient_public_key,
        form.focus == EncryptAsymmetricField::RecipientPublicKey,
        false,
    );

    // ── Own public key — compact 2-line info display ──────────────────────────
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                "Your public key (share this):",
                Style::default().fg(Color::DarkGray),
            ),
        ])),
        chunks[4],
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                app.own_public_key_hex.as_str(),
                Style::default().fg(Color::Cyan),
            ),
        ])),
        chunks[5],
    );

    // ── Status message ────────────────────────────────────────────────────────
    if let Some(message) = &form.message {
        render_status_message(frame, chunks[6], message);
    }

    // ── Footer ────────────────────────────────────────────────────────────────
    render_footer(
        frame,
        chunks[7],
        "Tab/↑↓: field   Enter: encrypt   Ctrl+F: picker   Esc: back",
    );
}
