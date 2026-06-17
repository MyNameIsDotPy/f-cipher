use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::app::App;
use crate::forms::SignVerifyField;

use super::widgets::{
    render_field, render_footer, render_mode_line, render_readonly_field, render_screen_header,
    render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.sign_verify_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // mode indicator
            Constraint::Length(3), // file path
            Constraint::Length(3), // signature path
            Constraint::Length(3), // own signing key (readonly)
            Constraint::Min(1),    // message
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");

    render_field(
        frame,
        chunks[2],
        "File path",
        &form.file_path,
        form.focus == SignVerifyField::FilePath,
        false,
    );
    render_field(
        frame,
        chunks[3],
        &format!("Signature path (blank = {})", form.effective_sig_path()),
        &form.sig_path,
        form.focus == SignVerifyField::SigPath,
        false,
    );
    render_readonly_field(
        frame,
        chunks[4],
        "Your signing public key (share this)",
        &app.own_signing_public_key_hex,
    );

    if let Some(message) = &form.message {
        render_status_message(frame, chunks[5], message);
    }

    render_footer(
        frame,
        chunks[6],
        "Tab/↑↓: field   F2: mode   Enter: run   Ctrl+F: file picker   Esc: back",
    );
}
