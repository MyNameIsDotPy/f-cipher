use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::SignVerifyField;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.sign_verify_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(format!("Mode: {}  (F2 to cycle)", form.mode.label())),
        chunks[0],
    );

    render_field(
        frame,
        chunks[1],
        "File path",
        &form.file_path,
        form.focus == SignVerifyField::FilePath,
        false,
    );
    render_field(
        frame,
        chunks[2],
        &format!("Signature path (blank = {})", form.effective_sig_path()),
        &form.sig_path,
        form.focus == SignVerifyField::SigPath,
        false,
    );

    frame.render_widget(
        Paragraph::new(format!(
            "Your signing public key: {}",
            app.own_signing_public_key_hex
        )),
        chunks[3],
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[4]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  F2: mode  Enter: run  Esc: back"),
        chunks[5],
    );
}
