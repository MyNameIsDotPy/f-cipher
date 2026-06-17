use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::EncryptField;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.encrypt_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_field(
        frame,
        chunks[0],
        "Input file path",
        &form.input_path,
        form.focus == EncryptField::InputPath,
        false,
    );
    render_field(
        frame,
        chunks[1],
        &format!("Output path (blank = {})", form.effective_output_path()),
        &form.output_path,
        form.focus == EncryptField::OutputPath,
        false,
    );
    render_field(frame, chunks[2], "Password", &form.password, form.focus == EncryptField::Password, true);
    render_field(
        frame,
        chunks[3],
        "Confirm password",
        &form.confirm_password,
        form.focus == EncryptField::ConfirmPassword,
        true,
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[4]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  Enter: encrypt  Esc: back"),
        chunks[5],
    );
}
