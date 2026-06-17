use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::DecryptField;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.decrypt_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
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
        "Input path (.fcph file, or a folder for per-file mode)",
        &form.input_path,
        form.focus == DecryptField::InputPath,
        false,
    );
    render_field(
        frame,
        chunks[1],
        &format!("Output path (blank = {})", form.effective_output_path()),
        &form.output_path,
        form.focus == DecryptField::OutputPath,
        false,
    );
    render_field(
        frame,
        chunks[2],
        "Password",
        &form.password,
        form.focus == DecryptField::Password,
        true,
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[3]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  Enter: decrypt  Esc: back"),
        chunks[4],
    );
}
