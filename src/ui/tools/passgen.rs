use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::PassgenField;

use super::super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.passgen_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_field(
        frame,
        chunks[0],
        "Length (blank = 20)",
        &form.length,
        form.focus == PassgenField::Length,
        false,
    );
    render_field(
        frame,
        chunks[1],
        "Classes: l=lower u=upper d=digits s=symbols (blank = all)",
        &form.classes,
        form.focus == PassgenField::Classes,
        false,
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(format!("Generated: {message}")), chunks[2]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  Enter: generate  Esc: back"),
        chunks[3],
    );
}
