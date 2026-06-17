use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::CipherField;

use super::super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.cipher_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    let direction = if form.decode { "decode" } else { "encode" };
    frame.render_widget(
        Paragraph::new(format!(
            "Cipher: {} ({direction})  F2: cipher  F3: direction -- educational only, NOT secure",
            form.kind.label()
        )),
        chunks[0],
    );

    render_field(
        frame,
        chunks[1],
        "Text",
        &form.text,
        form.focus == CipherField::Text,
        false,
    );

    if form.kind.needs_param() {
        render_field(
            frame,
            chunks[2],
            form.kind.param_label(),
            &form.param,
            form.focus == CipherField::Param,
            false,
        );
    }

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(format!("Result: {message}")), chunks[3]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  F2/F3: options  Enter: run  Esc: back"),
        chunks[4],
    );
}
