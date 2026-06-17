use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::widgets::Paragraph;

use crate::app::App;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.certificates_form;
    let fields = form.mode.active_fields();

    let mut constraints = vec![Constraint::Length(1)];
    constraints.extend(fields.iter().map(|_| Constraint::Length(3)));
    constraints.push(Constraint::Length(1));
    constraints.push(Constraint::Min(1));
    constraints.push(Constraint::Length(1));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    frame.render_widget(
        Paragraph::new(format!("Mode: {}  (F2 to cycle)", form.mode.label())),
        chunks[0],
    );

    for (i, field) in fields.iter().enumerate() {
        let area: Rect = chunks[1 + i];
        render_field(
            frame,
            area,
            field.label(form.mode),
            form.field_value(*field),
            form.focus == *field,
            false,
        );
    }

    let after_fields = 1 + fields.len();
    frame.render_widget(
        Paragraph::new(format!(
            "Your signing public key: {}",
            app.own_signing_public_key_hex
        )),
        chunks[after_fields],
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[after_fields + 1]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  F2: mode  Enter: run  Esc: back"),
        chunks[after_fields + 2],
    );
}
