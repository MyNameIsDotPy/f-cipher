use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::PivField;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.piv_form;
    let fields = form.mode.active_fields();

    let mut constraints = vec![Constraint::Length(1), Constraint::Length(1)];
    constraints.extend(fields.iter().map(|_| Constraint::Length(3)));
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

    let device_status = if crate::piv::yubikey_piv::device_present() {
        "YubiKey (PIV): detected"
    } else {
        "YubiKey (PIV): not detected -- plug in your YubiKey"
    };
    frame.render_widget(Paragraph::new(device_status), chunks[1]);

    for (i, field) in fields.iter().enumerate() {
        let field_area: Rect = chunks[2 + i];
        let masked = *field == PivField::Pin;
        render_field(
            frame,
            field_area,
            field.label(),
            form.field_value(*field),
            form.focus == *field,
            masked,
        );
    }

    let after_fields = 2 + fields.len();
    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[after_fields]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  F2: mode  Enter: run  Esc: back"),
        chunks[after_fields + 1],
    );
}
