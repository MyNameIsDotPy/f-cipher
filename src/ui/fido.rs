use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::FidoField;

use super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.fido_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(format!("Mode: {}  (F2 to cycle)", form.mode.label())),
        chunks[0],
    );

    let device_status = if crate::fido::ctap::device_present() {
        "FIDO2 device: detected"
    } else {
        "FIDO2 device: not detected -- plug in a security key"
    };
    frame.render_widget(Paragraph::new(device_status), chunks[1]);

    render_field(
        frame,
        chunks[2],
        "FIDO2 PIN",
        &form.pin,
        form.focus == FidoField::Pin,
        true,
    );
    render_field(
        frame,
        chunks[3],
        "Salt label (any text, only used in derive mode)",
        &form.salt_label,
        form.focus == FidoField::SaltLabel,
        false,
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[4]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  F2: mode  Enter: run  Esc: back"),
        chunks[5],
    );
}
