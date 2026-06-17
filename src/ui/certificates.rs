use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::app::App;

use super::widgets::{
    render_field, render_footer, render_mode_line, render_readonly_field, render_screen_header,
    render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.certificates_form;
    let fields = form.mode.active_fields();

    let mut constraints = vec![
        Constraint::Length(1), // header
        Constraint::Length(1), // mode indicator
    ];
    for _ in fields {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Length(3)); // own signing key
    constraints.push(Constraint::Min(1));    // message
    constraints.push(Constraint::Length(2)); // footer

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");

    for (i, field) in fields.iter().enumerate() {
        render_field(
            frame,
            chunks[2 + i],
            field.label(form.mode),
            form.field_value(*field),
            form.focus == *field,
            false,
        );
    }

    let after = 2 + fields.len();
    render_readonly_field(
        frame,
        chunks[after],
        "Your signing public key (share this)",
        &app.own_signing_public_key_hex,
    );

    if let Some(message) = &form.message {
        render_status_message(frame, chunks[after + 1], message);
    }

    render_footer(
        frame,
        chunks[after + 2],
        "Tab/↑↓: field   F2: mode   Enter: run   Ctrl+F: file picker   Esc: back",
    );
}
