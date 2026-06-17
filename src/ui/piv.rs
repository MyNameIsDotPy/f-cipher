use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::PivField;

use super::widgets::{
    render_field, render_footer, render_mode_line, render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.piv_form;
    let fields = form.mode.active_fields();

    let mut constraints = vec![
        Constraint::Length(1), // header
        Constraint::Length(1), // mode indicator
        Constraint::Length(1), // device status
    ];
    for _ in fields {
        constraints.push(Constraint::Length(3));
    }
    constraints.push(Constraint::Min(1));    // message
    constraints.push(Constraint::Length(2)); // footer

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");

    let (device_text, device_style) = if crate::piv::yubikey_piv::device_present() {
        (
            " detected",
            Style::default().fg(Color::Green),
        )
    } else {
        (
            " not detected — plug in your YubiKey",
            Style::default().fg(Color::Yellow),
        )
    };
    frame.render_widget(
        Paragraph::new(format!(" YubiKey (PIV):{device_text}")).style(device_style),
        chunks[2],
    );

    for (i, field) in fields.iter().enumerate() {
        let masked = *field == PivField::Pin;
        render_field(
            frame,
            chunks[3 + i],
            field.label(),
            form.field_value(*field),
            form.focus == *field,
            masked,
        );
    }

    let after = 3 + fields.len();
    if let Some(message) = &form.message {
        render_status_message(frame, chunks[after], message);
    }

    render_footer(
        frame,
        chunks[after + 1],
        "Tab/↑↓: field   F2: mode   Enter: run   Ctrl+F: file picker   Esc: back",
    );
}
