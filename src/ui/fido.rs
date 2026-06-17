use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::FidoField;

use super::widgets::{
    render_field, render_footer, render_mode_line, render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.fido_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // mode indicator
            Constraint::Length(1), // device status
            Constraint::Length(3), // PIN
            Constraint::Length(3), // salt label
            Constraint::Min(1),    // message
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");

    let (device_text, device_style) = if crate::fido::ctap::device_present() {
        (
            " device: detected",
            Style::default().fg(Color::Green),
        )
    } else {
        (
            " device: not detected — plug in a security key",
            Style::default().fg(Color::Yellow),
        )
    };
    frame.render_widget(
        Paragraph::new(format!(" FIDO2{device_text}")).style(device_style),
        chunks[2],
    );

    render_field(
        frame,
        chunks[3],
        "FIDO2 PIN",
        &form.pin,
        form.focus == FidoField::Pin,
        true,
    );
    render_field(
        frame,
        chunks[4],
        "Salt label (any text, only used in derive mode)",
        &form.salt_label,
        form.focus == FidoField::SaltLabel,
        false,
    );

    if let Some(message) = &form.message {
        render_status_message(frame, chunks[5], message);
    }

    render_footer(
        frame,
        chunks[6],
        "Tab/↑↓: field   F2: mode   Enter: run   Esc: back",
    );
}
