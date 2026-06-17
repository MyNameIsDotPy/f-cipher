use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::PassgenField;

use super::super::widgets::{render_field, render_footer, render_screen_header};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.passgen_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(3), // length field
            Constraint::Length(3), // classes field
            Constraint::Min(1),    // generated password
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_field(
        frame,
        chunks[1],
        "Length (blank = 20)",
        &form.length,
        form.focus == PassgenField::Length,
        false,
    );
    render_field(
        frame,
        chunks[2],
        "Classes: l=lower  u=upper  d=digits  s=symbols  (blank = all)",
        &form.classes,
        form.focus == PassgenField::Classes,
        false,
    );

    if let Some(message) = &form.message {
        frame.render_widget(
            Paragraph::new(format!(" ✓  {message}"))
                .style(Style::default().fg(Color::Green)),
            chunks[3],
        );
    }

    render_footer(frame, chunks[4], "Tab/↑↓: field   Enter: generate   Esc: back");
}
