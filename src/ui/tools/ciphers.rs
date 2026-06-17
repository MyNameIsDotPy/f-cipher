use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::CipherField;

use super::super::widgets::{render_field, render_footer, render_mode_line, render_screen_header};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.cipher_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // cipher info line
            Constraint::Length(1), // educational warning
            Constraint::Length(3), // text input
            Constraint::Length(3), // param input
            Constraint::Min(1),    // result
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    let direction = if form.decode { "decode" } else { "encode" };
    render_mode_line(
        frame,
        chunks[1],
        "Cipher",
        &format!("{} · {direction}", form.kind.label()),
        "F2: cipher   F3: direction",
    );

    frame.render_widget(
        Paragraph::new(
            " ⚠  educational only — these ciphers are NOT cryptographically secure",
        )
        .style(
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::ITALIC),
        ),
        chunks[2],
    );

    render_field(
        frame,
        chunks[3],
        "Text",
        &form.text,
        form.focus == CipherField::Text,
        false,
    );

    if form.kind.needs_param() {
        render_field(
            frame,
            chunks[4],
            form.kind.param_label(),
            &form.param,
            form.focus == CipherField::Param,
            false,
        );
    }

    if let Some(message) = &form.message {
        frame.render_widget(
            Paragraph::new(format!(" {message}"))
                .style(Style::default().fg(Color::Cyan)),
            chunks[5],
        );
    }

    render_footer(
        frame,
        chunks[6],
        "Tab/↑↓: field   F2/F3: options   Enter: run   Esc: back",
    );
}
