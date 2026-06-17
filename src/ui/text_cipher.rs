use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::app::App;
use crate::forms::TextCipherField;

use super::widgets::{
    render_field, render_footer, render_mode_line, render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.text_cipher_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // mode
            Constraint::Length(3), // text input
            Constraint::Length(3), // password
            Constraint::Min(3),    // result area
            Constraint::Length(1), // status / clipboard msg
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");

    render_field(
        frame,
        chunks[2],
        "Text",
        &form.text,
        form.focus == TextCipherField::Text,
        false,
    );

    render_field(
        frame,
        chunks[3],
        "Password",
        &form.password,
        form.focus == TextCipherField::Password,
        true,
    );

    // ── Result area ───────────────────────────────────────────────────────────
    if let Some(result) = &form.result {
        let result_block = Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Result (Ctrl+Y to copy) ",
                Style::default().fg(Color::DarkGray),
            ));
        let inner = result_block.inner(chunks[4]);
        frame.render_widget(result_block, chunks[4]);

        // Split long base64 into wrapped lines
        frame.render_widget(
            Paragraph::new(result.as_str())
                .style(Style::default().fg(Color::Cyan))
                .wrap(Wrap { trim: false }),
            inner,
        );
    }

    // ── Status / clipboard message ────────────────────────────────────────────
    if let Some(msg) = app.clipboard_msg {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" "),
                Span::styled(msg, Style::default().fg(Color::Green)),
            ])),
            chunks[5],
        );
    } else if let Some(message) = &form.message {
        render_status_message(frame, chunks[5], message);
    }

    render_footer(
        frame,
        chunks[6],
        "Tab/↑↓: field   F2: mode   Enter: run   Ctrl+Y: copy result   Del: clear   Esc: back",
    );
}
