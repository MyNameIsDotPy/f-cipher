use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::ShredField;

use super::super::widgets::{render_field, render_footer, render_screen_header, render_status_message};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.shred_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // warning
            Constraint::Length(3), // file path
            Constraint::Length(3), // confirm
            Constraint::Min(1),    // message
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    frame.render_widget(
        Paragraph::new(
            " ⚠  overwrites then deletes permanently  ·  not guaranteed on SSDs or CoW filesystems",
        )
        .style(
            Style::default()
                .fg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
        chunks[1],
    );

    render_field(
        frame,
        chunks[2],
        "File path",
        &form.path,
        form.focus == ShredField::Path,
        false,
    );

    let confirm_label = if form.path.trim().is_empty() {
        "Type YES to confirm permanent deletion".to_string()
    } else {
        format!("Type YES to permanently delete: {}", form.path.trim())
    };
    render_field(
        frame,
        chunks[3],
        &confirm_label,
        &form.confirm,
        form.focus == ShredField::Confirm,
        false,
    );

    if let Some(message) = &form.message {
        render_status_message(frame, chunks[4], message);
    }

    render_footer(
        frame,
        chunks[5],
        "Tab/↑↓: field   Enter: shred   Ctrl+F: file picker   Esc: back",
    );
}
