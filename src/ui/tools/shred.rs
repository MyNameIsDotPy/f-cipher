use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;
use crate::forms::ShredField;

use super::super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.shred_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new("WARNING: overwrites then deletes the file. Not guaranteed on SSDs or copy-on-write filesystems (btrfs/zfs)."),
        chunks[0],
    );

    render_field(
        frame,
        chunks[1],
        "File path",
        &form.path,
        form.focus == ShredField::Path,
        false,
    );
    render_field(
        frame,
        chunks[2],
        "Type YES to confirm permanent deletion",
        &form.confirm,
        form.focus == ShredField::Confirm,
        false,
    );

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[3]);
    }

    frame.render_widget(
        Paragraph::new("Tab/\u{2191}\u{2193}: switch field  Enter: shred  Esc: back"),
        chunks[4],
    );
}
