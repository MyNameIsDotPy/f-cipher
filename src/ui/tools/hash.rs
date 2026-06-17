use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::widgets::Paragraph;

use crate::app::App;

use super::super::widgets::render_field;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let form = &app.hash_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    frame.render_widget(
        Paragraph::new(format!("Mode: {}  (F2 to cycle)", form.mode.label())),
        chunks[0],
    );
    frame.render_widget(
        Paragraph::new(format!(
            "Algorithm: {}  (F3 to cycle, used in compute mode)",
            form.algo.label()
        )),
        chunks[1],
    );

    let label = match form.mode {
        crate::forms::HashMode::Compute => "File or folder path",
        crate::forms::HashMode::Verify => "Manifest path (.fcphash)",
    };
    render_field(frame, chunks[2], label, &form.path, true, false);

    if let Some(message) = &form.message {
        frame.render_widget(Paragraph::new(message.as_str()), chunks[3]);
    }

    frame.render_widget(
        Paragraph::new("F2: mode  F3: algorithm  Enter: run  Esc: back"),
        chunks[4],
    );
}
