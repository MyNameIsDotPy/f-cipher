use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::app::App;

use super::super::widgets::{
    render_field, render_footer, render_mode_line, render_screen_header, render_status_message,
};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.hash_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(1), // mode indicator
            Constraint::Length(1), // algorithm indicator
            Constraint::Length(3), // path field
            Constraint::Min(1),    // message
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_mode_line(frame, chunks[1], "Mode", form.mode.label(), "F2 to cycle");
    render_mode_line(
        frame,
        chunks[2],
        "Algorithm",
        form.algo.label(),
        "F3 to cycle  ·  used in compute mode",
    );

    let label = match form.mode {
        crate::forms::HashMode::Compute => "File or folder path",
        crate::forms::HashMode::Verify => "Manifest path (.fcphash)",
    };
    render_field(frame, chunks[3], label, &form.path, true, false);

    if let Some(message) = &form.message {
        render_status_message(frame, chunks[4], message);
    }

    render_footer(
        frame,
        chunks[5],
        "F2: mode   F3: algorithm   Enter: run   Ctrl+F: file picker   Esc: back",
    );
}
