use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};

use crate::app::App;
use crate::forms::DecryptField;

use super::widgets::{render_field, render_footer, render_progress_bar, render_screen_header, render_status_message};

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let form = &app.decrypt_form;

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Length(3), // input path
            Constraint::Length(3), // output path
            Constraint::Length(3), // password
            Constraint::Min(1),    // message
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], app.screen.title());

    render_field(
        frame,
        chunks[1],
        "Input path (.fcph file, or a folder for per-file mode)",
        &form.input_path,
        form.focus == DecryptField::InputPath,
        false,
    );
    render_field(
        frame,
        chunks[2],
        &format!("Output path (blank = {})", form.effective_output_path()),
        &form.output_path,
        form.focus == DecryptField::OutputPath,
        false,
    );
    render_field(
        frame,
        chunks[3],
        "Password",
        &form.password,
        form.focus == DecryptField::Password,
        true,
    );

    if let Some(p) = form.progress {
        render_progress_bar(frame, chunks[4], p);
    } else if let Some(message) = &form.message {
        render_status_message(frame, chunks[4], message);
    }

    render_footer(
        frame,
        chunks[5],
        "Tab/↑↓: field   Enter: decrypt   Ctrl+F: file picker   Esc: back",
    );
}
