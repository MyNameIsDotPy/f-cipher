mod home;
mod placeholder;

use ratatui::Frame;

use crate::app::{App, Screen};

pub fn draw(frame: &mut Frame, app: &App) {
    match app.screen {
        Screen::Home => home::render(frame, app),
        screen => placeholder::render(frame, screen),
    }
}
