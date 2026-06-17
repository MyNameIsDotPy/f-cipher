mod decrypt;
mod encrypt_asymmetric;
mod encrypt_symmetric;
mod home;
mod placeholder;
mod widgets;

use ratatui::Frame;

use crate::app::{App, Screen};

pub fn draw(frame: &mut Frame, app: &App) {
    match app.screen {
        Screen::Home => home::render(frame, app),
        Screen::EncryptSymmetric => encrypt_symmetric::render(frame, app),
        Screen::EncryptAsymmetric => encrypt_asymmetric::render(frame, app),
        Screen::Decrypt => decrypt::render(frame, app),
        screen => placeholder::render(frame, screen),
    }
}
