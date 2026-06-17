mod certificates;
mod decrypt;
mod encrypt_asymmetric;
mod encrypt_symmetric;
pub mod file_picker;
mod fido;
mod home;
mod piv;
mod sign_verify;
mod text_cipher;
mod tools;
mod widgets;

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders};

use crate::app::{App, Screen};

pub fn draw(frame: &mut Frame, app: &mut App) {
    let full = frame.area();

    let outer_block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(Color::DarkGray))
        .title(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                "f-cipher",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
        ]));

    let inner: Rect = outer_block.inner(full);
    frame.render_widget(outer_block, full);

    match app.screen {
        Screen::Home => home::render(frame, app, inner),
        Screen::EncryptSymmetric => encrypt_symmetric::render(frame, app, inner),
        Screen::EncryptAsymmetric => encrypt_asymmetric::render(frame, app, inner),
        Screen::Decrypt => decrypt::render(frame, app, inner),
        Screen::SignVerify => sign_verify::render(frame, app, inner),
        Screen::Certificates => certificates::render(frame, app, inner),
        Screen::Fido => fido::render(frame, app, inner),
        Screen::Piv => piv::render(frame, app, inner),
        Screen::TextCipher => text_cipher::render(frame, app, inner),
        Screen::Tools => tools::menu::render(frame, app, inner),
        Screen::ToolsHash => tools::hash::render(frame, app, inner),
        Screen::ToolsShred => tools::shred::render(frame, app, inner),
        Screen::ToolsPassgen => tools::passgen::render(frame, app, inner),
        Screen::ToolsCiphers => tools::ciphers::render(frame, app, inner),
    }

    if let Some(picker) = app.file_picker.as_mut() {
        file_picker::render_file_picker(frame, picker);
    }
}
