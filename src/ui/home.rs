use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem};

use crate::app::{App, MENU_ITEMS};

use super::widgets::{render_footer, render_screen_header};

/// Short description shown next to each menu item.
const MENU_DESCRIPTIONS: &[&str] = &[
    "AES-256-GCM  ·  Argon2id passphrase",
    "X25519 ECDH  ·  recipient public key",
    "auto-detects symmetric or asymmetric",
    "Ed25519 file signatures",
    "issue & verify identity certificates",
    "FIDO2 / CTAP2 hardware key",
    "YubiKey PIV  ·  slot 9c  ·  P-256",
    "hash  ·  shred  ·  passgen  ·  ciphers",
];

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header bar
            Constraint::Min(0),    // menu list
            Constraint::Length(2), // footer (separator + hints)
        ])
        .split(area);

    render_screen_header(frame, chunks[0], "encrypt · sign · secure your files");

    // Menu list with two-column rows: name (left) + description (right, dim).
    let selected_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);

    let items: Vec<ListItem> = MENU_ITEMS
        .iter()
        .zip(MENU_DESCRIPTIONS.iter())
        .enumerate()
        .map(|(i, (screen, desc))| {
            let is_selected = i == app.menu_index;
            let marker = if is_selected { "▶ " } else { "  " };
            let name_style = if is_selected {
                selected_style
            } else {
                Style::default()
            };
            let desc_style = if is_selected {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            // Pad name to a fixed width so the description column aligns.
            let name_col = format!("{marker}{:<26}", screen.title());
            ListItem::new(Line::from(vec![
                Span::styled(name_col, name_style),
                Span::styled(*desc, desc_style),
            ]))
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray))
            .title(Span::styled(
                " Menu ",
                Style::default().fg(Color::DarkGray),
            )),
    );
    frame.render_widget(list, chunks[1]);

    render_footer(frame, chunks[2], "↑/↓  j/k: move   ↵: select   q: quit");
}
