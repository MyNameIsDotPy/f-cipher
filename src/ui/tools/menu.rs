use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem};

use crate::app::{App, TOOLS_MENU_ITEMS};

use super::super::widgets::{render_footer, render_screen_header};

const TOOLS_DESCRIPTIONS: &[&str] = &[
    "SHA-256 / BLAKE3  ·  manifest files",
    "overwrite & delete  ·  irreversible",
    "random passwords with custom charset",
    "Caesar · Vigenère · ROT13 · XOR · …",
    "AES-256-GCM  ·  text in / Base64 out",
];

pub fn render(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // header
            Constraint::Min(0),    // menu list
            Constraint::Length(2), // footer
        ])
        .split(area);

    render_screen_header(frame, chunks[0], "Tools");

    let selected_style = Style::default()
        .fg(Color::Black)
        .bg(Color::Cyan)
        .add_modifier(Modifier::BOLD);

    let items: Vec<ListItem> = TOOLS_MENU_ITEMS
        .iter()
        .zip(TOOLS_DESCRIPTIONS.iter())
        .enumerate()
        .map(|(i, (screen, desc))| {
            let is_selected = i == app.tools_menu_index;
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
                " Select a tool ",
                Style::default().fg(Color::DarkGray),
            )),
    );
    frame.render_widget(list, chunks[1]);

    render_footer(frame, chunks[2], "↑/↓  j/k: move   ↵: select   Esc: back");
}
