use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph};

use crate::app::{App, TOOLS_MENU_ITEMS};

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .split(area);

    let title = Paragraph::new("Extra security utilities")
        .block(Block::default().borders(Borders::ALL).title("Tools"));
    frame.render_widget(title, chunks[0]);

    let items: Vec<ListItem> = TOOLS_MENU_ITEMS
        .iter()
        .enumerate()
        .map(|(i, screen)| {
            let style = if i == app.tools_menu_index {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            ListItem::new(Line::from(screen.title())).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title("Select a tool"),
    );
    frame.render_widget(list, chunks[1]);

    let footer = Paragraph::new("\u{2191}/\u{2193} or j/k: move  \u{23ce}: select  Esc: back");
    frame.render_widget(footer, chunks[2]);
}
