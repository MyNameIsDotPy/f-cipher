use ratatui::Frame;
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::app::Screen;

pub fn render(frame: &mut Frame, screen: Screen) {
    let area = frame.area();
    let text = format!("{}\n\nNot implemented yet.\n\nEsc/q: back to menu", screen.title());
    let paragraph = Paragraph::new(text).block(Block::default().borders(Borders::ALL).title(screen.title()));
    frame.render_widget(paragraph, area);
}
