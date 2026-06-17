use std::path::PathBuf;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph};

pub struct FileEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
}

pub struct FilePicker {
    pub current_dir: PathBuf,
    pub entries: Vec<FileEntry>,
    pub selected: usize,
    pub list_state: ListState,
}

impl FilePicker {
    pub fn new(start_dir: PathBuf) -> Self {
        let mut picker = Self {
            current_dir: start_dir,
            entries: Vec::new(),
            selected: 0,
            list_state: ListState::default(),
        };
        picker.load_entries();
        picker
    }

    pub fn load_entries(&mut self) {
        self.entries.clear();

        // Add ".." to go up, unless already at root
        if self.current_dir.parent().is_some() {
            self.entries.push(FileEntry {
                name: "..".to_string(),
                path: self.current_dir.parent().unwrap().to_path_buf(),
                is_dir: true,
            });
        }

        let Ok(read_dir) = std::fs::read_dir(&self.current_dir) else {
            return;
        };

        let mut dirs: Vec<FileEntry> = Vec::new();
        let mut files: Vec<FileEntry> = Vec::new();

        for entry in read_dir.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // Skip hidden files (starting with '.')
            if name.starts_with('.') {
                continue;
            }
            let is_dir = path.is_dir();
            let fe = FileEntry { name, path, is_dir };
            if is_dir {
                dirs.push(fe);
            } else {
                files.push(fe);
            }
        }

        dirs.sort_by(|a, b| a.name.cmp(&b.name));
        files.sort_by(|a, b| a.name.cmp(&b.name));

        self.entries.extend(dirs);
        self.entries.extend(files);

        self.selected = self.selected.min(self.entries.len().saturating_sub(1));
        self.list_state.select(if self.entries.is_empty() {
            None
        } else {
            Some(self.selected)
        });
    }

    pub fn move_up(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        if self.selected == 0 {
            self.selected = self.entries.len() - 1;
        } else {
            self.selected -= 1;
        }
        self.list_state.select(Some(self.selected));
    }

    pub fn move_down(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        self.selected = (self.selected + 1) % self.entries.len();
        self.list_state.select(Some(self.selected));
    }

    /// Returns the selected path if it is a file (ready to confirm).
    /// If it is a directory, navigates into it and returns None.
    pub fn confirm(&mut self) -> Option<PathBuf> {
        let Some(entry) = self.entries.get(self.selected) else {
            return None;
        };
        if entry.is_dir {
            self.current_dir = entry.path.clone();
            self.selected = 0;
            self.load_entries();
            None
        } else {
            Some(entry.path.clone())
        }
    }

    pub fn go_parent(&mut self) {
        if let Some(parent) = self.current_dir.parent() {
            self.current_dir = parent.to_path_buf();
            self.selected = 0;
            self.load_entries();
        }
    }

    /// Returns true if the directory has no visible entries (besides "..").
    pub fn is_empty_dir(&self) -> bool {
        self.entries.iter().all(|e| e.name == "..")
    }
}

/// Abbreviates a path by replacing the home directory prefix with `~`.
fn abbreviate_path(path: &PathBuf) -> String {
    if let Ok(home) = std::env::var("HOME") {
        let home_path = PathBuf::from(&home);
        if let Ok(rel) = path.strip_prefix(&home_path) {
            let rel_str = rel.to_string_lossy();
            if rel_str.is_empty() {
                return "~".to_string();
            }
            return format!("~/{rel_str}");
        }
    }
    path.to_string_lossy().to_string()
}

/// Returns just the last component of a path (the directory name).
fn dir_name(path: &PathBuf) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

/// Render the file picker as a centered modal overlay.
pub fn render_file_picker(frame: &mut Frame, picker: &mut FilePicker) {
    let area = frame.area();
    let popup_area = centered_rect(80, 80, area);

    // Clear background
    frame.render_widget(Clear, popup_area);

    let title = format!(" {} ", dir_name(&picker.current_dir));
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let inner = block.inner(popup_area);
    frame.render_widget(block, popup_area);

    // Split: breadcrumb path + list + help line
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1), // full path breadcrumb
            Constraint::Min(1),    // file list
            Constraint::Length(1), // hints
        ])
        .split(inner);

    // Breadcrumb: full path with ~ substitution, dimmed
    let full_path = abbreviate_path(&picker.current_dir);
    frame.render_widget(
        Paragraph::new(full_path).style(Style::default().fg(Color::DarkGray)),
        chunks[0],
    );

    // Empty directory state
    if picker.is_empty_dir() {
        frame.render_widget(
            Paragraph::new("(directorio vacío)")
                .style(Style::default().fg(Color::DarkGray))
                .alignment(Alignment::Center),
            chunks[1],
        );
    } else {
        let items: Vec<ListItem> = picker
            .entries
            .iter()
            .map(|e| {
                let (icon, style) = if e.is_dir {
                    (
                        " ",
                        Style::default()
                            .fg(Color::Cyan)
                            .add_modifier(Modifier::BOLD),
                    )
                } else {
                    (" ", Style::default())
                };
                ListItem::new(Line::from(vec![
                    Span::raw(icon),
                    Span::styled(e.name.clone(), style),
                ]))
            })
            .collect();

        let list = List::new(items)
            .highlight_style(
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▶ ");

        frame.render_stateful_widget(list, chunks[1], &mut picker.list_state);
    }

    frame.render_widget(
        Paragraph::new(
            "↑↓/jk: navegar  Enter/→: abrir  Backspace/←: subir  Esc: cancelar",
        ),
        chunks[2],
    );
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
