mod app;
mod cli;
mod clipboard;
mod config;
mod container;
mod crypto;
mod error;
mod event;
mod fido;
mod folder;
mod forms;
mod identity;
mod job;
mod piv;
mod signing;
mod tools;
mod ui;

use std::time::Duration;

use app::App;
use config::Paths;
use event::{Event, EventHandler};

fn main() -> anyhow::Result<()> {
    // If arguments are passed, run in CLI mode (non-interactive).
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() > 1 {
        use clap::Parser;
        let cli = cli::Cli::parse();
        return cli::run(cli);
    }

    // No arguments → launch the TUI.
    let paths = Paths::discover()?;
    let mut app = App::new(paths)?;

    let mut terminal = ratatui::init();
    let events = EventHandler::new(Duration::from_millis(250));

    while !app.should_quit {
        terminal.draw(|frame| ui::draw(frame, &mut app))?;

        match events.next() {
            Event::Key(key) => app.on_key(key),
            Event::Tick => app.on_tick(),
        }
    }

    ratatui::restore();
    Ok(())
}
