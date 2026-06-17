/// Persistent clipboard handle.
///
/// On Linux/X11 the clipboard is "owned" by the process: dropping the
/// `Clipboard` object immediately relinquishes ownership and the contents
/// disappear before clipboard managers can capture them.  Keeping this
/// struct alive for the entire TUI session fixes that.
pub struct Clipboard(arboard::Clipboard);

impl Clipboard {
    /// Creates a new handle.  Returns `None` on headless servers or when
    /// no display server is available.
    pub fn new() -> Option<Self> {
        arboard::Clipboard::new().ok().map(Self)
    }

    /// Copies `text` to the system clipboard.
    /// Returns `true` on success.
    pub fn copy(&mut self, text: &str) -> bool {
        self.0.set_text(text).is_ok()
    }
}
