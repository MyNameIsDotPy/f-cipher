use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::clipboard::Clipboard;
use crate::config::Paths;
use crate::error::AppError;
use crate::forms::{
    CertField, CertificatesForm, CipherForm, DecryptField, DecryptForm, EncryptAsymmetricField,
    EncryptAsymmetricForm, EncryptField, EncryptSymmetricForm, FidoForm, HashForm, PassgenForm,
    PivField, PivForm, ShredField, ShredForm, SignVerifyField, SignVerifyForm,
    TextCipherForm,
};
use crate::identity;
use crate::signing;
use crate::ui::file_picker::FilePicker;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Home,
    EncryptSymmetric,
    EncryptAsymmetric,
    Decrypt,
    SignVerify,
    Certificates,
    Fido,
    Piv,
    TextCipher,
    Tools,
    ToolsHash,
    ToolsShred,
    ToolsPassgen,
    ToolsCiphers,
}

impl Screen {
    pub fn title(self) -> &'static str {
        match self {
            Screen::Home => "f-cipher",
            Screen::EncryptSymmetric => "Encrypt (password)",
            Screen::EncryptAsymmetric => "Encrypt (to recipient key)",
            Screen::Decrypt => "Decrypt",
            Screen::SignVerify => "Sign & Verify",
            Screen::Certificates => "Certificates",
            Screen::Fido => "FIDO2 unlock",
            Screen::Piv => "YubiKey PIV signing",
            Screen::TextCipher => "Text Cipher",
            Screen::Tools => "Tools",
            Screen::ToolsHash => "Hash & Verify",
            Screen::ToolsShred => "Secure Delete",
            Screen::ToolsPassgen => "Password Generator",
            Screen::ToolsCiphers => "Cipher Curiosities",
        }
    }
}

pub const MENU_ITEMS: &[Screen] = &[
    Screen::EncryptSymmetric,
    Screen::EncryptAsymmetric,
    Screen::Decrypt,
    Screen::SignVerify,
    Screen::Certificates,
    Screen::Fido,
    Screen::Piv,
    Screen::Tools,
];

pub const TOOLS_MENU_ITEMS: &[Screen] = &[
    Screen::ToolsHash,
    Screen::ToolsShred,
    Screen::ToolsPassgen,
    Screen::ToolsCiphers,
    Screen::TextCipher,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePickerTarget {
    EncryptSymmetricInput,
    EncryptSymmetricOutput,
    EncryptAsymmetricInput,
    EncryptAsymmetricOutput,
    DecryptInput,
    DecryptOutput,
    SignVerifyFile,
    SignVerifySig,
    CertPath,
    PivFile,
    PivSig,
    HashPath,
    ShredPath,
}

pub struct App {
    pub paths: Paths,
    pub screen: Screen,
    pub menu_index: usize,
    pub tools_menu_index: usize,
    pub should_quit: bool,
    pub own_public_key_hex: String,
    pub own_signing_public_key_hex: String,
    pub encrypt_form: EncryptSymmetricForm,
    pub encrypt_asymmetric_form: EncryptAsymmetricForm,
    pub decrypt_form: DecryptForm,
    pub sign_verify_form: SignVerifyForm,
    pub certificates_form: CertificatesForm,
    pub fido_form: FidoForm,
    pub piv_form: PivForm,
    pub text_cipher_form: TextCipherForm,
    pub hash_form: HashForm,
    pub shred_form: ShredForm,
    pub passgen_form: PassgenForm,
    pub cipher_form: CipherForm,
    pub file_picker: Option<FilePicker>,
    pub file_picker_target: Option<FilePickerTarget>,
    /// One-shot status shown after a clipboard copy (cleared on next key).
    pub clipboard_msg: Option<&'static str>,
    /// Persistent clipboard handle — must stay alive for X11 ownership.
    clipboard: Option<Clipboard>,
}

impl App {
    pub fn new(paths: Paths) -> Result<Self, AppError> {
        let own_identity = identity::load_or_create(&paths.keys_dir)?;
        let own_public_key_hex =
            crate::crypto::asymmetric::public_key_to_hex(&own_identity.public);

        let own_signing_identity = signing::ed25519::load_or_create(&paths.keys_dir)?;
        let own_signing_public_key_hex = own_signing_identity.public_key_hex();

        Ok(Self {
            paths,
            screen: Screen::Home,
            menu_index: 0,
            tools_menu_index: 0,
            should_quit: false,
            own_public_key_hex,
            own_signing_public_key_hex,
            encrypt_form: EncryptSymmetricForm::default(),
            encrypt_asymmetric_form: EncryptAsymmetricForm::default(),
            decrypt_form: DecryptForm::default(),
            sign_verify_form: SignVerifyForm::default(),
            certificates_form: CertificatesForm::default(),
            fido_form: FidoForm::default(),
            piv_form: PivForm::default(),
            text_cipher_form: TextCipherForm::default(),
            hash_form: HashForm::default(),
            shred_form: ShredForm::default(),
            passgen_form: PassgenForm::default(),
            cipher_form: CipherForm::default(),
            file_picker: None,
            file_picker_target: None,
            clipboard_msg: None,
            clipboard: Clipboard::new(),
        })
    }

    pub fn on_tick(&mut self) {
        self.encrypt_form.poll_job();
        self.encrypt_asymmetric_form.poll_job();
        self.decrypt_form.poll_job();
        self.sign_verify_form.poll_job();
        self.certificates_form.poll_job();
        self.fido_form.poll_job();
        self.piv_form.poll_job();
        self.hash_form.poll_job();
        self.shred_form.poll_job();
    }

    pub fn on_key(&mut self, key: KeyEvent) {
        // Clear one-shot clipboard message on any key.
        self.clipboard_msg = None;

        // File picker intercepts all input when open.
        if self.file_picker.is_some() {
            self.on_key_file_picker(key);
            return;
        }

        // Ctrl+F → open file picker for the focused path field.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('f') {
            self.try_open_file_picker();
            return;
        }

        // Ctrl+Y → copy relevant value to clipboard.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('y') {
            self.try_copy_to_clipboard();
            return;
        }

        match self.screen {
            Screen::Home => self.on_key_home(key),
            Screen::EncryptSymmetric => self.on_key_encrypt_symmetric(key),
            Screen::EncryptAsymmetric => self.on_key_encrypt_asymmetric(key),
            Screen::Decrypt => self.on_key_decrypt(key),
            Screen::SignVerify => self.on_key_sign_verify(key),
            Screen::Certificates => self.on_key_certificates(key),
            Screen::Fido => self.on_key_fido(key),
            Screen::Piv => self.on_key_piv(key),
            Screen::TextCipher => self.on_key_text_cipher(key),
            Screen::Tools => self.on_key_tools_menu(key),
            Screen::ToolsHash => self.on_key_tools_hash(key),
            Screen::ToolsShred => self.on_key_tools_shred(key),
            Screen::ToolsPassgen => self.on_key_tools_passgen(key),
            Screen::ToolsCiphers => self.on_key_tools_ciphers(key),
        }
    }

    // ── Clipboard ─────────────────────────────────────────────────────────────

    fn try_copy_to_clipboard(&mut self) {
        let text: Option<String> = match self.screen {
            Screen::EncryptAsymmetric => Some(self.own_public_key_hex.clone()),
            Screen::SignVerify | Screen::Certificates => {
                Some(self.own_signing_public_key_hex.clone())
            }
            Screen::ToolsHash => self.hash_form.message.clone(),
            Screen::ToolsPassgen => self.passgen_form.message.clone(),
            Screen::TextCipher => self.text_cipher_form.result.clone(),
            _ => None,
        };

        if let Some(text) = text {
            let ok = self
                .clipboard
                .as_mut()
                .map(|cb| cb.copy(&text))
                .unwrap_or(false);
            self.clipboard_msg = if ok {
                Some("✓ copied to clipboard")
            } else {
                Some("clipboard unavailable")
            };
        }
    }

    // ── File picker ───────────────────────────────────────────────────────────

    fn try_open_file_picker(&mut self) {
        let (target, current_value) = match self.screen {
            Screen::EncryptSymmetric => match self.encrypt_form.focus {
                EncryptField::InputPath => (
                    FilePickerTarget::EncryptSymmetricInput,
                    self.encrypt_form.input_path.clone(),
                ),
                EncryptField::OutputPath => (
                    FilePickerTarget::EncryptSymmetricOutput,
                    self.encrypt_form.output_path.clone(),
                ),
                _ => return,
            },
            Screen::EncryptAsymmetric => match self.encrypt_asymmetric_form.focus {
                EncryptAsymmetricField::InputPath => (
                    FilePickerTarget::EncryptAsymmetricInput,
                    self.encrypt_asymmetric_form.input_path.clone(),
                ),
                EncryptAsymmetricField::OutputPath => (
                    FilePickerTarget::EncryptAsymmetricOutput,
                    self.encrypt_asymmetric_form.output_path.clone(),
                ),
                _ => return,
            },
            Screen::Decrypt => match self.decrypt_form.focus {
                DecryptField::InputPath => (
                    FilePickerTarget::DecryptInput,
                    self.decrypt_form.input_path.clone(),
                ),
                DecryptField::OutputPath => (
                    FilePickerTarget::DecryptOutput,
                    self.decrypt_form.output_path.clone(),
                ),
                _ => return,
            },
            Screen::SignVerify => match self.sign_verify_form.focus {
                SignVerifyField::FilePath => (
                    FilePickerTarget::SignVerifyFile,
                    self.sign_verify_form.file_path.clone(),
                ),
                SignVerifyField::SigPath => (
                    FilePickerTarget::SignVerifySig,
                    self.sign_verify_form.sig_path.clone(),
                ),
            },
            Screen::Certificates => match self.certificates_form.focus {
                CertField::Path => (
                    FilePickerTarget::CertPath,
                    self.certificates_form.path.clone(),
                ),
                _ => return,
            },
            Screen::Piv => match self.piv_form.focus {
                PivField::FilePath => (
                    FilePickerTarget::PivFile,
                    self.piv_form.file_path.clone(),
                ),
                PivField::SigPath => (
                    FilePickerTarget::PivSig,
                    self.piv_form.sig_path.clone(),
                ),
                _ => return,
            },
            Screen::ToolsHash => (FilePickerTarget::HashPath, self.hash_form.path.clone()),
            Screen::ToolsShred => match self.shred_form.focus {
                ShredField::Path => (FilePickerTarget::ShredPath, self.shred_form.path.clone()),
                _ => return,
            },
            _ => return,
        };

        let start_dir = start_dir_from_value(&current_value);
        self.file_picker = Some(FilePicker::new(start_dir));
        self.file_picker_target = Some(target);
    }

    fn on_key_file_picker(&mut self, key: KeyEvent) {
        let picker = match self.file_picker.as_mut() {
            Some(p) => p,
            None => return,
        };

        match key.code {
            KeyCode::Esc => {
                self.file_picker = None;
                self.file_picker_target = None;
            }
            KeyCode::Up | KeyCode::Char('k') => picker.move_up(),
            KeyCode::Down | KeyCode::Char('j') => picker.move_down(),
            KeyCode::Backspace | KeyCode::Left => picker.go_parent(),
            KeyCode::Enter | KeyCode::Right => {
                if let Some(path) = picker.confirm() {
                    self.apply_file_pick(path);
                }
            }
            _ => {}
        }
    }

    fn apply_file_pick(&mut self, path: PathBuf) {
        let path_str = path.to_string_lossy().to_string();
        match self.file_picker_target {
            Some(FilePickerTarget::EncryptSymmetricInput) => {
                self.encrypt_form.input_path = path_str;
            }
            Some(FilePickerTarget::EncryptSymmetricOutput) => {
                self.encrypt_form.output_path = path_str;
            }
            Some(FilePickerTarget::EncryptAsymmetricInput) => {
                self.encrypt_asymmetric_form.input_path = path_str;
            }
            Some(FilePickerTarget::EncryptAsymmetricOutput) => {
                self.encrypt_asymmetric_form.output_path = path_str;
            }
            Some(FilePickerTarget::DecryptInput) => {
                self.decrypt_form.input_path = path_str;
            }
            Some(FilePickerTarget::DecryptOutput) => {
                self.decrypt_form.output_path = path_str;
            }
            Some(FilePickerTarget::SignVerifyFile) => {
                self.sign_verify_form.file_path = path_str;
            }
            Some(FilePickerTarget::SignVerifySig) => {
                self.sign_verify_form.sig_path = path_str;
            }
            Some(FilePickerTarget::CertPath) => {
                self.certificates_form.path = path_str;
            }
            Some(FilePickerTarget::PivFile) => {
                self.piv_form.file_path = path_str;
            }
            Some(FilePickerTarget::PivSig) => {
                self.piv_form.sig_path = path_str;
            }
            Some(FilePickerTarget::HashPath) => {
                self.hash_form.path = path_str;
            }
            Some(FilePickerTarget::ShredPath) => {
                self.shred_form.path = path_str;
            }
            None => {}
        }
        self.file_picker = None;
        self.file_picker_target = None;
    }

    // ── Screen key handlers ───────────────────────────────────────────────────

    fn on_key_encrypt_symmetric(&mut self, key: KeyEvent) {
        let form = &mut self.encrypt_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::F(2) => form.folder_mode = form.folder_mode.cycle(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_encrypt_asymmetric(&mut self, key: KeyEvent) {
        let form = &mut self.encrypt_asymmetric_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_decrypt(&mut self, key: KeyEvent) {
        let keys_dir = self.paths.keys_dir.clone();
        let form = &mut self.decrypt_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(keys_dir),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_sign_verify(&mut self, key: KeyEvent) {
        let keys_dir = self.paths.keys_dir.clone();
        let form = &mut self.sign_verify_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::F(2) => form.mode = form.mode.cycle(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(keys_dir),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_certificates(&mut self, key: KeyEvent) {
        let keys_dir = self.paths.keys_dir.clone();
        let trust_dir = self.paths.trust_dir.clone();
        let form = &mut self.certificates_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::F(2) => form.cycle_mode(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(keys_dir, trust_dir),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_fido(&mut self, key: KeyEvent) {
        let keys_dir = self.paths.keys_dir.clone();
        let form = &mut self.fido_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::F(2) => form.mode = form.mode.cycle(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(keys_dir),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_piv(&mut self, key: KeyEvent) {
        let keys_dir = self.paths.keys_dir.clone();
        let form = &mut self.piv_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::F(2) => form.cycle_mode(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(keys_dir),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_text_cipher(&mut self, key: KeyEvent) {
        let form = &mut self.text_cipher_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Tools,
            KeyCode::F(2) => form.mode = form.mode.cycle(),
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            KeyCode::Delete => form.clear(),
            _ => {}
        }
    }

    fn on_key_tools_menu(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Esc => self.screen = Screen::Home,
            KeyCode::Up | KeyCode::Char('k') => {
                if self.tools_menu_index == 0 {
                    self.tools_menu_index = TOOLS_MENU_ITEMS.len() - 1;
                } else {
                    self.tools_menu_index -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.tools_menu_index = (self.tools_menu_index + 1) % TOOLS_MENU_ITEMS.len();
            }
            KeyCode::Enter => {
                self.screen = TOOLS_MENU_ITEMS[self.tools_menu_index];
            }
            _ => {}
        }
    }

    fn on_key_tools_hash(&mut self, key: KeyEvent) {
        let form = &mut self.hash_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Tools,
            KeyCode::F(2) => form.mode = form.mode.cycle(),
            KeyCode::F(3) => form.algo = form.algo.cycle(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_tools_shred(&mut self, key: KeyEvent) {
        let form = &mut self.shred_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Tools,
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_tools_passgen(&mut self, key: KeyEvent) {
        let form = &mut self.passgen_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Tools,
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_tools_ciphers(&mut self, key: KeyEvent) {
        let form = &mut self.cipher_form;
        match key.code {
            KeyCode::Esc => self.screen = Screen::Tools,
            KeyCode::F(2) => form.kind = form.kind.cycle(),
            KeyCode::F(3) => form.decode = !form.decode,
            KeyCode::Tab | KeyCode::Down => form.next_field(),
            KeyCode::BackTab | KeyCode::Up => form.prev_field(),
            KeyCode::Enter => form.submit(),
            KeyCode::Backspace => {
                form.focused_field_mut().pop();
            }
            KeyCode::Char(c) => form.focused_field_mut().push(c),
            _ => {}
        }
    }

    fn on_key_home(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.should_quit = true,
            KeyCode::Up | KeyCode::Char('k') => {
                if self.menu_index == 0 {
                    self.menu_index = MENU_ITEMS.len() - 1;
                } else {
                    self.menu_index -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.menu_index = (self.menu_index + 1) % MENU_ITEMS.len();
            }
            KeyCode::Enter => {
                self.screen = MENU_ITEMS[self.menu_index];
            }
            _ => {}
        }
    }
}

fn start_dir_from_value(value: &str) -> PathBuf {
    if value.is_empty() {
        return std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    }
    let p = PathBuf::from(value.trim());
    if p.is_dir() {
        p
    } else if let Some(parent) = p.parent() {
        if parent.as_os_str().is_empty() {
            std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
        } else {
            parent.to_path_buf()
        }
    } else {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
    }
}
