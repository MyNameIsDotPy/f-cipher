use crossterm::event::{KeyCode, KeyEvent};

use crate::config::Paths;
use crate::error::AppError;
use crate::forms::{
    CertificatesForm, CipherForm, DecryptForm, EncryptAsymmetricForm, EncryptSymmetricForm,
    FidoForm, HashForm, PassgenForm, PivForm, ShredForm, SignVerifyForm,
};
use crate::identity;
use crate::signing;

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
];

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
    pub hash_form: HashForm,
    pub shred_form: ShredForm,
    pub passgen_form: PassgenForm,
    pub cipher_form: CipherForm,
}

impl App {
    pub fn new(paths: Paths) -> Result<Self, AppError> {
        let own_identity = identity::load_or_create(&paths.keys_dir)?;
        let own_public_key_hex = crate::crypto::asymmetric::public_key_to_hex(&own_identity.public);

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
            hash_form: HashForm::default(),
            shred_form: ShredForm::default(),
            passgen_form: PassgenForm::default(),
            cipher_form: CipherForm::default(),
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
        match self.screen {
            Screen::Home => self.on_key_home(key),
            Screen::EncryptSymmetric => self.on_key_encrypt_symmetric(key),
            Screen::EncryptAsymmetric => self.on_key_encrypt_asymmetric(key),
            Screen::Decrypt => self.on_key_decrypt(key),
            Screen::SignVerify => self.on_key_sign_verify(key),
            Screen::Certificates => self.on_key_certificates(key),
            Screen::Fido => self.on_key_fido(key),
            Screen::Piv => self.on_key_piv(key),
            Screen::Tools => self.on_key_tools_menu(key),
            Screen::ToolsHash => self.on_key_tools_hash(key),
            Screen::ToolsShred => self.on_key_tools_shred(key),
            Screen::ToolsPassgen => self.on_key_tools_passgen(key),
            Screen::ToolsCiphers => self.on_key_tools_ciphers(key),
        }
    }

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
