use std::path::PathBuf;

use crate::container;
use crate::job::Job;
use crate::signing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptField {
    InputPath,
    OutputPath,
    Password,
    ConfirmPassword,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderMode {
    SingleFile,
    Archive,
    PerFile,
}

impl FolderMode {
    pub fn label(self) -> &'static str {
        match self {
            FolderMode::SingleFile => "single file",
            FolderMode::Archive => "folder: archive (tar then encrypt)",
            FolderMode::PerFile => "folder: per-file (preserve tree)",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            FolderMode::SingleFile => FolderMode::Archive,
            FolderMode::Archive => FolderMode::PerFile,
            FolderMode::PerFile => FolderMode::SingleFile,
        }
    }
}

pub struct EncryptSymmetricForm {
    pub input_path: String,
    pub output_path: String,
    pub password: String,
    pub confirm_password: String,
    pub focus: EncryptField,
    pub folder_mode: FolderMode,
    pub message: Option<String>,
    pub job: Option<Job>,
}

impl Default for EncryptSymmetricForm {
    fn default() -> Self {
        Self {
            input_path: String::new(),
            output_path: String::new(),
            password: String::new(),
            confirm_password: String::new(),
            focus: EncryptField::InputPath,
            folder_mode: FolderMode::SingleFile,
            message: None,
            job: None,
        }
    }
}

impl EncryptSymmetricForm {
    pub fn focused_field_mut(&mut self) -> &mut String {
        match self.focus {
            EncryptField::InputPath => &mut self.input_path,
            EncryptField::OutputPath => &mut self.output_path,
            EncryptField::Password => &mut self.password,
            EncryptField::ConfirmPassword => &mut self.confirm_password,
        }
    }

    pub fn next_field(&mut self) {
        self.focus = match self.focus {
            EncryptField::InputPath => EncryptField::OutputPath,
            EncryptField::OutputPath => EncryptField::Password,
            EncryptField::Password => EncryptField::ConfirmPassword,
            EncryptField::ConfirmPassword => EncryptField::InputPath,
        };
    }

    pub fn prev_field(&mut self) {
        self.focus = match self.focus {
            EncryptField::InputPath => EncryptField::ConfirmPassword,
            EncryptField::OutputPath => EncryptField::InputPath,
            EncryptField::Password => EncryptField::OutputPath,
            EncryptField::ConfirmPassword => EncryptField::Password,
        };
    }

    pub fn effective_output_path(&self) -> String {
        if !self.output_path.is_empty() {
            return self.output_path.clone();
        }
        let trimmed = self.input_path.trim();
        match self.folder_mode {
            FolderMode::SingleFile | FolderMode::Archive => format!("{trimmed}.fcph"),
            FolderMode::PerFile => format!("{trimmed}_encrypted"),
        }
    }

    pub fn submit(&mut self) {
        if self.job.is_some() {
            return;
        }
        if self.input_path.trim().is_empty() {
            self.message = Some("input path is required".into());
            return;
        }
        if self.password.is_empty() {
            self.message = Some("password is required".into());
            return;
        }
        if self.password != self.confirm_password {
            self.message = Some("passwords do not match".into());
            return;
        }

        let input_path = PathBuf::from(self.input_path.trim());
        let output_path = PathBuf::from(self.effective_output_path());
        let password = self.password.clone();
        let mode = self.folder_mode;

        self.message = Some("encrypting...".into());
        self.job = Some(Job::spawn(move || {
            let result = match mode {
                FolderMode::SingleFile => container::encrypt_file_with_password(&input_path, &output_path, &password)
                    .map(|()| format!("encrypted -> {}", output_path.display())),
                FolderMode::Archive => crate::folder::archive_mode::encrypt_folder_archive(&input_path, &output_path, &password),
                FolderMode::PerFile => crate::folder::per_file_mode::encrypt_folder_per_file(&input_path, &output_path, &password),
            };
            result.map_err(|e| e.to_string())
        }));
    }

    pub fn poll_job(&mut self) {
        if let Some(job) = &self.job {
            if let Some(result) = job.poll() {
                self.message = Some(match result {
                    Ok(msg) => msg,
                    Err(err) => format!("error: {err}"),
                });
                self.job = None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptAsymmetricField {
    InputPath,
    OutputPath,
    RecipientPublicKey,
}

pub struct EncryptAsymmetricForm {
    pub input_path: String,
    pub output_path: String,
    pub recipient_public_key: String,
    pub focus: EncryptAsymmetricField,
    pub message: Option<String>,
    pub job: Option<Job>,
}

impl Default for EncryptAsymmetricForm {
    fn default() -> Self {
        Self {
            input_path: String::new(),
            output_path: String::new(),
            recipient_public_key: String::new(),
            focus: EncryptAsymmetricField::InputPath,
            message: None,
            job: None,
        }
    }
}

impl EncryptAsymmetricForm {
    pub fn focused_field_mut(&mut self) -> &mut String {
        match self.focus {
            EncryptAsymmetricField::InputPath => &mut self.input_path,
            EncryptAsymmetricField::OutputPath => &mut self.output_path,
            EncryptAsymmetricField::RecipientPublicKey => &mut self.recipient_public_key,
        }
    }

    pub fn next_field(&mut self) {
        self.focus = match self.focus {
            EncryptAsymmetricField::InputPath => EncryptAsymmetricField::OutputPath,
            EncryptAsymmetricField::OutputPath => EncryptAsymmetricField::RecipientPublicKey,
            EncryptAsymmetricField::RecipientPublicKey => EncryptAsymmetricField::InputPath,
        };
    }

    pub fn prev_field(&mut self) {
        self.focus = match self.focus {
            EncryptAsymmetricField::InputPath => EncryptAsymmetricField::RecipientPublicKey,
            EncryptAsymmetricField::OutputPath => EncryptAsymmetricField::InputPath,
            EncryptAsymmetricField::RecipientPublicKey => EncryptAsymmetricField::OutputPath,
        };
    }

    pub fn effective_output_path(&self) -> String {
        if !self.output_path.is_empty() {
            return self.output_path.clone();
        }
        format!("{}.fcph", self.input_path.trim())
    }

    pub fn submit(&mut self) {
        if self.job.is_some() {
            return;
        }
        if self.input_path.trim().is_empty() {
            self.message = Some("input path is required".into());
            return;
        }
        let Some(recipient_public) = crate::crypto::asymmetric::public_key_from_hex(&self.recipient_public_key) else {
            self.message = Some("recipient public key must be 64 hex chars".into());
            return;
        };

        let input_path = PathBuf::from(self.input_path.trim());
        let output_path = PathBuf::from(self.effective_output_path());

        self.message = Some("encrypting...".into());
        self.job = Some(Job::spawn(move || {
            container::encrypt_file_to_recipient(&input_path, &output_path, &recipient_public)
                .map(|()| format!("encrypted -> {}", output_path.display()))
                .map_err(|e| e.to_string())
        }));
    }

    pub fn poll_job(&mut self) {
        if let Some(job) = &self.job {
            if let Some(result) = job.poll() {
                self.message = Some(match result {
                    Ok(msg) => msg,
                    Err(err) => format!("error: {err}"),
                });
                self.job = None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptField {
    InputPath,
    OutputPath,
    Password,
}

pub struct DecryptForm {
    pub input_path: String,
    pub output_path: String,
    pub password: String,
    pub focus: DecryptField,
    pub message: Option<String>,
    pub job: Option<Job>,
}

impl Default for DecryptForm {
    fn default() -> Self {
        Self {
            input_path: String::new(),
            output_path: String::new(),
            password: String::new(),
            focus: DecryptField::InputPath,
            message: None,
            job: None,
        }
    }
}

impl DecryptForm {
    pub fn focused_field_mut(&mut self) -> &mut String {
        match self.focus {
            DecryptField::InputPath => &mut self.input_path,
            DecryptField::OutputPath => &mut self.output_path,
            DecryptField::Password => &mut self.password,
        }
    }

    pub fn next_field(&mut self) {
        self.focus = match self.focus {
            DecryptField::InputPath => DecryptField::OutputPath,
            DecryptField::OutputPath => DecryptField::Password,
            DecryptField::Password => DecryptField::InputPath,
        };
    }

    pub fn prev_field(&mut self) {
        self.focus = match self.focus {
            DecryptField::InputPath => DecryptField::Password,
            DecryptField::OutputPath => DecryptField::InputPath,
            DecryptField::Password => DecryptField::OutputPath,
        };
    }

    pub fn effective_output_path(&self) -> String {
        if !self.output_path.is_empty() {
            return self.output_path.clone();
        }
        let trimmed = self.input_path.trim();
        if std::path::Path::new(trimmed).is_dir() {
            return format!("{trimmed}_decrypted");
        }
        trimmed
            .strip_suffix(".fcph")
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("{trimmed}.dec"))
    }

    pub fn submit(&mut self, keys_dir: PathBuf) {
        if self.job.is_some() {
            return;
        }
        if self.input_path.trim().is_empty() {
            self.message = Some("input path is required".into());
            return;
        }

        let input_path = PathBuf::from(self.input_path.trim());
        let output_path = PathBuf::from(self.effective_output_path());
        let password = self.password.clone();

        self.message = Some("decrypting...".into());
        self.job = Some(Job::spawn(move || {
            let result = if input_path.is_dir() {
                crate::folder::per_file_mode::decrypt_folder_per_file(&input_path, &output_path, &password)
            } else {
                container::decrypt_auto(&input_path, &output_path, &password, &keys_dir)
            };
            result.map_err(|e| e.to_string())
        }));
    }

    pub fn poll_job(&mut self) {
        if let Some(job) = &self.job {
            if let Some(result) = job.poll() {
                self.message = Some(match result {
                    Ok(msg) => msg,
                    Err(err) => format!("error: {err}"),
                });
                self.job = None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignVerifyMode {
    Sign,
    Verify,
}

impl SignVerifyMode {
    pub fn label(self) -> &'static str {
        match self {
            SignVerifyMode::Sign => "sign a file",
            SignVerifyMode::Verify => "verify a file's signature",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            SignVerifyMode::Sign => SignVerifyMode::Verify,
            SignVerifyMode::Verify => SignVerifyMode::Sign,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignVerifyField {
    FilePath,
    SigPath,
}

pub struct SignVerifyForm {
    pub mode: SignVerifyMode,
    pub file_path: String,
    pub sig_path: String,
    pub focus: SignVerifyField,
    pub message: Option<String>,
    pub job: Option<Job>,
}

impl Default for SignVerifyForm {
    fn default() -> Self {
        Self {
            mode: SignVerifyMode::Sign,
            file_path: String::new(),
            sig_path: String::new(),
            focus: SignVerifyField::FilePath,
            message: None,
            job: None,
        }
    }
}

impl SignVerifyForm {
    pub fn focused_field_mut(&mut self) -> &mut String {
        match self.focus {
            SignVerifyField::FilePath => &mut self.file_path,
            SignVerifyField::SigPath => &mut self.sig_path,
        }
    }

    pub fn next_field(&mut self) {
        self.focus = match self.focus {
            SignVerifyField::FilePath => SignVerifyField::SigPath,
            SignVerifyField::SigPath => SignVerifyField::FilePath,
        };
    }

    pub fn prev_field(&mut self) {
        self.next_field();
    }

    pub fn effective_sig_path(&self) -> String {
        if !self.sig_path.is_empty() {
            return self.sig_path.clone();
        }
        format!("{}.sig", self.file_path.trim())
    }

    pub fn submit(&mut self, keys_dir: PathBuf) {
        if self.job.is_some() {
            return;
        }
        if self.file_path.trim().is_empty() {
            self.message = Some("file path is required".into());
            return;
        }

        let file_path = PathBuf::from(self.file_path.trim());
        let sig_path = PathBuf::from(self.effective_sig_path());
        let mode = self.mode;

        self.message = Some(
            match mode {
                SignVerifyMode::Sign => "signing...",
                SignVerifyMode::Verify => "verifying...",
            }
            .to_string(),
        );
        self.job = Some(Job::spawn(move || match mode {
            SignVerifyMode::Sign => {
                let identity = signing::ed25519::load_or_create(&keys_dir).map_err(|e| e.to_string())?;
                signing::sigfile::sign_file(&file_path, &identity)
                    .map(|p| format!("signed -> {}", p.display()))
                    .map_err(|e| e.to_string())
            }
            SignVerifyMode::Verify => signing::sigfile::verify_file(&file_path, &sig_path)
                .map(|outcome| {
                    if outcome.is_fully_valid() {
                        format!("VALID signature by {}", outcome.signer_public_key_hex)
                    } else if !outcome.hash_matches {
                        "INVALID: file content does not match what was signed".to_string()
                    } else {
                        "INVALID: signature does not verify".to_string()
                    }
                })
                .map_err(|e| e.to_string()),
        }));
    }

    pub fn poll_job(&mut self) {
        if let Some(job) = &self.job {
            if let Some(result) = job.poll() {
                self.message = Some(match result {
                    Ok(msg) => msg,
                    Err(err) => format!("error: {err}"),
                });
                self.job = None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertMode {
    SelfSignRoot,
    IssueForOther,
    TrustKey,
    VerifyCert,
}

impl CertMode {
    pub fn label(self) -> &'static str {
        match self {
            CertMode::SelfSignRoot => "self-sign a root certificate for my identity",
            CertMode::IssueForOther => "issue a certificate for someone else's key",
            CertMode::TrustKey => "trust a public key (pin as trusted root/issuer)",
            CertMode::VerifyCert => "verify a certificate file",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            CertMode::SelfSignRoot => CertMode::IssueForOther,
            CertMode::IssueForOther => CertMode::TrustKey,
            CertMode::TrustKey => CertMode::VerifyCert,
            CertMode::VerifyCert => CertMode::SelfSignRoot,
        }
    }

    pub fn active_fields(self) -> &'static [CertField] {
        match self {
            CertMode::SelfSignRoot => &[CertField::ValidityDays, CertField::Path],
            CertMode::IssueForOther => &[CertField::SubjectName, CertField::SubjectPublicKey, CertField::ValidityDays, CertField::Path],
            CertMode::TrustKey => &[CertField::SubjectPublicKey],
            CertMode::VerifyCert => &[CertField::Path],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertField {
    SubjectName,
    SubjectPublicKey,
    ValidityDays,
    Path,
}

impl CertField {
    pub fn label(self, mode: CertMode) -> &'static str {
        match (mode, self) {
            (_, CertField::SubjectName) => "Subject name",
            (CertMode::TrustKey, CertField::SubjectPublicKey) => "Public key to trust (hex)",
            (_, CertField::SubjectPublicKey) => "Subject's public key (hex)",
            (_, CertField::ValidityDays) => "Validity in days (blank = never expires)",
            (CertMode::VerifyCert, CertField::Path) => "Certificate file path",
            (_, CertField::Path) => "Output path (blank = default)",
        }
    }
}

pub struct CertificatesForm {
    pub mode: CertMode,
    pub subject_name: String,
    pub subject_public_key: String,
    pub validity_days: String,
    pub path: String,
    pub focus: CertField,
    pub message: Option<String>,
    pub job: Option<Job>,
}

impl Default for CertificatesForm {
    fn default() -> Self {
        Self {
            mode: CertMode::SelfSignRoot,
            subject_name: String::new(),
            subject_public_key: String::new(),
            validity_days: String::new(),
            path: String::new(),
            focus: CertField::ValidityDays,
            message: None,
            job: None,
        }
    }
}

fn parse_validity_days(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

impl CertificatesForm {
    pub fn cycle_mode(&mut self) {
        self.mode = self.mode.cycle();
        self.focus = self.mode.active_fields()[0];
        self.message = None;
    }

    pub fn focused_field_mut(&mut self) -> &mut String {
        match self.focus {
            CertField::SubjectName => &mut self.subject_name,
            CertField::SubjectPublicKey => &mut self.subject_public_key,
            CertField::ValidityDays => &mut self.validity_days,
            CertField::Path => &mut self.path,
        }
    }

    pub fn field_value(&self, field: CertField) -> &str {
        match field {
            CertField::SubjectName => &self.subject_name,
            CertField::SubjectPublicKey => &self.subject_public_key,
            CertField::ValidityDays => &self.validity_days,
            CertField::Path => &self.path,
        }
    }

    pub fn next_field(&mut self) {
        let fields = self.mode.active_fields();
        let idx = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(idx + 1) % fields.len()];
    }

    pub fn prev_field(&mut self) {
        let fields = self.mode.active_fields();
        let idx = fields.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = fields[(idx + fields.len() - 1) % fields.len()];
    }

    pub fn submit(&mut self, keys_dir: PathBuf, trust_dir: PathBuf) {
        if self.job.is_some() {
            return;
        }

        match self.mode {
            CertMode::SelfSignRoot => {
                let validity_days = parse_validity_days(&self.validity_days);
                let output_path = PathBuf::from(if self.path.trim().is_empty() { "root_cert.json" } else { self.path.trim() });

                self.message = Some("self-signing...".into());
                self.job = Some(Job::spawn(move || {
                    let identity = signing::ed25519::load_or_create(&keys_dir).map_err(|e| e.to_string())?;
                    let own_public_key_hex = identity.public_key_hex();
                    let cert = signing::cert::issue_certificate(&identity, "self", &own_public_key_hex, validity_days).map_err(|e| e.to_string())?;
                    signing::cert::save_certificate(&cert, &output_path).map_err(|e| e.to_string())?;
                    Ok(format!("self-signed root cert -> {} (serial {})", output_path.display(), cert.serial_hex))
                }));
            }
            CertMode::IssueForOther => {
                if self.subject_public_key.trim().is_empty() {
                    self.message = Some("subject public key is required".into());
                    return;
                }
                let validity_days = parse_validity_days(&self.validity_days);
                let subject_name = if self.subject_name.trim().is_empty() {
                    "unnamed".to_string()
                } else {
                    self.subject_name.trim().to_string()
                };
                let subject_public_key = self.subject_public_key.trim().to_string();
                let default_output = format!("{subject_name}_cert.json");
                let output_path = PathBuf::from(if self.path.trim().is_empty() { default_output } else { self.path.trim().to_string() });

                self.message = Some("issuing...".into());
                self.job = Some(Job::spawn(move || {
                    let identity = signing::ed25519::load_or_create(&keys_dir).map_err(|e| e.to_string())?;
                    let cert = signing::cert::issue_certificate(&identity, &subject_name, &subject_public_key, validity_days).map_err(|e| e.to_string())?;
                    signing::cert::save_certificate(&cert, &output_path).map_err(|e| e.to_string())?;
                    Ok(format!("issued cert -> {} (serial {})", output_path.display(), cert.serial_hex))
                }));
            }
            CertMode::TrustKey => {
                if self.subject_public_key.trim().is_empty() {
                    self.message = Some("public key is required".into());
                    return;
                }
                let key = self.subject_public_key.trim().to_string();

                self.message = Some("trusting...".into());
                self.job = Some(Job::spawn(move || {
                    signing::cert::trust_key(&trust_dir, &key)
                        .map(|()| format!("trusted public key {key}"))
                        .map_err(|e| e.to_string())
                }));
            }
            CertMode::VerifyCert => {
                if self.path.trim().is_empty() {
                    self.message = Some("certificate path is required".into());
                    return;
                }
                let cert_path = PathBuf::from(self.path.trim());

                self.message = Some("verifying...".into());
                self.job = Some(Job::spawn(move || {
                    let cert = signing::cert::load_certificate(&cert_path).map_err(|e| e.to_string())?;
                    let outcome = signing::cert::verify_chain(&cert, &trust_dir);
                    let summary = format!(
                        "subject={} issuer_pubkey={} sig_valid={} within_validity={} issuer_trusted={}",
                        cert.subject_name, cert.issuer_public_key_hex, outcome.signature_valid, outcome.within_validity, outcome.issuer_trusted
                    );
                    if outcome.is_fully_valid() {
                        Ok(format!("FULLY TRUSTED -- {summary}"))
                    } else {
                        Ok(format!("NOT TRUSTED -- {summary}"))
                    }
                }));
            }
        }
    }

    pub fn poll_job(&mut self) {
        if let Some(job) = &self.job {
            if let Some(result) = job.poll() {
                self.message = Some(match result {
                    Ok(msg) => msg,
                    Err(err) => format!("error: {err}"),
                });
                self.job = None;
            }
        }
    }
}
