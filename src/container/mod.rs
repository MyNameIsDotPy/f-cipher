pub mod format;
pub mod reader;
pub mod writer;

use std::fs::File;
use std::path::Path;

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use x25519_dalek::PublicKey;

use crate::crypto::asymmetric;
use crate::crypto::kdf::{self, KEY_LEN, KdfParams, SALT_LEN};
use crate::crypto::keys;
use crate::crypto::symmetric::{decrypt_bytes, decrypt_stream, encrypt_bytes, NONCE_PREFIX_LEN};
use crate::error::AppError;
use crate::identity;
use format::{Header, Mode};

// ── File-level encryption ─────────────────────────────────────────────────────

pub fn encrypt_file_with_key(
    input_path: &Path,
    output_path: &Path,
    key: &[u8; KEY_LEN],
    kdf_params: KdfParams,
    salt: [u8; SALT_LEN],
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let total_bytes = std::fs::metadata(input_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let nonce_prefix = keys::random_nonce_prefix();
    let original_filename = input_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_symmetric_file(kdf_params, salt, nonce_prefix, original_filename);

    let input = File::open(input_path)?;
    writer::write_container(output_path, &header, key, input, total_bytes, on_progress)
}

pub fn encrypt_file_with_password(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let salt = keys::random_salt();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
    encrypt_file_with_key(input_path, output_path, &key, kdf_params, salt, on_progress)
}

pub fn encrypt_file_to_recipient(
    input_path: &Path,
    output_path: &Path,
    recipient_public: &PublicKey,
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let total_bytes = std::fs::metadata(input_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let ephemeral_secret = asymmetric::generate_secret();
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let key = asymmetric::derive_shared_key(&ephemeral_secret, recipient_public);

    let nonce_prefix = keys::random_nonce_prefix();
    let original_filename = input_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_asymmetric_file(
        nonce_prefix,
        recipient_public.to_bytes(),
        ephemeral_public.to_bytes(),
        original_filename,
    );

    let input = File::open(input_path)?;
    writer::write_container(output_path, &header, &key, input, total_bytes, on_progress)
}

fn require_password_fields(header: &Header) -> Result<([u8; SALT_LEN], KdfParams), AppError> {
    match (header.salt, header.kdf_params) {
        (Some(salt), Some(kdf_params)) => Ok((salt, kdf_params)),
        _ => Err(AppError::Container(
            "container is missing password-derivation fields".into(),
        )),
    }
}

pub fn decrypt_auto(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    keys_dir: &Path,
    on_progress: impl Fn(f64),
) -> Result<String, AppError> {
    let total_bytes = std::fs::metadata(input_path)
        .map(|m| m.len())
        .unwrap_or(0);
    let (header, mut stream) = reader::read_header(input_path)?;

    match header.mode {
        Mode::SymmetricFile => {
            let (salt, kdf_params) = require_password_fields(&header)?;
            let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
            let output = File::create(output_path)?;
            decrypt_stream(&key, &header.nonce_prefix, &mut stream, output, total_bytes, on_progress)?;
            Ok(match &header.original_filename {
                Some(name) => format!(
                    "decrypted -> {} (original name: {name})",
                    output_path.display()
                ),
                None => format!("decrypted -> {}", output_path.display()),
            })
        }
        Mode::SymmetricFolderArchive => {
            let (salt, kdf_params) = require_password_fields(&header)?;
            let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
            crate::folder::archive_mode::finish_decrypt_archive(
                &key,
                &header,
                &mut stream,
                output_path,
                total_bytes,
                on_progress,
            )
        }
        Mode::AsymmetricFile => {
            let own_identity = identity::load_or_create(keys_dir)?;
            let ephemeral_bytes = header
                .ephemeral_public_key
                .ok_or_else(|| AppError::Container("missing ephemeral public key".into()))?;
            let ephemeral_public = PublicKey::from(ephemeral_bytes);
            let key = asymmetric::derive_shared_key(&own_identity.secret, &ephemeral_public);

            let output = File::create(output_path)?;
            decrypt_stream(&key, &header.nonce_prefix, &mut stream, output, total_bytes, on_progress)?;
            Ok(format!(
                "decrypted (to your identity) -> {}",
                output_path.display()
            ))
        }
    }
}

// ── In-memory text encryption (for the Text Cipher screen) ───────────────────

/// Encrypts `plaintext` with `password` and returns a Base64 string
/// suitable for display/copy-paste.
pub fn encrypt_text_with_password(plaintext: &str, password: &str) -> Result<String, AppError> {
    let salt = keys::random_salt();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
    let nonce_prefix = keys::random_nonce_prefix();
    let ciphertext = encrypt_bytes(&key, &nonce_prefix, plaintext.as_bytes())?;

    // Envelope: salt (32) || kdf_params_bytes (8) || nonce_prefix (7) || ciphertext
    let kdf_bytes = kdf_params_to_bytes(&kdf_params);
    let mut envelope = Vec::new();
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&kdf_bytes);
    envelope.extend_from_slice(&nonce_prefix);
    envelope.extend_from_slice(&ciphertext);

    Ok(B64.encode(&envelope))
}

/// Decrypts a Base64 string produced by [`encrypt_text_with_password`].
pub fn decrypt_text_with_password(b64: &str, password: &str) -> Result<String, AppError> {
    let envelope = B64
        .decode(b64.trim())
        .map_err(|_| AppError::Container("invalid base64 text ciphertext".into()))?;

    const SALT_LEN: usize = crate::crypto::kdf::SALT_LEN;
    const KDF_LEN: usize = 12;
    const HDR: usize = SALT_LEN + KDF_LEN + NONCE_PREFIX_LEN;

    if envelope.len() < HDR {
        return Err(AppError::Container("text ciphertext too short".into()));
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&envelope[..SALT_LEN]);
    let kdf_params = kdf_params_from_bytes(&envelope[SALT_LEN..SALT_LEN + KDF_LEN]);
    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&envelope[SALT_LEN + KDF_LEN..HDR]);
    let ciphertext = &envelope[HDR..];

    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
    let plaintext = decrypt_bytes(&key, &nonce_prefix, ciphertext)?;
    String::from_utf8(plaintext)
        .map_err(|_| AppError::Container("decrypted text is not valid UTF-8".into()))
}

// ── KDF params serialisation helpers (compact 8-byte encoding) ───────────────

fn kdf_params_to_bytes(p: &KdfParams) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[..4].copy_from_slice(&p.memory_kib.to_be_bytes());
    b[4..8].copy_from_slice(&p.time_cost.to_be_bytes());
    b[8..12].copy_from_slice(&p.parallelism.to_be_bytes());
    b
}

fn kdf_params_from_bytes(b: &[u8]) -> KdfParams {
    let memory_kib = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let time_cost = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let parallelism = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
    KdfParams { memory_kib, time_cost, parallelism }
}
