pub mod format;
pub mod reader;
pub mod writer;

use std::fs::File;
use std::path::Path;

use x25519_dalek::PublicKey;

use crate::crypto::asymmetric;
use crate::crypto::kdf::{self, KEY_LEN, KdfParams, SALT_LEN};
use crate::crypto::keys;
use crate::crypto::symmetric::decrypt_stream;
use crate::error::AppError;
use crate::identity;
use format::{Header, Mode};

pub fn encrypt_file_with_key(
    input_path: &Path,
    output_path: &Path,
    key: &[u8; KEY_LEN],
    kdf_params: KdfParams,
    salt: [u8; SALT_LEN],
) -> Result<(), AppError> {
    let nonce_prefix = keys::random_nonce_prefix();
    let original_filename = input_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_symmetric_file(kdf_params, salt, nonce_prefix, original_filename);

    let input = File::open(input_path)?;
    writer::write_container(output_path, &header, key, input)
}

pub fn encrypt_file_with_password(
    input_path: &Path,
    output_path: &Path,
    password: &str,
) -> Result<(), AppError> {
    let salt = keys::random_salt();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
    encrypt_file_with_key(input_path, output_path, &key, kdf_params, salt)
}

pub fn encrypt_file_to_recipient(
    input_path: &Path,
    output_path: &Path,
    recipient_public: &PublicKey,
) -> Result<(), AppError> {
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
    writer::write_container(output_path, &header, &key, input)
}

fn require_password_fields(header: &Header) -> Result<([u8; SALT_LEN], KdfParams), AppError> {
    match (header.salt, header.kdf_params) {
        (Some(salt), Some(kdf_params)) => Ok((salt, kdf_params)),
        _ => Err(AppError::Container(
            "container is missing password-derivation fields".into(),
        )),
    }
}

/// Decrypts any f-cipher container, dispatching on the mode recorded in its
/// header so a single "Decrypt" screen can handle password-protected files,
/// tar-then-encrypt folder archives, and recipient-key-encrypted files
/// transparently.
pub fn decrypt_auto(
    input_path: &Path,
    output_path: &Path,
    password: &str,
    keys_dir: &Path,
) -> Result<String, AppError> {
    let (header, mut stream) = reader::read_header(input_path)?;

    match header.mode {
        Mode::SymmetricFile => {
            let (salt, kdf_params) = require_password_fields(&header)?;
            let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
            let output = File::create(output_path)?;
            decrypt_stream(&key, &header.nonce_prefix, &mut stream, output)?;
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
            decrypt_stream(&key, &header.nonce_prefix, &mut stream, output)?;
            Ok(format!(
                "decrypted (to your identity) -> {}",
                output_path.display()
            ))
        }
    }
}
