pub mod format;
pub mod reader;
pub mod writer;

use std::fs::File;
use std::path::Path;

use crate::crypto::kdf::{self, KdfParams, KEY_LEN, SALT_LEN};
use crate::crypto::keys;
use crate::crypto::symmetric::decrypt_stream;
use crate::error::AppError;
use format::{Header, Mode};

pub fn encrypt_file_with_key(
    input_path: &Path,
    output_path: &Path,
    key: &[u8; KEY_LEN],
    kdf_params: KdfParams,
    salt: [u8; SALT_LEN],
) -> Result<(), AppError> {
    let nonce_prefix = keys::random_nonce_prefix();
    let original_filename = input_path.file_name().map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_symmetric_file(kdf_params, salt, nonce_prefix, original_filename);

    let input = File::open(input_path)?;
    writer::write_container(output_path, &header, key, input)
}

pub fn encrypt_file_with_password(input_path: &Path, output_path: &Path, password: &str) -> Result<(), AppError> {
    let salt = keys::random_salt();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
    encrypt_file_with_key(input_path, output_path, &key, kdf_params, salt)
}

/// Decrypts any f-cipher container, dispatching on the mode recorded in its
/// header so a single "Decrypt" screen can handle plain files and
/// tar-then-encrypt folder archives transparently.
pub fn decrypt_auto(input_path: &Path, output_path: &Path, password: &str) -> Result<String, AppError> {
    let (header, mut stream) = reader::read_header(input_path)?;
    let key = kdf::derive_key(password.as_bytes(), &header.salt, &header.kdf_params)?;

    match header.mode {
        Mode::SymmetricFile => {
            let output = File::create(output_path)?;
            decrypt_stream(&key, &header.nonce_prefix, &mut stream, output)?;
            Ok(match &header.original_filename {
                Some(name) => format!("decrypted -> {} (original name: {name})", output_path.display()),
                None => format!("decrypted -> {}", output_path.display()),
            })
        }
        Mode::SymmetricFolderArchive => crate::folder::archive_mode::finish_decrypt_archive(&key, &header, &mut stream, output_path),
    }
}
