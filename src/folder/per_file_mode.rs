use std::ffi::OsStr;
use std::fs::File;
use std::path::Path;

use walkdir::WalkDir;
use zeroize::Zeroizing;

use crate::container;
use crate::crypto::kdf::{self, KEY_LEN, KdfParams, SALT_LEN};
use crate::crypto::keys;
use crate::crypto::symmetric::decrypt_stream;
use crate::error::AppError;

const ENCRYPTED_EXT: &str = "fcph";

pub fn encrypt_folder_per_file(
    input_dir: &Path,
    output_dir: &Path,
    password: &str,
) -> Result<String, AppError> {
    if !input_dir.is_dir() {
        return Err(AppError::Container(format!(
            "{} is not a directory",
            input_dir.display()
        )));
    }

    // Derive the key once for the whole batch instead of once per file --
    // Argon2id is deliberately expensive, so re-running it per file would
    // make encrypting a folder with many files painfully slow.
    let salt = keys::random_salt();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;

    let mut count: u64 = 0;
    for entry in WalkDir::new(input_dir).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let relative = path
            .strip_prefix(input_dir)
            .map_err(|e| AppError::Container(e.to_string()))?;

        let mut output_file = output_dir.join(relative);
        let mut file_name = output_file.file_name().unwrap_or_default().to_os_string();
        file_name.push(".");
        file_name.push(ENCRYPTED_EXT);
        output_file.set_file_name(file_name);

        if let Some(parent) = output_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        container::encrypt_file_with_key(path, &output_file, &key, kdf_params, salt, |_| {})?;
        count += 1;
    }

    Ok(format!(
        "encrypted {count} file(s) -> {}",
        output_dir.display()
    ))
}

pub fn decrypt_folder_per_file(
    input_dir: &Path,
    output_dir: &Path,
    password: &str,
) -> Result<String, AppError> {
    if !input_dir.is_dir() {
        return Err(AppError::Container(format!(
            "{} is not a directory",
            input_dir.display()
        )));
    }

    let mut cached_key: Option<([u8; SALT_LEN], KdfParams, Zeroizing<[u8; KEY_LEN]>)> = None;
    let mut count: u64 = 0;

    for entry in WalkDir::new(input_dir).into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension() != Some(OsStr::new(ENCRYPTED_EXT)) {
            continue;
        }

        let relative = path
            .strip_prefix(input_dir)
            .map_err(|e| AppError::Container(e.to_string()))?;
        let output_file = output_dir.join(relative.with_extension(""));
        if let Some(parent) = output_file.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let (header, mut stream) = container::reader::read_header(path)?;
        let (salt, kdf_params) = match (header.salt, header.kdf_params) {
            (Some(salt), Some(kdf_params)) => (salt, kdf_params),
            _ => {
                return Err(AppError::Container(format!(
                    "{} is not a password-protected container",
                    path.display()
                )));
            }
        };

        let needs_new_key = match &cached_key {
            Some((cached_salt, cached_params, _)) => {
                *cached_salt != salt || *cached_params != kdf_params
            }
            None => true,
        };
        if needs_new_key {
            let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;
            cached_key = Some((salt, kdf_params, key));
        }
        let key = &cached_key.as_ref().unwrap().2;

        let output = File::create(&output_file)?;
        decrypt_stream(key, &header.nonce_prefix, &mut stream, output, 0, |_| {})?;
        count += 1;
    }

    Ok(format!(
        "decrypted {count} file(s) -> {}",
        output_dir.display()
    ))
}
