pub mod format;
pub mod reader;
pub mod writer;

use std::fs::File;
use std::path::Path;

use crate::crypto::kdf::{self, KdfParams};
use crate::crypto::keys;
use crate::crypto::symmetric::decrypt_stream;
use crate::error::AppError;
use format::Header;

pub fn encrypt_file_with_password(input_path: &Path, output_path: &Path, password: &str) -> Result<(), AppError> {
    let salt = keys::random_salt();
    let nonce_prefix = keys::random_nonce_prefix();
    let kdf_params = KdfParams::default();
    let key = kdf::derive_key(password.as_bytes(), &salt, &kdf_params)?;

    let original_filename = input_path.file_name().map(|n| n.to_string_lossy().into_owned());
    let header = Header::new_symmetric_file(kdf_params, salt, nonce_prefix, original_filename);

    let input = File::open(input_path)?;
    writer::write_container(output_path, &header, &key, input)
}

pub fn decrypt_file_with_password(input_path: &Path, output_path: &Path, password: &str) -> Result<Header, AppError> {
    let (header, mut stream) = reader::read_header(input_path)?;
    let key = kdf::derive_key(password.as_bytes(), &header.salt, &header.kdf_params)?;

    let output = File::create(output_path)?;
    decrypt_stream(&key, &header.nonce_prefix, &mut stream, output)?;

    Ok(header)
}
