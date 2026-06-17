use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;

use crate::container::format::{Header, MAGIC};
use crate::crypto::kdf::KEY_LEN;
use crate::crypto::symmetric::encrypt_stream;
use crate::error::AppError;

pub fn write_container(
    output_path: &Path,
    header: &Header,
    key: &[u8; KEY_LEN],
    input: impl Read,
    total_bytes: u64,
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let header_bytes = bincode::serde::encode_to_vec(header, bincode::config::standard())
        .map_err(|e| AppError::Container(e.to_string()))?;

    let file = File::create(output_path)?;
    let mut writer = BufWriter::new(file);
    writer.write_all(&MAGIC)?;
    writer.write_all(&(header_bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&header_bytes)?;

    encrypt_stream(key, &header.nonce_prefix, input, &mut writer, total_bytes, on_progress)?;
    writer.flush()?;
    Ok(())
}
