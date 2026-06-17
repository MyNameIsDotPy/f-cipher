use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use crate::container::format::{Header, MAGIC};
use crate::error::AppError;

pub fn read_header(input_path: &Path) -> Result<(Header, BufReader<File>), AppError> {
    let file = File::open(input_path)?;
    let mut reader = BufReader::new(file);

    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|_| AppError::Container("file too short to be an f-cipher container".into()))?;
    if magic != MAGIC {
        return Err(AppError::Container(
            "not an f-cipher container (bad magic bytes)".into(),
        ));
    }

    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| AppError::Container("truncated container header".into()))?;
    let header_len = u32::from_be_bytes(len_buf) as usize;

    let mut header_bytes = vec![0u8; header_len];
    reader
        .read_exact(&mut header_bytes)
        .map_err(|_| AppError::Container("truncated container header".into()))?;

    let (header, _): (Header, usize) =
        bincode::serde::decode_from_slice(&header_bytes, bincode::config::standard())
            .map_err(|e| AppError::Container(e.to_string()))?;

    Ok((header, reader))
}
