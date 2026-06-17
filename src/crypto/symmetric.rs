use std::io::{self, Cursor, Read, Write};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::crypto::kdf::KEY_LEN;
use crate::error::AppError;

pub const CHUNK_SIZE: usize = 64 * 1024;
pub const NONCE_PREFIX_LEN: usize = 7;
const COUNTER_LEN: usize = 4;
const NONCE_LEN: usize = NONCE_PREFIX_LEN + COUNTER_LEN + 1;

fn make_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, is_last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + COUNTER_LEN]
        .copy_from_slice(&counter.to_be_bytes());
    nonce[NONCE_LEN - 1] = is_last as u8;
    nonce
}

fn read_upto(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

/// Encrypts `reader` into `writer` in streaming 64 KiB chunks (AES-256-GCM STREAM).
///
/// `total_bytes` is used solely for progress reporting — pass `0` if unknown.
/// `on_progress` is called with a fraction `0.0..=1.0` after each chunk.
pub fn encrypt_stream(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: impl Read,
    mut writer: impl Write,
    total_bytes: u64,
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let mut current = vec![0u8; CHUNK_SIZE];
    let mut current_len = read_upto(&mut reader, &mut current)?;
    let mut next = vec![0u8; CHUNK_SIZE];
    let mut counter: u32 = 0;
    let mut bytes_done: u64 = 0;

    loop {
        let next_len = read_upto(&mut reader, &mut next)?;
        let is_last = next_len == 0;

        let nonce_bytes = make_nonce(nonce_prefix, counter, is_last);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), &current[..current_len])
            .map_err(|_| AppError::Crypto("encryption failed".into()))?;

        writer.write_all(&(ciphertext.len() as u32).to_be_bytes())?;
        writer.write_all(&ciphertext)?;

        bytes_done += current_len as u64;
        if total_bytes > 0 {
            on_progress((bytes_done as f64 / total_bytes as f64).min(1.0));
        }

        if is_last {
            break;
        }

        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
        counter = counter.checked_add(1).ok_or_else(|| {
            AppError::Crypto("file too large to encrypt (chunk counter overflow)".into())
        })?;
    }

    Ok(())
}

/// Decrypts the STREAM ciphertext from `reader` into `writer`.
///
/// `total_bytes` is used solely for progress reporting — pass `0` if unknown.
pub fn decrypt_stream(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: impl Read,
    mut writer: impl Write,
    total_bytes: u64,
    on_progress: impl Fn(f64),
) -> Result<(), AppError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let mut pending_header = [0u8; 4];
    reader
        .read_exact(&mut pending_header)
        .map_err(|_| AppError::Container("truncated or empty ciphertext".into()))?;

    let mut counter: u32 = 0;
    let mut bytes_read: u64 = 4; // already read the first 4-byte frame header

    loop {
        let chunk_len = u32::from_be_bytes(pending_header) as usize;
        let mut ciphertext = vec![0u8; chunk_len];
        reader
            .read_exact(&mut ciphertext)
            .map_err(|_| AppError::Container("truncated ciphertext".into()))?;

        let mut peek = [0u8; 4];
        let peeked = read_upto(&mut reader, &mut peek)?;
        let is_last = match peeked {
            0 => true,
            4 => false,
            _ => return Err(AppError::Container("corrupt chunk framing".into())),
        };

        let nonce_bytes = make_nonce(nonce_prefix, counter, is_last);
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext.as_slice())
            .map_err(|_| {
                AppError::Crypto(
                    "decryption failed: wrong password or corrupted/tampered file".into(),
                )
            })?;

        writer.write_all(&plaintext)?;

        bytes_read += (chunk_len + peeked) as u64;
        if total_bytes > 0 {
            on_progress((bytes_read as f64 / total_bytes as f64).min(1.0));
        }

        if is_last {
            break;
        }

        pending_header = peek;
        counter = counter.checked_add(1).ok_or_else(|| {
            AppError::Crypto("file too large to decrypt (chunk counter overflow)".into())
        })?;
    }

    Ok(())
}

/// Encrypts `plaintext` bytes entirely in memory and returns the ciphertext blob.
pub fn encrypt_bytes(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    encrypt_stream(
        key,
        nonce_prefix,
        Cursor::new(plaintext),
        &mut out,
        plaintext.len() as u64,
        |_| {},
    )?;
    Ok(out)
}

/// Decrypts a ciphertext blob produced by [`encrypt_bytes`] entirely in memory.
pub fn decrypt_bytes(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, AppError> {
    let mut out = Vec::new();
    decrypt_stream(
        key,
        nonce_prefix,
        Cursor::new(ciphertext),
        &mut out,
        ciphertext.len() as u64,
        |_| {},
    )?;
    Ok(out)
}
