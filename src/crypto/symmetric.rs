use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::crypto::kdf::KEY_LEN;
use crate::error::AppError;

/// Plaintext bytes per chunk. Encryption streams the file in fixed-size
/// chunks instead of buffering it whole, so large files don't blow up
/// memory use.
pub const CHUNK_SIZE: usize = 64 * 1024;

/// Random per-file nonce prefix. Combined with a per-chunk counter and a
/// final-chunk flag (the STREAM construction: see Rogaway, "Nonce-Based
/// Symmetric Encryption", and its use in age/libsodium secretstream) this
/// guarantees every chunk gets a unique 12-byte AES-GCM nonce and makes
/// truncating the ciphertext detectable rather than silently accepted.
pub const NONCE_PREFIX_LEN: usize = 7;
const COUNTER_LEN: usize = 4;
const NONCE_LEN: usize = NONCE_PREFIX_LEN + COUNTER_LEN + 1;

fn make_nonce(prefix: &[u8; NONCE_PREFIX_LEN], counter: u32, is_last: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[NONCE_PREFIX_LEN..NONCE_PREFIX_LEN + COUNTER_LEN].copy_from_slice(&counter.to_be_bytes());
    nonce[NONCE_LEN - 1] = is_last as u8;
    nonce
}

/// Reads up to `buf.len()` bytes, looping over short reads, stopping early
/// only at EOF. Returns the number of bytes actually filled.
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

pub fn encrypt_stream(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: impl Read,
    mut writer: impl Write,
) -> Result<(), AppError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let mut current = vec![0u8; CHUNK_SIZE];
    let mut current_len = read_upto(&mut reader, &mut current)?;
    let mut next = vec![0u8; CHUNK_SIZE];
    let mut counter: u32 = 0;

    loop {
        let next_len = read_upto(&mut reader, &mut next)?;
        let is_last = next_len == 0;

        let nonce_bytes = make_nonce(nonce_prefix, counter, is_last);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), &current[..current_len])
            .map_err(|_| AppError::Crypto("encryption failed".into()))?;

        writer.write_all(&(ciphertext.len() as u32).to_be_bytes())?;
        writer.write_all(&ciphertext)?;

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

pub fn decrypt_stream(
    key: &[u8; KEY_LEN],
    nonce_prefix: &[u8; NONCE_PREFIX_LEN],
    mut reader: impl Read,
    mut writer: impl Write,
) -> Result<(), AppError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let mut pending_header = [0u8; 4];
    reader
        .read_exact(&mut pending_header)
        .map_err(|_| AppError::Container("truncated or empty ciphertext".into()))?;

    let mut counter: u32 = 0;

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
