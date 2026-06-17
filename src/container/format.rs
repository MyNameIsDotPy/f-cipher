use serde::{Deserialize, Serialize};

use crate::crypto::kdf::{KdfParams, SALT_LEN};
use crate::crypto::symmetric::NONCE_PREFIX_LEN;

pub const MAGIC: [u8; 4] = *b"FCPH";
pub const FORMAT_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    SymmetricFile,
    SymmetricFolderArchive,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub format_version: u16,
    pub mode: Mode,
    pub kdf_params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub original_filename: Option<String>,
    pub created_at: u64,
}

impl Header {
    pub fn new(
        mode: Mode,
        kdf_params: KdfParams,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        original_filename: Option<String>,
    ) -> Self {
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            format_version: FORMAT_VERSION,
            mode,
            kdf_params,
            salt,
            nonce_prefix,
            original_filename,
            created_at,
        }
    }

    pub fn new_symmetric_file(
        kdf_params: KdfParams,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        original_filename: Option<String>,
    ) -> Self {
        Self::new(Mode::SymmetricFile, kdf_params, salt, nonce_prefix, original_filename)
    }
}
