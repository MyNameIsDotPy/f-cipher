use serde::{Deserialize, Serialize};

use crate::crypto::asymmetric::PUBLIC_KEY_LEN;
use crate::crypto::kdf::{KdfParams, SALT_LEN};
use crate::crypto::symmetric::NONCE_PREFIX_LEN;

pub const MAGIC: [u8; 4] = *b"FCPH";
pub const FORMAT_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    SymmetricFile,
    SymmetricFolderArchive,
    AsymmetricFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Header {
    pub format_version: u16,
    pub mode: Mode,
    pub kdf_params: Option<KdfParams>,
    pub salt: Option<[u8; SALT_LEN]>,
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
    pub recipient_public_key: Option<[u8; PUBLIC_KEY_LEN]>,
    pub ephemeral_public_key: Option<[u8; PUBLIC_KEY_LEN]>,
    pub original_filename: Option<String>,
    pub created_at: u64,
}

impl Header {
    fn base(
        mode: Mode,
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
            kdf_params: None,
            salt: None,
            nonce_prefix,
            recipient_public_key: None,
            ephemeral_public_key: None,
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
        let mut header = Self::base(Mode::SymmetricFile, nonce_prefix, original_filename);
        header.kdf_params = Some(kdf_params);
        header.salt = Some(salt);
        header
    }

    pub fn new_folder_archive(
        kdf_params: KdfParams,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        original_filename: Option<String>,
    ) -> Self {
        let mut header = Self::base(
            Mode::SymmetricFolderArchive,
            nonce_prefix,
            original_filename,
        );
        header.kdf_params = Some(kdf_params);
        header.salt = Some(salt);
        header
    }

    pub fn new_asymmetric_file(
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        recipient_public_key: [u8; PUBLIC_KEY_LEN],
        ephemeral_public_key: [u8; PUBLIC_KEY_LEN],
        original_filename: Option<String>,
    ) -> Self {
        let mut header = Self::base(Mode::AsymmetricFile, nonce_prefix, original_filename);
        header.recipient_public_key = Some(recipient_public_key);
        header.ephemeral_public_key = Some(ephemeral_public_key);
        header
    }
}
