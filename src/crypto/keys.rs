use rand_core::{OsRng, RngCore};

use crate::crypto::kdf::SALT_LEN;
use crate::crypto::symmetric::NONCE_PREFIX_LEN;

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_nonce_prefix() -> [u8; NONCE_PREFIX_LEN] {
    let mut prefix = [0u8; NONCE_PREFIX_LEN];
    OsRng.fill_bytes(&mut prefix);
    prefix
}
