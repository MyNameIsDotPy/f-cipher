use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};

use crate::crypto::hash::sha256_file;
use crate::error::AppError;
use crate::signing::ed25519::{self, SigningIdentity};

#[derive(Serialize, Deserialize)]
struct SignatureFile {
    format_version: u16,
    algorithm: String,
    hash_algorithm: String,
    file_hash_hex: String,
    signature_hex: String,
    signer_public_key_hex: String,
    signed_at: u64,
}

pub struct VerifyOutcome {
    pub hash_matches: bool,
    pub signature_valid: bool,
    pub signer_public_key_hex: String,
}

impl VerifyOutcome {
    pub fn is_fully_valid(&self) -> bool {
        self.hash_matches && self.signature_valid
    }
}

pub fn sig_path_for(file_path: &Path) -> PathBuf {
    let mut s = file_path.as_os_str().to_os_string();
    s.push(".sig");
    PathBuf::from(s)
}

pub fn sign_file(file_path: &Path, identity: &SigningIdentity) -> Result<PathBuf, AppError> {
    let hash = sha256_file(file_path)?;
    let signature = identity.sign(&hash);

    let signed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let sig_file = SignatureFile {
        format_version: 1,
        algorithm: "ed25519".to_string(),
        hash_algorithm: "sha256".to_string(),
        file_hash_hex: hex::encode(hash),
        signature_hex: hex::encode(signature.to_bytes()),
        signer_public_key_hex: identity.public_key_hex(),
        signed_at,
    };

    let sig_path = sig_path_for(file_path);
    let data =
        serde_json::to_string_pretty(&sig_file).map_err(|e| AppError::Container(e.to_string()))?;
    fs::write(&sig_path, data)?;
    Ok(sig_path)
}

pub fn verify_file(file_path: &Path, sig_path: &Path) -> Result<VerifyOutcome, AppError> {
    let data = fs::read_to_string(sig_path)?;
    let sig_file: SignatureFile =
        serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))?;

    let actual_hash = sha256_file(file_path)?;
    let hash_matches = hex::encode(actual_hash) == sig_file.file_hash_hex;

    let verifying_key = ed25519::verifying_key_from_hex(&sig_file.signer_public_key_hex)
        .ok_or_else(|| AppError::Container("invalid signer public key in signature file".into()))?;
    let signature_bytes: [u8; 64] = hex::decode(&sig_file.signature_hex)
        .map_err(|e| AppError::Container(e.to_string()))?
        .try_into()
        .map_err(|_| AppError::Container("invalid signature length in signature file".into()))?;
    let signature = Signature::from_bytes(&signature_bytes);

    let signature_valid = ed25519::verify(&verifying_key, &actual_hash, &signature);

    Ok(VerifyOutcome {
        hash_matches,
        signature_valid,
        signer_public_key_hex: sig_file.signer_public_key_hex,
    })
}
