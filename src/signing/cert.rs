use std::fs;
use std::path::Path;

use ed25519_dalek::Signature;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::signing::ed25519::{self, SigningIdentity};

#[derive(bincode::Encode)]
struct UnsignedCertificate<'a> {
    format_version: u16,
    serial_hex: &'a str,
    subject_name: &'a str,
    subject_public_key_hex: &'a str,
    issuer_public_key_hex: &'a str,
    not_before: u64,
    not_after: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub format_version: u16,
    pub serial_hex: String,
    pub subject_name: String,
    pub subject_public_key_hex: String,
    pub issuer_public_key_hex: String,
    pub not_before: u64,
    pub not_after: Option<u64>,
    pub issuer_signature_hex: String,
}

impl Certificate {
    fn unsigned(&self) -> UnsignedCertificate<'_> {
        UnsignedCertificate {
            format_version: self.format_version,
            serial_hex: &self.serial_hex,
            subject_name: &self.subject_name,
            subject_public_key_hex: &self.subject_public_key_hex,
            issuer_public_key_hex: &self.issuer_public_key_hex,
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }

    pub fn signature_valid(&self) -> bool {
        let Some(issuer_key) = ed25519::verifying_key_from_hex(&self.issuer_public_key_hex) else {
            return false;
        };
        let Ok(payload) = bincode::encode_to_vec(self.unsigned(), bincode::config::standard())
        else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.issuer_signature_hex) else {
            return false;
        };
        let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        let signature = Signature::from_bytes(&sig_array);
        ed25519::verify(&issuer_key, &payload, &signature)
    }

    pub fn is_within_validity(&self, now: u64) -> bool {
        now >= self.not_before && self.not_after.is_none_or(|exp| now <= exp)
    }
}

fn random_serial_hex() -> String {
    use rand_core::RngCore;
    let mut bytes = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn issue_certificate(
    issuer: &SigningIdentity,
    subject_name: &str,
    subject_public_key_hex: &str,
    validity_days: Option<u64>,
) -> Result<Certificate, AppError> {
    if ed25519::verifying_key_from_hex(subject_public_key_hex).is_none() {
        return Err(AppError::Container(
            "subject public key must be 64 hex chars".into(),
        ));
    }

    let not_before = now_secs();
    let not_after = validity_days.map(|days| not_before + days * 86_400);

    let mut cert = Certificate {
        format_version: 1,
        serial_hex: random_serial_hex(),
        subject_name: subject_name.to_string(),
        subject_public_key_hex: subject_public_key_hex.to_string(),
        issuer_public_key_hex: issuer.public_key_hex(),
        not_before,
        not_after,
        issuer_signature_hex: String::new(),
    };

    let payload = bincode::encode_to_vec(cert.unsigned(), bincode::config::standard())
        .map_err(|e| AppError::Container(e.to_string()))?;
    let signature = issuer.sign(&payload);
    cert.issuer_signature_hex = hex::encode(signature.to_bytes());

    Ok(cert)
}

pub fn save_certificate(cert: &Certificate, path: &Path) -> Result<(), AppError> {
    let data =
        serde_json::to_string_pretty(cert).map_err(|e| AppError::Container(e.to_string()))?;
    fs::write(path, data)?;
    Ok(())
}

pub fn load_certificate(path: &Path) -> Result<Certificate, AppError> {
    let data = fs::read_to_string(path)?;
    serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))
}

fn trust_file_path(trust_dir: &Path, public_key_hex: &str) -> std::path::PathBuf {
    trust_dir.join(format!("{public_key_hex}.trusted"))
}

pub fn trust_key(trust_dir: &Path, public_key_hex: &str) -> Result<(), AppError> {
    if ed25519::verifying_key_from_hex(public_key_hex).is_none() {
        return Err(AppError::Container(
            "public key must be 64 hex chars".into(),
        ));
    }
    fs::write(trust_file_path(trust_dir, public_key_hex), b"trusted\n")?;
    Ok(())
}

pub fn is_trusted(trust_dir: &Path, public_key_hex: &str) -> bool {
    trust_file_path(trust_dir, public_key_hex).exists()
}

pub struct ChainOutcome {
    pub signature_valid: bool,
    pub within_validity: bool,
    pub issuer_trusted: bool,
}

impl ChainOutcome {
    pub fn is_fully_valid(&self) -> bool {
        self.signature_valid && self.within_validity && self.issuer_trusted
    }
}

/// Verifies a certificate's signature, validity window, and whether its
/// issuer is in the local trust store. Single-level trust only: the
/// issuer itself must be directly pinned as trusted (no multi-hop chain
/// walking in v1) -- e.g. trust your own self-signed root, then any cert
/// it issues for someone else verifies as trusted.
pub fn verify_chain(cert: &Certificate, trust_dir: &Path) -> ChainOutcome {
    ChainOutcome {
        signature_valid: cert.signature_valid(),
        within_validity: cert.is_within_validity(now_secs()),
        issuer_trusted: is_trusted(trust_dir, &cert.issuer_public_key_hex),
    }
}
