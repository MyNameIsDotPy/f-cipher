use std::fs;
use std::path::{Path, PathBuf};

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use yubikey::piv::{self, AlgorithmId, SlotId};
use yubikey::{MgmKey, PinPolicy, TouchPolicy, YubiKey};

use crate::crypto::hash::sha256_file;
use crate::error::AppError;

const SIGNATURE_SLOT: SlotId = SlotId::Signature;
const IDENTITY_FILE: &str = "piv_identity.json";

#[derive(Serialize, Deserialize, Clone)]
pub struct PivIdentity {
    pub public_key_hex: String,
}

pub fn device_present() -> bool {
    YubiKey::open().is_ok()
}

pub fn load_identity(keys_dir: &Path) -> Result<Option<PivIdentity>, AppError> {
    let path = keys_dir.join(IDENTITY_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read_to_string(path)?;
    serde_json::from_str(&data)
        .map(Some)
        .map_err(|e| AppError::Container(e.to_string()))
}

/// Generates a new ECDSA P-256 keypair in the YubiKey's PIV Signature slot
/// (9c), replacing whatever key was previously in that slot. The private
/// key never leaves the device; only the resulting public key is recorded
/// locally so file signatures can be verified without the hardware present.
pub fn generate_signature_key(keys_dir: &Path, pin: &str) -> Result<PivIdentity, AppError> {
    let mut yk =
        YubiKey::open().map_err(|e| AppError::Container(format!("could not open YubiKey: {e}")))?;
    yk.verify_pin(pin.as_bytes())
        .map_err(|e| AppError::Container(format!("PIV PIN verification failed: {e}")))?;
    // Key generation is a slot-management operation gated by the management
    // key (separate from the PIN, which only gates using an existing key).
    // get_default() picks the right algorithm/value for this device's
    // firmware (3DES on older keys, AES-192 on 5.7+) -- fine for a freshly
    // unboxed YubiKey, but won't work once the management key is changed.
    let mgm_key = MgmKey::get_default(&yk).map_err(|e| {
        AppError::Container(format!("could not determine default management key: {e}"))
    })?;
    yk.authenticate(&mgm_key)
        .map_err(|e| AppError::Container(format!("management key authentication failed: {e}")))?;

    let spki = piv::generate(
        &mut yk,
        SIGNATURE_SLOT,
        AlgorithmId::EccP256,
        PinPolicy::Once,
        TouchPolicy::Always,
    )
    .map_err(|e| AppError::Container(format!("PIV key generation failed: {e}")))?;

    let public_key_hex = hex::encode(spki.subject_public_key.raw_bytes());
    let identity = PivIdentity { public_key_hex };

    let path = keys_dir.join(IDENTITY_FILE);
    fs::write(
        &path,
        serde_json::to_string_pretty(&identity).map_err(|e| AppError::Container(e.to_string()))?,
    )?;

    Ok(identity)
}

/// Signs a pre-computed SHA-256 digest using the PIV Signature slot.
/// Requires the PIN (touch is enforced by the slot's TouchPolicy::Always).
///
/// The YubiKey doesn't block waiting for a touch -- it immediately returns
/// a security-status error if the slot requires touch and hasn't been
/// touched yet, so the caller is expected to poll. We retry for ~15s,
/// which is roughly the window the device itself allows for a touch.
pub fn sign_prehash(pin: &str, prehash: &[u8; 32]) -> Result<Vec<u8>, AppError> {
    let mut yk =
        YubiKey::open().map_err(|e| AppError::Container(format!("could not open YubiKey: {e}")))?;
    yk.verify_pin(pin.as_bytes())
        .map_err(|e| AppError::Container(format!("PIV PIN verification failed: {e}")))?;

    let attempts = 75;
    let delay = std::time::Duration::from_millis(200);

    let mut last_err = None;
    for attempt in 0..attempts {
        match piv::sign_data(&mut yk, prehash, AlgorithmId::EccP256, SIGNATURE_SLOT) {
            Ok(signature) => return Ok(signature.to_vec()),
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < attempts {
                    std::thread::sleep(delay);
                }
            }
        }
    }

    Err(AppError::Container(format!(
        "PIV signing failed (no touch detected within ~15s): {}",
        last_err.expect("loop ran at least once")
    )))
}

/// Verifies a DER-encoded ECDSA P-256 signature against a prehashed digest.
/// Pure software -- does not require the YubiKey to be present.
pub fn verify(public_key_hex: &str, prehash: &[u8; 32], der_signature: &[u8]) -> bool {
    let Ok(raw) = hex::decode(public_key_hex) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(&raw) else {
        return false;
    };
    let Ok(signature) = P256Signature::from_der(der_signature) else {
        return false;
    };
    verifying_key.verify_prehash(prehash, &signature).is_ok()
}

#[derive(Serialize, Deserialize)]
struct PivSignatureFile {
    format_version: u16,
    algorithm: String,
    hash_algorithm: String,
    file_hash_hex: String,
    signature_der_hex: String,
    signer_public_key_hex: String,
}

fn piv_sig_path_for(file_path: &Path) -> PathBuf {
    let mut s = file_path.as_os_str().to_os_string();
    s.push(".piv.sig");
    PathBuf::from(s)
}

/// Signs a file's SHA-256 hash using the PIV hardware key and writes a
/// `.piv.sig` sidecar, mirroring the software Ed25519 sigfile format.
pub fn sign_file(file_path: &Path, pin: &str, identity: &PivIdentity) -> Result<PathBuf, AppError> {
    let hash = sha256_file(file_path)?;
    let signature_der = sign_prehash(pin, &hash)?;

    let sig_file = PivSignatureFile {
        format_version: 1,
        algorithm: "ecdsa-p256-piv".to_string(),
        hash_algorithm: "sha256".to_string(),
        file_hash_hex: hex::encode(hash),
        signature_der_hex: hex::encode(&signature_der),
        signer_public_key_hex: identity.public_key_hex.clone(),
    };

    let sig_path = piv_sig_path_for(file_path);
    let data =
        serde_json::to_string_pretty(&sig_file).map_err(|e| AppError::Container(e.to_string()))?;
    fs::write(&sig_path, data)?;
    Ok(sig_path)
}

pub struct PivVerifyOutcome {
    pub hash_matches: bool,
    pub signature_valid: bool,
    pub signer_public_key_hex: String,
}

impl PivVerifyOutcome {
    pub fn is_fully_valid(&self) -> bool {
        self.hash_matches && self.signature_valid
    }
}

/// Verifies a `.piv.sig` file against the file it was signed over. Pure
/// software -- does not require the YubiKey to be present.
pub fn verify_file(file_path: &Path, sig_path: &Path) -> Result<PivVerifyOutcome, AppError> {
    let data = fs::read_to_string(sig_path)?;
    let sig_file: PivSignatureFile =
        serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))?;

    let actual_hash = sha256_file(file_path)?;
    let hash_matches = hex::encode(actual_hash) == sig_file.file_hash_hex;

    let der_signature =
        hex::decode(&sig_file.signature_der_hex).map_err(|e| AppError::Container(e.to_string()))?;
    let signature_valid = verify(
        &sig_file.signer_public_key_hex,
        &actual_hash,
        &der_signature,
    );

    Ok(PivVerifyOutcome {
        hash_matches,
        signature_valid,
        signer_public_key_hex: sig_file.signer_public_key_hex,
    })
}
