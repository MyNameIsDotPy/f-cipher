use std::fs;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::AppError;

const IDENTITY_FILE: &str = "ed25519_identity.json";

#[derive(Serialize, Deserialize)]
struct StoredSigningIdentity {
    public_key_hex: String,
    secret_key_hex: String,
}

pub struct SigningIdentity {
    pub signing_key: SigningKey,
}

impl SigningIdentity {
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }
}

/// Loads the local Ed25519 signing identity, generating and persisting one
/// on first use. Kept separate from the X25519 encryption identity even
/// though both live under `keys_dir` -- signing and encryption keys serve
/// different purposes and shouldn't be the same key material.
pub fn load_or_create(keys_dir: &Path) -> Result<SigningIdentity, AppError> {
    let path = keys_dir.join(IDENTITY_FILE);

    if path.exists() {
        let data = fs::read_to_string(&path)?;
        let stored: StoredSigningIdentity =
            serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))?;
        let secret_bytes: [u8; 32] = hex::decode(&stored.secret_key_hex)
            .map_err(|e| AppError::Container(e.to_string()))?
            .try_into()
            .map_err(|_| {
                AppError::Container("corrupt signing identity file: bad secret key length".into())
            })?;
        let signing_key = SigningKey::from_bytes(&secret_bytes);
        return Ok(SigningIdentity { signing_key });
    }

    let signing_key = SigningKey::generate(&mut rand_core::OsRng);
    let stored = StoredSigningIdentity {
        public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
        secret_key_hex: hex::encode(signing_key.to_bytes()),
    };
    let data =
        serde_json::to_string_pretty(&stored).map_err(|e| AppError::Container(e.to_string()))?;
    fs::write(&path, data)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }

    Ok(SigningIdentity { signing_key })
}

pub fn verifying_key_from_hex(s: &str) -> Option<VerifyingKey> {
    let bytes = hex::decode(s.trim()).ok()?;
    let array: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&array).ok()
}

pub fn verify(verifying_key: &VerifyingKey, message: &[u8], signature: &Signature) -> bool {
    verifying_key.verify(message, signature).is_ok()
}
