use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::asymmetric;
use crate::error::AppError;

const IDENTITY_FILE: &str = "x25519_identity.json";

#[derive(Serialize, Deserialize)]
struct StoredIdentity {
    public_key_hex: String,
    secret_key_hex: String,
}

pub struct Identity {
    pub secret: StaticSecret,
    pub public: PublicKey,
}

/// Loads the local X25519 encryption identity, generating and persisting
/// one on first use. v1 stores the secret key unencrypted on disk (with
/// 0600 permissions on Unix) -- protecting it with its own passphrase is
/// a known follow-up, not yet implemented.
pub fn load_or_create(keys_dir: &Path) -> Result<Identity, AppError> {
    let path = keys_dir.join(IDENTITY_FILE);

    if path.exists() {
        let data = fs::read_to_string(&path)?;
        let stored: StoredIdentity =
            serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))?;
        let secret_bytes: [u8; 32] = hex::decode(&stored.secret_key_hex)
            .map_err(|e| AppError::Container(e.to_string()))?
            .try_into()
            .map_err(|_| {
                AppError::Container("corrupt identity file: bad secret key length".into())
            })?;
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        return Ok(Identity { secret, public });
    }

    let secret = asymmetric::generate_secret();
    let public = PublicKey::from(&secret);
    let stored = StoredIdentity {
        public_key_hex: asymmetric::public_key_to_hex(&public),
        secret_key_hex: hex::encode(secret.to_bytes()),
    };
    let data =
        serde_json::to_string_pretty(&stored).map_err(|e| AppError::Container(e.to_string()))?;
    fs::write(&path, data)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }

    Ok(Identity { secret, public })
}
