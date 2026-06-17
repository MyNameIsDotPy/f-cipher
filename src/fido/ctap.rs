use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Extension as GetExtension;
use ctap_hid_fido2::fidokey::make_credential::make_credential_params::Extension as MakeExtension;
use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::error::AppError;

const RP_ID: &str = "f-cipher.local";
const CREDENTIAL_FILE: &str = "fido2_credential.json";

#[derive(Serialize, Deserialize)]
struct StoredCredential {
    credential_id_hex: String,
}

pub fn device_present() -> bool {
    !ctap_hid_fido2::get_fidokey_devices().is_empty()
}

fn open_device() -> Result<ctap_hid_fido2::FidoKeyHid, AppError> {
    // The library prints keep-alive ("Touch the sensor...") messages
    // straight to stdout/stderr by default, which corrupts a raw-mode
    // alternate-screen TUI. Empty message + log off silences that.
    let mut cfg = Cfg::init().with_enable_log(false);
    cfg.enable_keep_alive_msg = false;
    cfg.keep_alive_msg = String::new();

    FidoKeyHidFactory::create(&cfg)
        .map_err(|e| AppError::Container(format!("FIDO2 device error: {e}")))
}

/// Loads the locally-remembered FIDO2 credential, enrolling a new one
/// (touch + PIN required) if none exists yet. The credential is created
/// with the hmac-secret extension enabled so it can be used as an
/// encryption-unlock factor.
pub fn load_or_enroll_credential(keys_dir: &Path, pin: &str) -> Result<Vec<u8>, AppError> {
    let path = keys_dir.join(CREDENTIAL_FILE);

    if path.exists() {
        let data = fs::read_to_string(&path)?;
        let stored: StoredCredential =
            serde_json::from_str(&data).map_err(|e| AppError::Container(e.to_string()))?;
        return hex::decode(&stored.credential_id_hex)
            .map_err(|e| AppError::Container(e.to_string()));
    }

    let device = open_device()?;
    let challenge = vec![0u8; 32];
    let extensions = vec![MakeExtension::HmacSecret(Some(true))];
    let attestation = device
        .make_credential_with_extensions(RP_ID, &challenge, Some(pin), Some(&extensions))
        .map_err(|e| AppError::Container(format!("FIDO2 enrollment failed: {e}")))?;

    let credential_id = attestation.credential_descriptor.id;
    let stored = StoredCredential {
        credential_id_hex: hex::encode(&credential_id),
    };
    fs::write(
        &path,
        serde_json::to_string_pretty(&stored).map_err(|e| AppError::Container(e.to_string()))?,
    )?;

    Ok(credential_id)
}

/// Derives the hmac-secret output for `credential_id` given a 32-byte salt.
/// Requires the authenticator to be present and (depending on its policy)
/// a touch and/or the PIN.
pub fn derive_secret(
    credential_id: &[u8],
    salt: &[u8; 32],
    pin: Option<&str>,
) -> Result<[u8; 32], AppError> {
    let device = open_device()?;
    let challenge = vec![0u8; 32];
    let extensions = vec![GetExtension::HmacSecret(Some(*salt))];

    let assertion = device
        .get_assertion_with_extensios(
            RP_ID,
            &challenge,
            &[credential_id.to_vec()],
            pin,
            Some(&extensions),
        )
        .map_err(|e| AppError::Container(format!("FIDO2 assertion failed: {e}")))?;

    for ext in assertion.extensions {
        if let GetExtension::HmacSecret(Some(output)) = ext {
            return Ok(output);
        }
    }

    Err(AppError::Container(
        "authenticator did not return an hmac-secret output".into(),
    ))
}
