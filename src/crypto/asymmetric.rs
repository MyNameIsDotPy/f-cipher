use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::kdf::KEY_LEN;

pub const PUBLIC_KEY_LEN: usize = 32;

pub fn generate_secret() -> StaticSecret {
    StaticSecret::random()
}

/// Combines an X25519 Diffie-Hellman shared secret with HKDF-SHA256 to get
/// a uniform 32-byte AES-256-GCM key, rather than feeding the raw ECDH
/// output straight into AES (raw DH output isn't guaranteed uniform).
pub fn derive_shared_key(secret: &StaticSecret, other_public: &PublicKey) -> [u8; KEY_LEN] {
    let shared = secret.diffie_hellman(other_public);
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut okm = [0u8; KEY_LEN];
    hk.expand(b"f-cipher x25519 v1", &mut okm)
        .expect("32 is a valid HKDF-SHA256 output length");
    okm
}

pub fn public_key_to_hex(public: &PublicKey) -> String {
    hex::encode(public.as_bytes())
}

pub fn public_key_from_hex(s: &str) -> Option<PublicKey> {
    let bytes = hex::decode(s.trim()).ok()?;
    let array: [u8; PUBLIC_KEY_LEN] = bytes.try_into().ok()?;
    Some(PublicKey::from(array))
}
