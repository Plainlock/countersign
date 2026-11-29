//! Secret values and fingerprints.
//!
//! Countersign never writes a secret value to its own disk. Everything it
//! persists (state, audit log) refers to keys by provider key id and by an
//! HMAC fingerprint. The fingerprint key lives outside the state file, so a
//! stolen state file can't even be used to test guesses against.

use std::fmt;

use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// A secret value held in memory for the length of one run.
///
/// It can't be serialized, its `Debug` output is redacted, and its memory is
/// zeroed when it drops.
pub struct SecretValue(SecretString);

impl SecretValue {
    pub fn new(value: impl Into<String>) -> Self {
        Self(SecretString::from(value.into()))
    }

    /// Borrow the plaintext. Call sites should be few and obvious: provider
    /// HTTP bodies and nothing else.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl Clone for SecretValue {
    fn clone(&self) -> Self {
        Self::new(self.expose().to_owned())
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue([redacted])")
    }
}

/// An HMAC-SHA256 fingerprint of a secret value, truncated to 128 bits.
///
/// Safe to store and log. Without the fingerprint key it reveals nothing and
/// can't be used to confirm a guessed value.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The key used to fingerprint secret values. In production it is sealed to
/// the host's TPM (systemd-creds) and loaded only for the run.
pub struct FingerprintKey(Zeroizing<[u8; 32]>);

impl FingerprintKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn fingerprint(&self, value: &SecretValue) -> Fingerprint {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..])
            .expect("HMAC accepts keys of any length");
        mac.update(b"countersign/fingerprint/v1\0");
        mac.update(value.expose().as_bytes());
        let digest = mac.finalize().into_bytes();
        Fingerprint(format!("hm1:{}", hex::encode(&digest[..16])))
    }
}

impl fmt::Debug for FingerprintKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FingerprintKey([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn debug_output_is_redacted() {
        let v = SecretValue::new("sk-live-very-secret");
        assert!(!format!("{v:?}").contains("very-secret"));
    }

    #[test]
    fn fingerprint_depends_on_key_and_is_not_a_plain_hash() {
        let v = SecretValue::new("sk-live-very-secret");
        let a = FingerprintKey::from_bytes([1; 32]).fingerprint(&v);
        let b = FingerprintKey::from_bytes([2; 32]).fingerprint(&v);
        assert_ne!(a, b);
        let plain = hex::encode(&Sha256::digest(v.expose().as_bytes())[..16]);
        assert!(!a.as_str().contains(&plain));
        assert!(a.as_str().starts_with("hm1:"));
    }
}
