//! The two plugin roles: issuers mint keys, consumers hold them.
//!
//! Every provider is synchronous on purpose. Countersign is a one-shot
//! process run by a timer; it makes a handful of HTTP calls per run, and a
//! blocking client keeps the dependency tree (and the supply chain) small.

use serde::{Deserialize, Serialize};

use crate::secret::{Fingerprint, FingerprintKey, SecretValue};

/// The issuer's own id for a key (OpenRouter key hash, Supabase key id, ...).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyId(pub String);

impl std::fmt::Display for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A freshly minted key. The value exists only here and in memory.
#[derive(Debug)]
pub struct Minted {
    pub key_id: KeyId,
    pub value: SecretValue,
}

/// A key as the issuer lists it. Used by the census.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedKey {
    pub key_id: KeyId,
    pub label: String,
    pub disabled: bool,
}

/// What an issuer can prove and do. The engine picks its revocation
/// strategy from this, and `plan` prints it so nobody is surprised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuerCaps {
    /// Per-key cumulative usage is readable, so the old key is revoked only
    /// after its own meter goes flat. Without it, revocation is blind and
    /// waits out a grace period instead.
    pub usage_meter: bool,
    /// The key can be shrunk to a near-zero spend limit instead of deleted,
    /// so it can stand as a tripwire for a while.
    pub cap: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    /// Worth retrying next tick (timeouts, 5xx, rate limits).
    #[error("transient provider error: {0}")]
    Transient(String),
    /// The provider said no (bad credentials, bad request, gone).
    #[error("provider rejected the call: {0}")]
    Rejected(String),
    #[error("not supported by this provider: {0}")]
    Unsupported(&'static str),
}

/// One reading of a key's activity at the issuer.
///
/// `counter` is cumulative (micro-USD of spend, requests: the issuer's
/// smallest unit). `last_used` is the issuer's last-used timestamp in unix
/// seconds, where it has one. Either one moving means somebody used the key.
/// Spend alone misses free-tier calls, which is why both are kept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Activity {
    pub counter: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<u64>,
}

impl Activity {
    pub fn counter(counter: u64) -> Self {
        Self { counter, last_used: None }
    }

    /// Did anything change between two readings?
    pub fn moved_since(&self, earlier: &Activity) -> bool {
        self != earlier
    }

    /// Was the key used after `baseline` was taken? Stricter than
    /// `moved_since`: a last-used time going backwards isn't use.
    pub fn used_since(&self, baseline: &Activity) -> bool {
        self.counter > baseline.counter
            || match (self.last_used, baseline.last_used) {
                (Some(now), Some(then)) => now > then,
                (Some(_), None) => true,
                _ => false,
            }
    }
}

/// What a health check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Healthy,
    /// Not done yet (a deploy still building). Asked again next tick, until
    /// the policy's verify timeout.
    Pending(String),
    Unhealthy(String),
}

/// Mints and retires keys. One issuer per rotated secret.
pub trait Issuer {
    fn name(&self) -> &str;
    fn caps(&self) -> IssuerCaps;
    fn mint(&mut self, label: &str) -> Result<Minted, ProviderError>;
    /// Activity of one key. Only meaningful when `caps().usage_meter`.
    fn usage(&self, key: &KeyId) -> Result<Activity, ProviderError>;
    /// Every live key of the kind this issuer rotates, for the census.
    fn list(&self) -> Result<Vec<IssuedKey>, ProviderError>;
    /// Shrink a key to a near-zero limit (tripwire). Only when `caps().cap`.
    fn cap(&mut self, key: &KeyId) -> Result<(), ProviderError>;
    /// Delete the key. Deleting a key that's already gone is not an error.
    fn revoke(&mut self, key: &KeyId) -> Result<(), ProviderError>;
    /// Which issuer key holds this value, if the issuer can tell. Used once
    /// by `init` to adopt the key that's live today. `Ok(None)` means it
    /// can't tell (or more than one key matches) and a human must say.
    fn identify(&self, _value: &SecretValue) -> Result<Option<KeyId>, ProviderError> {
        Ok(None)
    }
}

/// A place a key is delivered to: a platform's env vars, a CI secret, a file.
pub trait Consumer {
    fn name(&self) -> &str;
    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError>;
    /// Fingerprint of what the consumer holds now, if it allows read-back.
    /// Write-only consumers (GitHub Actions secrets) return `Ok(None)`.
    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError>;
    /// Make the running workload pick up the stored value: redeploy,
    /// restart, or nothing for consumers read at runtime.
    fn reload(&mut self) -> Result<(), ProviderError>;
    /// Whether the workload behind this consumer is healthy after the
    /// reload that happened at `since` (unix seconds). A transient error
    /// counts as pending, not as unhealthy.
    fn healthy(&self, since: u64) -> Result<Health, ProviderError>;
}

/// An extra post-reload check that isn't a consumer: an HTTP health
/// endpoint, a smoke test.
pub trait Check {
    fn name(&self) -> &str;
    fn check(&self) -> Result<Health, ProviderError>;
}

/// The one consumer that is also the source of truth for values: Infisical.
///
/// Countersign keeps no secret values of its own, so rollback reads the
/// old value from here. The store is always written last during staging,
/// which keeps the old value readable until every other consumer has the
/// new one.
pub trait Store: Consumer {
    fn read_current(&self) -> Result<Option<SecretValue>, ProviderError>;
    /// The value before the latest write (version history).
    fn read_previous(&self) -> Result<Option<SecretValue>, ProviderError>;
}
