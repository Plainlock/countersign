//! Countersign core: rotate API keys on a schedule, and revoke the old key
//! only when the issuer's own usage meter proves nothing still uses it.
//!
//! - [`provider`]: the plugin traits (issuers mint, consumers hold, the store
//!   is the one consumer that also remembers values).
//! - [`engine`]: the rotation state machine.
//! - [`rotation`]: persisted state. Key ids and fingerprints only.
//! - [`audit`]: the hash-chained, signed audit log.
//! - [`ledger`]: state and audit log on disk, locked and fsynced.
//! - [`mock`]: an in-memory world for tests and the demo.

pub mod audit;
pub mod engine;
pub mod ledger;
pub mod mock;
pub mod provider;
pub mod rotation;
pub mod secret;

pub use engine::{Checkpoint, Engine, EngineError, Resolution, Step, TickReport, normalize_label};
pub use provider::{
    Activity, Check, Consumer, Health, IssuedKey, Issuer, IssuerCaps, KeyId, Minted, ProviderError, Store,
};
pub use rotation::{Alarm, AuditHead, HoldReason, KeyRef, Phase, Policy, Rotation, SecretState, State};
pub use secret::{Fingerprint, FingerprintKey, SecretValue};
