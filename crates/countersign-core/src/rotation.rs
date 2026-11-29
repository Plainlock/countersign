//! Persisted rotation state. Nothing in this module holds a secret value:
//! keys are referred to by issuer key id and HMAC fingerprint only.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::audit::Proof;
use crate::provider::{Activity, KeyId};
use crate::secret::Fingerprint;

/// A key, by reference. Safe to store and log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRef {
    pub key_id: KeyId,
    pub fingerprint: Fingerprint,
}

/// Timing for one secret. All durations are seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Start a new rotation this long after the last one finished.
    pub every_secs: u64,
    /// The old key's usage meter must stay flat this long before it is retired.
    /// Must be longer than the issuer's meter lag.
    pub quiet_secs: u64,
    /// If the old key is still being used after this long, stop and hold:
    /// something you didn't map is using it.
    pub max_drain_secs: u64,
    /// For issuers with no usage meter: wait this long, then revoke blind.
    pub blind_grace_secs: u64,
    /// After the drain, keep the old key capped near zero this long and watch
    /// it. 0 turns tripwires off.
    pub tripwire_secs: u64,
    /// After a rolled-back rotation, wait this long before trying again.
    pub retry_secs: u64,
    /// After reload, consumers and checks must be healthy within this long
    /// (a deploy can take minutes), or the rotation rolls back.
    pub verify_timeout_secs: u64,
    /// After reload, also wait for the new key's own meter to show a first
    /// use before the drain starts. A reload that reports success while
    /// the workload still runs on the old key then rolls back inside
    /// `verify_timeout` instead of stalling the drain until `max_drain`.
    /// Needs an issuer with a usage meter, and a workload that calls the
    /// issuer at least once inside `verify_timeout`.
    pub prove_new_key: bool,
}

impl Policy {
    /// The defaults from the design doc: rotate every 12 hours.
    pub fn every_12h() -> Self {
        Self {
            every_secs: 12 * 3600,
            quiet_secs: 30 * 60,
            max_drain_secs: 6 * 3600,
            blind_grace_secs: 2 * 3600,
            tripwire_secs: 0,
            retry_secs: 30 * 60,
            verify_timeout_secs: 20 * 60,
            prove_new_key: false,
        }
    }
}

/// Where a rotation stands. `Staging` must finish inside one run, because it
/// needs the new value, which lives only in memory. Every later phase can
/// resume from this state alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    /// New key minted; writing it to consumers one by one, store last.
    Staging { done: Vec<String> },
    /// Every consumer holds the new key.
    Staged,
    /// Every consumer was told to pick it up (redeploy, restart) at `since`.
    /// Waiting for health.
    Reloaded { since: u64 },
    /// Watching the old key's own usage meter for silence.
    Draining {
        started: u64,
        baseline: Activity,
        last: Activity,
        quiet_since: u64,
    },
    /// No meter: waiting out a grace period before a blind revoke.
    BlindGrace { until: u64 },
    /// Old key capped near zero and watched. Any use means someone has a copy.
    Tripwire { until: u64, baseline: Activity },
    /// The old key has earned its revoke, but the issuer call failed.
    /// Retried every run until it goes through.
    Revoking { proof: Proof },
    /// Rolling back: the old value is back on every consumer and they were
    /// told to reload at `since`. The new key is revoked only once each of
    /// `restored` reports healthy on it, because until then a consumer may
    /// still be running on the new key.
    RollingBack { since: u64, reason: String, restored: Vec<String> },
    Done,
    RolledBack { reason: String },
    /// Stopped for a human. The old key stays alive.
    Held { reason: HoldReason },
}

impl Phase {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Phase::Done | Phase::RolledBack { .. } | Phase::Held { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum HoldReason {
    /// The old key kept being used after every known consumer moved to the
    /// new one. That traffic is a copy you didn't know about.
    StrayConsumer {
        old: KeyId,
        /// Growth of the issuer's counter since cutover, in its own unit.
        usage_since_cutover: u64,
        /// The issuer's last-used time for the old key, if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_used: Option<u64>,
        last_moved_at: u64,
    },
    /// Rollback couldn't restore these consumers, so the new key is kept
    /// alive too (they may still be using it).
    RollbackIncomplete { failed: Vec<String> },
    /// The value read back for rollback didn't match the old key's
    /// fingerprint, so nothing was written.
    RollbackValueMismatch,
}

/// Something a human should hear about now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "alarm", rename_all = "snake_case")]
pub enum Alarm {
    Held { secret: String, reason: HoldReason },
    /// The issuer lists a key Countersign didn't mint. Either someone made
    /// one by hand, or someone with your management access is persisting.
    ForeignKey { secret: String, key_id: KeyId, label: String },
    /// A retired, capped key was used. Someone has a copy; the live key is
    /// burned on the next tick because the same leak may hold it too.
    TripwireFired {
        secret: String,
        old: KeyId,
        uses: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_used: Option<u64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotation {
    pub generation: u32,
    pub old: Option<KeyRef>,
    pub new: KeyRef,
    pub phase: Phase,
    pub started: u64,
    /// Burn: skip the drain and revoke the old key as soon as the new one
    /// is verified.
    pub burn: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretState {
    pub current: Option<KeyRef>,
    pub generation: u32,
    pub in_flight: Option<Rotation>,
    pub last_rotated: Option<u64>,
    pub last_failed: Option<u64>,
    /// Foreign keys already alarmed on, so each is reported once.
    pub foreign_seen: BTreeSet<KeyId>,
    /// Rotate on the next tick and skip the drain.
    pub burn_requested: bool,
    /// Set just before a mint and cleared once the new key is recorded. If
    /// a run dies in between (or the mint call timed out but went through),
    /// the next run finds the key by this label and deletes it. The key was
    /// never written anywhere, so that is always safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minting: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub secrets: BTreeMap<String, SecretState>,
    /// Seq and hash of the last audit entry written with this state. A log
    /// whose tail was cut off no longer reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_head: Option<AuditHead>,
}

impl State {
    pub const VERSION: u32 = 1;

    pub fn new() -> Self {
        Self { version: Self::VERSION, secrets: BTreeMap::new(), audit_head: None }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("state serializes")
    }

    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}
