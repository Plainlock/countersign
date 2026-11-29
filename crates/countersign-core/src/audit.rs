//! Append-only, hash-chained audit log.
//!
//! Each entry commits to the one before it, so editing or deleting history
//! breaks the chain and `verify` names the first bad entry. Each entry can
//! also carry an ed25519 signature over its hash, made with a key sealed to
//! the host's TPM, so a log can't be rewritten wholesale by anyone who only
//! has the disk. Cutting entries off the end is caught by the head recorded
//! in the state file and by the hash printed to the journal on every write.
//! Entries carry key ids and fingerprints, never values.

use std::fmt;
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::provider::{Activity, KeyId};
use crate::rotation::{Alarm, AuditHead, HoldReason, KeyRef};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "proof", rename_all = "snake_case")]
pub enum Proof {
    /// The old key's own usage meter stayed flat for this long.
    MeterFlat { quiet_secs: u64 },
    /// The issuer has no meter; revoked after a grace period.
    BlindGrace { grace_secs: u64 },
    /// Capped key stayed silent through its tripwire window.
    TripwireQuiet { window_secs: u64 },
    /// Burned on purpose: revoked as soon as the new key was verified.
    Burn,
    /// A tripwire fired: revoked at once.
    TripwireFired,
    /// A human resolved a hold by revoking anyway.
    Operator,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    RotationStarted { generation: u32, old: Option<KeyRef>, new: KeyRef, burn: bool },
    Staged { consumer: String, read_back: bool },
    Reloaded { consumer: String },
    Verified,
    DrainStarted { old: KeyId, baseline: Activity },
    BlindGraceStarted { old: KeyId, until: u64 },
    TripwireArmed { old: KeyId, until: u64 },
    Revoked { key: KeyId, proof: Proof },
    Completed { current: KeyRef },
    RolledBack { reason: String, restored: Vec<String> },
    Held { reason: HoldReason },
    Alarm { alarm: Alarm },
    /// `init` recorded the key that's live today as the starting point.
    Adopted { current: KeyRef },
    /// A key minted by a run that died (or timed out) before recording it.
    /// It was never delivered anywhere, so it was deleted.
    OrphanRevoked { key: KeyId, label: String },
    /// A human acted on a hold: `revoke`, `drain` or `rolled_back`.
    Resolved { action: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub at: u64,
    pub secret: String,
    #[serde(flatten)]
    pub event: Event,
    pub prev: String,
    pub hash: String,
    /// Hex ed25519 signature over the hash, when the log is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuditError {
    #[error("audit chain broken at entry {seq}")]
    Broken { seq: u64 },
    #[error("audit log line {line} is not valid JSON")]
    Parse { line: usize },
    #[error("audit entry {seq} is not signed")]
    Unsigned { seq: u64 },
    #[error("audit entry {seq} has a bad signature")]
    BadSignature { seq: u64 },
    #[error("audit public key is not a valid ed25519 key")]
    BadPublicKey,
    #[error("audit log ends before entry {seq}, which the state file saw: entries were cut off")]
    Truncated { seq: u64 },
}

const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn entry_hash(prev: &str, seq: u64, at: u64, secret: &str, event: &Event) -> String {
    let body = serde_json::to_string(&(seq, at, secret, event)).expect("event serializes");
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(b"\n");
    h.update(body.as_bytes());
    hex::encode(h.finalize())
}

const SIG_DOMAIN: &[u8] = b"countersign/audit/v1\0";

fn signed_message(hash: &str) -> Vec<u8> {
    [SIG_DOMAIN, hash.as_bytes()].concat()
}

/// The audit signing key. Its seed comes from a TPM-sealed credential and
/// is never written anywhere by Countersign.
#[derive(Clone)]
pub struct AuditSigner(Arc<SigningKey>);

impl AuditSigner {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(Arc::new(SigningKey::from_bytes(&seed)))
    }

    /// The public half, for `audit verify` on any machine.
    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
}

impl fmt::Debug for AuditSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuditSigner({})", hex::encode(self.public_key()))
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<Entry>,
    signer: Option<AuditSigner>,
}

impl PartialEq for AuditLog {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl Eq for AuditLog {}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sign every entry appended from now on.
    pub fn with_signer(mut self, signer: AuditSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn head(&self) -> Option<AuditHead> {
        self.entries.last().map(|e| AuditHead { seq: e.seq, hash: e.hash.clone() })
    }

    pub fn append(&mut self, at: u64, secret: &str, event: Event) {
        let seq = self.entries.len() as u64;
        let prev = self.entries.last().map(|e| e.hash.clone()).unwrap_or_else(|| GENESIS.into());
        let hash = entry_hash(&prev, seq, at, secret, &event);
        let sig = self.signer.as_ref().map(|s| hex::encode(s.0.sign(&signed_message(&hash)).to_bytes()));
        self.entries.push(Entry { seq, at, secret: secret.into(), event, prev, hash, sig });
    }

    /// The chain is intact and reaches `head`, the last entry the state
    /// file recorded.
    pub fn verify_against(&self, head: Option<&AuditHead>) -> Result<(), AuditError> {
        self.verify()?;
        if let Some(head) = head {
            match self.entries.get(head.seq as usize) {
                Some(e) if e.hash == head.hash => {}
                Some(_) => return Err(AuditError::Broken { seq: head.seq }),
                None => return Err(AuditError::Truncated { seq: head.seq }),
            }
        }
        Ok(())
    }

    /// The chain is intact and every entry is signed by `public_key`.
    pub fn verify_signed(&self, public_key: &[u8; 32]) -> Result<(), AuditError> {
        self.verify()?;
        let vk = VerifyingKey::from_bytes(public_key).map_err(|_| AuditError::BadPublicKey)?;
        for e in &self.entries {
            let sig = e.sig.as_deref().ok_or(AuditError::Unsigned { seq: e.seq })?;
            let bytes: [u8; 64] = hex::decode(sig)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(AuditError::BadSignature { seq: e.seq })?;
            vk.verify(&signed_message(&e.hash), &Signature::from_bytes(&bytes))
                .map_err(|_| AuditError::BadSignature { seq: e.seq })?;
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut prev = GENESIS.to_string();
        for (i, e) in self.entries.iter().enumerate() {
            let expect = entry_hash(&prev, e.seq, e.at, &e.secret, &e.event);
            if e.seq != i as u64 || e.prev != prev || e.hash != expect {
                return Err(AuditError::Broken { seq: i as u64 });
            }
            prev = e.hash.clone();
        }
        Ok(())
    }

    pub fn to_jsonl(&self) -> String {
        self.entries
            .iter()
            .map(|e| serde_json::to_string(e).expect("entry serializes"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn from_jsonl(s: &str) -> Result<Self, AuditError> {
        let mut entries = Vec::new();
        for (i, line) in s.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            entries.push(serde_json::from_str(line).map_err(|_| AuditError::Parse { line: i + 1 })?);
        }
        Ok(Self { entries, signer: None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> AuditLog {
        let mut log = AuditLog::new();
        log.append(1, "s", Event::Verified);
        log.append(2, "s", Event::Revoked { key: KeyId("k1".into()), proof: Proof::Burn });
        log.append(3, "s", Event::Verified);
        log
    }

    #[test]
    fn intact_chain_verifies_and_round_trips() {
        let log = sample();
        log.verify().unwrap();
        let back = AuditLog::from_jsonl(&log.to_jsonl()).unwrap();
        assert_eq!(back, log);
        back.verify().unwrap();
    }

    #[test]
    fn edited_entry_is_caught() {
        let text = sample().to_jsonl().replace("\"k1\"", "\"k9\"");
        let log = AuditLog::from_jsonl(&text).unwrap();
        assert_eq!(log.verify(), Err(AuditError::Broken { seq: 1 }));
    }

    fn signed() -> (AuditLog, [u8; 32]) {
        let signer = AuditSigner::from_seed([9; 32]);
        let public = signer.public_key();
        let mut log = AuditLog::new().with_signer(signer);
        log.append(1, "s", Event::Verified);
        log.append(2, "s", Event::Revoked { key: KeyId("k1".into()), proof: Proof::Burn });
        (log, public)
    }

    #[test]
    fn signed_log_verifies_and_survives_a_round_trip() {
        let (log, public) = signed();
        log.verify_signed(&public).unwrap();
        AuditLog::from_jsonl(&log.to_jsonl()).unwrap().verify_signed(&public).unwrap();
        let other = AuditSigner::from_seed([8; 32]).public_key();
        assert_eq!(log.verify_signed(&other), Err(AuditError::BadSignature { seq: 0 }));
    }

    #[test]
    fn rewritten_log_with_a_valid_chain_fails_the_signature_check() {
        // Someone with the disk but not the TPM edits an entry and rebuilds
        // the whole chain. The chain checks out; the signatures don't.
        let (log, public) = signed();
        let mut forged = AuditLog::new();
        for e in log.entries() {
            let event = match &e.event {
                Event::Revoked { .. } => Event::Revoked { key: KeyId("k9".into()), proof: Proof::Burn },
                other => other.clone(),
            };
            forged.append(e.at, &e.secret, event);
        }
        let mut text = forged.to_jsonl();
        for (orig, line) in log.entries().iter().zip(forged.to_jsonl().lines()) {
            let patched = line.replacen("\"hash\"", &format!("\"sig\":\"{}\",\"hash\"", orig.sig.clone().unwrap()), 1);
            text = text.replace(line, &patched);
        }
        let forged = AuditLog::from_jsonl(&text).unwrap();
        forged.verify().unwrap();
        assert_eq!(forged.verify_signed(&public), Err(AuditError::BadSignature { seq: 1 }));
    }

    #[test]
    fn unsigned_entry_in_a_signed_log_is_caught() {
        let (log, public) = signed();
        let mut text = log.to_jsonl();
        let sig = log.entries()[0].sig.clone().unwrap();
        text = text.replacen(&format!(",\"sig\":\"{sig}\""), "", 1);
        let stripped = AuditLog::from_jsonl(&text).unwrap();
        assert_eq!(stripped.verify_signed(&public), Err(AuditError::Unsigned { seq: 0 }));
    }

    #[test]
    fn cut_off_tail_is_caught_by_the_recorded_head() {
        let log = sample();
        let head = log.head().unwrap();
        let text = log.to_jsonl();
        let kept: Vec<&str> = text.lines().take(2).collect();
        let cut = AuditLog::from_jsonl(&kept.join("\n")).unwrap();
        cut.verify().unwrap();
        assert_eq!(cut.verify_against(Some(&head)), Err(AuditError::Truncated { seq: 2 }));
        log.verify_against(Some(&head)).unwrap();
    }

    #[test]
    fn deleted_entry_is_caught() {
        let text = sample().to_jsonl();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| l).collect();
        let log = AuditLog::from_jsonl(&kept.join("\n")).unwrap();
        assert_eq!(log.verify(), Err(AuditError::Broken { seq: 1 }));
    }
}
