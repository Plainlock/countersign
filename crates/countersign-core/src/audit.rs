//! Append-only, hash-chained audit log.
//!
//! Each entry commits to the one before it, so editing or deleting history
//! breaks the chain and `verify` names the first bad entry. Each entry can
//! also carry an ed25519 signature over its hash, made with a key sealed to
//! the host's TPM, so a log can't be rewritten wholesale by anyone who only
//! has the disk. Cutting entries off the end is caught by the head recorded
//! in the state file and by the hash printed to the journal on every write.
//! Entries carry key ids and fingerprints, never values.
//!
//! Checkpoints add a post-quantum signature without changing the entries:
//! now and then the log gets a `checkpoint` entry carrying a hybrid
//! Ed25519 + ML-DSA-65 signature (RFC 10073 composite, via signet) over the
//! hash of the entry before it. Because each hash commits to everything
//! earlier, one checkpoint vouches for the whole log up to that point, even
//! against someone who can one day forge Ed25519. docs/design.md says why
//! this was chosen over a composite signature on every entry.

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
    /// A composite signature over `prev`, the hash of the entry before this
    /// one, so over the whole log so far. Base64. (Not `sig`: that name is
    /// the entry's own Ed25519 signature.)
    Checkpoint { scheme: String, checkpoint_sig: String },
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
    #[error("audit checkpoint at entry {seq} has a bad signature")]
    BadCheckpoint { seq: u64 },
    #[error("audit checkpoint public key is not a valid signet public key")]
    BadCheckpointKey,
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

/// The checkpoint signature's context string (RFC 10073 `ctx`), which keeps
/// these signatures apart from signet envelopes and anything else.
pub const CHECKPOINT_CTX: &[u8] = b"countersign/audit-checkpoint/v1";
/// A checkpoint is also due, whatever the time, once this many entries
/// follow the last one, so a busy day (or a flood of alarms) never leaves a
/// long uncovered tail.
pub const CHECKPOINT_AFTER_ENTRIES: usize = 128;
/// Entry `secret` field for checkpoints.
pub const CHECKPOINT_SECRET: &str = "audit";

fn checkpoint_message(seq: u64, prev: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(8 + prev.len());
    m.extend_from_slice(&seq.to_be_bytes());
    m.extend_from_slice(prev.as_bytes());
    m
}

/// The checkpoint key: a signet (ML-DSA-65 + Ed25519) secret key from its own
/// TPM-sealed credential, separate from the per-entry Ed25519 key.
#[derive(Clone)]
pub struct CheckpointSigner(Arc<signet::SecretKey>, Arc<signet::PublicKey>);

impl CheckpointSigner {
    pub fn from_bytes(sk: &[u8]) -> Result<Self, String> {
        let sk = signet::SecretKey::from_bytes(sk).map_err(|e| e.to_string())?;
        let pk = sk.public_key().map_err(|e| e.to_string())?;
        Ok(Self(Arc::new(sk), Arc::new(pk)))
    }

    pub fn public_key(&self) -> &signet::PublicKey {
        &self.1
    }
}

impl fmt::Debug for CheckpointSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CheckpointSigner({})", hex::encode(self.1.fingerprint()))
    }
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
    checkpointer: Option<CheckpointSigner>,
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

    /// Add checkpoints with this key when `checkpoint_if_due` says so.
    pub fn with_checkpointer(mut self, c: CheckpointSigner) -> Self {
        self.checkpointer = Some(c);
        self
    }

    /// Append a checkpoint if there is a checkpoint key, the log has entries
    /// the last checkpoint doesn't cover, and the last checkpoint is at least
    /// `every_secs` old (or there is none). Returns whether it added one.
    pub fn checkpoint_if_due(&mut self, now: u64, every_secs: u64) -> Result<bool, String> {
        let Some(c) = self.checkpointer.clone() else { return Ok(false) };
        let Some(last) = self.entries.last() else { return Ok(false) };
        if matches!(last.event, Event::Checkpoint { .. }) {
            return Ok(false);
        }
        let last_cp = self.entries.iter().rev().find(|e| matches!(e.event, Event::Checkpoint { .. }));
        if let Some(cp) = last_cp
            && now.saturating_sub(cp.at) < every_secs
            && self.uncovered() < CHECKPOINT_AFTER_ENTRIES
        {
            return Ok(false);
        }
        let seq = self.entries.len() as u64;
        let prev = last.hash.clone();
        let sig = c.0.sign(&checkpoint_message(seq, &prev), CHECKPOINT_CTX).map_err(|e| e.to_string())?;
        use base64::Engine as _;
        let sig = base64::engine::general_purpose::STANDARD.encode(sig);
        self.append(now, CHECKPOINT_SECRET, Event::Checkpoint { scheme: signet::scheme::SCHEME_NAME.into(), checkpoint_sig: sig });
        Ok(true)
    }

    /// How many entries come after the last checkpoint (all of them if there
    /// is none).
    pub fn uncovered(&self) -> usize {
        match self.entries.iter().rposition(|e| matches!(e.event, Event::Checkpoint { .. })) {
            Some(i) => self.entries.len() - 1 - i,
            None => self.entries.len(),
        }
    }

    /// Append a checkpoint now, whatever the interval (the one-time adoption
    /// of a log that predates checkpoints).
    pub fn checkpoint_now(&mut self, now: u64) -> Result<bool, String> {
        self.checkpoint_if_due(now, 0)
    }

    /// Check every checkpoint's composite signature against `public_key`.
    /// Returns how many there are and the seq of the last one.
    pub fn verify_checkpoints(&self, public_key: &signet::PublicKey) -> Result<(usize, Option<u64>), AuditError> {
        use base64::Engine as _;
        let mut n = 0;
        let mut last = None;
        for e in &self.entries {
            if let Event::Checkpoint { scheme, checkpoint_sig: sig } = &e.event {
                let ok = scheme == signet::scheme::SCHEME_NAME
                    && base64::engine::general_purpose::STANDARD
                        .decode(sig)
                        .is_ok_and(|s| public_key.verify(&checkpoint_message(e.seq, &e.prev), CHECKPOINT_CTX, &s));
                if !ok {
                    return Err(AuditError::BadCheckpoint { seq: e.seq });
                }
                n += 1;
                last = Some(e.seq);
            }
        }
        Ok((n, last))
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
        Ok(Self { entries, signer: None, checkpointer: None })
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

    fn test_checkpointer(i: u8) -> CheckpointSigner {
        // TEST key: fixed bytes, never used outside tests.
        CheckpointSigner::from_bytes(&sha2::Sha512::digest([b'T', b'E', b'S', b'T', i])).unwrap()
    }

    #[test]
    fn checkpoints_are_periodic_and_verify() {
        let (log, public) = signed();
        let c = test_checkpointer(1);
        let pk = c.public_key().clone();
        let mut log = log.with_checkpointer(c);
        assert!(log.checkpoint_if_due(10, 3600).unwrap(), "first one is due at once");
        assert!(!log.checkpoint_if_due(11, 3600).unwrap(), "nothing new to cover");
        log.append(12, "s", Event::Verified);
        assert!(!log.checkpoint_if_due(13, 3600).unwrap(), "not yet an hour");
        assert!(log.checkpoint_if_due(10 + 3600, 3600).unwrap());
        log.verify_signed(&public).unwrap();
        assert_eq!(log.verify_checkpoints(&pk).unwrap(), (2, Some(4)));
        let back = AuditLog::from_jsonl(&log.to_jsonl()).unwrap();
        back.verify_signed(&public).unwrap();
        assert_eq!(back.verify_checkpoints(&pk).unwrap(), (2, Some(4)));
        // Another key's checkpoints don't verify.
        assert_eq!(back.verify_checkpoints(test_checkpointer(2).public_key()), Err(AuditError::BadCheckpoint { seq: 2 }));
        assert_eq!(back.uncovered(), 0);
        let mut more = back.clone();
        more.append(20_000, "s", Event::Verified);
        assert_eq!(more.uncovered(), 1);
    }

    #[test]
    fn a_checkpoint_cannot_be_moved_or_altered() {
        let (log, _) = signed();
        let c = test_checkpointer(1);
        let pk = c.public_key().clone();
        let mut log = log.with_checkpointer(c);
        log.checkpoint_if_due(10, 0).unwrap();
        let cp = log.entries().last().unwrap().clone();
        // The same signature replayed later in another log (different seq
        // and prev) fails, even though that log's chain is rebuilt cleanly.
        let mut other = AuditLog::new();
        other.append(1, "s", Event::Verified);
        other.append(2, "x", Event::Verified);
        other.append(3, "y", Event::Verified);
        other.append(cp.at, CHECKPOINT_SECRET, cp.event.clone());
        other.verify().unwrap();
        assert_eq!(other.verify_checkpoints(&pk), Err(AuditError::BadCheckpoint { seq: 3 }));
        // A flipped signature byte fails.
        let Event::Checkpoint { checkpoint_sig: sig, .. } = &cp.event else { unreachable!() };
        let mut bad = sig.clone().into_bytes();
        bad[10] = if bad[10] == b'A' { b'B' } else { b'A' };
        let text = log.to_jsonl().replace(sig.as_str(), std::str::from_utf8(&bad).unwrap());
        let tampered = AuditLog::from_jsonl(&text).unwrap();
        assert!(tampered.verify().is_err() || tampered.verify_checkpoints(&pk).is_err());
    }

    #[test]
    fn deleted_entry_is_caught() {
        let text = sample().to_jsonl();
        let kept: Vec<&str> = text.lines().enumerate().filter(|(i, _)| *i != 1).map(|(_, l)| l).collect();
        let log = AuditLog::from_jsonl(&kept.join("\n")).unwrap();
        assert_eq!(log.verify(), Err(AuditError::Broken { seq: 1 }));
    }
}
