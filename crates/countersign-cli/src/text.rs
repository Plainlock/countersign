//! Plain-English lines for audit events, holds and alarms.

use countersign_core::audit::{Event, Proof};
use countersign_core::{Alarm, HoldReason, Phase};

const MIN: u64 = 60;

pub fn span(secs: u64) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{}d", s / 86_400),
        s if s >= 3600 && s % 3600 == 0 => format!("{}h", s / 3600),
        s if s >= 3600 => format!("{}h{:02}m", s / 3600, (s % 3600) / MIN),
        s if s >= MIN => format!("{}m", s / MIN),
        s => format!("{s}s"),
    }
}

pub fn event(e: &Event) -> Option<String> {
    Some(match e {
        Event::RotationStarted { generation, old, new, burn } => format!(
            "{} generation {generation}: minted {} to replace {}",
            if *burn { "burn" } else { "rotation" },
            new.key_id,
            old.as_ref().map(|k| k.key_id.to_string()).unwrap_or_else(|| "nothing".into())
        ),
        Event::Staged { consumer, read_back: true } => format!("wrote {consumer}, read it back, fingerprint matches"),
        Event::Staged { consumer, read_back: false } => format!("wrote {consumer} (write-only, can't read back)"),
        Event::Reloaded { consumer } => format!("reloaded {consumer}"),
        Event::Verified => "every consumer is healthy on the new key".into(),
        Event::DrainStarted { old, baseline } => {
            format!("watching {old}'s own usage meter (reading {}); it has to go flat", baseline.counter)
        }
        Event::BlindGraceStarted { old, .. } => format!("issuer has no meter; waiting out a grace period for {old}"),
        Event::TripwireArmed { old, .. } => format!("capped {old} near zero and armed a tripwire"),
        Event::Revoked { key, proof: p } => format!("revoked {key}, proof: {}", proof(p)),
        Event::Completed { current } => format!("done, live key is {} ({})", current.key_id, current.fingerprint),
        Event::RolledBack { reason, .. } => format!("rolled back: {reason}"),
        Event::Held { reason } => format!("HOLD: {}", hold(reason)),
        Event::Adopted { current } => format!("adopted the live key {} ({})", current.key_id, current.fingerprint),
        Event::OrphanRevoked { key, .. } => format!("deleted {key}, left behind by a run that died mid-mint"),
        Event::Resolved { action } => format!("operator resolved the hold: {action}"),
        Event::Checkpoint { .. } => "post-quantum checkpoint over the audit log so far".into(),
        Event::Alarm { .. } => return None,
    })
}

pub fn proof(p: &Proof) -> String {
    match p {
        Proof::MeterFlat { quiet_secs } => format!("meter flat for {}", span(*quiet_secs)),
        Proof::BlindGrace { grace_secs } => format!("blind grace of {}", span(*grace_secs)),
        Proof::TripwireQuiet { window_secs } => format!("tripwire quiet for {}", span(*window_secs)),
        Proof::Burn => "burn requested".into(),
        Proof::TripwireFired => "tripwire fired".into(),
        Proof::Operator => "operator resolved the hold".into(),
    }
}

pub fn hold(r: &HoldReason) -> String {
    match r {
        HoldReason::StrayConsumer { old, .. } => format!(
            "{old} is still in use after every listed consumer moved off it. Something unlisted has a copy. \
             Not revoking. Find it, then `resolve --drain`, or `resolve --revoke` to cut it off"
        ),
        HoldReason::RollbackIncomplete { failed } => format!(
            "couldn't restore {}; both keys left alive. Fix them by hand, then `resolve --rolled-back`",
            failed.join(", ")
        ),
        HoldReason::RollbackValueMismatch => {
            "the store no longer holds the old key, so nothing was restored. Fix it by hand, then `resolve --rolled-back`".into()
        }
    }
}

pub fn alarm(a: &Alarm) -> String {
    match a {
        Alarm::Held { secret, reason } => format!("{secret} is held: {}", hold(reason)),
        Alarm::ForeignKey { secret, key_id, label } => {
            format!("{secret}: the issuer has a key Countersign didn't mint: {key_id} ({label})")
        }
        Alarm::TripwireFired { secret, old, uses, .. } => {
            format!("{secret}: retired key {old} was used ({uses} on its meter); burning the live key too")
        }
    }
}

pub fn phase(p: &Phase, now: u64) -> String {
    match p {
        Phase::Staging { done } => format!("staging ({} written)", done.len()),
        Phase::Staged => "staged, reloading".into(),
        Phase::Reloaded { since } => format!(
            "reloaded {} ago; each run checks health (and first use of the new key, if asked) before the drain starts",
            span(now.saturating_sub(*since))
        ),
        Phase::Draining { started, quiet_since, .. } => format!(
            "draining the old key for {}, quiet for {}",
            span(now.saturating_sub(*started)),
            span(now.saturating_sub(*quiet_since))
        ),
        Phase::BlindGrace { until } => format!("grace period, revoking in {}", span(until.saturating_sub(now))),
        Phase::Tripwire { until, .. } => format!("tripwire armed for {} more", span(until.saturating_sub(now))),
        Phase::Revoking { .. } => "revoke failed, retrying every run".into(),
        Phase::Done => "done".into(),
        Phase::RollingBack { since, reason, .. } => format!(
            "rolling back ({reason}); old key restored {} ago, waiting for consumers to report healthy before deleting the new key",
            span(now.saturating_sub(*since))
        ),
        Phase::RolledBack { reason } => format!("rolled back: {reason}"),
        Phase::Held { reason } => format!("HELD: {}", hold(reason)),
    }
}
