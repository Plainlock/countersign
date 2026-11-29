//! The rotation engine: mint, stage, reload, verify, drain on proof, retire.
//!
//! The rule the whole design hangs on: the old key is never touched until
//! the issuer's own records prove nothing uses it. Every step before that
//! is undoable, because the old key still works. So any failure before the
//! drain rolls back cleanly, and a failure to prove the drain stops and
//! asks a human instead of guessing.

use std::collections::BTreeSet;

use crate::audit::{AuditLog, Event, Proof};
use crate::provider::{Activity, Check, Consumer, Health, Issuer, IssuerCaps, KeyId, ProviderError, Store};
use crate::rotation::{Alarm, HoldReason, KeyRef, Phase, Policy, Rotation, SecretState};
use crate::secret::{Fingerprint, FingerprintKey, SecretValue};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Nothing was changed: mint or the store read failed.
    #[error("could not start a rotation: {0}")]
    Start(#[from] ProviderError),
    /// The store doesn't hold the key Countersign thinks is current. Someone
    /// changed it by hand. Rotating now would make rollback restore the
    /// wrong value, so the engine refuses until a human looks.
    #[error("store drift: the store holds {found}, state expects {expected}")]
    StoreDrift { expected: Fingerprint, found: Fingerprint },
    /// State couldn't be saved. The run stops at once; the next run picks up
    /// from the last state that was saved, which is always safe to resume.
    #[error("could not save state: {0}")]
    Checkpoint(String),
    #[error("{0}")]
    Adopt(String),
}

/// What one call to `step` did.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Progressed,
    /// Waiting on time, a deploy or the issuer's meter. Come back next tick.
    Waiting,
    /// The rotation reached Done, RolledBack or Held.
    Finished,
}

#[derive(Debug, Default)]
pub struct TickReport {
    pub started: bool,
    pub finished: Option<Phase>,
    pub alarms: Vec<Alarm>,
}

/// Called after every change to state, with the state and the audit log as
/// they now stand. The CLI saves both to disk here. An error stops the run.
pub type Checkpoint<'a> = dyn FnMut(&SecretState, &AuditLog) -> Result<(), String> + 'a;

/// What a human decided about a hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The stray copy was found and dealt with: revoke the old key now.
    Revoke,
    /// The stray copy was found and moved to the new key: watch the meter
    /// again from scratch, and revoke only once it goes flat.
    Drain,
    /// After a rollback that couldn't finish: the listed consumers were put
    /// back on the old key by hand. The new key is deleted.
    RolledBack,
}

/// One rotated secret: its issuer, its store, and where else it's delivered.
pub struct Engine {
    secret: String,
    issuer: Box<dyn Issuer>,
    store: Box<dyn Store>,
    sinks: Vec<Box<dyn Consumer>>,
    checks: Vec<Box<dyn Check>>,
    fk: FingerprintKey,
    policy: Policy,
    // In-flight values live here and nowhere else. They are dropped (and
    // zeroed) when the rotation no longer needs them or the process exits.
    new_value: Option<SecretValue>,
    old_value: Option<SecretValue>,
}

/// Issuers may rewrite names (Supabase allows fewer characters than
/// OpenRouter). Labels compare equal after this.
pub fn normalize_label(label: &str) -> String {
    label.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect()
}

impl Engine {
    pub fn new(
        secret: impl Into<String>,
        issuer: Box<dyn Issuer>,
        store: Box<dyn Store>,
        sinks: Vec<Box<dyn Consumer>>,
        fk: FingerprintKey,
        policy: Policy,
    ) -> Self {
        let mut names = BTreeSet::new();
        for n in sinks.iter().map(|c| c.name()).chain([store.name()]) {
            assert!(names.insert(n.to_string()), "consumer names must be unique: {n}");
        }
        Self {
            secret: secret.into(),
            issuer,
            store,
            sinks,
            checks: Vec::new(),
            fk,
            policy,
            new_value: None,
            old_value: None,
        }
    }

    /// Extra health checks run after reload, alongside each consumer's own.
    pub fn with_checks(mut self, checks: Vec<Box<dyn Check>>) -> Self {
        self.checks = checks;
        self
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn issuer_caps(&self) -> IssuerCaps {
        self.issuer.caps()
    }

    pub fn issuer_name(&self) -> &str {
        self.issuer.name()
    }

    /// The label a mint for `generation` carries.
    pub fn label_for(&self, generation: u32) -> String {
        format!("countersign/{}/g{generation}", self.secret)
    }

    /// Staging order: every sink first, the store last. Writing the store
    /// last keeps the old value readable for rollback until the end.
    pub fn order(&self) -> Vec<String> {
        self.sinks
            .iter()
            .map(|c| c.name().to_string())
            .chain([self.store.name().to_string()])
            .collect()
    }

    /// Key ids this secret owns at its issuer right now. Other secrets on the
    /// same issuer account pass these to `run` so their census skips them.
    pub fn known_keys(st: &SecretState) -> BTreeSet<KeyId> {
        let mut known: BTreeSet<KeyId> = st.current.iter().map(|k| k.key_id.clone()).collect();
        if let Some(rot) = &st.in_flight {
            known.insert(rot.new.key_id.clone());
            known.extend(rot.old.iter().map(|k| k.key_id.clone()));
        }
        known
    }

    fn consumer(&self, name: &str) -> &dyn Consumer {
        if self.store.name() == name {
            return self.store.as_ref();
        }
        self.sinks.iter().find(|c| c.name() == name).map(|c| c.as_ref()).expect("known consumer")
    }

    fn consumer_mut(&mut self, name: &str) -> &mut dyn Consumer {
        if self.store.name() == name {
            return self.store.as_mut();
        }
        self.sinks.iter_mut().find(|c| c.name() == name).map(|c| c.as_mut()).expect("known consumer")
    }

    /// Is a new rotation due?
    pub fn due(&self, now: u64, st: &SecretState) -> bool {
        if st.in_flight.is_some() {
            return false;
        }
        if st.burn_requested {
            return true;
        }
        if let Some(failed) = st.last_failed
            && now < failed + self.policy.retry_secs
        {
            return false;
        }
        match st.last_rotated {
            None => true,
            Some(t) => now >= t + self.policy.every_secs,
        }
    }

    /// Burn: rotate now and skip the drain. For a confirmed or suspected leak.
    pub fn request_burn(&self, st: &mut SecretState) {
        match st.in_flight.as_mut() {
            Some(rot) if !matches!(rot.phase, Phase::Held { .. }) => rot.burn = true,
            Some(_) => {}
            None => st.burn_requested = true,
        }
    }

    /// Record the key that's live today, so the first rotation has an old
    /// key to drain. The value comes from the store. The issuer key id comes
    /// from `key_id` if given, or from the issuer if it can match the value.
    pub fn adopt(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        key_id: Option<KeyId>,
    ) -> Result<KeyRef, EngineError> {
        if st.current.is_some() || st.in_flight.is_some() {
            return Err(EngineError::Adopt(format!("{} already has a current key", self.secret)));
        }
        let value = self
            .store
            .read_current()?
            .ok_or_else(|| EngineError::Adopt(format!("{} holds no value to adopt", self.store.name())))?;
        let key_id = match key_id {
            Some(k) => k,
            None => self.issuer.identify(&value)?.ok_or_else(|| {
                EngineError::Adopt(format!(
                    "{} can't tell which key holds this value; pass --key-id from its dashboard",
                    self.issuer.name()
                ))
            })?,
        };
        if let Ok(keys) = self.issuer.list()
            && !keys.iter().any(|k| k.key_id == key_id)
        {
            return Err(EngineError::Adopt(format!("{} lists no key {key_id}", self.issuer.name())));
        }
        let current = KeyRef { key_id, fingerprint: self.fk.fingerprint(&value) };
        audit.append(now, &self.secret, Event::Adopted { current: current.clone() });
        st.current = Some(current.clone());
        st.last_rotated = Some(now);
        Ok(current)
    }

    /// One run with nothing saved between steps. Tests and the demo use it.
    pub fn tick(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog) -> Result<TickReport, EngineError> {
        self.run(now, st, audit, &BTreeSet::new(), false, &mut |_, _| Ok(()))
    }

    /// One run: clean up after a dead run, census, then start or advance
    /// this secret's rotation as far as it can go without waiting. `force`
    /// starts a rotation even when none is due. `checkpoint` is called after
    /// every change.
    pub fn run(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        others_known: &BTreeSet<KeyId>,
        force: bool,
        checkpoint: &mut Checkpoint<'_>,
    ) -> Result<TickReport, EngineError> {
        let mut report = TickReport::default();

        if st.minting.is_some() && st.in_flight.is_none() {
            if !self.reap_orphan(now, st, others_known, audit) {
                return Ok(report);
            }
            checkpoint(st, audit).map_err(EngineError::Checkpoint)?;
        }

        self.census(now, st, others_known, audit, &mut report);
        if !report.alarms.is_empty() {
            checkpoint(st, audit).map_err(EngineError::Checkpoint)?;
        }

        // A tripwire that fires ends one rotation and asks for a burn of the
        // live key. That second rotation starts in the same run.
        let mut force = force;
        for _ in 0..2 {
            if st.in_flight.is_none() {
                if !(force || self.due(now, st)) {
                    break;
                }
                self.start_with(now, st, audit, checkpoint)?;
                report.started = true;
                force = false;
            }
            loop {
                let step = self.step(now, st, audit, &mut report);
                checkpoint(st, audit).map_err(EngineError::Checkpoint)?;
                if step != Step::Progressed {
                    break;
                }
            }
            if !(st.in_flight.is_none() && st.burn_requested) {
                break;
            }
        }
        Ok(report)
    }

    /// A run died between minting and recording the key, or the mint call
    /// timed out after it went through. Find the key by its label and delete
    /// it. Returns false if the issuer couldn't be asked; try again next run.
    fn reap_orphan(&mut self, now: u64, st: &mut SecretState, others_known: &BTreeSet<KeyId>, audit: &mut AuditLog) -> bool {
        let label = st.minting.clone().expect("minting marker");
        let Ok(keys) = self.issuer.list() else { return false };
        let mut known = others_known.clone();
        known.extend(Self::known_keys(st));
        let want = normalize_label(&label);
        for key in keys.into_iter().filter(|k| !known.contains(&k.key_id) && normalize_label(&k.label) == want) {
            if self.issuer.revoke(&key.key_id).is_err() {
                return false;
            }
            audit.append(now, &self.secret, Event::OrphanRevoked { key: key.key_id, label: key.label });
        }
        st.minting = None;
        true
    }

    /// List every key at the issuer and alarm on any Countersign didn't mint.
    /// `others_known` carries key ids owned by other secrets on the same
    /// issuer account, so they aren't reported.
    pub fn census(
        &mut self,
        now: u64,
        st: &mut SecretState,
        others_known: &BTreeSet<KeyId>,
        audit: &mut AuditLog,
        report: &mut TickReport,
    ) {
        let Ok(keys) = self.issuer.list() else { return };
        let mut known = others_known.clone();
        known.extend(Self::known_keys(st));
        for key in keys {
            if key.disabled || known.contains(&key.key_id) || st.foreign_seen.contains(&key.key_id) {
                continue;
            }
            st.foreign_seen.insert(key.key_id.clone());
            let alarm = Alarm::ForeignKey { secret: self.secret.clone(), key_id: key.key_id, label: key.label };
            audit.append(now, &self.secret, Event::Alarm { alarm: alarm.clone() });
            report.alarms.push(alarm);
        }
    }

    /// Mint the new key and open a rotation, with nothing saved in between.
    pub fn start(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog) -> Result<(), EngineError> {
        self.start_with(now, st, audit, &mut |_, _| Ok(()))
    }

    /// Mint the new key and open a rotation. Nothing outside the issuer
    /// changes here, so a failure leaves everything as it was. The mint is
    /// bracketed by saves, so a key minted by a run that then dies is found
    /// and deleted by the next one.
    fn start_with(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        checkpoint: &mut Checkpoint<'_>,
    ) -> Result<(), EngineError> {
        let old_value = self.store.read_current()?;
        if let (Some(cur), Some(v)) = (&st.current, &old_value) {
            let found = self.fk.fingerprint(v);
            if found != cur.fingerprint {
                return Err(EngineError::StoreDrift { expected: cur.fingerprint.clone(), found });
            }
        }
        let generation = st.generation + 1;
        let label = self.label_for(generation);
        st.minting = Some(label.clone());
        checkpoint(st, audit).map_err(EngineError::Checkpoint)?;
        // On error the marker stays: a timed-out mint may still have made a
        // key, and the next run reaps it.
        let minted = self.issuer.mint(&label)?;
        let new = KeyRef { key_id: minted.key_id, fingerprint: self.fk.fingerprint(&minted.value) };
        let burn = std::mem::take(&mut st.burn_requested);
        self.new_value = Some(minted.value);
        self.old_value = old_value;
        audit.append(
            now,
            &self.secret,
            Event::RotationStarted { generation, old: st.current.clone(), new: new.clone(), burn },
        );
        st.minting = None;
        st.in_flight = Some(Rotation {
            generation,
            old: st.current.clone(),
            new,
            phase: Phase::Staging { done: Vec::new() },
            started: now,
            burn,
        });
        // The rotation must be on disk before the new key goes anywhere.
        checkpoint(st, audit).map_err(EngineError::Checkpoint)
    }

    /// Advance the in-flight rotation by one step.
    pub fn step(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog, report: &mut TickReport) -> Step {
        let Some(rot) = st.in_flight.clone() else { return Step::Finished };
        match rot.phase.clone() {
            Phase::Staging { mut done } => {
                let Some(new_value) = self.new_value.clone() else {
                    let reason = "resumed mid-staging; the new value is never written to disk, so this rotation is undone and retried";
                    let suspect = self.suspect_after_crash(&rot);
                    return self.roll_back(now, st, audit, report, reason.into(), suspect, false);
                };
                let order = self.order();
                let Some(next) = order.iter().find(|n| !done.contains(n)).cloned() else {
                    self.set_phase(st, Phase::Staged);
                    return Step::Progressed;
                };
                if let Err(e) = self.consumer_mut(&next).write(&new_value) {
                    // A timeout or 5xx may still have landed, so that
                    // consumer is restored too. A clean rejection didn't.
                    if !matches!(e, ProviderError::Rejected(_)) {
                        done.push(next.clone());
                    }
                    return self.roll_back(now, st, audit, report, format!("write to {next} failed: {e}"), done, false);
                }
                let read_back = match self.consumer(&next).read_back(&self.fk) {
                    Ok(Some(fp)) if fp != rot.new.fingerprint => {
                        done.push(next.clone());
                        let reason = format!("{next} read back a different value than was written");
                        return self.roll_back(now, st, audit, report, reason, done, false);
                    }
                    Ok(found) => found.is_some(),
                    Err(e) => {
                        done.push(next.clone());
                        let reason = format!("read-back from {next} failed: {e}");
                        return self.roll_back(now, st, audit, report, reason, done, false);
                    }
                };
                audit.append(now, &self.secret, Event::Staged { consumer: next.clone(), read_back });
                done.push(next);
                let phase = if done.len() == order.len() { Phase::Staged } else { Phase::Staging { done } };
                self.set_phase(st, phase);
                Step::Progressed
            }

            Phase::Staged => {
                for name in self.order() {
                    if let Err(e) = self.consumer_mut(&name).reload() {
                        let all = self.order();
                        return self.roll_back(now, st, audit, report, format!("reload of {name} failed: {e}"), all, true);
                    }
                    audit.append(now, &self.secret, Event::Reloaded { consumer: name });
                }
                // Every consumer holds the new key now. Nothing later needs
                // the value itself, so it goes.
                self.new_value = None;
                self.set_phase(st, Phase::Reloaded { since: now });
                Step::Progressed
            }

            Phase::Reloaded { since } => {
                let mut pending = Vec::new();
                let answers: Vec<(String, Result<Health, ProviderError>)> = self
                    .order()
                    .into_iter()
                    .map(|n| {
                        let h = self.consumer(&n).healthy(since);
                        (n, h)
                    })
                    .collect();
                for (name, health) in answers {
                    if let Err(reason) = judge(&name, health, &mut pending) {
                        let all = self.order();
                        return self.roll_back(now, st, audit, report, reason, all, true);
                    }
                }
                // Smoke checks only mean something once every deploy is
                // done; before that they may still be hitting old instances.
                if pending.is_empty() {
                    let checks: Vec<(String, Result<Health, ProviderError>)> =
                        self.checks.iter().map(|c| (c.name().to_string(), c.check())).collect();
                    for (name, health) in checks {
                        if let Err(reason) = judge(&name, health, &mut pending) {
                            let all = self.order();
                            return self.roll_back(now, st, audit, report, reason, all, true);
                        }
                    }
                }
                // Healthy isn't the same as on the new key: a reload can
                // report success while the workload still runs on the old
                // one. With proof asked for, the new key's own meter has to
                // show a first use before the drain can start.
                if pending.is_empty() && self.policy.prove_new_key && self.issuer.caps().usage_meter {
                    let issuer = self.issuer.name().to_string();
                    match self.issuer.usage(&rot.new.key_id) {
                        Ok(a) if a.used_since(&Activity::default()) => {}
                        Ok(_) => pending.push(format!("{issuer}: no use of the new key yet")),
                        Err(e) => pending.push(format!("{issuer}: can't read the new key's meter: {e}")),
                    }
                }
                if !pending.is_empty() {
                    if now.saturating_sub(since) >= self.policy.verify_timeout_secs {
                        let reason = format!(
                            "not healthy within {}m of reload: {}",
                            self.policy.verify_timeout_secs / 60,
                            pending.join("; ")
                        );
                        let all = self.order();
                        return self.roll_back(now, st, audit, report, reason, all, true);
                    }
                    return Step::Waiting;
                }
                audit.append(now, &self.secret, Event::Verified);
                let Some(old) = rot.old.clone() else { return self.complete(now, st, audit, report) };
                if rot.burn {
                    return self.revoke_and_complete(now, st, audit, report, &old.key_id, Proof::Burn);
                }
                if self.issuer.caps().usage_meter {
                    let Ok(baseline) = self.issuer.usage(&old.key_id) else { return Step::Waiting };
                    audit.append(now, &self.secret, Event::DrainStarted { old: old.key_id, baseline });
                    self.set_phase(st, Phase::Draining { started: now, baseline, last: baseline, quiet_since: now });
                } else {
                    let until = now + self.policy.blind_grace_secs;
                    audit.append(now, &self.secret, Event::BlindGraceStarted { old: old.key_id, until });
                    self.set_phase(st, Phase::BlindGrace { until });
                }
                Step::Progressed
            }

            Phase::Draining { started, baseline, mut last, mut quiet_since } => {
                let old = rot.old.clone().expect("draining implies an old key");
                if rot.burn {
                    return self.revoke_and_complete(now, st, audit, report, &old.key_id, Proof::Burn);
                }
                let Ok(reading) = self.issuer.usage(&old.key_id) else { return Step::Waiting };
                if reading.moved_since(&last) {
                    last = reading;
                    quiet_since = now;
                }
                if now.saturating_sub(quiet_since) >= self.policy.quiet_secs {
                    return self.retire(now, st, audit, report, &old.key_id);
                }
                if now.saturating_sub(started) >= self.policy.max_drain_secs {
                    let reason = HoldReason::StrayConsumer {
                        old: old.key_id,
                        usage_since_cutover: last.counter.saturating_sub(baseline.counter),
                        last_used: last.last_used,
                        last_moved_at: quiet_since,
                    };
                    return self.hold(now, st, audit, report, reason);
                }
                self.set_phase(st, Phase::Draining { started, baseline, last, quiet_since });
                Step::Waiting
            }

            Phase::BlindGrace { until } => {
                let old = rot.old.clone().expect("grace implies an old key");
                if rot.burn || now >= until {
                    let proof = if rot.burn {
                        Proof::Burn
                    } else {
                        Proof::BlindGrace { grace_secs: self.policy.blind_grace_secs }
                    };
                    return self.revoke_and_complete(now, st, audit, report, &old.key_id, proof);
                }
                Step::Waiting
            }

            Phase::Tripwire { until, baseline } => {
                let old = rot.old.clone().expect("tripwire implies an old key");
                let Ok(reading) = self.issuer.usage(&old.key_id) else { return Step::Waiting };
                if reading.used_since(&baseline) {
                    let alarm = Alarm::TripwireFired {
                        secret: self.secret.clone(),
                        old: old.key_id.clone(),
                        uses: reading.counter.saturating_sub(baseline.counter),
                        last_used: reading.last_used,
                    };
                    audit.append(now, &self.secret, Event::Alarm { alarm: alarm.clone() });
                    report.alarms.push(alarm);
                    // Whatever leaked the old key may hold the new one too.
                    st.burn_requested = true;
                    return self.revoke_and_complete(now, st, audit, report, &old.key_id, Proof::TripwireFired);
                }
                if now >= until {
                    let proof = Proof::TripwireQuiet { window_secs: self.policy.tripwire_secs };
                    return self.revoke_and_complete(now, st, audit, report, &old.key_id, proof);
                }
                Step::Waiting
            }

            Phase::RollingBack { since, reason, restored } => {
                self.await_rollback(now, st, audit, report, since, reason, restored)
            }

            Phase::Revoking { proof } => {
                let old = rot.old.clone().expect("revoking implies an old key");
                self.revoke_and_complete(now, st, audit, report, &old.key_id, proof)
            }

            Phase::Done | Phase::RolledBack { .. } | Phase::Held { .. } => Step::Finished,
        }
    }

    /// A human acted on a hold. Returns `Finished` once the rotation is
    /// closed, or `Waiting` if it went back to draining.
    pub fn resolve(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog, how: Resolution) -> Result<Step, String> {
        let mut report = TickReport::default();
        let Some(rot) = st.in_flight.clone() else { return Err(format!("{} has no rotation in flight", self.secret)) };
        let Phase::Held { reason } = &rot.phase else {
            return Err(format!("{} isn't held; nothing to resolve", self.secret));
        };
        match (how, reason, &rot.old) {
            (Resolution::Revoke, HoldReason::StrayConsumer { .. }, Some(old)) => {
                audit.append(now, &self.secret, Event::Resolved { action: "revoke".into() });
                Ok(self.revoke_and_complete(now, st, audit, &mut report, &old.key_id, Proof::Operator))
            }
            (Resolution::Drain, HoldReason::StrayConsumer { .. }, Some(old)) => {
                let baseline = self.issuer.usage(&old.key_id).map_err(|e| format!("can't read the meter: {e}"))?;
                audit.append(now, &self.secret, Event::Resolved { action: "drain".into() });
                audit.append(now, &self.secret, Event::DrainStarted { old: old.key_id.clone(), baseline });
                self.set_phase(st, Phase::Draining { started: now, baseline, last: baseline, quiet_since: now });
                Ok(Step::Waiting)
            }
            (Resolution::RolledBack, HoldReason::RollbackIncomplete { .. } | HoldReason::RollbackValueMismatch, _) => {
                self.issuer.revoke(&rot.new.key_id).map_err(|e| format!("couldn't delete the new key: {e}"))?;
                audit.append(now, &self.secret, Event::Resolved { action: "rolled_back".into() });
                audit.append(
                    now,
                    &self.secret,
                    Event::RolledBack { reason: "resolved by hand".into(), restored: Vec::new() },
                );
                st.in_flight = None;
                st.last_failed = Some(now);
                Ok(Step::Finished)
            }
            (how, reason, _) => Err(format!("{how:?} doesn't apply to this hold ({reason:?})")),
        }
    }

    /// Shorthand for `resolve(.., Resolution::Revoke)`.
    pub fn resolve_revoke(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog) -> Step {
        self.resolve(now, st, audit, Resolution::Revoke).unwrap_or(Step::Finished)
    }

    fn set_phase(&self, st: &mut SecretState, phase: Phase) {
        st.in_flight.as_mut().expect("rotation in flight").phase = phase;
    }

    fn retire(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog, report: &mut TickReport, old: &KeyId) -> Step {
        if self.policy.tripwire_secs > 0 && self.issuer.caps().cap && self.issuer.cap(old).is_ok() {
            let Ok(baseline) = self.issuer.usage(old) else { return Step::Waiting };
            let until = now + self.policy.tripwire_secs;
            audit.append(now, &self.secret, Event::TripwireArmed { old: old.clone(), until });
            self.set_phase(st, Phase::Tripwire { until, baseline });
            return Step::Waiting;
        }
        let proof = Proof::MeterFlat { quiet_secs: self.policy.quiet_secs };
        self.revoke_and_complete(now, st, audit, report, old, proof)
    }

    fn revoke_and_complete(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        report: &mut TickReport,
        old: &KeyId,
        proof: Proof,
    ) -> Step {
        if self.issuer.revoke(old).is_err() {
            self.set_phase(st, Phase::Revoking { proof });
            return Step::Waiting;
        }
        audit.append(now, &self.secret, Event::Revoked { key: old.clone(), proof });
        self.complete(now, st, audit, report)
    }

    fn complete(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog, report: &mut TickReport) -> Step {
        let rot = st.in_flight.take().expect("rotation in flight");
        audit.append(now, &self.secret, Event::Completed { current: rot.new.clone() });
        st.current = Some(rot.new);
        st.generation = rot.generation;
        st.last_rotated = Some(now);
        st.last_failed = None;
        self.new_value = None;
        self.old_value = None;
        report.finished = Some(Phase::Done);
        Step::Finished
    }

    fn hold(&mut self, now: u64, st: &mut SecretState, audit: &mut AuditLog, report: &mut TickReport, reason: HoldReason) -> Step {
        audit.append(now, &self.secret, Event::Held { reason: reason.clone() });
        let alarm = Alarm::Held { secret: self.secret.clone(), reason: reason.clone() };
        audit.append(now, &self.secret, Event::Alarm { alarm: alarm.clone() });
        report.alarms.push(alarm);
        let phase = Phase::Held { reason };
        self.set_phase(st, phase.clone());
        report.finished = Some(phase);
        Step::Finished
    }

    /// After a crash mid-staging nobody knows how far the writes got: the
    /// one in progress may have landed without being recorded. Every
    /// consumer that can't show it still holds the old key is restored.
    fn suspect_after_crash(&self, rot: &Rotation) -> Vec<String> {
        let old_fp = rot.old.as_ref().map(|k| &k.fingerprint);
        self.order()
            .into_iter()
            .filter(|name| match self.consumer(name).read_back(&self.fk) {
                Ok(Some(fp)) => Some(&fp) != old_fp,
                _ => true,
            })
            .collect()
    }

    /// The old value for rollback, from memory or else from the store.
    /// Refuses (Err) if what it finds isn't the old key.
    fn old_value_for_rollback(&self, rot: &Rotation) -> Result<Option<SecretValue>, ()> {
        let candidate = match &self.old_value {
            Some(v) => Some(v.clone()),
            None => match self.store.read_current() {
                Ok(Some(cur)) if self.fk.fingerprint(&cur) == rot.new.fingerprint => {
                    self.store.read_previous().ok().flatten()
                }
                Ok(cur) => cur,
                Err(_) => None,
            },
        };
        match (&rot.old, &candidate) {
            (Some(old), Some(v)) if self.fk.fingerprint(v) != old.fingerprint => Err(()),
            _ => Ok(candidate),
        }
    }

    /// Put the old value back on `written` consumers, then delete the new
    /// key, after a reload only once each one reports healthy again. If any
    /// consumer can't be restored, the new key stays alive and the rotation
    /// holds, because that consumer may still be using it.
    #[allow(clippy::too_many_arguments)]
    fn roll_back(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        report: &mut TickReport,
        reason: String,
        written: Vec<String>,
        reload: bool,
    ) -> Step {
        let rot = st.in_flight.clone().expect("rotation in flight");
        let Ok(old_value) = self.old_value_for_rollback(&rot) else {
            return self.hold(now, st, audit, report, HoldReason::RollbackValueMismatch);
        };
        let mut restored = Vec::new();
        let mut failed = Vec::new();
        match old_value {
            Some(old_value) => {
                // Every write lands before any reload. A workload that
                // reloads from the store (a trigger consumer) must find
                // the old value there, and the store is written last.
                for name in &written {
                    match self.consumer_mut(name).write(&old_value) {
                        Ok(()) => restored.push(name.clone()),
                        Err(_) => failed.push(name.clone()),
                    }
                }
                if reload && failed.is_empty() {
                    for name in &written {
                        if self.consumer_mut(name).reload().is_err() {
                            restored.retain(|n| n != name);
                            failed.push(name.clone());
                        }
                    }
                }
            }
            None => failed.extend(written.iter().cloned()),
        }
        if !failed.is_empty() {
            return self.hold(now, st, audit, report, HoldReason::RollbackIncomplete { failed });
        }
        self.new_value = None;
        self.old_value = None;
        if reload && !restored.is_empty() {
            // The reloads were only asked for. Until each consumer shows it
            // came back on the old key, it may still be running on the new
            // one, so the new key stays alive for now.
            for name in &restored {
                audit.append(now, &self.secret, Event::Reloaded { consumer: name.clone() });
            }
            self.set_phase(st, Phase::RollingBack { since: now, reason, restored });
            return Step::Progressed;
        }
        self.finish_rollback(now, st, audit, report, reason, restored)
    }

    /// Wait for every restored consumer to report healthy after the
    /// rollback's reload, then delete the new key. A consumer that can't
    /// show that holds the rotation with both keys alive.
    #[allow(clippy::too_many_arguments)]
    fn await_rollback(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        report: &mut TickReport,
        since: u64,
        reason: String,
        restored: Vec<String>,
    ) -> Step {
        let mut pending = Vec::new();
        let mut broken = Vec::new();
        for name in &restored {
            match self.consumer(name).healthy(since) {
                Ok(Health::Healthy) => {}
                Ok(Health::Pending(_)) | Err(ProviderError::Transient(_)) => pending.push(name.clone()),
                Ok(Health::Unhealthy(_)) | Err(_) => broken.push(name.clone()),
            }
        }
        if !broken.is_empty() {
            return self.hold(now, st, audit, report, HoldReason::RollbackIncomplete { failed: broken });
        }
        if !pending.is_empty() {
            if now.saturating_sub(since) >= self.policy.verify_timeout_secs {
                return self.hold(now, st, audit, report, HoldReason::RollbackIncomplete { failed: pending });
            }
            return Step::Waiting;
        }
        self.finish_rollback(now, st, audit, report, reason, restored)
    }

    fn finish_rollback(
        &mut self,
        now: u64,
        st: &mut SecretState,
        audit: &mut AuditLog,
        report: &mut TickReport,
        reason: String,
        restored: Vec<String>,
    ) -> Step {
        let rot = st.in_flight.clone().expect("rotation in flight");
        // If this revoke fails, the census reports the orphan as foreign on
        // the next tick, so it can't linger unseen.
        let _ = self.issuer.revoke(&rot.new.key_id);
        audit.append(now, &self.secret, Event::RolledBack { reason: reason.clone(), restored });
        st.in_flight = None;
        st.last_failed = Some(now);
        self.new_value = None;
        self.old_value = None;
        report.finished = Some(Phase::RolledBack { reason });
        Step::Finished
    }
}

/// Sort one health answer: fine, still pending, or a reason to roll back.
fn judge(name: &str, health: Result<Health, ProviderError>, pending: &mut Vec<String>) -> Result<(), String> {
    match health {
        Ok(Health::Healthy) => Ok(()),
        Ok(Health::Pending(why)) => {
            pending.push(format!("{name}: {why}"));
            Ok(())
        }
        Err(ProviderError::Transient(e)) => {
            pending.push(format!("{name}: {e}"));
            Ok(())
        }
        Ok(Health::Unhealthy(why)) => Err(format!("{name} is unhealthy on the new key: {why}")),
        Err(e) => Err(format!("health check of {name} failed: {e}")),
    }
}
