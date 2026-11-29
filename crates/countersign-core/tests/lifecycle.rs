//! End-to-end rotations against the mock world.
//!
//! `World::rejected` counts every request made with a dead key. Most tests
//! assert it stays at zero: that is the no-downtime claim, measured.

use countersign_core::audit::{AuditLog, Event, Proof};
use countersign_core::mock::{MockIssuer, MockSink, MockStore, Shared, World};
use std::collections::BTreeSet;

use countersign_core::{
    Alarm, Check, Consumer, Engine, EngineError, FingerprintKey, Health, HoldReason, IssuerCaps, KeyId, KeyRef, Phase,
    Policy, ProviderError, Resolution, SecretState, SecretValue, State, Step, TickReport,
};

const MIN: u64 = 60;

fn fk() -> FingerprintKey {
    FingerprintKey::from_bytes([7; 32])
}

fn policy() -> Policy {
    Policy {
        every_secs: 12 * 3600,
        quiet_secs: 30 * MIN,
        max_drain_secs: 2 * 3600,
        blind_grace_secs: 3600,
        tripwire_secs: 0,
        retry_secs: 30 * MIN,
        verify_timeout_secs: 20 * MIN,
        prove_new_key: false,
    }
}

const METER: IssuerCaps = IssuerCaps { usage_meter: true, cap: true };
const BLIND: IssuerCaps = IssuerCaps { usage_meter: false, cap: false };

/// railway:myapp can be read back; github:ci is write-only, like real
/// GitHub Actions secrets.
const APPS: [(&str, bool); 2] = [("railway:myapp", true), ("github:ci", false)];

struct H {
    w: Shared,
    caps: IssuerCaps,
    policy: Policy,
    engine: Engine,
    st: SecretState,
    audit: AuditLog,
    now: u64,
    initial: String,
    alarms: Vec<Alarm>,
}

fn build(w: &Shared, caps: IssuerCaps, policy: &Policy) -> Engine {
    let sinks: Vec<Box<dyn Consumer>> =
        APPS.iter().map(|(n, _)| Box::new(MockSink::new(w.clone(), n)) as Box<dyn Consumer>).collect();
    Engine::new(
        "openrouter-myapp",
        Box::new(MockIssuer::new(w.clone(), caps)),
        Box::new(MockStore::new(w.clone(), "infisical:/myapp/prod")),
        sinks,
        fk(),
        policy.clone(),
    )
}

impl H {
    fn new(caps: IssuerCaps, policy: Policy) -> Self {
        let w = World::shared();
        let (key_id, initial) = w.borrow_mut().issue("made by hand");
        for (name, readable) in APPS {
            w.borrow_mut().add_app(name, &initial, readable);
        }
        w.borrow_mut().store.push(initial.clone());
        let st = SecretState {
            current: Some(KeyRef { key_id, fingerprint: fk().fingerprint(&SecretValue::new(initial.clone())) }),
            ..SecretState::default()
        };
        let engine = build(&w, caps, &policy);
        Self { w, caps, policy, engine, st, audit: AuditLog::new(), now: 1_000_000, initial, alarms: vec![] }
    }

    fn tick(&mut self) -> TickReport {
        self.w.borrow_mut().traffic();
        let report = self.engine.tick(self.now, &mut self.st, &mut self.audit).expect("tick");
        self.alarms.extend(report.alarms.clone());
        report
    }

    /// Tick every 5 minutes for `minutes`, with traffic before each tick.
    fn run(&mut self, minutes: u64) {
        for _ in 0..minutes / 5 {
            self.tick();
            self.now += 5 * MIN;
        }
    }

    /// The process dies: memory is gone, state survives only as JSON.
    fn crash(&mut self) {
        let mut state = State::new();
        state.secrets.insert("openrouter-myapp".into(), self.st.clone());
        let back = State::from_json(&state.to_json()).unwrap();
        self.st = back.secrets["openrouter-myapp"].clone();
        self.audit = AuditLog::from_jsonl(&self.audit.to_jsonl()).unwrap();
        self.engine = build(&self.w, self.caps, &self.policy);
    }

    fn proofs(&self) -> Vec<Proof> {
        self.audit
            .entries()
            .iter()
            .filter_map(|e| match &e.event {
                Event::Revoked { proof, .. } => Some(proof.clone()),
                _ => None,
            })
            .collect()
    }

    fn all_apps_on(&self, value: &str) -> bool {
        self.w.borrow().apps.values().all(|a| a.loaded.as_deref() == Some(value) && a.stored.as_deref() == Some(value))
    }

    fn current_value(&self) -> String {
        self.w.borrow().store.last().cloned().unwrap()
    }
}

#[test]
fn happy_path_rotates_with_zero_downtime_and_keeps_no_secrets() {
    let mut h = H::new(METER, policy());
    h.run(3 * 60);

    let w = h.w.borrow();
    let new_value = w.store.last().unwrap().clone();
    assert_ne!(new_value, h.initial);
    assert!(!w.key_alive(&h.initial), "old key revoked");
    assert_eq!(w.rejected, 0, "no request ever hit a dead key");
    drop(w);
    assert!(h.all_apps_on(&new_value));
    assert_eq!(h.proofs(), vec![Proof::MeterFlat { quiet_secs: 30 * MIN }]);
    assert!(h.st.in_flight.is_none());
    assert_eq!(h.st.generation, 1);
    h.audit.verify().unwrap();

    // Neither the state file nor the audit log contains a secret value.
    let mut state = State::new();
    state.secrets.insert("s".into(), h.st.clone());
    for blob in [state.to_json(), h.audit.to_jsonl()] {
        assert!(!blob.contains(&h.initial) && !blob.contains(&new_value));
        assert!(!blob.contains("mock-sk-"));
    }
}

#[test]
fn next_rotation_waits_for_the_schedule() {
    let mut h = H::new(METER, policy());
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    h.run(8 * 60);
    assert_eq!(h.st.generation, 1, "not due yet");
    h.run(3 * 60);
    assert_eq!(h.st.generation, 2, "due after 12 hours");
}

#[test]
fn refused_write_rolls_back_before_anything_reloads() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().apps.get_mut("github:ci").unwrap().reject_write = true;
    let report = h.tick();

    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert!(h.all_apps_on(&h.initial.clone()));
    assert_eq!(h.current_value(), h.initial, "store never written");
    let w = h.w.borrow();
    assert_eq!(w.keys.values().filter(|k| !k.revoked).count(), 1, "new key deleted");
    assert!(!w.calls.iter().any(|c| c.contains("redeployed")), "no needless redeploys");
    assert_eq!(w.rejected, 0);
    drop(w);
    assert!(h.st.last_failed.is_some());
    assert_eq!(h.st.generation, 0);
}

#[test]
fn write_that_times_out_and_cant_be_undone_holds_with_both_keys_alive() {
    // A write-only consumer timed out, and the restore timed out too. Nobody
    // can say which key it holds, so neither key is revoked.
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().apps.get_mut("github:ci").unwrap().fail_write = true;
    let report = h.tick();

    let reason = match report.finished {
        Some(Phase::Held { reason }) => reason,
        other => panic!("expected a hold, got {other:?}"),
    };
    assert_eq!(reason, HoldReason::RollbackIncomplete { failed: vec!["github:ci".into()] });
    let w = h.w.borrow();
    assert_eq!(w.keys.values().filter(|k| !k.revoked).count(), 2, "old and new both alive");
    assert_eq!(w.rejected, 0);
    drop(w);
    assert!(h.alarms.iter().any(|a| matches!(a, Alarm::Held { .. })));
}

#[test]
fn unhealthy_app_on_new_key_rolls_back_and_reloads_old() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().apps.get_mut("railway:myapp").unwrap().sick_on_new = true;
    let report = h.tick();

    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert!(h.all_apps_on(&h.initial.clone()));
    assert_eq!(h.current_value(), h.initial);
    assert!(h.w.borrow().key_alive(&h.initial));
    h.tick();
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn retries_after_a_rollback_once_the_backoff_passes() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().apps.get_mut("github:ci").unwrap().reject_write = true;
    h.tick();
    h.w.borrow_mut().apps.get_mut("github:ci").unwrap().reject_write = false;
    h.now += 10 * MIN;
    assert!(!h.tick().started, "still backing off");
    h.now += 25 * MIN;
    assert!(h.tick().started);
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
}

#[test]
fn stray_copy_of_the_old_key_stops_the_revoke_and_raises_an_alarm() {
    let mut h = H::new(METER, policy());
    let forgotten = h.initial.clone();
    h.w.borrow_mut().strays.push(forgotten); // a laptop .env nobody mapped
    h.run(3 * 60);

    let held = matches!(
        h.st.in_flight.as_ref().map(|r| &r.phase),
        Some(Phase::Held { reason: HoldReason::StrayConsumer { .. } })
    );
    assert!(held, "rotation holds");
    assert!(h.w.borrow().key_alive(&h.initial), "old key kept alive");
    assert_eq!(h.w.borrow().rejected, 0, "the stray never broke");
    let alarm = h.alarms.iter().find_map(|a| match a {
        Alarm::Held { reason: HoldReason::StrayConsumer { usage_since_cutover, .. }, .. } => Some(*usage_since_cutover),
        _ => None,
    });
    assert!(alarm.unwrap() > 0, "alarm says how much the stray used");

    // The human found the stray and says revoke anyway.
    let now = h.now;
    assert_eq!(h.engine.resolve_revoke(now, &mut h.st, &mut h.audit), Step::Finished);
    assert!(!h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.proofs(), vec![Proof::Operator]);
    h.audit.verify().unwrap();
}

#[test]
fn blind_issuer_waits_out_the_grace_and_says_so() {
    let mut h = H::new(BLIND, policy());
    h.w.borrow_mut().strays.push(h.initial.clone());
    h.run(2 * 60);

    assert_eq!(h.proofs(), vec![Proof::BlindGrace { grace_secs: 3600 }]);
    assert!(!h.w.borrow().key_alive(&h.initial));
    // Without a meter there is no proof, so the stray only shows up by
    // breaking. This is the documented cost of blind revocation.
    assert!(h.w.borrow().rejected > 0);
}

#[test]
fn crash_mid_staging_undoes_the_rotation_then_retries_cleanly() {
    let mut h = H::new(METER, policy());
    let now = h.now;
    h.engine.start(now, &mut h.st, &mut h.audit).unwrap();
    let mut r = TickReport::default();
    assert_eq!(h.engine.step(now, &mut h.st, &mut h.audit, &mut r), Step::Progressed);
    let first = &h.engine.order()[0];
    assert_ne!(h.w.borrow().apps[first].stored.as_deref(), Some(h.initial.as_str()), "one consumer staged");

    h.crash();
    let report = h.tick();
    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert!(h.all_apps_on(&h.initial.clone()), "staged consumer restored");
    assert_eq!(h.w.borrow().keys.values().filter(|k| !k.revoked).count(), 1);

    h.now += 35 * MIN;
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn crash_while_draining_resumes_from_state_alone() {
    let mut h = H::new(METER, policy());
    h.run(10);
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::Draining { .. }));
    h.crash();
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    assert!(!h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.w.borrow().rejected, 0);
    h.audit.verify().unwrap();
}

#[test]
fn census_flags_a_key_nobody_minted_once() {
    let mut h = H::new(METER, policy());
    h.run(3 * 60);
    h.w.borrow_mut().issue("someone with management access");
    h.tick();
    h.tick();
    let foreign = h.alarms.iter().filter(|a| matches!(a, Alarm::ForeignKey { .. })).count();
    assert_eq!(foreign, 1);
}

#[test]
fn tripwire_fires_on_any_use_of_a_retired_key_and_burns_the_live_one() {
    let mut p = policy();
    p.tripwire_secs = 24 * 3600;
    let mut h = H::new(METER, p);
    h.run(60);
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::Tripwire { .. }));
    assert!(h.w.borrow().keys.values().any(|k| k.capped));

    // An attacker tries the retired key they scraped from old git history.
    h.w.borrow_mut().strays.push(h.initial.clone());
    h.tick();
    assert!(h.alarms.iter().any(|a| matches!(a, Alarm::TripwireFired { .. })));
    assert!(!h.w.borrow().key_alive(&h.initial));
    // The live key is burned in the same run: whatever leaked the old key
    // may hold the new one too.
    assert!(!h.st.burn_requested);
    assert_eq!(h.st.generation, 2);
    assert_eq!(h.proofs(), vec![Proof::TripwireFired, Proof::Burn]);
    assert_eq!(h.w.borrow().keys.values().filter(|k| !k.revoked).count(), 1);
    h.audit.verify().unwrap();
}

#[test]
fn quiet_tripwire_window_ends_in_a_normal_revoke() {
    let mut p = policy();
    p.tripwire_secs = 3600;
    let mut h = H::new(METER, p);
    h.run(3 * 60);
    assert_eq!(h.proofs(), vec![Proof::TripwireQuiet { window_secs: 3600 }]);
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn store_drift_refuses_to_start_and_mints_nothing() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().store.push("changed-by-hand".into());
    let keys_before = h.w.borrow().keys.len();
    let now = h.now;
    let err = h.engine.tick(now, &mut h.st, &mut h.audit).unwrap_err();
    assert!(matches!(err, EngineError::StoreDrift { .. }));
    assert_eq!(h.w.borrow().keys.len(), keys_before);
    assert!(h.st.in_flight.is_none());
}

#[test]
fn burn_skips_the_drain() {
    let mut h = H::new(METER, policy());
    h.run(3 * 60);
    let live = h.current_value();
    h.engine.request_burn(&mut h.st);
    h.tick();
    assert_eq!(h.st.generation, 2);
    assert!(!h.w.borrow().key_alive(&live), "revoked in the same run");
    assert_eq!(h.proofs().last(), Some(&Proof::Burn));
}

fn app(h: &H, name: &str, f: impl FnOnce(&mut countersign_core::mock::MockApp)) {
    f(h.w.borrow_mut().apps.get_mut(name).unwrap());
}

fn alive(h: &H) -> usize {
    h.w.borrow().keys.values().filter(|k| !k.revoked).count()
}

fn rolled_back_reasons(h: &H) -> Vec<String> {
    h.audit
        .entries()
        .iter()
        .filter_map(|e| match &e.event {
            Event::RolledBack { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn slow_deploy_is_waited_for_not_rolled_back() {
    let mut h = H::new(METER, policy());
    app(&h, "railway:myapp", |a| a.deploying_for = 3);
    h.tick();
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::Reloaded { .. }), "waiting on the deploy");
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    assert!(rolled_back_reasons(&h).is_empty());
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn deploy_that_never_finishes_rolls_back_then_holds_with_both_keys_alive() {
    let mut h = H::new(METER, policy());
    app(&h, "railway:myapp", |a| a.never_ready = true);
    h.tick();
    // The process exits between ticks, as it does under the systemd timer,
    // so rollback has to get the old value from the store's history.
    h.crash();
    h.run(25);
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::RollingBack { .. }));
    assert!(h.w.borrow().apps.values().all(|a| a.stored.as_deref() == Some(h.initial.as_str())));
    assert_eq!(h.current_value(), h.initial);
    assert_eq!(alive(&h), 2, "the new key lives until the rollback deploy reports in");
    // The rollback's own deploy never finishes either, so nobody can say
    // which key the app runs on. Both stay alive for a human.
    h.run(25);
    match &h.st.in_flight.as_ref().unwrap().phase {
        Phase::Held { reason: HoldReason::RollbackIncomplete { failed } } => {
            assert_eq!(failed, &vec!["railway:myapp".to_string()]);
        }
        other => panic!("expected a rollback hold, got {other:?}"),
    }
    assert_eq!(alive(&h), 2);
    assert!(rolled_back_reasons(&h).is_empty());
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn rollback_waits_for_a_slow_redeploy_before_deleting_the_new_key() {
    let mut h = H::new(METER, policy());
    app(&h, "railway:myapp", |a| {
        a.sick_on_new = true;
        a.deploy_takes = 2;
    });
    // Three ticks to see the bad deploy fail, then the rollback's own
    // deploy takes two more checks. The process exits in between.
    for _ in 0..3 {
        h.tick();
        h.crash();
        h.now += 5 * MIN;
    }
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::RollingBack { .. }));
    assert_eq!(h.current_value(), h.initial);
    assert_eq!(alive(&h), 2);
    h.tick();
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::RollingBack { .. }));
    assert_eq!(alive(&h), 2);
    h.now += 5 * MIN;
    h.tick();
    assert!(h.st.in_flight.is_none());
    assert_eq!(rolled_back_reasons(&h).len(), 1);
    assert_eq!(alive(&h), 1, "new key deleted once the old one was back");
    assert!(h.all_apps_on(&h.initial.clone()));
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn free_model_traffic_still_counts_as_use() {
    // Spend stays flat on free models. Only the last-used time moves, and
    // that alone has to hold the revoke.
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().free_tier = true;
    h.w.borrow_mut().strays.push(h.initial.clone());
    h.run(3 * 60);
    match &h.st.in_flight.as_ref().unwrap().phase {
        Phase::Held { reason: HoldReason::StrayConsumer { usage_since_cutover, last_used, .. } } => {
            assert_eq!(*usage_since_cutover, 0, "spend never moved");
            assert!(last_used.is_some(), "last-used did");
        }
        other => panic!("expected a stray hold, got {other:?}"),
    }
    assert!(h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn mint_that_times_out_leaves_no_orphan_behind() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().mint_times_out = true;
    let now = h.now;
    assert!(matches!(h.engine.tick(now, &mut h.st, &mut h.audit), Err(EngineError::Start(_))));
    assert_eq!(alive(&h), 2, "the issuer made a key anyway");
    assert!(h.st.minting.is_some());

    h.w.borrow_mut().mint_times_out = false;
    h.crash();
    h.now += 15 * MIN;
    h.run(3 * 60);
    assert!(h.audit.entries().iter().any(|e| matches!(e.event, Event::OrphanRevoked { .. })));
    assert!(!h.alarms.iter().any(|a| matches!(a, Alarm::ForeignKey { .. })), "ours, so not foreign");
    assert_eq!(h.st.generation, 1);
    assert_eq!(alive(&h), 1);
}

#[test]
fn state_is_on_disk_before_the_new_key_goes_anywhere() {
    // Saving fails right after the first consumer is written. The run stops,
    // and the next run, from the last saved state, puts everything back.
    let mut h = H::new(METER, policy());
    let mut saved: Option<SecretState> = None;
    let mut calls = 0;
    let now = h.now;
    let err = h
        .engine
        .run(now, &mut h.st, &mut h.audit, &BTreeSet::new(), false, &mut |st, _| {
            calls += 1;
            if calls == 3 {
                return Err("disk full".into());
            }
            saved = Some(st.clone());
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(err, EngineError::Checkpoint(_)));
    let saved = saved.unwrap();
    assert!(matches!(saved.in_flight.as_ref().unwrap().phase, Phase::Staging { ref done } if done.is_empty()));
    assert_ne!(h.w.borrow().apps["railway:myapp"].stored.as_deref(), Some(h.initial.as_str()), "written, not saved");

    h.st = saved;
    h.crash();
    let report = h.tick();
    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert!(h.all_apps_on(&h.initial.clone()));
    assert_eq!(alive(&h), 1);
}

#[test]
fn operator_can_send_a_held_rotation_back_to_draining() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().strays.push(h.initial.clone());
    h.run(3 * 60);
    assert!(matches!(h.st.in_flight.as_ref().unwrap().phase, Phase::Held { .. }));

    // The laptop's .env gets the new key; now prove the old one is quiet.
    h.w.borrow_mut().strays.clear();
    let now = h.now;
    assert_eq!(h.engine.resolve(now, &mut h.st, &mut h.audit, Resolution::Drain), Ok(Step::Waiting));
    assert!(h.engine.resolve(now, &mut h.st, &mut h.audit, Resolution::Revoke).is_err(), "not held any more");
    h.run(60);
    assert_eq!(h.st.generation, 1);
    assert_eq!(h.proofs(), vec![Proof::MeterFlat { quiet_secs: 30 * MIN }]);
    assert!(h.audit.entries().iter().any(|e| matches!(&e.event, Event::Resolved { action } if action == "drain")));
}

#[test]
fn rollback_that_was_finished_by_hand_closes_the_hold() {
    let mut h = H::new(METER, policy());
    app(&h, "github:ci", |a| a.fail_write = true);
    h.tick();
    assert_eq!(alive(&h), 2);
    let now = h.now;
    assert!(h.engine.resolve(now, &mut h.st, &mut h.audit, Resolution::Drain).is_err(), "wrong kind of hold");
    assert_eq!(h.engine.resolve(now, &mut h.st, &mut h.audit, Resolution::RolledBack), Ok(Step::Finished));
    assert!(h.st.in_flight.is_none());
    assert_eq!(alive(&h), 1);
    assert!(h.w.borrow().key_alive(&h.initial));
}

#[test]
fn failed_revoke_is_retried_until_it_lands() {
    let mut h = H::new(METER, policy());
    h.w.borrow_mut().revoke_fails = 2;
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    assert!(!h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.proofs(), vec![Proof::MeterFlat { quiet_secs: 30 * MIN }]);
}

struct FixedCheck(Health);

impl Check for FixedCheck {
    fn name(&self) -> &str {
        "https://myapp.example/healthz"
    }
    fn check(&self) -> Result<Health, ProviderError> {
        Ok(self.0.clone())
    }
}

#[test]
fn a_failing_smoke_check_rolls_back() {
    let mut h = H::new(METER, policy());
    h.engine = build(&h.w, METER, &h.policy).with_checks(vec![Box::new(FixedCheck(Health::Unhealthy("503".into())))]);
    let report = h.tick();
    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert!(rolled_back_reasons(&h)[0].contains("healthz"));
    assert!(h.all_apps_on(&h.initial.clone()));
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn init_adopts_the_key_thats_live_today() {
    let mut h = H::new(METER, policy());
    let expected = h.st.current.clone().unwrap();
    h.st = SecretState::default();
    let now = h.now;
    assert!(h.engine.adopt(now, &mut h.st, &mut h.audit, Some(KeyId("key_9999".into()))).is_err());
    let adopted = h.engine.adopt(now, &mut h.st, &mut h.audit, None).unwrap();
    assert_eq!(adopted, expected);
    assert!(h.engine.adopt(now, &mut h.st, &mut h.audit, None).is_err(), "only once");
    // Adopting counts as a fresh rotation, so nothing happens for 12 hours.
    h.run(60);
    assert_eq!(h.st.generation, 0);
}

#[test]
fn census_skips_keys_owned_by_other_secrets_on_the_same_account() {
    let mut h = H::new(METER, policy());
    let (other, _) = h.w.borrow_mut().issue("countersign/supabase-myapp/g3");
    let now = h.now;
    let known: BTreeSet<KeyId> = [other].into();
    let report = h.engine.run(now, &mut h.st, &mut h.audit, &known, false, &mut |_, _| Ok(())).unwrap();
    assert!(report.alarms.is_empty());
}

#[test]
fn rotate_now_ignores_the_schedule() {
    let mut h = H::new(METER, policy());
    h.run(3 * 60);
    assert_eq!(h.st.generation, 1);
    let now = h.now;
    let report = h.engine.run(now, &mut h.st, &mut h.audit, &BTreeSet::new(), true, &mut |_, _| Ok(())).unwrap();
    assert!(report.started);
    h.run(3 * 60);
    assert_eq!(h.st.generation, 2);
}

/// A daemon that reads its key from the store on reload, next to the
/// usual two apps.
fn with_reader(policy: Policy) -> H {
    reader_world(policy, true)
}

/// `apps: false` leaves the daemon as the only thing using the key.
fn reader_world(policy: Policy, apps: bool) -> H {
    use countersign_core::mock::MockStoreReader;
    let mut h = H::new(METER, policy.clone());
    let initial = h.initial.clone();
    if !apps {
        h.w.borrow_mut().apps.clear();
    }
    h.w.borrow_mut().add_app("trigger:daemon", &initial, false);
    let w = h.w.clone();
    let names: &[(&str, bool)] = if apps { &APPS } else { &[] };
    let mut sinks: Vec<Box<dyn Consumer>> =
        names.iter().map(|(n, _)| Box::new(MockSink::new(w.clone(), n)) as Box<dyn Consumer>).collect();
    sinks.push(Box::new(MockStoreReader::new(w.clone(), "trigger:daemon")));
    h.engine = Engine::new(
        "openrouter-myapp",
        Box::new(MockIssuer::new(w.clone(), METER)),
        Box::new(MockStore::new(w.clone(), "infisical:/myapp/prod")),
        sinks,
        fk(),
        policy,
    );
    h
}

fn loaded(h: &H, name: &str) -> Option<String> {
    h.w.borrow().apps[name].loaded.clone()
}

#[test]
fn store_reader_picks_up_the_new_key_from_the_store() {
    let mut h = with_reader(policy());
    h.run(3 * 60);
    let new_value = h.current_value();
    assert_ne!(new_value, h.initial);
    assert_eq!(loaded(&h, "trigger:daemon").as_deref(), Some(new_value.as_str()));
    assert!(!h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn rollback_restores_the_store_before_a_store_reader_reloads() {
    let mut h = with_reader(policy());
    app(&h, "railway:myapp", |a| a.sick_on_new = true);
    let report = h.tick();
    assert!(matches!(report.finished, Some(Phase::RolledBack { .. })));
    assert_eq!(h.current_value(), h.initial);
    assert_eq!(loaded(&h, "trigger:daemon"), Some(h.initial.clone()), "daemon reloaded the old key, not the revoked new one");
    h.run(30);
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn rollback_keeps_the_new_key_when_the_daemon_cannot_reload_back() {
    // The daemon moved to the new key; then the app broke and the rollback
    // asked the daemon to reload again, and its reload script died (say,
    // Infisical went down). It is still running on the new key.
    let mut h = with_reader(policy());
    app(&h, "railway:myapp", |a| a.sick_on_new = true);
    app(&h, "trigger:daemon", |a| a.reloads_before_dying = Some(1));
    h.run(30);
    let new_key_value = loaded(&h, "trigger:daemon").unwrap();
    assert_ne!(new_key_value, h.initial, "daemon is still on the new key");
    match &h.st.in_flight.as_ref().unwrap().phase {
        Phase::Held { reason: HoldReason::RollbackIncomplete { failed } } => {
            assert_eq!(failed, &vec!["trigger:daemon".to_string()]);
        }
        other => panic!("expected a rollback hold, got {other:?}"),
    }
    assert!(h.w.borrow().key_alive(&new_key_value), "the daemon's key was not revoked under it");
    assert!(h.w.borrow().key_alive(&h.initial));
    assert!(rolled_back_reasons(&h).is_empty());
    assert_eq!(h.w.borrow().rejected, 0, "no request failed");
}

#[test]
fn reload_that_lies_holds_at_max_drain_without_proof() {
    let mut h = with_reader(policy());
    app(&h, "trigger:daemon", |a| a.ignore_reload = true);
    h.run(3 * 60);
    assert!(matches!(h.st.in_flight.as_ref().map(|r| &r.phase), Some(Phase::Held { .. })));
    assert!(h.w.borrow().key_alive(&h.initial), "old key kept alive for the stuck daemon");
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn proof_of_the_new_key_rolls_back_a_reload_that_lies() {
    let p = Policy { prove_new_key: true, ..policy() };
    // The daemon is the only thing that talks to the issuer, so nothing
    // uses the new key.
    let mut h = reader_world(p, false);
    app(&h, "trigger:daemon", |a| a.ignore_reload = true);
    h.run(30);
    let reasons = rolled_back_reasons(&h);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains("no use of the new key yet"), "{}", reasons[0]);
    assert!(h.w.borrow().key_alive(&h.initial));
    assert_eq!(alive(&h), 1, "the unused new key was revoked");
    assert_eq!(h.w.borrow().rejected, 0);
}

#[test]
fn proof_of_the_new_key_passes_once_traffic_moves_it() {
    let p = Policy { prove_new_key: true, ..policy() };
    let mut h = reader_world(p, false);
    h.run(3 * 60);
    assert_eq!(loaded(&h, "trigger:daemon").as_deref(), Some(h.current_value().as_str()));
    assert!(!h.w.borrow().key_alive(&h.initial));
    assert_eq!(h.st.generation, 1);
    assert_eq!(h.w.borrow().rejected, 0);
}
