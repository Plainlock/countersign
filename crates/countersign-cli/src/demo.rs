//! `countersign demo`: two rotations against the in-memory mock world,
//! narrated. No network, no real keys.

use countersign_core::audit::AuditLog;
use countersign_core::mock::{MockIssuer, MockSink, MockStore, Shared, World};
use countersign_core::{Consumer, Engine, FingerprintKey, IssuerCaps, KeyRef, Phase, Policy, SecretState, SecretValue};

use crate::text;

const MIN: u64 = 60;
const START: u64 = 1_700_000_000;

struct Sim {
    w: Shared,
    engine: Engine,
    st: SecretState,
    audit: AuditLog,
    now: u64,
    printed: usize,
}

impl Sim {
    fn new(stray: bool) -> Self {
        // TPM-sealed and random in the real tool; fixed here so the demo
        // output is stable.
        let fk = || FingerprintKey::from_bytes([42; 32]);
        let w = World::shared();
        let (key_id, initial) = w.borrow_mut().issue("made by hand");
        w.borrow_mut().add_app("railway:myapp", &initial, true);
        w.borrow_mut().add_app("github:ci", &initial, false);
        w.borrow_mut().store.push(initial.clone());
        if stray {
            // The copy nobody wrote down: an old .env on a laptop.
            w.borrow_mut().strays.push(initial.clone());
        }
        let sinks: Vec<Box<dyn Consumer>> = ["railway:myapp", "github:ci"]
            .iter()
            .map(|n| Box::new(MockSink::new(w.clone(), n)) as Box<dyn Consumer>)
            .collect();
        let policy = Policy {
            every_secs: 12 * 3600,
            quiet_secs: 30 * MIN,
            max_drain_secs: 2 * 3600,
            blind_grace_secs: 3600,
            tripwire_secs: 0,
            retry_secs: 30 * MIN,
            verify_timeout_secs: 20 * MIN,
            prove_new_key: false,
        };
        let engine = Engine::new(
            "openrouter-myapp",
            Box::new(MockIssuer::new(w.clone(), IssuerCaps { usage_meter: true, cap: true })),
            Box::new(MockStore::new(w.clone(), "infisical:/myapp/prod")),
            sinks,
            fk(),
            policy,
        );
        let st = SecretState {
            current: Some(KeyRef { key_id, fingerprint: fk().fingerprint(&SecretValue::new(initial)) }),
            ..SecretState::default()
        };
        Self { w, engine, st, audit: AuditLog::new(), now: START, printed: 0 }
    }

    /// One 15-minute timer tick: traffic flows, then the engine runs.
    fn tick(&mut self) -> Option<Phase> {
        for _ in 0..3 {
            self.w.borrow_mut().traffic();
        }
        let report = self.engine.tick(self.now, &mut self.st, &mut self.audit).expect("tick");
        self.narrate();
        for a in &report.alarms {
            println!("  {}  ALARM  {}", clock(self.now), text::alarm(a));
        }
        self.now += 15 * MIN;
        report.finished
    }

    fn narrate(&mut self) {
        for e in &self.audit.entries()[self.printed..] {
            if let Some(line) = text::event(&e.event) {
                println!("  {}  {line}", clock(e.at));
            }
        }
        self.printed = self.audit.entries().len();
    }

    fn run_until_done(&mut self, max_ticks: usize) -> Option<Phase> {
        for _ in 0..max_ticks {
            if let Some(p) = self.tick() {
                return Some(p);
            }
        }
        None
    }
}

fn clock(t: u64) -> String {
    let m = (t - START) / MIN;
    format!("+{:02}h{:02}m", m / 60, m % 60)
}

pub fn demo() {
    println!("Countersign demo: mock issuer, mock apps, no real keys.\n");

    println!("1. Every consumer is listed. The old key goes quiet and is revoked on proof.\n");
    let mut a = Sim::new(false);
    a.run_until_done(20);
    println!("\n  requests that hit a dead key: {}", a.w.borrow().rejected);
    println!("  secret values in state or audit log: {}", leaks(&a));
    println!("  audit chain verifies: {}\n", a.audit.verify().is_ok());

    println!("2. Same rotation, but an old .env on a laptop still has the key.\n");
    let mut b = Sim::new(true);
    b.run_until_done(20);
    let w = b.w.borrow();
    let alive = w.keys.values().filter(|k| !k.revoked).count();
    println!("\n  requests that hit a dead key: {}", w.rejected);
    println!("  keys still alive: {alive} (the laptop kept working, and now you know it exists)");
}

/// Counts mock secret values found in persisted state or the audit log.
/// Should always be zero.
fn leaks(s: &Sim) -> usize {
    let state = serde_json::to_string(&s.st).expect("state serializes");
    let audit = s.audit.to_jsonl();
    s.w.borrow().keys.values().filter(|k| state.contains(&k.value) || audit.contains(&k.value)).count()
}
