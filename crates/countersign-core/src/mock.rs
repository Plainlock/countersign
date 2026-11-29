//! An in-memory world for tests and the demo: an issuer with a usage meter,
//! apps that use whatever key they have loaded, a store with version
//! history, and "strays": copies of a key that no consumer mapping knows
//! about (a forgotten laptop .env, a staging box).
//!
//! Mock keys are obviously fake ("mock-sk-...") and never leave memory.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use crate::provider::{Activity, Consumer, Health, IssuedKey, Issuer, IssuerCaps, KeyId, Minted, ProviderError, Store};
use crate::secret::{Fingerprint, FingerprintKey, SecretValue};

pub type Shared = Rc<RefCell<World>>;

#[derive(Clone, Debug)]
pub struct MockKey {
    pub value: String,
    pub label: String,
    pub usage: u64,
    /// Traffic round of the last use, like an issuer's last-used timestamp.
    pub last_used: Option<u64>,
    pub capped: bool,
    pub revoked: bool,
}

#[derive(Clone, Debug, Default)]
pub struct MockApp {
    /// What the platform has stored (env var).
    pub stored: Option<String>,
    /// What the running process actually uses (set at reload).
    pub loaded: Option<String>,
    pub initial: Option<String>,
    pub readable: bool,
    /// Writes time out (504). The engine can't know whether they landed.
    pub fail_write: bool,
    /// Writes are refused outright (403). Nothing landed.
    pub reject_write: bool,
    pub fail_reload: bool,
    /// Healthy on its initial key, broken on any other (a scope mismatch).
    pub sick_on_new: bool,
    /// The next this-many health checks answer "still deploying".
    pub deploying_for: u32,
    /// Every health check answers "still deploying" (a stuck build).
    pub never_ready: bool,
    /// Reload reports success but the process keeps what it had loaded
    /// (a restart script that exits 0 without recreating the container).
    pub ignore_reload: bool,
    /// Every deploy answers "still deploying" for this many health checks.
    pub deploy_takes: u32,
    /// Store readers only: this many reloads work, then the reload script
    /// dies on every later one and says so in its done file.
    pub reloads_before_dying: Option<u32>,
    /// Set once the reload script has died: health reports the failure.
    pub reload_died: bool,
}

#[derive(Debug, Default)]
pub struct World {
    pub keys: BTreeMap<KeyId, MockKey>,
    pub apps: BTreeMap<String, MockApp>,
    /// Store version history, newest last.
    pub store: Vec<String>,
    pub strays: Vec<String>,
    /// Requests made with a dead key: every one is an outage someone felt.
    pub rejected: u64,
    pub calls: Vec<String>,
    /// Traffic uses free models: the spend meter doesn't move, only the
    /// last-used time does.
    pub free_tier: bool,
    /// The issuer's mint call creates the key, then times out.
    pub mint_times_out: bool,
    /// The next this-many revoke calls fail with a 503.
    pub revoke_fails: u32,
    round: u64,
    next: u32,
}

impl World {
    pub fn shared() -> Shared {
        Rc::new(RefCell::new(World::default()))
    }

    pub fn issue(&mut self, label: &str) -> (KeyId, String) {
        self.next += 1;
        let n = self.next;
        let id = KeyId(format!("key_{n:04}"));
        let value = format!("mock-sk-{n:04}-{:08x}", n.wrapping_mul(0x9E37_79B9));
        self.keys.insert(
            id.clone(),
            MockKey { value: value.clone(), label: label.into(), usage: 0, last_used: None, capped: false, revoked: false },
        );
        (id, value)
    }

    pub fn add_app(&mut self, name: &str, value: &str, readable: bool) {
        self.apps.insert(
            name.into(),
            MockApp {
                stored: Some(value.into()),
                loaded: Some(value.into()),
                initial: Some(value.into()),
                readable,
                ..MockApp::default()
            },
        );
    }

    pub fn key_alive(&self, value: &str) -> bool {
        self.keys.values().any(|k| k.value == value && !k.revoked)
    }

    pub fn key_id_of(&self, value: &str) -> Option<KeyId> {
        self.keys.iter().find(|(_, k)| k.value == value).map(|(id, _)| id.clone())
    }

    pub fn app_works(&self, name: &str) -> bool {
        self.apps.get(name).and_then(|a| a.loaded.as_deref()).is_some_and(|v| self.key_alive(v))
    }

    /// One round of traffic: every app and every stray uses its key once.
    pub fn traffic(&mut self) {
        self.round += 1;
        let (round, free) = (self.round, self.free_tier);
        let users: Vec<String> =
            self.apps.values().filter_map(|a| a.loaded.clone()).chain(self.strays.iter().cloned()).collect();
        for value in users {
            match self.keys.values_mut().find(|k| k.value == value && !k.revoked) {
                Some(k) => {
                    if !free {
                        k.usage += 1;
                    }
                    k.last_used = Some(round);
                }
                None => self.rejected += 1,
            }
        }
    }
}

pub struct MockIssuer {
    w: Shared,
    caps: IssuerCaps,
}

impl MockIssuer {
    pub fn new(w: Shared, caps: IssuerCaps) -> Self {
        Self { w, caps }
    }
}

impl Issuer for MockIssuer {
    fn name(&self) -> &str {
        "mock-issuer"
    }
    fn caps(&self) -> IssuerCaps {
        self.caps
    }
    fn mint(&mut self, label: &str) -> Result<Minted, ProviderError> {
        let mut w = self.w.borrow_mut();
        let (key_id, value) = w.issue(label);
        w.calls.push(format!("issuer: minted {key_id} ({label})"));
        if w.mint_times_out {
            return Err(ProviderError::Transient("mint timed out after 30s".into()));
        }
        Ok(Minted { key_id, value: SecretValue::new(value) })
    }
    fn usage(&self, key: &KeyId) -> Result<Activity, ProviderError> {
        if !self.caps.usage_meter {
            return Err(ProviderError::Unsupported("usage meter"));
        }
        self.w
            .borrow()
            .keys
            .get(key)
            .map(|k| Activity { counter: k.usage, last_used: k.last_used })
            .ok_or_else(|| ProviderError::Rejected("no such key".into()))
    }
    fn identify(&self, value: &SecretValue) -> Result<Option<KeyId>, ProviderError> {
        Ok(self.w.borrow().key_id_of(value.expose()))
    }
    fn list(&self) -> Result<Vec<IssuedKey>, ProviderError> {
        Ok(self
            .w
            .borrow()
            .keys
            .iter()
            .filter(|(_, k)| !k.revoked)
            .map(|(id, k)| IssuedKey { key_id: id.clone(), label: k.label.clone(), disabled: false })
            .collect())
    }
    fn cap(&mut self, key: &KeyId) -> Result<(), ProviderError> {
        let mut w = self.w.borrow_mut();
        let k = w.keys.get_mut(key).ok_or_else(|| ProviderError::Rejected("no such key".into()))?;
        k.capped = true;
        w.calls.push(format!("issuer: capped {key} near zero (tripwire)"));
        Ok(())
    }
    fn revoke(&mut self, key: &KeyId) -> Result<(), ProviderError> {
        let mut w = self.w.borrow_mut();
        if w.revoke_fails > 0 {
            w.revoke_fails -= 1;
            return Err(ProviderError::Transient("issuer returned 503".into()));
        }
        if let Some(k) = w.keys.get_mut(key) {
            k.revoked = true;
        }
        w.calls.push(format!("issuer: revoked {key}"));
        Ok(())
    }
}

/// A platform consumer (env var on Railway, a CI secret on GitHub).
pub struct MockSink {
    w: Shared,
    name: String,
}

impl MockSink {
    pub fn new(w: Shared, name: &str) -> Self {
        Self { w, name: name.into() }
    }
}

impl Consumer for MockSink {
    fn name(&self) -> &str {
        &self.name
    }
    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        let mut w = self.w.borrow_mut();
        let app = w.apps.get_mut(&self.name).expect("app exists");
        if app.reject_write {
            return Err(ProviderError::Rejected("403: token lacks write scope".into()));
        }
        if app.fail_write {
            return Err(ProviderError::Transient("platform API returned 504".into()));
        }
        app.stored = Some(value.expose().to_owned());
        Ok(())
    }
    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        let w = self.w.borrow();
        let app = &w.apps[&self.name];
        if !app.readable {
            return Ok(None);
        }
        Ok(app.stored.as_ref().map(|v| fk.fingerprint(&SecretValue::new(v.clone()))))
    }
    fn reload(&mut self) -> Result<(), ProviderError> {
        let mut w = self.w.borrow_mut();
        let app = w.apps.get_mut(&self.name).expect("app exists");
        if app.fail_reload {
            return Err(ProviderError::Transient("deploy failed".into()));
        }
        app.loaded = app.stored.clone();
        app.deploying_for = app.deploying_for.max(app.deploy_takes);
        let name = self.name.clone();
        w.calls.push(format!("{name}: redeployed"));
        Ok(())
    }
    fn healthy(&self, _since: u64) -> Result<Health, ProviderError> {
        let mut w = self.w.borrow_mut();
        let app = w.apps.get_mut(&self.name).expect("app exists");
        if app.never_ready {
            return Ok(Health::Pending("build still running".into()));
        }
        if app.deploying_for > 0 {
            app.deploying_for -= 1;
            return Ok(Health::Pending("deploy in progress".into()));
        }
        let on_new = app.loaded != app.initial;
        let sick = app.sick_on_new && on_new;
        Ok(if w.app_works(&self.name) && !sick {
            Health::Healthy
        } else {
            Health::Unhealthy("requests failing".into())
        })
    }
}

/// A workload that loads its key from the store when told to reload, and
/// holds nothing of its own: a daemon behind a trigger file. Its `stored`
/// field is never used.
pub struct MockStoreReader {
    w: Shared,
    name: String,
}

impl MockStoreReader {
    pub fn new(w: Shared, name: &str) -> Self {
        Self { w, name: name.into() }
    }
}

impl Consumer for MockStoreReader {
    fn name(&self) -> &str {
        &self.name
    }
    fn write(&mut self, _value: &SecretValue) -> Result<(), ProviderError> {
        Ok(())
    }
    fn read_back(&self, _fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(None)
    }
    fn reload(&mut self) -> Result<(), ProviderError> {
        let mut w = self.w.borrow_mut();
        let from_store = w.store.last().cloned();
        let app = w.apps.get_mut(&self.name).expect("app exists");
        if app.fail_reload {
            return Err(ProviderError::Transient("reload script failed".into()));
        }
        let dies = match app.reloads_before_dying.as_mut() {
            Some(0) => true,
            Some(n) => {
                *n -= 1;
                false
            }
            None => false,
        };
        if dies {
            app.reload_died = true;
        } else if !app.ignore_reload {
            app.loaded = from_store;
        }
        let name = self.name.clone();
        w.calls.push(format!("{name}: reloaded from the store"));
        Ok(())
    }
    fn healthy(&self, since: u64) -> Result<Health, ProviderError> {
        if self.w.borrow().apps[&self.name].reload_died {
            return Ok(Health::Unhealthy("reload failed: infisical unreachable".into()));
        }
        MockSink::new(self.w.clone(), &self.name).healthy(since)
    }
}

/// The secret store (Infisical in production).
pub struct MockStore {
    w: Shared,
    name: String,
}

impl MockStore {
    pub fn new(w: Shared, name: &str) -> Self {
        Self { w, name: name.into() }
    }
}

impl Consumer for MockStore {
    fn name(&self) -> &str {
        &self.name
    }
    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        self.w.borrow_mut().store.push(value.expose().to_owned());
        Ok(())
    }
    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(self.w.borrow().store.last().map(|v| fk.fingerprint(&SecretValue::new(v.clone()))))
    }
    fn reload(&mut self) -> Result<(), ProviderError> {
        Ok(())
    }
    fn healthy(&self, _since: u64) -> Result<Health, ProviderError> {
        Ok(Health::Healthy)
    }
}

impl Store for MockStore {
    fn read_current(&self) -> Result<Option<SecretValue>, ProviderError> {
        Ok(self.w.borrow().store.last().cloned().map(SecretValue::new))
    }
    fn read_previous(&self) -> Result<Option<SecretValue>, ProviderError> {
        let w = self.w.borrow();
        let n = w.store.len();
        Ok((n >= 2).then(|| SecretValue::new(w.store[n - 2].clone())))
    }
}
