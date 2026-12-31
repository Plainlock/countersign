//! What each command does, with the network and the clock passed in so the
//! whole thing runs against a fake cloud in tests.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::rc::Rc;

use countersign_core::audit::{AuditLog, AuditSigner, CheckpointSigner, Entry};
use countersign_core::ledger::Ledger;
use countersign_core::{
    Alarm, Check, Consumer, Engine, EngineError, FingerprintKey, Issuer, KeyId, Phase, Resolution, SecretState, State,
    Step, Store,
};
use countersign_providers::check::HttpCheck;
use countersign_providers::file::{FileSink, Format};
use countersign_providers::github::{self, GithubActions};
use countersign_providers::http::{Pinned, Transport, UreqTransport, host_of};
use countersign_providers::infisical::{self, Infisical};
use countersign_providers::openrouter::{self, OpenRouter};
use countersign_providers::railway::{self, Railway, TokenKind};
use countersign_providers::supabase::{self, Supabase};
use countersign_providers::trigger::TriggerFile;

use crate::config::{
    self, Config, ConsumerConfig, Creds, IssuerConfig, SecretConfig, StoreConfig, consumer_name, parse_duration,
};
use crate::text;
use crate::trust::{self, SignedBy, TrustPaths};

/// Credential file holding the HMAC key for fingerprints (64 hex chars).
pub const FINGERPRINT_KEY: &str = "fingerprint-key";
/// Credential file holding the audit log's ed25519 seed (64 hex chars).
pub const AUDIT_KEY: &str = "audit-key";
/// Credential file holding the audit checkpoint key: a signet (ML-DSA-65 +
/// Ed25519) secret key, 64 bytes as 128 hex characters. Optional; without
/// it the log gets no checkpoints and `check` says so.
pub const AUDIT_PQ_KEY: &str = "audit-pq-key";
/// How often the audit log gets a composite checkpoint.
pub const CHECKPOINT_EVERY: u64 = 24 * 3600;
/// With a pinned checkpoint key, a log with more entries than this after its
/// last checkpoint (or with none) is refused: checkpoints come daily, and a
/// day is a few dozen entries. A one-time `audit checkpoint-now` adopts a
/// log that predates checkpoints.
pub const MAX_UNCOVERED: usize = 256;

/// Hands each provider a transport that can only reach its own hosts.
pub trait Network {
    fn pinned(&self, hosts: &[&str]) -> Rc<dyn Transport>;
}

pub struct RealNetwork(Rc<UreqTransport>);

impl RealNetwork {
    pub fn new() -> Self {
        Self(Rc::new(UreqTransport::new()))
    }
}

impl Default for RealNetwork {
    fn default() -> Self {
        Self::new()
    }
}

impl Network for RealNetwork {
    fn pinned(&self, hosts: &[&str]) -> Rc<dyn Transport> {
        Rc::new(Pinned::new(self.0.clone(), hosts))
    }
}

/// A loaded, signature-checked config and where its credentials live.
pub struct App {
    pub config: Config,
    pub creds: Creds,
    /// Who signed the config, or None if it was loaded unsigned on purpose.
    pub signed_by: Option<SignedBy>,
    /// Where the signet trust and state were read from, and the subject.
    pub trust: TrustPaths,
}

/// Read the config and check its signature with signet before parsing a
/// byte of it. With `insecure_unsigned`, a config with no signature file at
/// all is loaded unsigned; a signature that is present is still checked and
/// a bad one is still refused.
pub fn load(config_path: &Path, trust: &TrustPaths, insecure_unsigned: bool, now: u64) -> Result<App, String> {
    if insecure_unsigned {
        // Once a host has signet trust, the flag can't be used to drop back
        // to an unsigned config by deleting the signature files, nor by
        // pointing the trust paths somewhere empty.
        let d = TrustPaths::default();
        if trust.trust_dir != d.trust_dir || trust.signet_state != d.signet_state {
            return Err("refusing --insecure-unsigned-config together with --trust-dir or --signet-state".into());
        }
        for p in [&trust.trust_dir, &trust.signet_state] {
            match fs::symlink_metadata(p).map(|_| true).or_else(|e| {
                if e.kind() == std::io::ErrorKind::NotFound { Ok(false) } else { Err(e) }
            }) {
                Ok(false) => {}
                Ok(true) => {
                    return Err(format!(
                        "refusing --insecure-unsigned-config: {} exists, so this host checks signatures",
                        p.display()
                    ));
                }
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }
    }
    let (bytes, signed_by) = if insecure_unsigned && !trust::any_signature(config_path)? {
        let b = fs::read(config_path).map_err(|e| format!("{}: {e}", config_path.display()))?;
        (b, None)
    } else {
        let (b, by) = trust::open_config(config_path, trust, now)?;
        (b, Some(by))
    };
    let text = String::from_utf8(bytes).map_err(|_| "config isn't UTF-8".to_string())?;
    let config = Config::parse(&text)?;
    let creds = Creds::from_env(&config)?;
    Ok(App { config, creds, signed_by, trust: trust.clone() })
}

/// The checkpoint key, if this host has one. Any error but "not there" is
/// an error, never "no key".
pub fn checkpoint_signer(creds: &Creds) -> Result<Option<CheckpointSigner>, String> {
    let path = creds.dir().join(AUDIT_PQ_KEY);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("credential {AUDIT_PQ_KEY}: {e}")),
    }
    let v = creds.get(AUDIT_PQ_KEY)?;
    let bytes = zeroize::Zeroizing::new(
        hex::decode(v.expose().trim()).map_err(|_| format!("credential {AUDIT_PQ_KEY} isn't hex"))?,
    );
    CheckpointSigner::from_bytes(&bytes).map(Some).map_err(|e| format!("credential {AUDIT_PQ_KEY}: {e}"))
}

/// One secret's providers, built from its config.
pub struct Built {
    pub issuer: Box<dyn Issuer>,
    pub store: Box<dyn Store>,
    pub sinks: Vec<Box<dyn Consumer>>,
    pub checks: Vec<Box<dyn Check>>,
}

pub fn build(sc: &SecretConfig, creds: &Creds, net: &dyn Network) -> Result<Built, String> {
    let issuer: Box<dyn Issuer> = match &sc.issuer {
        IssuerConfig::Openrouter { management_key, limit_usd, limit_reset, expire_after, workspace_id } => {
            let mut or = OpenRouter::new(net.pinned(&[openrouter::HOST]), creds.get(management_key)?);
            or.limit_usd = *limit_usd;
            or.limit_reset = limit_reset.clone();
            or.expire_after_secs = expire_after.as_deref().map(parse_duration).transpose()?;
            or.workspace_id = workspace_id.clone();
            Box::new(or)
        }
        IssuerConfig::Supabase { token, project_ref } => {
            Box::new(Supabase::new(net.pinned(&[supabase::HOST]), creds.get(token)?, project_ref.clone()))
        }
    };
    let StoreConfig::Infisical { host, client_id, client_secret, project_id, environment, path, name } = &sc.store;
    let host = host.clone().unwrap_or_else(|| infisical::DEFAULT_HOST.into());
    let store = Box::new(Infisical::new(
        net.pinned(&[host.as_str()]),
        host.clone(),
        client_id.clone(),
        creds.get(client_secret)?,
        project_id.clone(),
        environment.clone(),
        path.clone(),
        name.clone(),
    ));
    let mut sinks: Vec<Box<dyn Consumer>> = Vec::new();
    for c in &sc.consumers {
        sinks.push(match c {
            ConsumerConfig::Railway { token, token_kind, project_id, environment_id, service_id, variable, .. } => {
                let kind = match token_kind.as_str() {
                    "project" => TokenKind::Project,
                    "account" => TokenKind::Account,
                    other => return Err(format!("token_kind {other:?} must be project or account")),
                };
                Box::new(Railway::new(
                    net.pinned(&[railway::HOST]),
                    consumer_name(c),
                    creds.get(token)?,
                    kind,
                    project_id.clone(),
                    environment_id.clone(),
                    service_id.clone(),
                    variable.clone(),
                ))
            }
            ConsumerConfig::Github { token, owner, repo, environment, name } => Box::new(GithubActions::new(
                net.pinned(&[github::HOST]),
                creds.get(token)?,
                owner.clone(),
                repo.clone(),
                environment.clone(),
                name.clone(),
            )),
            ConsumerConfig::Trigger { name, request, done } => Box::new(TriggerFile::new(name, request.clone(), done.clone())),
            ConsumerConfig::File { path, var } => Box::new(FileSink::new(
                path.clone(),
                match var {
                    Some(v) => Format::Env { var: v.clone() },
                    None => Format::Raw,
                },
            )),
        });
    }
    let mut checks: Vec<Box<dyn Check>> = Vec::new();
    for c in &sc.checks {
        let host = host_of(&c.url).ok_or_else(|| format!("can't read a host from {}", c.url))?;
        checks.push(Box::new(HttpCheck::new(net.pinned(&[host]), c.url.clone(), c.status)));
    }
    Ok(Built { issuer, store, sinks, checks })
}

fn engine(app: &App, name: &str, net: &dyn Network, fk: &[u8; 32]) -> Result<Engine, String> {
    let sc = app.config.secret.get(name).ok_or_else(|| format!("no secret called {name} in the config"))?;
    let built = build(sc, &app.creds, net)?;
    Ok(Engine::new(name, built.issuer, built.store, built.sinks, FingerprintKey::from_bytes(*fk), sc.policy()?)
        .with_checks(built.checks))
}

/// What a command printed, and how it should exit.
#[derive(Debug, Default)]
pub struct Out {
    pub lines: Vec<String>,
    pub errors: usize,
    /// Something only a person can fix: a hold, a foreign key, a tripwire.
    pub needs_human: bool,
}

impl Out {
    fn say(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
    }

    fn error(&mut self, line: impl Into<String>) {
        self.errors += 1;
        self.lines.push(format!("error: {}", line.into()));
    }

    fn human(&mut self, line: impl Into<String>) {
        self.needs_human = true;
        self.lines.push(format!("ALARM: {}", line.into()));
    }

    /// 0 fine, 1 something failed, 3 a person needs to look. systemd's
    /// OnFailure= fires on anything but 0.
    pub fn code(&self) -> u8 {
        if self.needs_human {
            3
        } else if self.errors > 0 {
            1
        } else {
            0
        }
    }

    fn fail(mut self, line: impl Into<String>) -> Self {
        self.error(line);
        self
    }
}

/// A line per new audit entry. The journal keeps these off the state
/// disk, so a rewritten log can be caught against them.
fn echo(e: &Entry) -> String {
    let kind = serde_json::to_value(&e.event)
        .ok()
        .and_then(|v| v.get("event").and_then(|k| k.as_str()).map(str::to_string))
        .unwrap_or_default();
    format!("audit #{} {} {} {kind}", e.seq, e.hash, e.secret)
}

struct Opened {
    ledger: Ledger,
    state: State,
    audit: AuditLog,
    fk: [u8; 32],
}

/// The checkpoint key, held to the fingerprint the signed config pins: with
/// a pin, a missing or different key is an error.
fn pinned_checkpoint_signer(app: &App) -> Result<Option<CheckpointSigner>, String> {
    let c = checkpoint_signer(&app.creds)?;
    match (&app.config.settings.audit_checkpoint_key, &c) {
        (None, _) => Ok(c),
        (Some(_), None) => Err(format!(
            "the config pins an audit checkpoint key but the {AUDIT_PQ_KEY} credential isn't there"
        )),
        (Some(fp), Some(k)) if fp.trim().eq_ignore_ascii_case(&hex::encode(k.public_key().fingerprint())) => Ok(c),
        (Some(fp), Some(k)) => Err(format!(
            "the {AUDIT_PQ_KEY} credential (fingerprint {}) isn't the checkpoint key the config pins ({fp})",
            hex::encode(k.public_key().fingerprint())
        )),
    }
}

fn open(app: &App) -> Result<Opened, String> {
    open_with(app, false)
}

fn open_with(app: &App, adopt: bool) -> Result<Opened, String> {
    let fk = app.creds.key32(FINGERPRINT_KEY)?;
    let signer = AuditSigner::from_seed(app.creds.key32(AUDIT_KEY)?);
    let public = signer.public_key();
    let mut ledger = Ledger::open(app.config.state_dir()).map_err(|e| e.to_string())?;
    let (state, mut audit) = ledger.load(Some(signer)).map_err(|e| e.to_string())?;
    audit
        .verify_signed(&public)
        .map_err(|e| format!("the audit log doesn't verify against this host's audit key: {e}"))?;
    if let Some(c) = pinned_checkpoint_signer(app)? {
        audit
            .verify_checkpoints(c.public_key())
            .map_err(|e| format!("the audit log's checkpoints don't verify against this host's checkpoint key: {e}"))?;
        if app.config.settings.audit_checkpoint_key.is_some() && !adopt && audit.uncovered() > MAX_UNCOVERED {
            let has_any = audit.entries().iter().any(|e| matches!(e.event, countersign_core::audit::Event::Checkpoint { .. }));
            return Err(if has_any {
                format!(
                    "the audit log has {} entries after its last checkpoint (the limit is {MAX_UNCOVERED}): the log may have been rewritten after that checkpoint. Compare it with the checkpoint lines you recorded off this host (`audit verify --expect-checkpoint`); don't adopt it",
                    audit.uncovered()
                )
            } else {
                format!(
                    "the audit log has {} entries and no checkpoint: checkpoints may have been stripped. Only if this log predates checkpoints, compare its head with the journal's last `audit #` line and adopt it with `countersign audit checkpoint-now SEQ:HASH`",
                    audit.uncovered()
                )
            });
        }
        audit = audit.with_checkpointer(c);
    }
    Ok(Opened { ledger, state, audit, fk })
}

fn others_known(state: &State, name: &str, sc: &SecretConfig) -> BTreeSet<KeyId> {
    let mut known: BTreeSet<KeyId> =
        state.secrets.iter().filter(|(n, _)| n.as_str() != name).flat_map(|(_, s)| Engine::known_keys(s)).collect();
    known.extend(sc.ignore_keys.iter().map(|k| KeyId(k.clone())));
    known
}

/// What a run should do.
pub enum Run {
    /// Rotate whatever is due, advance whatever is in flight.
    Tick,
    /// Start a rotation of this secret now, due or not.
    Rotate(String),
    /// Rotate these secrets now and revoke the old keys as soon as the new
    /// ones are verified. For a leak.
    Burn(Vec<String>),
}

pub fn run(app: &App, net: &dyn Network, now: u64, what: Run) -> Out {
    let mut out = Out::default();
    let Opened { mut ledger, mut state, mut audit, fk } = match open(app) {
        Ok(o) => o,
        Err(e) => {
            out.needs_human = e.contains("audit log");
            return out.fail(e);
        }
    };
    for (name, st) in &state.secrets {
        if !app.config.secret.contains_key(name) && st.in_flight.is_some() {
            out.human(format!("{name} has a rotation in flight but is no longer in the config"));
        }
    }
    let (targets, force, burn) = match what {
        Run::Tick => (app.config.order(), false, false),
        Run::Rotate(n) => (vec![n], true, false),
        Run::Burn(names) => (names, true, true),
    };
    for name in targets {
        let Some(sc) = app.config.secret.get(&name) else {
            out.error(format!("no secret called {name} in the config"));
            continue;
        };
        let mut engine = match engine(app, &name, net, &fk) {
            Ok(e) => e,
            Err(e) => {
                out.error(format!("{name}: {e}"));
                continue;
            }
        };
        let mut st = state.secrets.get(&name).cloned().unwrap_or_default();
        if st.current.is_none() && st.in_flight.is_none() {
            out.error(format!("{name} isn't set up yet: run `countersign init {name}` to adopt the key that's live today"));
            continue;
        }
        let others = others_known(&state, &name, sc);
        if burn {
            engine.request_burn(&mut st);
        }
        let mut echoed = Vec::new();
        let result = {
            let mut checkpoint = |s: &SecretState, a: &AuditLog| -> Result<(), String> {
                let new = ledger.save(&mut state, Some((&name, s)), a).map_err(|e| e.to_string())?;
                echoed.extend(new.iter().map(echo));
                Ok(())
            };
            engine.run(now, &mut st, &mut audit, &others, force, &mut checkpoint)
        };
        out.lines.extend(echoed);
        let mut held_alarmed = false;
        match result {
            Ok(report) => {
                for a in &report.alarms {
                    held_alarmed |= matches!(a, Alarm::Held { .. });
                    out.human(text::alarm(a));
                }
                if report.started {
                    out.say(format!("{name}: rotation started"));
                }
                if let Some(p) = &report.finished {
                    out.say(format!("{name}: {}", text::phase(p, now)));
                }
            }
            Err(e) => {
                let drift = matches!(e, EngineError::StoreDrift { .. });
                out.error(format!("{name}: {e}"));
                if drift {
                    out.human(format!(
                        "{name}: the store was changed outside Countersign. Check it, then `init` again or put the old value back"
                    ));
                }
                if matches!(e, EngineError::Checkpoint(_)) {
                    return out;
                }
            }
        }
        if let Some(rot) = &st.in_flight
            && let Phase::Held { reason } = &rot.phase
            && !held_alarmed
        {
            out.human(format!("{name} is held: {}", text::hold(reason)));
        }
        state.secrets.insert(name.clone(), st);
        if let Err(e) = ledger.save(&mut state, None, &audit) {
            return out.fail(e.to_string());
        }
    }
    match audit.checkpoint_if_due(now, CHECKPOINT_EVERY) {
        Ok(true) => match ledger.save(&mut state, None, &audit) {
            Ok(new) => out.lines.extend(new.iter().map(echo)),
            Err(e) => return out.fail(e.to_string()),
        },
        Ok(false) => {}
        Err(e) => out.error(format!("audit checkpoint: {e}")),
    }
    out
}

/// Add the first checkpoint: once, to adopt a log that predates checkpoints.
/// `expect_head` is `SEQ:HASH` of the log's last entry as the journal
/// recorded it, so the operator compares before signing. A log that already
/// has a checkpoint is never adopted this way.
pub fn audit_checkpoint_now(app: &App, now: u64, expect_head: &str) -> Out {
    let mut out = Out::default();
    let Opened { mut ledger, mut state, mut audit, .. } = match open_with(app, true) {
        Ok(o) => o,
        Err(e) => return out.fail(e),
    };
    if audit.entries().iter().any(|e| matches!(e.event, countersign_core::audit::Event::Checkpoint { .. })) {
        out.needs_human = true;
        return out.fail("the log already has a checkpoint, so it isn't adopted again: compare it with your off-host checkpoint lines instead");
    }
    match (audit.head(), expect_head.split_once(':')) {
        (Some(h), Some((seq, hash))) if seq.parse::<u64>().ok() == Some(h.seq) && hash.trim().eq_ignore_ascii_case(&h.hash) => {}
        (Some(h), _) => {
            out.needs_human = true;
            return out.fail(format!(
                "the log's head is #{} {}, not what you gave; compare with the journal before adopting",
                h.seq, h.hash
            ));
        }
        (None, _) => return out.fail("the log is empty; nothing to adopt"),
    }
    match audit.checkpoint_now(now) {
        Ok(true) => {}
        Ok(false) => return out.fail(format!("no checkpoint added: the log is empty, already ends in one, or there is no {AUDIT_PQ_KEY} credential")),
        Err(e) => return out.fail(format!("audit checkpoint: {e}")),
    }
    match ledger.save(&mut state, None, &audit) {
        Ok(new) => out.lines.extend(new.iter().map(echo)),
        Err(e) => return out.fail(e.to_string()),
    }
    out.say("checkpoint added; write its line (audit #SEQ HASH) down off this host for `audit verify --expect-checkpoint`");
    out
}

/// Record the key that's live today as the starting point for `secret`.
pub fn init(app: &App, net: &dyn Network, now: u64, secret: &str, key_id: Option<String>) -> Out {
    let mut out = Out::default();
    let Opened { mut ledger, mut state, mut audit, fk } = match open(app) {
        Ok(o) => o,
        Err(e) => return out.fail(e),
    };
    let mut engine = match engine(app, secret, net, &fk) {
        Ok(e) => e,
        Err(e) => return out.fail(e),
    };
    let mut st = state.secrets.get(secret).cloned().unwrap_or_default();
    match engine.adopt(now, &mut st, &mut audit, key_id.map(KeyId)) {
        Ok(k) => out.say(format!("{secret}: adopted {} ({}); first rotation in {}", k.key_id, k.fingerprint, text::span(engine.policy().every_secs))),
        Err(e) => return out.fail(format!("{secret}: {e}")),
    }
    if let Err(e) = audit.checkpoint_if_due(now, CHECKPOINT_EVERY) {
        out.error(format!("audit checkpoint: {e}"));
    }
    match ledger.save(&mut state, Some((secret, &st)), &audit) {
        Ok(new) => out.lines.extend(new.iter().map(echo)),
        Err(e) => return out.fail(e.to_string()),
    }
    out
}

pub fn resolve(app: &App, net: &dyn Network, now: u64, secret: &str, how: Resolution) -> Out {
    let mut out = Out::default();
    let Opened { mut ledger, mut state, mut audit, fk } = match open(app) {
        Ok(o) => o,
        Err(e) => return out.fail(e),
    };
    let mut engine = match engine(app, secret, net, &fk) {
        Ok(e) => e,
        Err(e) => return out.fail(e),
    };
    let mut st = state.secrets.get(secret).cloned().unwrap_or_default();
    let step = engine.resolve(now, &mut st, &mut audit, how);
    if let Err(e) = audit.checkpoint_if_due(now, CHECKPOINT_EVERY) {
        out.error(format!("audit checkpoint: {e}"));
    }
    match ledger.save(&mut state, Some((secret, &st)), &audit) {
        Ok(new) => out.lines.extend(new.iter().map(echo)),
        Err(e) => return out.fail(e.to_string()),
    }
    match step {
        Ok(Step::Waiting) => out.say(format!("{secret}: draining again; the next tick watches the meter")),
        Ok(_) => out.say(format!(
            "{secret}: {}",
            st.in_flight.as_ref().map(|r| text::phase(&r.phase, now)).unwrap_or_else(|| "closed".into())
        )),
        Err(e) => out.error(format!("{secret}: {e}")),
    }
    out
}

/// Where each secret stands. Reads state without the lock, so it works
/// while a run is going.
pub fn status(app: &App, now: u64) -> Out {
    let mut out = Out::default();
    let path = app.config.state_dir().join("state.json");
    let state = match fs::read_to_string(&path) {
        Ok(t) => match State::from_json(&t) {
            Ok(s) => s,
            Err(e) => return out.fail(format!("{}: {e}", path.display())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => State::new(),
        Err(e) => return out.fail(format!("{}: {e}", path.display())),
    };
    for name in app.config.order() {
        let sc = &app.config.secret[&name];
        let Some(st) = state.secrets.get(&name) else {
            out.say(format!("{name}: not set up; run `countersign init {name}`"));
            continue;
        };
        let current = st.current.as_ref().map(|k| format!("{} ({})", k.key_id, k.fingerprint)).unwrap_or_else(|| "none".into());
        out.say(format!("{name}: generation {}, live key {current}", st.generation));
        match &st.in_flight {
            Some(rot) => {
                if matches!(rot.phase, Phase::Held { .. }) {
                    out.needs_human = true;
                }
                out.say(format!("  in flight since {} ago: {}", text::span(now.saturating_sub(rot.started)), text::phase(&rot.phase, now)));
            }
            None => {
                let every = sc.policy().map(|p| p.every_secs).unwrap_or(0);
                if let Some(last) = st.last_rotated {
                    let next = (last + every).saturating_sub(now);
                    out.say(format!("  last rotated {} ago, next in {}", text::span(now.saturating_sub(last)), text::span(next)));
                }
            }
        }
        if st.burn_requested {
            out.say("  burn requested; runs on the next tick");
        }
    }
    if let Some(head) = &state.audit_head {
        out.say(format!("audit log: {} entries, head {}", head.seq + 1, head.hash));
    }
    out
}

/// What `audit verify` checks against. Keys you wrote down at setup beat
/// this host's own.
#[derive(Default)]
pub struct VerifyArgs<'a> {
    pub pubkey: Option<&'a str>,
    /// A file with the base64 checkpoint key, or `-` for stdin (the
    /// sandbox can't read your home directory).
    pub pq_pubkey: Option<&'a str>,
    /// `SEQ:HASH` of a checkpoint recorded off this host (from the journal
    /// line `audit #SEQ HASH audit checkpoint`).
    pub expect_checkpoint: Option<&'a str>,
}

/// Check the audit log: the chain, the head the state file recorded, every
/// Ed25519 signature and every checkpoint.
pub fn audit_verify(app: &App, args: &VerifyArgs) -> Out {
    let mut out = Out::default();
    let mut ledger = match Ledger::open(app.config.state_dir()) {
        Ok(l) => l,
        Err(e) => return out.fail(e.to_string()),
    };
    let (_, audit) = match ledger.load(None) {
        Ok(x) => x,
        Err(e) => {
            out.needs_human = true;
            return out.fail(format!("audit log is broken: {e}"));
        }
    };
    let (key, source) = match args.pubkey {
        Some(hex) => match hex::decode(hex.trim()).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) {
            Some(k) => (k, "the key you gave"),
            None => return out.fail("--pubkey must be 64 hex characters"),
        },
        None => match app.creds.key32(AUDIT_KEY) {
            Ok(seed) => (AuditSigner::from_seed(seed).public_key(), "this host's own audit key"),
            Err(e) => return out.fail(e),
        },
    };
    match audit.verify_signed(&key) {
        Ok(()) => {
            out.say(format!("audit log OK: {} entries, every one signed by {source}", audit.entries().len()));
            if args.pubkey.is_none() {
                out.say("pass --pubkey with the key from `countersign audit-pubkey` you wrote down at setup to rule out a rewritten log");
            }
        }
        Err(e) => {
            out.needs_human = true;
            out.error(format!("audit log does not verify: {e}"));
            return out;
        }
    }
    // A checkpoint recorded off the host needs only the chain (checked
    // above), so it is compared even when no checkpoint key is available.
    if let Some(want) = args.expect_checkpoint {
        let Some((seq, hash)) = want.split_once(':').and_then(|(s, h)| s.parse::<u64>().ok().map(|s| (s, h))) else {
            return out.fail("--expect-checkpoint takes SEQ:HASH");
        };
        match audit.entries().get(seq as usize) {
            Some(e) if matches!(e.event, countersign_core::audit::Event::Checkpoint { .. }) && e.hash.eq_ignore_ascii_case(hash.trim()) => {
                out.say(format!("checkpoint #{seq} matches the one you recorded"));
            }
            _ => {
                out.needs_human = true;
                out.error(format!("checkpoint #{seq} is missing or differs from the one you recorded: the log was rewritten"));
            }
        }
    }
    let pq = match args.pq_pubkey {
        Some(src) => match read_pq_pubkey(src) {
            Ok(k) => Some((k, "the checkpoint key you gave")),
            Err(e) => return out.fail(e),
        },
        None => match pinned_checkpoint_signer(app) {
            Ok(Some(c)) => Some((c.public_key().clone(), "this host's own checkpoint key")),
            Ok(None) => None,
            Err(e) => return out.fail(e),
        },
    };
    if let (Some(fp), Some((k, _))) = (&app.config.settings.audit_checkpoint_key, &pq)
        && !fp.trim().eq_ignore_ascii_case(&hex::encode(k.fingerprint()))
    {
        out.needs_human = true;
        return out.fail("that checkpoint key isn't the one the signed config pins");
    }
    let Some((k, source)) = pq else {
        out.say("checkpoints: not checked (no checkpoint key given and none on this host)");
        return out;
    };
    match audit.verify_checkpoints(&k) {
        Ok((0, _)) if !audit.entries().is_empty() => {
            out.needs_human = true;
            out.error("checkpoints: none in a non-empty log, though a checkpoint key was given");
        }
        Ok((_, last)) => {
            let after = audit.uncovered();
            out.say(format!(
                "checkpoints OK: signed by {source}; the last is #{}, with {after} entr{} after it",
                last.map(|s| s.to_string()).unwrap_or_else(|| "none (empty log)".into()),
                if after == 1 { "y" } else { "ies" }
            ));
        }
        Err(e) => {
            out.needs_human = true;
            out.error(format!("audit log does not verify: {e}"));
        }
    }
    out
}

fn read_pq_pubkey(src: &str) -> Result<signet::PublicKey, String> {
    use base64::Engine as _;
    use std::io::Read as _;
    let mut text = String::new();
    if src == "-" {
        std::io::stdin().take(8192).read_to_string(&mut text).map_err(|e| format!("stdin: {e}"))?;
    } else {
        text = fs::read_to_string(src).map_err(|e| format!("{src}: {e}"))?;
    }
    let b = base64::engine::general_purpose::STANDARD.decode(text.trim()).map_err(|_| format!("{src} isn't base64"))?;
    signet::PublicKey::from_bytes(&b).map_err(|e| format!("{src}: {e}"))
}

/// Read-only checks against every provider: credentials load, the issuer
/// lists keys, the store holds a value, and each consumer that can be read
/// back holds the same one. Writes nothing anywhere.
pub fn check(app: &App, net: &dyn Network) -> Out {
    let mut out = Out::default();
    match &app.signed_by {
        Some(who) => out.say(format!("config signed by {who}")),
        None => out.say("config is NOT signed (--insecure-unsigned-config)"),
    }
    out.say(format!(
        "signet trust {}, state {}, subject {}",
        app.trust.trust_dir.display(),
        app.trust.signet_state.display(),
        app.trust.subject
    ));
    match pinned_checkpoint_signer(app) {
        Ok(Some(c)) => out.say(format!(
            "audit checkpoints: on (key fingerprint {}, {})",
            hex::encode(c.public_key().fingerprint()),
            if app.config.settings.audit_checkpoint_key.is_some() {
                "pinned by the signed config"
            } else {
                "NOT pinned: set settings.audit_checkpoint_key so it can't be switched off quietly"
            }
        )),
        Ok(None) => out.say(format!(
            "audit checkpoints: OFF (no {AUDIT_PQ_KEY} credential); entries are signed with Ed25519 only"
        )),
        Err(e) => out.error(e),
    }
    let fk = match app.creds.key32(FINGERPRINT_KEY) {
        Ok(k) => FingerprintKey::from_bytes(k),
        Err(e) => return out.fail(e),
    };
    if let Err(e) = app.creds.key32(AUDIT_KEY) {
        out.error(e);
    }
    for name in app.config.order() {
        let sc = &app.config.secret[&name];
        let built = match build(sc, &app.creds, net) {
            Ok(b) => b,
            Err(e) => {
                out.error(format!("{name}: {e}"));
                continue;
            }
        };
        match built.issuer.list() {
            Ok(keys) => out.say(format!("{name}: {} lists {} keys", built.issuer.name(), keys.len())),
            Err(e) => out.error(format!("{name}: {}: {e}", built.issuer.name())),
        }
        let want = match built.store.read_current() {
            Ok(Some(v)) => {
                let fp = fk.fingerprint(&v);
                out.say(format!("{name}: {} holds {fp}", built.store.name()));
                Some(fp)
            }
            Ok(None) => {
                out.error(format!("{name}: {} holds no value", built.store.name()));
                None
            }
            Err(e) => {
                out.error(format!("{name}: {}: {e}", built.store.name()));
                None
            }
        };
        for sink in &built.sinks {
            match (sink.read_back(&fk), &want) {
                (Ok(Some(fp)), Some(w)) if &fp == w => out.say(format!("{name}: {} matches the store", sink.name())),
                (Ok(Some(fp)), _) => out.error(format!("{name}: {} holds {fp}, not what the store holds", sink.name())),
                (Ok(None), _) => out.say(format!(
                    "{name}: {} can't be read back (write-only by design, or empty); nothing to compare, which is fine",
                    sink.name()
                )),
                (Err(e), _) => out.error(format!("{name}: {}: {e}", sink.name())),
            }
        }
        for c in &built.checks {
            match c.check() {
                Ok(h) => out.say(format!("{name}: {}: {h:?}", c.name())),
                Err(e) => out.error(format!("{name}: {}: {e}", c.name())),
            }
        }
    }
    if out.errors == 0 {
        out.say("everything Countersign needs is reachable");
    }
    out
}

/// Make `dir` (mode 0700), or accept it if it is already a directory owned
/// by us, never a symlink.
fn key_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match fs::symlink_metadata(dir) {
        Ok(m) => {
            if !m.file_type().is_dir() {
                return Err(format!("{} exists and isn't a plain directory (a symlink?)", dir.display()));
            }
            // SAFETY: geteuid has no preconditions.
            let me = unsafe { libc::geteuid() };
            if m.uid() != me {
                return Err(format!("{} isn't owned by the user running this", dir.display()));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", dir.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display())),
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let file = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path);
    file.and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    })
    .map_err(|e| format!("{}: {e}", path.display()))
}

/// Make the host keys in `dir`, refusing to overwrite: the fingerprint key,
/// the audit key and the audit checkpoint key (or, with `pq_only`, just the
/// checkpoint key, for a host set up before checkpoints). Prints the public
/// keys: write them down somewhere off this host.
pub fn keygen(dir: &Path, pq_only: bool) -> Out {
    let mut out = Out::default();
    if let Err(e) = key_dir(dir) {
        return out.fail(e);
    }
    if !pq_only {
        let mut audit_seed = zeroize::Zeroizing::new([0u8; 32]);
        for name in [FINGERPRINT_KEY, AUDIT_KEY] {
            let mut key = zeroize::Zeroizing::new([0u8; 32]);
            if let Err(e) = getrandom::fill(key.as_mut()) {
                return out.fail(format!("no randomness: {e}"));
            }
            let path = dir.join(name);
            if let Err(e) = write_new(&path, zeroize::Zeroizing::new(hex::encode(key.as_ref())).as_bytes(), 0o600) {
                return out.fail(e);
            }
            if name == AUDIT_KEY {
                *audit_seed = *key;
            }
            out.say(format!("wrote {}", path.display()));
        }
        let public = hex::encode(AuditSigner::from_seed(*audit_seed).public_key());
        out.say(format!("audit public key: {public}"));
        out.say("write it down off this host; `countersign audit verify --pubkey` checks the log against it");
    }
    let sk = match signet::SecretKey::generate() {
        Ok(k) => k,
        Err(e) => return out.fail(format!("no randomness: {e}")),
    };
    let path = dir.join(AUDIT_PQ_KEY);
    if let Err(e) = write_new(&path, zeroize::Zeroizing::new(hex::encode(sk.as_bytes())).as_bytes(), 0o600) {
        return out.fail(e);
    }
    out.say(format!("wrote {}", path.display()));
    let pk = match sk.public_key() {
        Ok(p) => p,
        Err(e) => return out.fail(e.to_string()),
    };
    use base64::Engine as _;
    let pub_path = dir.join(format!("{AUDIT_PQ_KEY}.pub"));
    if let Err(e) = write_new(&pub_path, format!("{}\n", base64::engine::general_purpose::STANDARD.encode(pk.as_bytes())).as_bytes(), 0o644) {
        return out.fail(e);
    }
    out.say(format!(
        "wrote {} (public; fingerprint {})",
        pub_path.display(),
        hex::encode(pk.fingerprint())
    ));
    out.say("copy that .pub file off this host; `countersign audit verify --pq-pubkey FILE` checks the checkpoints against it");
    out
}

pub fn audit_pubkey(creds: &Creds) -> Out {
    let mut out = Out::default();
    match creds.key32(AUDIT_KEY) {
        Ok(seed) => out.say(hex::encode(AuditSigner::from_seed(seed).public_key())),
        Err(e) => out.error(e),
    }
    match checkpoint_signer(creds) {
        Ok(Some(c)) => {
            use base64::Engine as _;
            out.say(format!("checkpoint key: {}", base64::engine::general_purpose::STANDARD.encode(c.public_key().as_bytes())));
        }
        Ok(None) => out.say("checkpoint key: none on this host"),
        Err(e) => out.error(e),
    }
    out
}

pub use config::DEFAULT_CONFIG;
