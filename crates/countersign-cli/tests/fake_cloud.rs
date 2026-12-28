//! Whole runs of the real `countersign` code (config, signature check,
//! every provider, engine, ledger, signed audit log) against a fake cloud:
//! OpenRouter, Infisical, Railway, GitHub and the app's health endpoint,
//! each answering the way its API reference says it does. Every key here
//! is made up.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use countersign::app::{self, App, Network, Out, Run};
use countersign::trust::{self, Checks, SignedBy, TrustPaths};
use countersign_core::{Resolution, State};
use countersign_providers::http::{Method, Pinned, Request, Response, Transport};
use countersign_providers::time::format_rfc3339;
use crypto_box::SecretKey;
use serde_json::{Value, json};
use signet::Policy;
use signet::testutil::{sign_payload, two_of_three};

#[allow(dead_code)]
mod support;
use support::sshsig;

const T0: u64 = 1_796_000_000;
const TICK: u64 = 15 * 60;
const SECRET: &str = "openrouter-myapp";
const VAR: &str = "OPENROUTER_API_KEY";
const INITIAL: &str = "sk-or-v1-mock-initial-0000";
const SIGNER_SEED: [u8; 32] = [7; 32];
const AUDIT_SEED: [u8; 32] = [8; 32];
/// The usual signers: the human (TEST key 1) and the checker (TEST key 2).
const MAC_AND_CHECKER: &[(&str, u32)] = &[("mac", 1), ("checker", 2)];

/// TEST checkpoint key: fixed bytes, never used outside tests.
fn pq_test_key() -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha512::digest(b"countersign TEST audit-pq-key"))
}

/// A signet trust dir and state under `dir` holding `policy_toml` as v1.
fn trust_with(dir: &Path, policy_toml: &str) -> (TrustPaths, Policy) {
    let (trust_dir, signet_state) =
        signet::testutil::install(&dir.join("signet"), &[(1, policy_toml.as_bytes().to_vec(), None)]);
    let policy = Policy::parse(policy_toml.as_bytes()).unwrap();
    let t = TrustPaths { trust_dir, signet_state, subject: trust::DEFAULT_SUBJECT.into(), checks: Checks::SkipOwnershipForTests };
    (t, policy)
}

fn sign_config(dir: &Path, policy: &Policy, config: &str, generation: u64, signers: &[(&str, u32)]) {
    let env = sign_payload(policy, trust::PAYLOAD_TYPE, trust::DEFAULT_SUBJECT, config.as_bytes(), generation, None, signers);
    fs::write(dir.join("config.toml.signet"), env).unwrap();
}

struct OrKey {
    hash: String,
    secret: String,
    name: String,
    usage: f64,
    last_used: Option<u64>,
    limit: Option<f64>,
    deleted: bool,
}

impl OrKey {
    fn label(&self) -> String {
        format!("{}...{}", &self.secret[..12], &self.secret[self.secret.len() - 3..])
    }

    fn json(&self) -> Value {
        let mut v = json!({
            "hash": self.hash, "name": self.name, "label": self.label(), "disabled": false,
            "usage": self.usage, "byok_usage": 0.0, "limit": self.limit,
        });
        if let Some(t) = self.last_used {
            v["last_used_at"] = json!(format_rfc3339(t));
        }
        v
    }
}

struct Deploy {
    status: &'static str,
    created: u64,
    polls_left: u32,
    crash: bool,
    snapshot: String,
}

struct Cloud {
    now: u64,
    or_keys: Vec<OrKey>,
    infisical: Vec<String>,
    rw_vars: BTreeMap<String, String>,
    /// The value the running deployment actually uses.
    rw_live: String,
    deploys: Vec<Deploy>,
    crash_next_deploy: bool,
    gh_key: SecretKey,
    gh_sealed: Option<Vec<u8>>,
    /// An old copy of the key nobody listed, still in use.
    laptop: Option<String>,
    /// Requests the app or the laptop made with a dead key.
    rejected: u32,
    hosts: Vec<String>,
}

#[derive(Clone)]
struct FakeCloud(Rc<RefCell<Cloud>>);

fn resp(status: u16, v: Value) -> Response {
    Response::new(status, v.to_string())
}

impl FakeCloud {
    fn new() -> Self {
        let mut rw_vars = BTreeMap::new();
        rw_vars.insert(VAR.to_string(), INITIAL.to_string());
        rw_vars.insert("PORT".into(), "8080".into());
        Self(Rc::new(RefCell::new(Cloud {
            now: T0,
            or_keys: vec![OrKey {
                hash: "or-h0".into(),
                secret: INITIAL.into(),
                name: "made by hand".into(),
                usage: 1.25,
                last_used: Some(T0 - 60),
                limit: None,
                deleted: false,
            }],
            infisical: vec![INITIAL.into()],
            rw_vars,
            rw_live: INITIAL.into(),
            deploys: Vec::new(),
            crash_next_deploy: false,
            gh_key: SecretKey::from_bytes([3; 32]),
            gh_sealed: None,
            laptop: None,
            rejected: 0,
            hosts: Vec::new(),
        })))
    }

    /// The app (and the laptop, if any) each make a request.
    fn traffic(&self) {
        let mut c = self.0.borrow_mut();
        let now = c.now;
        let users: Vec<String> = std::iter::once(c.rw_live.clone()).chain(c.laptop.clone()).collect();
        for value in users {
            match c.or_keys.iter_mut().find(|k| k.secret == value && !k.deleted) {
                Some(k) => {
                    k.usage += 0.0021;
                    k.last_used = Some(now);
                }
                None => c.rejected += 1,
            }
        }
    }

    fn alive(&self, value: &str) -> bool {
        self.0.borrow().or_keys.iter().any(|k| k.secret == value && !k.deleted)
    }

    fn openrouter(c: &mut Cloud, req: &Request, path: &str, body: &Value) -> Response {
        let bearer = req.headers.iter().find(|(n, _)| n == "Authorization").map(|(_, v)| v.to_string());
        if path == "/api/v1/key" {
            let Some(secret) = bearer.and_then(|b| b.strip_prefix("Bearer ").map(str::to_string)) else {
                return resp(401, json!({}));
            };
            return match c.or_keys.iter().find(|k| k.secret == secret && !k.deleted) {
                Some(k) => resp(200, json!({ "data": { "label": k.label(), "usage": k.usage } })),
                None => resp(401, json!({ "error": { "message": "User not found." } })),
            };
        }
        if bearer.as_deref() != Some("Bearer mock-or-management") {
            return resp(401, json!({ "error": { "message": "Invalid management key" } }));
        }
        let rest = path.strip_prefix("/api/v1/keys").unwrap_or("");
        match (req.method, rest) {
            (Method::Post, "") => {
                let n = c.or_keys.len();
                let key = OrKey {
                    hash: format!("or-h{n}"),
                    secret: format!("sk-or-v1-mock-minted-{n:04}"),
                    name: body["name"].as_str().unwrap_or("").to_string(),
                    usage: 0.0,
                    last_used: None,
                    limit: body["limit"].as_f64(),
                    deleted: false,
                };
                let out = json!({ "data": key.json(), "key": key.secret });
                c.or_keys.push(key);
                resp(201, out)
            }
            (Method::Get, r) if r.starts_with('?') => {
                let keys: Vec<Value> = c.or_keys.iter().filter(|k| !k.deleted).map(OrKey::json).collect();
                resp(200, json!({ "data": keys }))
            }
            (method, r) => {
                let hash = r.trim_start_matches('/');
                let Some(k) = c.or_keys.iter_mut().find(|k| k.hash == hash && !k.deleted) else {
                    return resp(404, json!({ "error": { "message": "Key not found" } }));
                };
                match method {
                    Method::Get => resp(200, json!({ "data": k.json() })),
                    Method::Patch => {
                        k.limit = body["limit"].as_f64();
                        resp(200, json!({ "data": k.json() }))
                    }
                    Method::Delete => {
                        k.deleted = true;
                        resp(200, json!({ "deleted": true }))
                    }
                    _ => resp(405, json!({})),
                }
            }
        }
    }

    fn infisical(c: &mut Cloud, req: &Request, path: &str, body: &Value) -> Response {
        if path.starts_with("/api/v1/auth/universal-auth/login") {
            return if body["clientSecret"] == "mock-infisical-secret" {
                resp(200, json!({ "accessToken": "mock-infisical-token", "expiresIn": 7200 }))
            } else {
                resp(401, json!({ "message": "Invalid credentials" }))
            };
        }
        let authed = req.headers.iter().any(|(n, v)| n == "Authorization" && v.as_str() == "Bearer mock-infisical-token");
        if !authed {
            return resp(401, json!({ "message": "Token missing" }));
        }
        match req.method {
            Method::Get => {
                let n = c.infisical.len();
                let want = path.split("version=").nth(1).and_then(|v| v.parse::<usize>().ok()).unwrap_or(n);
                if want == 0 || want > n {
                    return resp(404, json!({ "message": "Secret not found" }));
                }
                resp(200, json!({ "secret": { "secretKey": VAR, "secretValue": c.infisical[want - 1], "version": want } }))
            }
            Method::Patch => {
                c.infisical.push(body["secretValue"].as_str().unwrap_or("").to_string());
                resp(200, json!({ "secret": { "version": c.infisical.len() } }))
            }
            _ => resp(405, json!({})),
        }
    }

    fn railway(c: &mut Cloud, req: &Request, body: &Value) -> Response {
        let authed = req.headers.iter().any(|(n, v)| n == "Project-Access-Token" && v.as_str() == "mock-railway-token");
        if !authed {
            return resp(200, json!({ "errors": [{ "message": "Not Authorized" }], "data": null }));
        }
        let q = body["query"].as_str().unwrap_or("");
        let vars = &body["variables"];
        if q.contains("variableUpsert") {
            let input = &vars["input"];
            assert_eq!(input["skipDeploys"], true, "writes must not deploy by themselves");
            c.rw_vars.insert(input["name"].as_str().unwrap().into(), input["value"].as_str().unwrap().into());
            resp(200, json!({ "data": { "variableUpsert": true } }))
        } else if q.contains("variables(") {
            resp(200, json!({ "data": { "variables": c.rw_vars } }))
        } else if q.contains("serviceInstanceRedeploy") {
            let crash = std::mem::take(&mut c.crash_next_deploy);
            let snapshot = c.rw_vars[VAR].clone();
            c.deploys.push(Deploy { status: "BUILDING", created: c.now, polls_left: 2, crash, snapshot });
            resp(200, json!({ "data": { "serviceInstanceRedeploy": true } }))
        } else if q.contains("deployments(") {
            let Some(d) = c.deploys.last_mut() else {
                return resp(200, json!({ "data": { "deployments": { "edges": [] } } }));
            };
            if d.status == "BUILDING" {
                if d.polls_left > 0 {
                    d.polls_left -= 1;
                } else if d.crash {
                    d.status = "CRASHED";
                } else {
                    d.status = "SUCCESS";
                }
            }
            let (status, created) = (d.status, d.created);
            if status == "SUCCESS" {
                c.rw_live = c.deploys.last().unwrap().snapshot.clone();
            }
            let node = json!({ "id": format!("d{}", c.deploys.len()), "status": status, "createdAt": format_rfc3339(created) });
            resp(200, json!({ "data": { "deployments": { "edges": [{ "node": node }] } } }))
        } else {
            resp(400, json!({ "errors": [{ "message": "unknown query" }] }))
        }
    }

    fn github(c: &mut Cloud, req: &Request, path: &str, body: &Value) -> Response {
        let authed = req.headers.iter().any(|(n, v)| n == "Authorization" && v.as_str() == "Bearer mock-gh-token");
        if !authed {
            return resp(401, json!({ "message": "Bad credentials" }));
        }
        match (req.method, path) {
            (Method::Get, "/repos/acme/myapp/actions/secrets/public-key") => {
                resp(200, json!({ "key_id": "kid-1", "key": B64.encode(c.gh_key.public_key().as_bytes()) }))
            }
            (Method::Put, "/repos/acme/myapp/actions/secrets/OPENROUTER_API_KEY") => {
                assert_eq!(body["key_id"], "kid-1");
                c.gh_sealed = Some(B64.decode(body["encrypted_value"].as_str().unwrap()).unwrap());
                resp(201, json!({}))
            }
            _ => resp(404, json!({ "message": "Not Found" })),
        }
    }

    fn github_value(&self) -> Option<String> {
        let c = self.0.borrow();
        let sealed = c.gh_sealed.as_ref()?;
        Some(String::from_utf8(c.gh_key.unseal(sealed).unwrap()).unwrap())
    }
}

impl Transport for FakeCloud {
    fn send(&self, req: Request) -> Result<Response, countersign_core::ProviderError> {
        let mut c = self.0.borrow_mut();
        let host = req.host().unwrap_or("").to_string();
        c.hosts.push(host.clone());
        let path = req.path().to_string();
        let body: Value = req.body.as_ref().and_then(|b| serde_json::from_str(b).ok()).unwrap_or(Value::Null);
        Ok(match host.as_str() {
            "openrouter.ai" => Self::openrouter(&mut c, &req, &path, &body),
            "us.infisical.com" => Self::infisical(&mut c, &req, &path, &body),
            "backboard.railway.com" => Self::railway(&mut c, &req, &body),
            "api.github.com" => Self::github(&mut c, &req, &path, &body),
            "myapp.example" => {
                let live = c.rw_live.clone();
                if c.or_keys.iter().any(|k| k.secret == live && !k.deleted) {
                    resp(200, json!({ "ok": true }))
                } else {
                    resp(503, json!({ "ok": false }))
                }
            }
            other => panic!("request to {other} got past the pin"),
        })
    }
}

impl Network for FakeCloud {
    fn pinned(&self, hosts: &[&str]) -> Rc<dyn Transport> {
        Rc::new(Pinned::new(self.clone(), hosts))
    }
}

struct Rig {
    dir: PathBuf,
    cloud: FakeCloud,
    app: App,
    trust: TrustPaths,
    policy: Policy,
    now: u64,
}

fn config_text(dir: &Path) -> String {
    format!(
        r#"[settings]
state_dir = "{d}/state"
credentials_dir = "{d}/creds"

[secret.openrouter-myapp]
priority = 1

[secret.openrouter-myapp.issuer]
kind = "openrouter"
management_key = "openrouter-management"
limit_usd = 25.0

[secret.openrouter-myapp.store]
kind = "infisical"
client_id = "mock-client"
client_secret = "infisical-secret"
project_id = "proj-1"
environment = "prod"
path = "/myapp"
name = "OPENROUTER_API_KEY"

[[secret.openrouter-myapp.consumer]]
kind = "railway"
name = "railway:myapp"
token = "railway-token"
project_id = "p1"
environment_id = "e1"
service_id = "s1"
variable = "OPENROUTER_API_KEY"

[[secret.openrouter-myapp.consumer]]
kind = "github"
token = "github-token"
owner = "acme"
repo = "myapp"
name = "OPENROUTER_API_KEY"

[[secret.openrouter-myapp.consumer]]
kind = "file"
path = "{d}/app.env"
var = "OPENROUTER_API_KEY"

[[secret.openrouter-myapp.check]]
url = "https://myapp.example/health"
"#,
        d = dir.display()
    )
}

fn rig(name: &str) -> Rig {
    let dir = std::env::temp_dir().join(format!("countersign-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let creds = dir.join("creds");
    fs::create_dir_all(&creds).unwrap();
    for (file, value) in [
        ("openrouter-management", "mock-or-management".to_string()),
        ("infisical-secret", "mock-infisical-secret".to_string()),
        ("railway-token", "mock-railway-token".to_string()),
        ("github-token", "mock-gh-token".to_string()),
        (app::FINGERPRINT_KEY, hex::encode([4u8; 32])),
        (app::AUDIT_KEY, hex::encode(AUDIT_SEED)),
        (app::AUDIT_PQ_KEY, pq_test_key()),
    ] {
        fs::write(creds.join(file), format!("{value}\n")).unwrap();
    }
    fs::write(dir.join("app.env"), format!("PORT=8080\n{VAR}={INITIAL}\n")).unwrap();
    let config = config_text(&dir);
    fs::write(dir.join("config.toml"), &config).unwrap();
    let (trust, policy) = trust_with(&dir, &two_of_three(trust::NAMESPACE, 1, &[trust::PAYLOAD_TYPE]));
    sign_config(&dir, &policy, &config, 1, MAC_AND_CHECKER);
    let app = app::load(&dir.join("config.toml"), &trust, false, T0).expect("signed config loads");
    Rig { dir, cloud: FakeCloud::new(), app, trust, policy, now: T0 }
}

impl Rig {
    fn state(&self) -> State {
        State::from_json(&fs::read_to_string(self.dir.join("state/state.json")).unwrap()).unwrap()
    }

    fn init(&mut self) {
        let out = app::init(&self.app, &self.cloud, self.now, SECRET, None);
        assert_eq!(out.code(), 0, "{:#?}", out.lines);
    }

    /// One timer tick: 15 minutes pass, traffic flows, then the real run.
    fn tick(&mut self, what: Run) -> Out {
        self.now += TICK;
        self.cloud.0.borrow_mut().now = self.now;
        self.cloud.traffic();
        app::run(&self.app, &self.cloud, self.now, what)
    }

    /// Tick until no rotation is in flight, or one is held.
    fn settle(&mut self, max: usize) -> Vec<Out> {
        let mut outs = Vec::new();
        for _ in 0..max {
            let out = self.tick(Run::Tick);
            let held = out.needs_human;
            outs.push(out);
            let st = &self.state().secrets[SECRET];
            if st.in_flight.is_none() || held {
                return outs;
            }
        }
        panic!("didn't settle in {max} ticks");
    }

    fn file_value(&self) -> String {
        let text = fs::read_to_string(self.dir.join("app.env")).unwrap();
        text.lines().find_map(|l| l.strip_prefix("OPENROUTER_API_KEY=")).unwrap().to_string()
    }

    fn no_secret_on_disk(&self) {
        for f in ["state/state.json", "state/audit.jsonl"] {
            let text = fs::read_to_string(self.dir.join(f)).unwrap();
            assert!(!text.contains("sk-or-v1-mock"), "{f} holds a key value");
            assert!(!text.contains("mock-or-management") && !text.contains("mock-railway-token"), "{f} holds a credential");
        }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_full_rotation_moves_every_consumer_and_revokes_the_old_key_on_proof() {
    let mut r = rig("happy");
    r.init();
    assert_eq!(r.state().secrets[SECRET].current.as_ref().unwrap().key_id.0, "or-h0", "found by its masked label");

    let first = r.tick(Run::Rotate(SECRET.into()));
    assert_eq!(first.code(), 0, "{:#?}", first.lines);
    assert!(first.lines.iter().any(|l| l.starts_with("audit #") && l.ends_with("rotation_started")));
    let new = r.cloud.0.borrow().or_keys[1].secret.clone();
    assert_eq!(r.cloud.0.borrow().or_keys[1].limit, Some(25.0));
    assert!(r.cloud.alive(INITIAL), "the old key stays alive while the deploy rolls out");

    let outs = r.settle(30);
    assert!(outs.iter().all(|o| o.code() == 0), "{:#?}", outs.last().unwrap().lines);

    let c = r.cloud.0.borrow();
    assert_eq!(c.rw_live, new, "the app runs on the new key");
    assert_eq!(c.rw_vars["PORT"], "8080", "other variables untouched");
    assert_eq!(c.infisical.last().unwrap(), &new);
    assert!(c.or_keys[0].deleted, "old key revoked");
    assert_eq!(c.rejected, 0, "no request ever hit a dead key");
    assert!(c.hosts.iter().all(|h| ["openrouter.ai", "us.infisical.com", "backboard.railway.com", "api.github.com", "myapp.example"].contains(&h.as_str())));
    drop(c);
    assert_eq!(r.cloud.github_value().as_deref(), Some(new.as_str()));
    assert_eq!(r.file_value(), new);

    let st = &r.state().secrets[SECRET];
    assert_eq!((st.generation, st.current.as_ref().unwrap().key_id.0.as_str()), (1, "or-h1"));
    let pubkey = hex::encode(countersign_core::audit::AuditSigner::from_seed(AUDIT_SEED).public_key());
    let verified = app::audit_verify(&r.app, &app::VerifyArgs { pubkey: Some(&pubkey), ..Default::default() });
    assert_eq!(verified.code(), 0, "{:#?}", verified.lines);
    assert!(verified.lines.iter().any(|l| l.starts_with("checkpoints OK")), "{:#?}", verified.lines);
    r.no_secret_on_disk();
    let status = app::status(&r.app, r.now);
    assert!(status.lines.iter().any(|l| l.contains("generation 1, live key or-h1")), "{:#?}", status.lines);

    // Twelve hours later the timer rotates on its own.
    for _ in 0..(12 * 4) {
        r.tick(Run::Tick);
    }
    r.settle(30);
    assert_eq!(r.state().secrets[SECRET].generation, 2);
    assert!(r.cloud.0.borrow().or_keys[1].deleted);
    assert_eq!(r.cloud.0.borrow().rejected, 0);
}

#[test]
fn a_crashed_deploy_rolls_back_and_the_app_never_notices() {
    let mut r = rig("crash");
    r.init();
    r.cloud.0.borrow_mut().crash_next_deploy = true;
    r.tick(Run::Rotate(SECRET.into()));
    r.settle(30);
    let c = r.cloud.0.borrow();
    assert!(c.or_keys[1].deleted, "the new key is deleted");
    assert!(!c.or_keys[0].deleted, "the old key lives on");
    assert_eq!(c.rw_vars[VAR], INITIAL, "Railway restored");
    assert_eq!(c.infisical.last().unwrap(), INITIAL, "store restored");
    assert_eq!(c.rw_live, INITIAL);
    assert_eq!(c.rejected, 0);
    drop(c);
    assert_eq!(r.file_value(), INITIAL, "file restored");
    assert_eq!(r.cloud.github_value().as_deref(), Some(INITIAL), "GitHub restored");
    let st = &r.state().secrets[SECRET];
    assert_eq!(st.current.as_ref().unwrap().key_id.0, "or-h0");
    assert!(st.last_failed.is_some());
}

#[test]
fn a_copy_nobody_listed_holds_the_rotation_until_a_person_decides() {
    let mut r = rig("stray");
    r.init();
    r.cloud.0.borrow_mut().laptop = Some(INITIAL.into());
    r.tick(Run::Rotate(SECRET.into()));
    let outs = r.settle(60);
    let last = outs.last().unwrap();
    assert_eq!(last.code(), 3, "{:#?}", last.lines);
    assert!(last.lines.iter().any(|l| l.starts_with("ALARM:") && l.contains("Something unlisted has a copy")));
    assert!(r.cloud.alive(INITIAL), "never revoked on a guess");
    assert_eq!(r.cloud.0.borrow().rejected, 0);
    assert_eq!(app::status(&r.app, r.now).code(), 3);

    // The person decides the laptop copy should die.
    let out = app::resolve(&r.app, &r.cloud, r.now, SECRET, Resolution::Revoke);
    assert_eq!(out.code(), 0, "{:#?}", out.lines);
    assert!(!r.cloud.alive(INITIAL));
    assert!(r.state().secrets[SECRET].in_flight.is_none());
    r.cloud.traffic();
    assert_eq!(r.cloud.0.borrow().rejected, 1, "only the laptop is cut off");
}

#[test]
fn burn_revokes_the_old_key_as_soon_as_the_new_one_is_live() {
    let mut r = rig("burn");
    r.init();
    r.cloud.0.borrow_mut().laptop = Some(INITIAL.into());
    r.tick(Run::Burn(vec![SECRET.into()]));
    r.settle(30);
    assert!(!r.cloud.alive(INITIAL), "a leak doesn't wait for the drain");
    assert_eq!(r.state().secrets[SECRET].generation, 1);
}

#[test]
fn a_key_made_by_hand_at_the_issuer_raises_an_alarm_once() {
    let mut r = rig("census");
    r.init();
    r.cloud.0.borrow_mut().or_keys.push(OrKey {
        hash: "or-intruder".into(),
        secret: "sk-or-v1-mock-intruder-9999".into(),
        name: "backup".into(),
        usage: 0.0,
        last_used: None,
        limit: None,
        deleted: false,
    });
    let out = r.tick(Run::Tick);
    assert_eq!(out.code(), 3);
    assert!(out.lines.iter().any(|l| l.contains("or-intruder")));
    assert_eq!(r.tick(Run::Tick).code(), 0, "reported once, not every 15 minutes");
}

#[test]
fn an_edited_config_or_audit_log_stops_everything() {
    let r = rig("tamper");
    let config = r.dir.join("config.toml");
    let edited = config_text(&r.dir).replace("myapp\"\nname", "evil\"\nname");
    fs::write(&config, &edited).unwrap();
    let err = app::load(&config, &r.trust, false, T0).err().unwrap();
    assert!(err.contains("doesn't match"), "{err}");
    // A present but bad envelope is refused even with the insecure flag.
    assert!(app::load(&config, &r.trust, true, T0).is_err(), "a bad signature is never skipped");
    fs::remove_file(r.dir.join("config.toml.signet")).unwrap();
    assert!(app::load(&config, &r.trust, false, T0).err().unwrap().contains("signet sign"));
    // The insecure flag is refused once the host has signet trust...
    assert!(app::load(&config, &r.trust, true, T0).err().unwrap().contains("refusing --insecure-unsigned-config"));
    // ...or with trust paths moved somewhere empty...
    let moved = TrustPaths { trust_dir: r.dir.join("no-trust"), signet_state: r.dir.join("no-state"), ..r.trust.clone() };
    assert!(app::load(&config, &moved, true, T0).err().unwrap().contains("--trust-dir"));
    // ...and loads unsigned only on a host with no signet trust at all (the
    // default paths, absent on a test machine).
    let defaults = TrustPaths::default();
    if !defaults.trust_dir.exists() && !defaults.signet_state.exists() {
        assert!(app::load(&config, &defaults, true, T0).unwrap().signed_by.is_none(), "only with the insecure flag");
    }

    // Signed by two automatic signers on the same host: no human, one host.
    let original = config_text(&r.dir);
    fs::write(&config, &original).unwrap();
    sign_config(&r.dir, &r.policy, &original, 2, &[("checker", 2), ("reviewer", 3)]);
    assert!(app::load(&config, &r.trust, false, T0).is_err());
    // An older generation than the one accepted is a rollback.
    sign_config(&r.dir, &r.policy, &original, 2, MAC_AND_CHECKER);
    app::load(&config, &r.trust, false, T0).expect("generation 2");
    sign_config(&r.dir, &r.policy, &original, 1, MAC_AND_CHECKER);
    assert!(app::load(&config, &r.trust, false, T0).err().unwrap().contains("rollback"));

    let mut r = rig("tamper-audit");
    r.init();
    r.tick(Run::Rotate(SECRET.into()));
    let path = r.dir.join("state/audit.jsonl");
    let log = fs::read_to_string(&path).unwrap();
    fs::write(&path, log.replacen("\"generation\":1", "\"generation\":7", 1)).unwrap();
    let out = r.tick(Run::Tick);
    assert_eq!(out.code(), 3, "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("audit")));
}

#[test]
fn check_reads_everything_and_writes_nothing() {
    let mut r = rig("check");
    r.init();
    let before = r.cloud.0.borrow().infisical.len();
    let out = app::check(&r.app, &r.cloud);
    assert_eq!(out.code(), 0, "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("railway:myapp matches the store")));
    assert!(out.lines.iter().any(|l| l.contains("config signed by checker + mac (signet")), "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("audit checkpoints: on")), "{:#?}", out.lines);
    let c = r.cloud.0.borrow();
    assert_eq!(c.infisical.len(), before);
    assert_eq!(c.or_keys.len(), 1);
    assert!(c.deploys.is_empty());
    assert!(c.gh_sealed.is_none());
}

/// A policy for the move from OpenSSH signatures: the TEST 2-of-3, plus a
/// legacy window listing these exact config bytes until `until`.
fn legacy_policy(config: &str, until: &str) -> String {
    use sha2::Digest as _;
    let sha = hex::encode(sha2::Sha512::digest(config.as_bytes()));
    format!(
        "{}[legacy_sshsig]\nuntil = \"{until}\"\n\n[[legacy_sshsig.allow]]\npayload_type = \"config\"\nsubject = \"config\"\npayload_sha512 = \"{sha}\"\nnamespace = \"countersign\"\nallowed_signer = \"ops {}\"\n",
        two_of_three(trust::NAMESPACE, 1, &[trust::PAYLOAD_TYPE]),
        sshsig::public_line(&SIGNER_SEED)
    )
}

#[test]
fn the_old_ssh_signature_works_only_for_the_listed_file_until_the_date() {
    let r = rig("legacy");
    let config_path = r.dir.join("config.toml");
    let config = config_text(&r.dir);
    fs::remove_file(r.dir.join("config.toml.signet")).unwrap();
    fs::write(r.dir.join("config.toml.sig"), sshsig::sign(&SIGNER_SEED, sshsig::NAMESPACE, config.as_bytes())).unwrap();
    // T0 is 2026-11-30; the window runs to 2027-01-15.
    let fresh = r.dir.join("fresh");
    let (trust, policy) = trust_with(&fresh, &legacy_policy(&config, "2027-01-15"));
    let app = app::load(&config_path, &trust, false, T0).expect("legacy accepted inside the window");
    assert!(matches!(app.signed_by, Some(SignedBy::LegacySshsig { .. })));
    assert!(app.signed_by.as_ref().unwrap().to_string().contains("LEGACY"));

    // Other bytes, even validly SSH-signed, are refused.
    let other = format!("{config}\n# edited\n");
    fs::write(&config_path, &other).unwrap();
    fs::write(r.dir.join("config.toml.sig"), sshsig::sign(&SIGNER_SEED, sshsig::NAMESPACE, other.as_bytes())).unwrap();
    assert!(app::load(&config_path, &trust, false, T0).is_err());
    fs::write(&config_path, &config).unwrap();
    fs::write(r.dir.join("config.toml.sig"), sshsig::sign(&SIGNER_SEED, sshsig::NAMESPACE, config.as_bytes())).unwrap();

    // Once a signet envelope has been accepted, the window is closed.
    sign_config(&r.dir, &policy, &config, 1, MAC_AND_CHECKER);
    app::load(&config_path, &trust, false, T0).expect("signet envelope");
    fs::remove_file(r.dir.join("config.toml.signet")).unwrap();
    assert!(app::load(&config_path, &trust, false, T0).err().unwrap().contains("legacy"));

    // A fresh state past the date: refused, and it stays closed even if the
    // clock goes back.
    let later = r.dir.join("later");
    let (trust, _) = trust_with(&later, &legacy_policy(&config, "2027-01-15"));
    let past = 1_800_000_000; // 2027-01-15T08:00Z, past the date
    assert!(app::load(&config_path, &trust, false, past).is_err());
    assert!(app::load(&config_path, &trust, false, T0).err().unwrap().contains("closed"));
}

#[test]
fn a_policy_that_lets_the_config_through_without_a_human_is_refused() {
    let r = rig("nohuman");
    let config = config_text(&r.dir);
    let toml = two_of_three(trust::NAMESPACE, 1, &[]) + "[[payload]]\ntype = \"config\"\n";
    let (trust, policy) = trust_with(&r.dir.join("nohuman"), &toml);
    sign_config(&r.dir, &policy, &config, 1, MAC_AND_CHECKER);
    assert!(app::load(&r.dir.join("config.toml"), &trust, false, T0).err().unwrap().contains("human"));
}

/// Re-sign the rig's config with the checkpoint key pinned, as generation 2.
fn pin_checkpoint_key(r: &mut Rig) {
    let fp = hex::encode(
        countersign_core::audit::CheckpointSigner::from_bytes(&hex::decode(pq_test_key()).unwrap())
            .unwrap()
            .public_key()
            .fingerprint(),
    );
    let config = config_text(&r.dir).replacen("[settings]\n", &format!("[settings]\naudit_checkpoint_key = \"{fp}\"\n"), 1);
    fs::write(r.dir.join("config.toml"), &config).unwrap();
    sign_config(&r.dir, &r.policy, &config, 2, MAC_AND_CHECKER);
    r.app = app::load(&r.dir.join("config.toml"), &r.trust, false, r.now).expect("pinned config loads");
}

#[test]
fn a_pinned_checkpoint_key_cannot_be_removed_swapped_or_stripped() {
    let mut r = rig("checkpoint-pin");
    pin_checkpoint_key(&mut r);
    r.init();
    assert_eq!(r.tick(Run::Tick).code(), 0);
    let check = app::check(&r.app, &r.cloud);
    assert!(check.lines.iter().any(|l| l.contains("pinned by the signed config")), "{:#?}", check.lines);
    let key_path = r.dir.join("creds").join(app::AUDIT_PQ_KEY);

    // The credential removed: every run stops.
    fs::rename(&key_path, r.dir.join("moved")).unwrap();
    let out = r.tick(Run::Tick);
    assert_ne!(out.code(), 0, "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("isn't there")), "{:#?}", out.lines);
    // Another key in its place: refused before anything else.
    use sha2::Digest as _;
    fs::write(&key_path, hex::encode(sha2::Sha512::digest(b"another TEST key"))).unwrap();
    let out = r.tick(Run::Tick);
    assert!(out.lines.iter().any(|l| l.contains("isn't the checkpoint key the config pins")), "{:#?}", out.lines);
    fs::rename(r.dir.join("moved"), &key_path).unwrap();

    // Someone who can forge Ed25519 rewrites the log without checkpoints
    // (here: re-signed with the real audit key, which is the same thing) and
    // fixes the state's head. A long uncovered log is refused.
    let mut forged = countersign_core::audit::AuditLog::new()
        .with_signer(countersign_core::audit::AuditSigner::from_seed(AUDIT_SEED));
    for i in 0..(app::MAX_UNCOVERED as u64 + 5) {
        forged.append(T0 + i, SECRET, countersign_core::audit::Event::Verified);
    }
    fs::write(r.dir.join("state/audit.jsonl"), forged.to_jsonl() + "\n").unwrap();
    let mut st = r.state();
    st.audit_head = forged.head();
    fs::write(r.dir.join("state/state.json"), st.to_json()).unwrap();
    let out = r.tick(Run::Tick);
    assert_eq!(out.code(), 3, "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("checkpoints may have been stripped")), "{:#?}", out.lines);

    // A checkpoint recorded off the host catches it too.
    let v = app::audit_verify(&r.app, &app::VerifyArgs { expect_checkpoint: Some("3:abc"), ..Default::default() });
    assert_eq!(v.code(), 3, "{:#?}", v.lines);

    // Adopting needs the head the journal recorded, and is refused for a log
    // that already has checkpoints.
    let head = forged.head().unwrap();
    assert_ne!(app::audit_checkpoint_now(&r.app, r.now, "0:abc").code(), 0);
    let adopt = app::audit_checkpoint_now(&r.app, r.now, &format!("{}:{}", head.seq, head.hash));
    assert_eq!(adopt.code(), 0, "{:#?}", adopt.lines);
    assert_ne!(app::audit_checkpoint_now(&r.app, r.now, &format!("{}:{}", head.seq + 1, head.hash)).code(), 0);
    assert_eq!(r.tick(Run::Tick).code(), 0);
    let last = r.state().audit_head.unwrap();
    let ok = app::audit_verify(
        &r.app,
        &app::VerifyArgs { expect_checkpoint: Some(&format!("{}:{}", last.seq, last.hash)), ..Default::default() },
    );
    assert_eq!(ok.code(), 0, "{:#?}", ok.lines);
}

#[test]
fn checkpoints_need_the_right_key() {
    let mut r = rig("checkpoint-key");
    r.init();
    // Swap the host's checkpoint key: the existing checkpoints no longer
    // verify, and the run refuses to go on.
    use sha2::Digest as _;
    fs::write(r.dir.join("creds").join(app::AUDIT_PQ_KEY), hex::encode(sha2::Sha512::digest(b"another TEST key"))).unwrap();
    let out = r.tick(Run::Tick);
    assert_eq!(out.code(), 3, "{:#?}", out.lines);
    assert!(out.lines.iter().any(|l| l.contains("checkpoint")), "{:#?}", out.lines);
}
