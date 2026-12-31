//! The config file and the credentials it names.
//!
//! The config holds no secret values. Where a provider needs one, the
//! config names a file in the credentials directory: systemd's
//! `$CREDENTIALS_DIRECTORY` (from `LoadCredentialEncrypted=`) when set, or
//! `settings.credentials_dir` for testing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use countersign_core::{Policy, SecretValue};
use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "/etc/countersign/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/countersign";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub settings: Settings,
    #[serde(default)]
    pub secret: BTreeMap<String, SecretConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub state_dir: Option<PathBuf>,
    pub credentials_dir: Option<PathBuf>,
    /// Fingerprint (64 hex) of the audit checkpoint key. When set, the
    /// `audit-pq-key` credential must exist and match, and the log must
    /// carry checkpoints. Pinning it in the signed config is what stops
    /// someone with the host from quietly turning checkpoints off.
    pub audit_checkpoint_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretConfig {
    /// Lower goes first in `tick` and `burn --all`.
    #[serde(default)]
    pub priority: u32,
    pub every: Option<String>,
    pub quiet: Option<String>,
    pub max_drain: Option<String>,
    pub blind_grace: Option<String>,
    pub tripwire: Option<String>,
    pub retry: Option<String>,
    pub verify_timeout: Option<String>,
    /// Wait for the new key's first use at the issuer before draining the
    /// old one. Needs an issuer with a usage meter (OpenRouter).
    #[serde(default)]
    pub prove_new_key: bool,
    /// Issuer key ids the census should never report, such as the
    /// management key itself if the issuer lists it.
    #[serde(default)]
    pub ignore_keys: Vec<String>,
    pub issuer: IssuerConfig,
    pub store: StoreConfig,
    #[serde(default, rename = "consumer")]
    pub consumers: Vec<ConsumerConfig>,
    #[serde(default, rename = "check")]
    pub checks: Vec<CheckConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum IssuerConfig {
    Openrouter {
        /// Credential holding the provisioning (management) key.
        management_key: String,
        limit_usd: Option<f64>,
        /// When the limit resets: "daily", "weekly" or "monthly". Unset, the
        /// limit is a total for the key's whole life.
        limit_reset: Option<String>,
        /// Optional dead-man's switch: each key expires this long after it
        /// was minted. Leave unset unless you mean it.
        expire_after: Option<String>,
        workspace_id: Option<String>,
    },
    Supabase {
        /// Credential holding a personal or fine-grained access token.
        token: String,
        project_ref: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum StoreConfig {
    Infisical {
        host: Option<String>,
        client_id: String,
        /// Credential holding the machine identity's client secret.
        client_secret: String,
        project_id: String,
        environment: String,
        #[serde(default = "root")]
        path: String,
        name: String,
    },
}

fn root() -> String {
    "/".into()
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum ConsumerConfig {
    Railway {
        name: Option<String>,
        /// Credential holding the Railway token.
        token: String,
        /// "project" (default) or "account".
        #[serde(default = "project")]
        token_kind: String,
        project_id: String,
        environment_id: String,
        service_id: String,
        variable: String,
    },
    Github {
        /// Credential holding a token that can write Actions secrets.
        token: String,
        owner: String,
        repo: String,
        environment: Option<String>,
        name: String,
    },
    File {
        path: PathBuf,
        /// Write `VAR=value` in an env file. Unset: the file holds only the value.
        var: Option<String>,
    },
    /// A workload that reloads itself from the store: Countersign drops
    /// `request` and waits for a `<id> ok` line in `done`.
    Trigger {
        name: String,
        request: PathBuf,
        done: PathBuf,
    },
}

fn project() -> String {
    "project".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckConfig {
    pub url: String,
    #[serde(default = "ok_status")]
    pub status: u16,
}

fn ok_status() -> u16 {
    200
}

/// `30s`, `15m`, `12h`, `2d`, or `0`.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(0);
    }
    let (num, mult) = match s.char_indices().last() {
        Some((i, 's')) => (&s[..i], 1),
        Some((i, 'm')) => (&s[..i], 60),
        Some((i, 'h')) => (&s[..i], 3600),
        Some((i, 'd')) => (&s[..i], 86_400),
        _ => return Err(format!("{s:?} isn't a duration; use 30s, 15m, 12h or 2d")),
    };
    num.parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| format!("{s:?} isn't a duration; use 30s, 15m, 12h or 2d"))
}

/// Prefixes real keys start with. A credential name that starts with one
/// is almost certainly a pasted secret.
const SECRET_PREFIXES: &[&str] = &["sk-", "sk_", "ghp_", "gho_", "ghs_", "github_pat_", "sb_secret_", "eyj", "xox", "rw_"];

pub fn check_credential_name(field: &str, name: &str) -> Result<(), String> {
    let lower = name.to_ascii_lowercase();
    if SECRET_PREFIXES.iter().any(|p| lower.starts_with(p)) || name.len() > 48 {
        return Err(format!(
            "{field} looks like a secret value. Put the value in a file in the credentials directory and name the file here"
        ));
    }
    if name.is_empty()
        || name.starts_with('.')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("{field} must be a credential file name: letters, digits, '-', '_' or '.'"));
    }
    Ok(())
}

impl SecretConfig {
    pub fn policy(&self) -> Result<Policy, String> {
        let mut p = Policy::every_12h();
        let set = |field: &mut u64, v: &Option<String>| -> Result<(), String> {
            if let Some(v) = v {
                *field = parse_duration(v)?;
            }
            Ok(())
        };
        set(&mut p.every_secs, &self.every)?;
        set(&mut p.quiet_secs, &self.quiet)?;
        set(&mut p.max_drain_secs, &self.max_drain)?;
        set(&mut p.blind_grace_secs, &self.blind_grace)?;
        set(&mut p.tripwire_secs, &self.tripwire)?;
        set(&mut p.retry_secs, &self.retry)?;
        set(&mut p.verify_timeout_secs, &self.verify_timeout)?;
        p.prove_new_key = self.prove_new_key;
        if p.prove_new_key && matches!(self.issuer, IssuerConfig::Supabase { .. }) {
            return Err("prove_new_key needs a usage meter, and Supabase has none".into());
        }
        if let IssuerConfig::Openrouter { limit_usd, limit_reset: Some(r), .. } = &self.issuer {
            if !matches!(r.as_str(), "daily" | "weekly" | "monthly") {
                return Err(format!("limit_reset must be daily, weekly or monthly, not {r:?}"));
            }
            if limit_usd.is_none() {
                return Err("limit_reset needs limit_usd".into());
            }
        }
        if p.quiet_secs == 0 || p.quiet_secs >= p.max_drain_secs {
            return Err("quiet must be above 0 and below max_drain".into());
        }
        if p.verify_timeout_secs == 0 || p.every_secs < 3600 {
            return Err("verify_timeout must be above 0 and every at least 1h".into());
        }
        Ok(p)
    }

    pub fn credential_names(&self) -> Vec<(&'static str, &str)> {
        let mut out = Vec::new();
        match &self.issuer {
            IssuerConfig::Openrouter { management_key, .. } => out.push(("issuer.management_key", management_key.as_str())),
            IssuerConfig::Supabase { token, .. } => out.push(("issuer.token", token.as_str())),
        }
        let StoreConfig::Infisical { client_secret, .. } = &self.store;
        out.push(("store.client_secret", client_secret.as_str()));
        for c in &self.consumers {
            match c {
                ConsumerConfig::Railway { token, .. } | ConsumerConfig::Github { token, .. } => {
                    out.push(("consumer.token", token.as_str()))
                }
                ConsumerConfig::File { .. } | ConsumerConfig::Trigger { .. } => {}
            }
        }
        out
    }
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Config = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        for (name, s) in &config.secret {
            let err = |e: String| format!("secret.{name}: {e}");
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                return Err(err("secret names may hold only letters, digits, '-' and '_'".into()));
            }
            s.policy().map_err(err)?;
            for (field, cred) in s.credential_names() {
                check_credential_name(field, cred).map_err(err)?;
            }
            if s.consumers.is_empty() {
                return Err(err("needs at least one consumer".into()));
            }
            let mut seen = BTreeSet::new();
            for c in &s.consumers {
                if let ConsumerConfig::Trigger { name, request, done } = c {
                    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
                        return Err(err("trigger names may hold only letters, digits, '-' and '_'".into()));
                    }
                    if !request.is_absolute() || !done.is_absolute() || request == done {
                        return Err(err(format!("trigger {name}: request and done must be two different absolute paths")));
                    }
                }
                let n = consumer_name(c);
                if !seen.insert(n.clone()) {
                    return Err(err(format!("two consumers are both called {n}")));
                }
            }
            for c in &s.checks {
                if !c.url.starts_with("https://") {
                    return Err(err(format!("check url {} must be https", c.url)));
                }
            }
        }
        Ok(config)
    }

    pub fn state_dir(&self) -> PathBuf {
        self.settings.state_dir.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR))
    }

    /// Secret names, lowest priority number first, then by name.
    pub fn order(&self) -> Vec<String> {
        let mut names: Vec<(&u32, &String)> = self.secret.iter().map(|(n, s)| (&s.priority, n)).collect();
        names.sort();
        names.into_iter().map(|(_, n)| n.clone()).collect()
    }
}

/// The name a consumer gets in state and the audit log.
pub fn consumer_name(c: &ConsumerConfig) -> String {
    match c {
        ConsumerConfig::Railway { name: Some(n), .. } => n.clone(),
        ConsumerConfig::Railway { service_id, variable, .. } => format!("railway:{service_id}/{variable}"),
        ConsumerConfig::Github { owner, repo, environment: Some(env), name, .. } => format!("github:{owner}/{repo}@{env}/{name}"),
        ConsumerConfig::Github { owner, repo, name, .. } => format!("github:{owner}/{repo}/{name}"),
        ConsumerConfig::File { path, var: Some(v) } => format!("file:{}#{v}", path.display()),
        ConsumerConfig::File { path, var: None } => format!("file:{}", path.display()),
        ConsumerConfig::Trigger { name, .. } => format!("trigger:{name}"),
    }
}

/// Where credential files are read from.
pub struct Creds {
    dir: PathBuf,
}

impl Creds {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `$CREDENTIALS_DIRECTORY`, else the config's `credentials_dir`.
    pub fn from_env(config: &Config) -> Result<Self, String> {
        if let Some(d) = std::env::var_os("CREDENTIALS_DIRECTORY") {
            return Ok(Self::new(d));
        }
        config
            .settings
            .credentials_dir
            .clone()
            .map(Self::new)
            .ok_or_else(|| "no credentials: run under systemd with LoadCredentialEncrypted=, or set settings.credentials_dir".into())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn get(&self, name: &str) -> Result<SecretValue, String> {
        check_credential_name("credential", name)?;
        let path = self.dir.join(name);
        let text = fs::read_to_string(&path).map_err(|e| format!("credential {name}: {e}"))?;
        let value = text.trim_end_matches(['\n', '\r']);
        if value.is_empty() {
            return Err(format!("credential {name} is empty"));
        }
        Ok(SecretValue::new(value.to_string()))
    }

    /// A 32-byte key stored as 64 hex characters.
    pub fn key32(&self, name: &str) -> Result<[u8; 32], String> {
        let v = self.get(name)?;
        let bytes = hex::decode(v.expose().trim()).map_err(|_| format!("credential {name} isn't hex"))?;
        bytes.try_into().map_err(|_| format!("credential {name} must be 32 bytes (64 hex characters)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
[secret.or]
[secret.or.issuer]
kind = "openrouter"
management_key = "openrouter-management"
[secret.or.store]
kind = "infisical"
client_id = "id"
client_secret = "infisical-secret"
project_id = "p"
environment = "prod"
name = "K"
[[secret.or.consumer]]
kind = "file"
path = "/tmp/x.env"
var = "K"
"#;

    #[test]
    fn trigger_consumer_and_proof_parse_and_are_checked() {
        let with = MIN.replace("[secret.or.issuer]", "prove_new_key = true\n[secret.or.issuer]").replace(
            "var = \"K\"\n",
            "var = \"K\"\n[[secret.or.consumer]]\nkind = \"trigger\"\nname = \"daemon\"\nrequest = \"/home/u/.myapp/rotation/reload-requested\"\ndone = \"/home/u/.myapp/rotation/reload-done\"\n",
        );
        let c = Config::parse(&with).unwrap();
        assert!(c.secret["or"].policy().unwrap().prove_new_key);
        assert_eq!(consumer_name(&c.secret["or"].consumers[1]), "trigger:daemon");

        let relative = with.replace("request = \"/home/u", "request = \"home/u");
        assert!(Config::parse(&relative).unwrap_err().contains("absolute"));
        let same = with.replace("reload-done", "reload-requested");
        assert!(Config::parse(&same).unwrap_err().contains("different"));
        let bad_name = with.replace("name = \"daemon\"", "name = \"../x\"");
        assert!(Config::parse(&bad_name).is_err());

        let supabase = "[secret.sb]\nprove_new_key = true\n[secret.sb.issuer]\nkind = \"supabase\"\ntoken = \"sb-token\"\nproject_ref = \"abcdefghijklmnop\"\n[secret.sb.store]\nkind = \"infisical\"\nclient_id = \"id\"\nclient_secret = \"infisical-secret\"\nproject_id = \"p\"\nenvironment = \"prod\"\nname = \"K\"\n[[secret.sb.consumer]]\nkind = \"file\"\npath = \"/tmp/x\"\n";
        assert!(Config::parse(supabase).unwrap_err().contains("usage meter"));
    }

    #[test]
    fn limit_reset_is_checked() {
        let with = |extra: &str| MIN.replace("management_key = \"openrouter-management\"", &format!("management_key = \"openrouter-management\"\n{extra}"));
        let ok = Config::parse(&with("limit_usd = 50.0\nlimit_reset = \"monthly\"")).unwrap();
        assert!(ok.secret["or"].policy().is_ok());
        let bad = Config::parse(&with("limit_usd = 50.0\nlimit_reset = \"yearly\"")).unwrap_err();
        assert!(bad.contains("daily, weekly or monthly"), "{bad}");
        let alone = Config::parse(&with("limit_reset = \"weekly\"")).unwrap_err();
        assert!(alone.contains("needs limit_usd"), "{alone}");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("12h"), Ok(43_200));
        assert_eq!(parse_duration("30m"), Ok(1800));
        assert_eq!(parse_duration("0"), Ok(0));
        assert!(parse_duration("12").is_err());
        assert!(parse_duration("h").is_err());
    }

    #[test]
    fn minimal_config_takes_the_12_hour_defaults() {
        let c = Config::parse(MIN).unwrap();
        let p = c.secret["or"].policy().unwrap();
        assert_eq!(p.every_secs, 12 * 3600);
        assert_eq!(p.tripwire_secs, 0);
    }

    #[test]
    fn a_pasted_secret_or_a_typo_is_refused() {
        let pasted = MIN.replace("\"openrouter-management\"", "\"sk-or-v1-0123456789abcdef\"");
        assert!(Config::parse(&pasted).unwrap_err().contains("looks like a secret value"));
        let traversal = MIN.replace("\"infisical-secret\"", "\"../../etc/shadow\"");
        assert!(Config::parse(&traversal).is_err());
        let typo = MIN.replace("var = \"K\"", "varr = \"K\"");
        assert!(Config::parse(&typo).is_err());
        let bad_policy = MIN.replace("[secret.or.issuer]", "quiet = \"30d\"\n[secret.or.issuer]");
        assert!(Config::parse(&bad_policy).unwrap_err().contains("max_drain"));
    }
}

#[cfg(test)]
mod example {
    #[test]
    fn the_shipped_example_config_parses() {
        let c = super::Config::parse(include_str!("../../../examples/config.toml")).unwrap();
        assert_eq!(c.secret["openrouter-myapp"].consumers.len(), 2);
    }
}
