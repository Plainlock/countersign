//! The signed config: checked with signet (hybrid Ed25519 + ML-DSA-65 under a
//! k-of-n policy, pinned by root) before a byte of it is parsed.
//!
//! `config.toml.signet` beside the config is the normal case. During the move
//! from OpenSSH signatures, a config with only `config.toml.sig` is accepted
//! through signet's legacy path, and only if the pinned policy lists that
//! exact file (by SHA-512) in `[legacy_sshsig]` with an end date that hasn't
//! passed. A present but bad `.signet` never falls back to the `.sig`.

use std::path::{Path, PathBuf};

use signet::{Expect, Policy, Role, Trust};

pub const NAMESPACE: &str = "countersign";
pub const PAYLOAD_TYPE: &str = "config";
/// The envelope subject for the config. One host, one config.
pub const DEFAULT_SUBJECT: &str = "config";
pub const DEFAULT_TRUST_DIR: &str = "/etc/signet/countersign";
/// signet's state. Fixed, not from the config, because it is needed before
/// the config can be trusted. Inside the unit's StateDirectory.
pub const DEFAULT_SIGNET_STATE: &str = "/var/lib/countersign/signet";
pub const MAX_CONFIG: u64 = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checks {
    Enforce,
    #[cfg(any(test, feature = "test-util"))]
    SkipOwnershipForTests,
}

#[derive(Debug, Clone)]
pub struct TrustPaths {
    pub trust_dir: PathBuf,
    pub signet_state: PathBuf,
    pub subject: String,
    pub checks: Checks,
}

impl Default for TrustPaths {
    fn default() -> Self {
        TrustPaths {
            trust_dir: DEFAULT_TRUST_DIR.into(),
            signet_state: DEFAULT_SIGNET_STATE.into(),
            subject: DEFAULT_SUBJECT.into(),
            checks: Checks::Enforce,
        }
    }
}

impl TrustPaths {
    fn load(&self) -> Result<Trust, String> {
        let r = match self.checks {
            Checks::Enforce => Trust::load(&self.trust_dir, &self.signet_state),
            #[cfg(any(test, feature = "test-util"))]
            Checks::SkipOwnershipForTests => Trust::load_for_tests(&self.trust_dir, &self.signet_state),
        };
        r.map_err(|e| format!("signet trust ({}): {e}", self.trust_dir.display()))
    }
}

/// The config may decide where every key goes, so the policy must ask for a
/// human and two signers on distinct hosts for it, or it isn't trusted.
pub fn require_human(policy: &Policy) -> Result<(), String> {
    let t = signet::Name::new(PAYLOAD_TYPE).map_err(|e| e.to_string())?;
    let r = policy
        .payload_rule(&t)
        .ok_or_else(|| format!("the signet policy doesn't declare payload type {PAYLOAD_TYPE:?}"))?;
    if !r.require_roles.contains(&Role::Human) {
        return Err(format!("the signet policy must require a human signer for {PAYLOAD_TYPE:?}"));
    }
    if r.threshold < 2 {
        return Err(format!("the signet policy's threshold for {PAYLOAD_TYPE:?} must be at least 2"));
    }
    if policy.allow_same_host {
        return Err("the signet policy sets allow_same_host, so two signers on one box would count twice".into());
    }
    Ok(())
}

fn with_suffix(config: &Path, suffix: &str) -> PathBuf {
    let mut s = config.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub fn envelope_path(config: &Path) -> PathBuf {
    with_suffix(config, ".signet")
}

pub fn sshsig_path(config: &Path) -> PathBuf {
    with_suffix(config, ".sig")
}

/// Whether `p` exists. Only "not found" is no; any other error is an error,
/// so a file we can't look at never counts as absent.
fn present(p: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b).map_err(|e| format!("{}: {e}", path.display()))?;
    if b.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(b)
}

/// How the config was accepted, for `check` and the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedBy {
    Signet { signers: Vec<String>, generation: u64, policy_version: u64 },
    /// The legacy window, until `until` (YYYY-MM-DD).
    LegacySshsig { principal: String, until: String },
}

impl std::fmt::Display for SignedBy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignedBy::Signet { signers, generation, policy_version } => write!(
                f,
                "{} (signet, generation {generation}, policy v{policy_version})",
                signers.join(" + ")
            ),
            SignedBy::LegacySshsig { principal, until } => write!(
                f,
                "{principal} (LEGACY OpenSSH signature, accepted only until {until}; sign it with signet before then)"
            ),
        }
    }
}

/// Is there any signature file beside the config?
pub fn any_signature(config: &Path) -> Result<bool, String> {
    Ok(present(&envelope_path(config))? || present(&sshsig_path(config))?)
}

/// Check the config's signature and return the verified bytes. `now` is
/// Unix seconds (expiry, and the legacy window's end date).
pub fn open_config(config: &Path, trust: &TrustPaths, now: u64) -> Result<(Vec<u8>, SignedBy), String> {
    let t = trust.load()?;
    require_human(t.policy())?;
    let expect = Expect::new(NAMESPACE, PAYLOAD_TYPE, &trust.subject).map_err(|e| format!("subject: {e}"))?;
    let env_path = envelope_path(config);
    if present(&env_path)? {
        let v = t
            .open_files(&expect, config, &env_path, MAX_CONFIG, Some(now))
            .map_err(|e| format!("{}: {e}", env_path.display()))?;
        let generation = v.generation.ok_or("signet returned no generation for an envelope")?;
        let by = SignedBy::Signet {
            signers: v.signers.iter().map(|s| s.as_str().to_string()).collect(),
            generation,
            policy_version: v.policy_version,
        };
        return Ok((v.into_payload(), by));
    }
    // No envelope: the legacy path, which the pinned policy must allow for
    // these exact bytes.
    let sig_path = sshsig_path(config);
    let armoured = read_capped(&sig_path, 4096).map_err(|e| {
        format!(
            "{e}. The config must be signed with signet: signet sign --type {PAYLOAD_TYPE} --subject {} ... (see docs/install.md)",
            trust.subject
        )
    })?;
    let armoured = String::from_utf8(armoured).map_err(|_| format!("{} isn't text", sig_path.display()))?;
    let until = t.policy().legacy.as_ref().map(|l| l.until_text.clone()).unwrap_or_default();
    let payload = read_capped(config, MAX_CONFIG)?;
    let v = t
        .open_legacy(&expect, payload, &armoured, now)
        .map_err(|e| format!("{}: {e}", sig_path.display()))?;
    let principal = v.signers.first().map(|s| s.as_str().to_string()).unwrap_or_default();
    Ok((v.into_payload(), SignedBy::LegacySshsig { principal, until }))
}

/// Create signet's empty state (install time, as the service's user: run it
/// through `countersign-admin`). Refuses if one exists.
pub fn init_state(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    signet::init_state(dir).map_err(|e| e.to_string())
}
