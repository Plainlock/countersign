//! State and audit log on disk.
//!
//! One directory, owned by the service user, mode 0700:
//!
//! - `state.json`: replaced atomically (write, fsync, rename, fsync dir).
//! - `audit.jsonl`: append-only, fsynced after every write.
//! - `lock`: held for the whole run, so two runs never interleave.
//!
//! Neither file holds a secret value. The state file records the audit
//! log's last entry, so a log cut short is caught on the next load.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::audit::{AuditError, AuditLog, AuditSigner, Entry};
use crate::rotation::{SecretState, State};

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("another countersign run holds {0}")]
    Locked(PathBuf),
    #[error("{0} is not valid state: {1}")]
    BadState(PathBuf, String),
    #[error("{path} was written by a newer countersign (state version {found}, this build reads {supported})")]
    TooNew { path: PathBuf, found: u32, supported: u32 },
    #[error("audit log: {0}")]
    Audit(#[from] AuditError),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> LedgerError + '_ {
    move |source| LedgerError::Io { path: path.to_owned(), source }
}

pub struct Ledger {
    dir: PathBuf,
    // Held, never read: dropping it releases the lock.
    _lock: File,
    written: usize,
}

impl Ledger {
    /// Open (creating if needed) the state directory and take its lock.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, LedgerError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(io_err(&dir))?;
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .map_err(io_err(&lock_path))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(LedgerError::Locked(lock_path)),
            Err(fs::TryLockError::Error(e)) => return Err(LedgerError::Io { path: lock_path, source: e }),
        }
        Ok(Self { dir, _lock: lock, written: 0 })
    }

    pub fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }

    /// Load state and the audit log, and check they agree: the chain is
    /// intact and reaches the head the state file recorded. New entries
    /// are signed with `signer` when one is given.
    pub fn load(&mut self, signer: Option<AuditSigner>) -> Result<(State, AuditLog), LedgerError> {
        let state = self.load_state()?;
        let path = self.audit_path();
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(LedgerError::Io { path, source: e }),
        };
        let mut audit = AuditLog::from_jsonl(&text)?;
        audit.verify_against(state.audit_head.as_ref())?;
        self.written = audit.entries().len();
        if let Some(signer) = signer {
            audit = audit.with_signer(signer);
        }
        Ok((state, audit))
    }

    fn load_state(&self) -> Result<State, LedgerError> {
        let path = self.state_path();
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(State::new()),
            Err(e) => return Err(LedgerError::Io { path, source: e }),
        };
        let state = State::from_json(&text).map_err(|e| LedgerError::BadState(path.clone(), e.to_string()))?;
        if state.version > State::VERSION {
            return Err(LedgerError::TooNew { path, found: state.version, supported: State::VERSION });
        }
        Ok(state)
    }

    /// Append audit entries not yet on disk, then replace the state file
    /// with `state` (with `secret` set to `st`). Returns the entries that
    /// were newly written, so the caller can echo their hashes to the
    /// journal as an off-box anchor.
    pub fn save(
        &mut self,
        state: &mut State,
        secret: Option<(&str, &SecretState)>,
        audit: &AuditLog,
    ) -> Result<Vec<Entry>, LedgerError> {
        let new: Vec<Entry> = audit.entries()[self.written.min(audit.entries().len())..].to_vec();
        if !new.is_empty() {
            let path = self.audit_path();
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)
                .map_err(io_err(&path))?;
            let mut buf = String::new();
            for e in &new {
                buf.push_str(&serde_json::to_string(e).expect("entry serializes"));
                buf.push('\n');
            }
            f.write_all(buf.as_bytes()).map_err(io_err(&path))?;
            f.sync_all().map_err(io_err(&path))?;
            self.written = audit.entries().len();
        }
        if let Some((name, st)) = secret {
            state.secrets.insert(name.to_string(), st.clone());
        }
        state.audit_head = audit.head();
        self.write_state(state)?;
        Ok(new)
    }

    fn write_state(&self, state: &State) -> Result<(), LedgerError> {
        let path = self.state_path();
        let tmp = self.dir.join("state.json.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(io_err(&tmp))?;
            f.write_all(state.to_json().as_bytes()).map_err(io_err(&tmp))?;
            f.sync_all().map_err(io_err(&tmp))?;
        }
        fs::rename(&tmp, &path).map_err(io_err(&path))?;
        File::open(&self.dir).and_then(|d| d.sync_all()).map_err(io_err(&self.dir))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Event;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("countersign-ledger-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn save_and_load_round_trip_with_private_permissions() {
        let dir = tmpdir("roundtrip");
        let mut ledger = Ledger::open(&dir).unwrap();
        let (mut state, mut audit) = ledger.load(None).unwrap();
        audit.append(1, "s", Event::Verified);
        let st = SecretState { generation: 3, ..SecretState::default() };
        let written = ledger.save(&mut state, Some(("s", &st)), &audit).unwrap();
        assert_eq!(written.len(), 1);
        audit.append(2, "s", Event::Verified);
        assert_eq!(ledger.save(&mut state, Some(("s", &st)), &audit).unwrap().len(), 1, "only new entries");
        drop(ledger);

        let mut ledger = Ledger::open(&dir).unwrap();
        let (state, audit) = ledger.load(None).unwrap();
        assert_eq!(state.secrets["s"].generation, 3);
        assert_eq!(audit.entries().len(), 2);
        for p in [ledger.state_path(), ledger.audit_path()] {
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{p:?}");
        }
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn second_run_is_refused_while_the_first_holds_the_lock() {
        let dir = tmpdir("lock");
        let _first = Ledger::open(&dir).unwrap();
        assert!(matches!(Ledger::open(&dir), Err(LedgerError::Locked(_))));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn audit_log_cut_short_is_refused() {
        let dir = tmpdir("truncate");
        let mut ledger = Ledger::open(&dir).unwrap();
        let (mut state, mut audit) = ledger.load(None).unwrap();
        audit.append(1, "s", Event::Verified);
        audit.append(2, "s", Event::Verified);
        ledger.save(&mut state, None, &audit).unwrap();
        let text = fs::read_to_string(ledger.audit_path()).unwrap();
        fs::write(ledger.audit_path(), text.lines().next().unwrap()).unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&dir).unwrap();
        assert!(matches!(ledger.load(None), Err(LedgerError::Audit(AuditError::Truncated { seq: 1 }))));
        fs::remove_dir_all(&dir).unwrap();
    }
}
