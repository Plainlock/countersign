//! A trigger file as a consumer, for a workload that loads its key from
//! the store when it restarts. Countersign only has to say "go" and then
//! hear back.
//!
//! The value is never written here: the workload reads it from the store,
//! which is written before any reload (and, on rollback, restored before
//! any reload).
//!
//! `reload` drops a request file holding a request id (unix seconds) and
//! the word `countersign`. Something on the host, usually a systemd path
//! unit, sees it, restarts the workload and writes one line to the done
//! file:
//!
//! ```text
//! <request id> ok
//! <request id> fail <why>
//! ```
//!
//! `healthy` waits for a done line whose id is at or after the reload, so a
//! line left over from an earlier rotation never counts.
//!
//! The timer runs Countersign as a sandboxed dynamic user with
//! `ProtectHome=yes`, so the two files can't live in a home directory.
//! Share a directory through a group instead: owned by `root:<group>`,
//! mode 2770, with the workload's user and the unit
//! (`SupplementaryGroups=<group>`, `ReadWritePaths=<dir>`) both in the
//! group. The request file is made world-readable whatever the unit's
//! umask, since it holds nothing secret.
//!
//! Others can write in that directory, so nothing here follows a symlink,
//! and the done file is read with a size cap. Keep it out of every
//! container mount: anything that can write the done file can claim a
//! reload went well. Pair this consumer with `prove_new_key` so that claim
//! is checked against the issuer's own meter.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use countersign_core::{Consumer, Fingerprint, FingerprintKey, Health, ProviderError, SecretValue};

const DONE_CAP: u64 = 4096;

pub struct TriggerFile {
    name: String,
    request: PathBuf,
    done: PathBuf,
}

fn io(e: io::Error, path: &Path) -> ProviderError {
    let msg = format!("{}: {e}", path.display());
    match e.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound => ProviderError::Rejected(msg),
        _ => ProviderError::Transient(msg),
    }
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What a done line said.
#[derive(Debug, PartialEq, Eq)]
enum Done {
    Ok(u64),
    Fail(u64, String),
}

fn parse_done(text: &str) -> Option<Done> {
    let line = text.lines().next()?.trim();
    let mut parts = line.splitn(3, ' ');
    let id = parts.next()?.parse::<u64>().ok()?;
    match parts.next()? {
        "ok" => Some(Done::Ok(id)),
        "fail" => {
            let why: String = parts
                .next()
                .unwrap_or("no reason given")
                .chars()
                .filter(|c| c.is_ascii_graphic() || *c == ' ')
                .take(200)
                .collect();
            Some(Done::Fail(id, why))
        }
        _ => None,
    }
}

impl TriggerFile {
    pub fn new(name: &str, request: impl Into<PathBuf>, done: impl Into<PathBuf>) -> Self {
        Self { name: format!("trigger:{name}"), request: request.into(), done: done.into() }
    }

    fn drop_request(&self, id: u64) -> Result<(), ProviderError> {
        let dir = self.request.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let file_name = self.request.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = dir.join(format!(".{file_name}.countersign.tmp"));
        // A leftover temp file (or a symlink planted in its place) is
        // removed, never written through: create_new refuses to follow one.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e, &tmp)),
        }
        {
            let mut f = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp).map_err(|e| io(e, &tmp))?;
            // The unit runs with UMask=0077, which would leave the request
            // unreadable to the workload's user.
            f.set_permissions(fs::Permissions::from_mode(0o644)).map_err(|e| io(e, &tmp))?;
            f.write_all(format!("{id} countersign\n").as_bytes()).map_err(|e| io(e, &tmp))?;
            f.sync_all().map_err(|e| io(e, &tmp))?;
        }
        // rename replaces a symlink at the target; it never writes through it.
        fs::rename(&tmp, &self.request).map_err(|e| io(e, &self.request))?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn read_done(&self) -> Result<Option<String>, ProviderError> {
        match fs::symlink_metadata(&self.done) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(ProviderError::Rejected(format!("{} is a symlink; refusing to read it", self.done.display())));
            }
            Ok(m) if !m.is_file() => {
                return Err(ProviderError::Rejected(format!("{} isn't a regular file", self.done.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e, &self.done)),
        }
        let mut text = String::new();
        fs::File::open(&self.done)
            .and_then(|f| f.take(DONE_CAP).read_to_string(&mut text))
            .map_err(|e| io(e, &self.done))?;
        Ok(Some(text))
    }
}

impl Consumer for TriggerFile {
    fn name(&self) -> &str {
        &self.name
    }

    /// Nothing to write: the workload reads the store.
    fn write(&mut self, _value: &SecretValue) -> Result<(), ProviderError> {
        Ok(())
    }

    fn read_back(&self, _fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(None)
    }

    fn reload(&mut self) -> Result<(), ProviderError> {
        self.drop_request(unix_now())
    }

    fn healthy(&self, since: u64) -> Result<Health, ProviderError> {
        let waiting = || Health::Pending(format!("waiting for a reload report in {}", self.done.display()));
        let Some(text) = self.read_done()? else { return Ok(waiting()) };
        Ok(match parse_done(&text) {
            Some(Done::Ok(id)) if id >= since => Health::Healthy,
            Some(Done::Fail(id, why)) if id >= since => Health::Unhealthy(format!("reload failed: {why}")),
            _ => waiting(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("countersign-trigger-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn done_lines_parse_and_junk_doesnt() {
        assert_eq!(parse_done("1700000000 ok\n"), Some(Done::Ok(1_700_000_000)));
        assert_eq!(parse_done("5 fail vault locked\nmore"), Some(Done::Fail(5, "vault locked".into())));
        assert_eq!(parse_done("5 fail"), Some(Done::Fail(5, "no reason given".into())));
        assert_eq!(parse_done("5 fail bad\x1b[2Jtext"), Some(Done::Fail(5, "bad[2Jtext".into())));
        for junk in ["", "ok", "abc ok", "5 maybe", "-1 ok"] {
            assert_eq!(parse_done(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn reload_drops_a_request_and_only_a_fresh_ok_counts() {
        let d = tmp("cycle");
        let mut t = TriggerFile::new("daemon", d.join("reload-requested"), d.join("reload-done"));
        let since = unix_now();
        assert!(matches!(t.healthy(since).unwrap(), Health::Pending(_)), "no done file yet");

        t.reload().unwrap();
        let req = fs::read_to_string(d.join("reload-requested")).unwrap();
        let id: u64 = req.split(' ').next().unwrap().parse().unwrap();
        assert!(id >= since && req.ends_with(" countersign\n"), "{req:?}");
        assert_eq!(fs::metadata(d.join("reload-requested")).unwrap().permissions().mode() & 0o777, 0o644);

        fs::write(d.join("reload-done"), format!("{} ok\n", since - 3600)).unwrap();
        assert!(matches!(t.healthy(since).unwrap(), Health::Pending(_)), "a stale ok is ignored");
        fs::write(d.join("reload-done"), format!("{id} fail vault locked\n")).unwrap();
        assert_eq!(t.healthy(since).unwrap(), Health::Unhealthy("reload failed: vault locked".into()));
        fs::write(d.join("reload-done"), format!("{id} ok\n")).unwrap();
        assert_eq!(t.healthy(since).unwrap(), Health::Healthy);

        // write and read-back never touch anything.
        t.write(&SecretValue::new("mock-never-written")).unwrap();
        assert_eq!(t.read_back(&FingerprintKey::from_bytes([1; 32])).unwrap(), None);
        assert!(!fs::read_dir(&d).unwrap().any(|e| {
            fs::read_to_string(e.unwrap().path()).unwrap_or_default().contains("mock-never-written")
        }));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn symlinks_are_never_followed() {
        let d = tmp("links");
        let victim = d.join("victim");
        fs::write(&victim, "precious\n").unwrap();
        // Planted at the temp name and at the request name.
        std::os::unix::fs::symlink(&victim, d.join(".reload-requested.countersign.tmp")).unwrap();
        std::os::unix::fs::symlink(&victim, d.join("reload-requested")).unwrap();
        std::os::unix::fs::symlink(&victim, d.join("reload-done")).unwrap();
        let mut t = TriggerFile::new("daemon", d.join("reload-requested"), d.join("reload-done"));
        t.reload().unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "precious\n");
        assert!(!fs::symlink_metadata(d.join("reload-requested")).unwrap().file_type().is_symlink());
        assert!(matches!(t.healthy(0), Err(ProviderError::Rejected(_))));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_huge_done_file_is_read_only_up_to_the_cap() {
        let d = tmp("cap");
        let t = TriggerFile::new("daemon", d.join("req"), d.join("done"));
        let mut big = "9 ok\n".to_string();
        big.push_str(&"x".repeat(1 << 20));
        fs::write(d.join("done"), big).unwrap();
        assert_eq!(t.read_done().unwrap().unwrap().len() as u64, DONE_CAP);
        assert_eq!(t.healthy(9).unwrap(), Health::Healthy);
        fs::remove_dir_all(&d).unwrap();
    }
}
