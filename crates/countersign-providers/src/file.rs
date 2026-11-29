//! A file on this host as a consumer: a whole file holding the key, or one
//! `NAME=value` line in an env file.
//!
//! Writes are atomic (temp file, fsync, rename) and the file is mode 0600.
//! Other lines of an env file are kept as they are. Values that could break
//! out of an env line (newlines, quotes, spaces, `#`, `$`) are refused,
//! since an API key never needs them and a crafted one could inject a
//! second variable.
//!
//! There's nothing to reload: point a systemd path unit at the file to
//! restart whatever reads it.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use countersign_core::{Consumer, Fingerprint, FingerprintKey, Health, ProviderError, SecretValue};
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// The file holds the value and nothing else (plus a trailing newline).
    Raw,
    /// One `NAME=value` line in an env file.
    Env { var: String },
}

pub struct FileSink {
    name: String,
    path: PathBuf,
    format: Format,
}

fn io(e: io::Error, path: &std::path::Path) -> ProviderError {
    let msg = format!("{}: {e}", path.display());
    match e.kind() {
        io::ErrorKind::PermissionDenied | io::ErrorKind::NotFound => ProviderError::Rejected(msg),
        _ => ProviderError::Transient(msg),
    }
}

fn safe_for_env(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\'' | b'`' | b'#' | b'$' | b'\\'))
}

impl FileSink {
    pub fn new(path: impl Into<PathBuf>, format: Format) -> Self {
        let path = path.into();
        let name = match &format {
            Format::Raw => format!("file:{}", path.display()),
            Format::Env { var } => format!("file:{}#{var}", path.display()),
        };
        Self { name, path, format }
    }

    fn read(&self) -> Result<Option<Zeroizing<String>>, ProviderError> {
        match fs::read_to_string(&self.path) {
            Ok(s) => Ok(Some(Zeroizing::new(s))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e, &self.path)),
        }
    }

    fn current(&self) -> Result<Option<SecretValue>, ProviderError> {
        let Some(text) = self.read()? else { return Ok(None) };
        Ok(match &self.format {
            Format::Raw => Some(SecretValue::new(text.trim_end_matches(['\n', '\r']).to_string())),
            Format::Env { var } => text
                .lines()
                .filter_map(|l| l.trim_start().strip_prefix("export ").or(Some(l.trim_start())))
                .find_map(|l| l.strip_prefix(var.as_str()).and_then(|r| r.strip_prefix('=')))
                .map(|v| SecretValue::new(v.trim_end().to_string())),
        })
    }

    fn render(&self, value: &SecretValue) -> Result<Zeroizing<String>, ProviderError> {
        let v = value.expose();
        match &self.format {
            Format::Raw => {
                if v.contains(['\n', '\r']) {
                    return Err(ProviderError::Rejected("value contains a newline".into()));
                }
                Ok(Zeroizing::new(format!("{v}\n")))
            }
            Format::Env { var } => {
                if !safe_for_env(v) {
                    return Err(ProviderError::Rejected(format!("value isn't safe to put in an env line for {var}")));
                }
                let existing = self.read()?.unwrap_or_default();
                let mut out = Zeroizing::new(String::with_capacity(existing.len() + v.len() + var.len() + 2));
                let mut replaced = false;
                for line in existing.lines() {
                    let bare = line.trim_start();
                    let bare = bare.strip_prefix("export ").unwrap_or(bare);
                    if bare.strip_prefix(var.as_str()).is_some_and(|r| r.starts_with('=')) {
                        if !replaced {
                            let export = if line.trim_start().starts_with("export ") { "export " } else { "" };
                            out.push_str(&format!("{export}{var}={v}\n"));
                            replaced = true;
                        }
                        continue;
                    }
                    out.push_str(line);
                    out.push('\n');
                }
                if !replaced {
                    out.push_str(&format!("{var}={v}\n"));
                }
                Ok(out)
            }
        }
    }
}

impl Consumer for FileSink {
    fn name(&self) -> &str {
        &self.name
    }

    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        let content = self.render(value)?;
        let dir = self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        let file_name = self.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = dir.join(format!(".{file_name}.countersign.tmp"));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| io(e, &tmp))?;
            f.write_all(content.as_bytes()).map_err(|e| io(e, &tmp))?;
            f.sync_all().map_err(|e| io(e, &tmp))?;
        }
        fs::rename(&tmp, &self.path).map_err(|e| io(e, &self.path))?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(self.current()?.map(|v| fk.fingerprint(&v)))
    }

    fn reload(&mut self) -> Result<(), ProviderError> {
        Ok(())
    }

    fn healthy(&self, _since: u64) -> Result<Health, ProviderError> {
        Ok(Health::Healthy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("countersign-file-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn env_line_is_replaced_in_place_and_the_rest_is_kept() {
        let d = tmp("env");
        let path = d.join("app.env");
        fs::write(&path, "# app\nPORT=8080\nexport OPENROUTER_API_KEY=mock-old\nOTHER=1\n").unwrap();
        let mut f = FileSink::new(&path, Format::Env { var: "OPENROUTER_API_KEY".into() });
        f.write(&SecretValue::new("mock-new")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "# app\nPORT=8080\nexport OPENROUTER_API_KEY=mock-new\nOTHER=1\n");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let fk = FingerprintKey::from_bytes([3; 32]);
        assert_eq!(f.read_back(&fk).unwrap(), Some(fk.fingerprint(&SecretValue::new("mock-new"))));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn env_line_is_appended_when_missing_and_injection_is_refused() {
        let d = tmp("append");
        let path = d.join("app.env");
        fs::write(&path, "PORT=8080\n").unwrap();
        let mut f = FileSink::new(&path, Format::Env { var: "K".into() });
        f.write(&SecretValue::new("mock-v")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "PORT=8080\nK=mock-v\n");
        for bad in ["a\nADMIN=1", "a b", "$(id)", "a\"b", ""] {
            assert!(matches!(f.write(&SecretValue::new(bad)), Err(ProviderError::Rejected(_))), "{bad:?}");
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "PORT=8080\nK=mock-v\n", "refused writes change nothing");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn raw_file_holds_just_the_value() {
        let d = tmp("raw");
        let path = d.join("key");
        let mut f = FileSink::new(&path, Format::Raw);
        assert_eq!(f.read_back(&FingerprintKey::from_bytes([3; 32])).unwrap(), None);
        f.write(&SecretValue::new("mock-raw")).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "mock-raw\n");
        assert_eq!(f.current().unwrap().unwrap().expose(), "mock-raw");
        fs::remove_dir_all(&d).unwrap();
    }
}
