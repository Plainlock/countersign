//! Check an OpenSSH signature (`ssh-keygen -Y sign`) over the config file.
//!
//! Countersign holds keys that can mint and delete production credentials,
//! so the config that says where they go must not be editable by whoever
//! gets write access to `/etc`. Every run checks `config.toml.sig` against
//! an `allowed_signers` file, under the namespace `countersign`, before it
//! reads the config. Sign it on the machine you trust:
//!
//! ```text
//! ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n countersign config.toml
//! ```
//!
//! Only ed25519 keys are accepted in v0.1. The format is OpenSSH's
//! PROTOCOL.sshsig; the test vector below was made by ssh-keygen and ships
//! with the RustCrypto `ssh-key` crate's tests.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

pub const NAMESPACE: &str = "countersign";
const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const ED25519: &str = "ssh-ed25519";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SigError {
    #[error("the signature file isn't an SSH signature")]
    Malformed,
    #[error("only ssh-ed25519 signatures are accepted, found {0}")]
    KeyType(String),
    #[error("signed for namespace {found:?}, expected {expected:?}")]
    Namespace { found: String, expected: String },
    #[error("unsupported hash {0:?}")]
    Hash(String),
    #[error("the signing key isn't in allowed_signers for this namespace")]
    UnknownSigner,
    #[error("the signature doesn't match the file")]
    BadSignature,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], SigError> {
        if self.0.len() < n {
            return Err(SigError::Malformed);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, SigError> {
        Ok(u32::from_be_bytes(self.bytes(4)?.try_into().map_err(|_| SigError::Malformed)?))
    }

    fn string(&mut self) -> Result<&'a [u8], SigError> {
        let n = self.u32()? as usize;
        self.bytes(n)
    }

    fn text(&mut self) -> Result<String, SigError> {
        String::from_utf8(self.string()?.to_vec()).map_err(|_| SigError::Malformed)
    }
}

fn put(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// The 32 key bytes inside an ssh-ed25519 public key blob.
fn ed25519_key(blob: &[u8]) -> Result<[u8; 32], SigError> {
    let mut r = Reader(blob);
    let kind = r.text()?;
    if kind != ED25519 {
        return Err(SigError::KeyType(kind));
    }
    let key: [u8; 32] = r.string()?.try_into().map_err(|_| SigError::Malformed)?;
    if !r.0.is_empty() {
        return Err(SigError::Malformed);
    }
    Ok(key)
}

fn key_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut b = Vec::new();
    put(&mut b, ED25519.as_bytes());
    put(&mut b, key);
    b
}

/// One key from allowed_signers that may sign for `namespace`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedSigner {
    pub principal: String,
    pub key: [u8; 32],
}

/// The value of a `namespaces="a,b"` option, which may sit among other
/// comma-separated options.
fn namespaces(options: &str) -> Option<&str> {
    let at = options.find("namespaces=\"")? + "namespaces=\"".len();
    let rest = &options[at..];
    rest.find('"').map(|end| &rest[..end])
}

/// Parse an allowed_signers file (`principals [options] ssh-ed25519 KEY
/// [comment]`), keeping ed25519 keys that may sign for `namespace`.
/// Certificate authorities and other key types are skipped.
pub fn parse_allowed_signers(text: &str, namespace: &str) -> Vec<AllowedSigner> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = tokens.iter().position(|t| *t == ED25519) else { continue };
        if at == 0 {
            continue;
        }
        let options = &tokens[1..at];
        if options.iter().any(|o| o.contains("cert-authority")) {
            continue;
        }
        if let Some(ns) = options.iter().find_map(|o| namespaces(o)) && !ns.split(',').any(|n| n == namespace)
        {
            continue;
        }
        let Some(Ok(blob)) = tokens.get(at + 1).map(|b| B64.decode(b)) else { continue };
        let Ok(key) = ed25519_key(&blob) else { continue };
        out.push(AllowedSigner { principal: tokens[0].to_string(), key });
    }
    out
}

fn signed_data(namespace: &str, hash_alg: &str, message: &[u8]) -> Vec<u8> {
    let digest: Vec<u8> = match hash_alg {
        "sha512" => Sha512::digest(message).to_vec(),
        _ => Sha256::digest(message).to_vec(),
    };
    let mut d = MAGIC.to_vec();
    put(&mut d, namespace.as_bytes());
    put(&mut d, b"");
    put(&mut d, hash_alg.as_bytes());
    put(&mut d, &digest);
    d
}

/// Check `armored` is a signature over `message` for `namespace` by one of
/// `allowed`. Returns the principal that signed.
pub fn verify(message: &[u8], armored: &str, allowed: &[AllowedSigner], namespace: &str) -> Result<String, SigError> {
    let body: String = armored
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .ok_or(SigError::Malformed)?
        .split_whitespace()
        .collect();
    let blob = B64.decode(body).map_err(|_| SigError::Malformed)?;
    let mut r = Reader(&blob);
    if r.bytes(MAGIC.len())? != MAGIC || r.u32()? != 1 {
        return Err(SigError::Malformed);
    }
    let key = ed25519_key(r.string()?)?;
    let ns = r.text()?;
    let _reserved = r.string()?;
    let hash_alg = r.text()?;
    let sig_blob = r.string()?;
    if !r.0.is_empty() {
        return Err(SigError::Malformed);
    }
    if ns != namespace {
        return Err(SigError::Namespace { found: ns, expected: namespace.to_string() });
    }
    if hash_alg != "sha512" && hash_alg != "sha256" {
        return Err(SigError::Hash(hash_alg));
    }
    let signer = allowed.iter().find(|a| a.key == key).ok_or(SigError::UnknownSigner)?;

    let mut s = Reader(sig_blob);
    let kind = s.text()?;
    if kind != ED25519 {
        return Err(SigError::KeyType(kind));
    }
    let sig: [u8; 64] = s.string()?.try_into().map_err(|_| SigError::Malformed)?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|_| SigError::Malformed)?;
    vk.verify_strict(&signed_data(namespace, &hash_alg, message), &Signature::from_bytes(&sig))
        .map_err(|_| SigError::BadSignature)?;
    Ok(signer.principal.clone())
}

/// Make the same signature `ssh-keygen -Y sign` would, from a raw ed25519
/// seed. For tests and for setting up a throwaway signer; sign real
/// configs with ssh-keygen and a key that never touches the server.
pub fn sign(seed: &[u8; 32], namespace: &str, message: &[u8]) -> String {
    let sk = SigningKey::from_bytes(seed);
    let pk = sk.verifying_key().to_bytes();
    let sig = sk.sign(&signed_data(namespace, "sha512", message)).to_bytes();
    let mut sig_blob = Vec::new();
    put(&mut sig_blob, ED25519.as_bytes());
    put(&mut sig_blob, &sig);
    let mut blob = MAGIC.to_vec();
    blob.extend_from_slice(&1u32.to_be_bytes());
    put(&mut blob, &key_blob(&pk));
    put(&mut blob, namespace.as_bytes());
    put(&mut blob, b"");
    put(&mut blob, b"sha512");
    put(&mut blob, &sig_blob);
    let b64 = B64.encode(blob);
    let mut out = format!("{BEGIN}\n");
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// The `ssh-ed25519 AAAA...` line for a seed's public key.
pub fn public_line(seed: &[u8; 32]) -> String {
    let pk = SigningKey::from_bytes(seed).verifying_key().to_bytes();
    format!("{ED25519} {}", B64.encode(key_blob(&pk)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made by ssh-keygen: "testing" signed under namespace "example".
    // From the RustCrypto ssh-key crate's test vectors (Apache-2.0/MIT).
    const KEYGEN_SIG: &str = "-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgsz6u836i33yqAQ3v3qNOJB9l8b
UppPQ+0UMn9cVKq2IAAAAHZXhhbXBsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQy
NTUxOQAAAEBPEav+tMGNnox4MuzM7rlHyVBajCn8B0kAyiOWwPKprNsG3i6X+voz/WCSik
/FowYwqhgCABUJSvRX3AERVBUP
-----END SSH SIGNATURE-----
";
    const KEYGEN_SIGNERS: &str = "user@example.com ssh-ed25519 \
        AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";

    #[test]
    fn accepts_a_signature_made_by_ssh_keygen() {
        let allowed = parse_allowed_signers(KEYGEN_SIGNERS, "example");
        assert_eq!(verify(b"testing", KEYGEN_SIG, &allowed, "example").unwrap(), "user@example.com");
    }

    #[test]
    fn refuses_another_message_namespace_or_signer() {
        let allowed = parse_allowed_signers(KEYGEN_SIGNERS, "example");
        assert_eq!(verify(b"testinG", KEYGEN_SIG, &allowed, "example"), Err(SigError::BadSignature));
        assert!(matches!(verify(b"testing", KEYGEN_SIG, &allowed, NAMESPACE), Err(SigError::Namespace { .. })));
        let other = parse_allowed_signers(&format!("me {}", public_line(&[9; 32])), "example");
        assert_eq!(verify(b"testing", KEYGEN_SIG, &other, "example"), Err(SigError::UnknownSigner));
        assert_eq!(verify(b"testing", "not a signature", &allowed, "example"), Err(SigError::Malformed));
    }

    #[test]
    fn our_signatures_round_trip_and_namespaces_in_allowed_signers_are_honoured() {
        let seed = [5; 32];
        let sig = sign(&seed, NAMESPACE, b"[settings]\n");
        let line = public_line(&seed);
        let allowed = parse_allowed_signers(&format!("# ops\nops {line} laptop\n"), NAMESPACE);
        assert_eq!(verify(b"[settings]\n", &sig, &allowed, NAMESPACE).unwrap(), "ops");

        let git_only = parse_allowed_signers(&format!("ops namespaces=\"git\" {line}"), NAMESPACE);
        assert!(git_only.is_empty());
        let both = parse_allowed_signers(&format!("ops namespaces=\"git,countersign\" {line}"), NAMESPACE);
        assert_eq!(both.len(), 1);
        let ca = parse_allowed_signers(&format!("*@corp cert-authority {line}"), NAMESPACE);
        assert!(ca.is_empty());
    }
}
