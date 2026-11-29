//! A GitHub Actions secret as a consumer, for a repository or one of its
//! environments.
//!
//! GitHub only accepts secrets sealed to the repository's public key
//! (libsodium sealed box), and never gives a value back, so this consumer
//! is write-only: no read-back, and nothing to reload. The next workflow
//! run picks up the new value.
//!
//! Checked against GitHub's REST reference (API version 2022-11-28):
//! `GET .../actions/secrets/public-key` and `PUT .../actions/secrets/{name}`,
//! and the same under `environments/{env}/secrets`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use countersign_core::{Consumer, Fingerprint, FingerprintKey, Health, ProviderError, SecretValue};
use crypto_box::PublicKey;
use rand_core::OsRng;
use serde_json::{Value, json};

use crate::http::{Method, Request, Transport, enc};

pub const HOST: &str = "api.github.com";
const BASE: &str = "https://api.github.com";

pub struct GithubActions<T: Transport> {
    t: T,
    name: String,
    token: SecretValue,
    pub owner: String,
    pub repo: String,
    pub environment: Option<String>,
    pub secret_name: String,
}

impl<T: Transport> GithubActions<T> {
    pub fn new(
        t: T,
        token: SecretValue,
        owner: impl Into<String>,
        repo: impl Into<String>,
        environment: Option<String>,
        secret_name: impl Into<String>,
    ) -> Self {
        let (owner, repo, secret_name) = (owner.into(), repo.into(), secret_name.into());
        let name = match &environment {
            Some(env) => format!("github:{owner}/{repo}@{env}/{secret_name}"),
            None => format!("github:{owner}/{repo}/{secret_name}"),
        };
        Self { t, name, token, owner, repo, environment, secret_name }
    }

    fn base(&self) -> String {
        match &self.environment {
            Some(env) => format!("{BASE}/repos/{}/{}/environments/{}/secrets", enc(&self.owner), enc(&self.repo), enc(env)),
            None => format!("{BASE}/repos/{}/{}/actions/secrets", enc(&self.owner), enc(&self.repo)),
        }
    }

    fn req(&self, method: Method, url: String) -> Request {
        Request::new(method, url)
            .bearer(self.token.expose())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
    }
}

/// Seal `value` to a base64 X25519 public key, as GitHub expects.
pub fn seal(public_key_b64: &str, value: &SecretValue) -> Result<String, ProviderError> {
    let bytes = B64
        .decode(public_key_b64)
        .map_err(|_| ProviderError::Rejected("repository public key is not base64".into()))?;
    let pk = PublicKey::from_slice(&bytes).map_err(|_| ProviderError::Rejected("repository public key is not 32 bytes".into()))?;
    let sealed = pk
        .seal(&mut OsRng, value.expose().as_bytes())
        .map_err(|_| ProviderError::Rejected("sealing the secret failed".into()))?;
    Ok(B64.encode(sealed))
}

impl<T: Transport> Consumer for GithubActions<T> {
    fn name(&self) -> &str {
        &self.name
    }

    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        let resp = self.t.send(self.req(Method::Get, format!("{}/public-key", self.base())))?;
        if !resp.ok() {
            return Err(resp.error("read repository public key"));
        }
        let v = resp.json()?;
        let (Some(key_id), Some(key)) = (v.get("key_id").and_then(Value::as_str), v.get("key").and_then(Value::as_str)) else {
            return Err(ProviderError::Transient("read repository public key: missing key".into()));
        };
        let body = json!({ "encrypted_value": seal(key, value)?, "key_id": key_id });
        let url = format!("{}/{}", self.base(), enc(&self.secret_name));
        let resp = self.t.send(self.req(Method::Put, url).json(&body))?;
        if !resp.ok() {
            return Err(resp.error("set Actions secret"));
        }
        Ok(())
    }

    fn read_back(&self, _fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(None)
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
    use crate::http::{Fake, Response};
    use crypto_box::SecretKey;

    #[test]
    fn seals_to_the_repository_key_and_github_could_open_it() {
        let sk = SecretKey::generate(&mut OsRng);
        let pk_b64 = B64.encode(sk.public_key().as_bytes());
        let body_pk = json!({ "key_id": "kid-1", "key": pk_b64 }).to_string();
        let fake = Fake::new(move |r| match r.method {
            Method::Get => Response::new(200, body_pk.clone()),
            _ => Response::new(201, ""),
        });
        let mut gh = GithubActions::new(fake.clone(), SecretValue::new("mock-gh"), "acme", "app", None, "OPENROUTER_API_KEY");
        gh.write(&SecretValue::new("mock-new-value")).unwrap();

        let reqs = fake.requests();
        assert_eq!(reqs[0].path, "/repos/acme/app/actions/secrets/public-key");
        assert_eq!(reqs[1].path, "/repos/acme/app/actions/secrets/OPENROUTER_API_KEY");
        assert_eq!(reqs[1].header("x-github-api-version"), Some("2022-11-28"));
        let body = reqs[1].body.as_ref().unwrap();
        assert_eq!(body["key_id"], "kid-1");
        let sealed = B64.decode(body["encrypted_value"].as_str().unwrap()).unwrap();
        assert_eq!(sk.unseal(&sealed).unwrap(), b"mock-new-value");
        assert!(!serde_json::to_string(body).unwrap().contains("mock-new-value"));
    }

    #[test]
    fn environment_secrets_use_the_environment_path_and_nothing_reads_back() {
        let fake = Fake::new(|_| Response::new(500, ""));
        let gh = GithubActions::new(fake, SecretValue::new("t"), "acme", "app", Some("prod".into()), "K");
        assert_eq!(gh.base(), "https://api.github.com/repos/acme/app/environments/prod/secrets");
        assert_eq!(gh.name(), "github:acme/app@prod/K");
        assert_eq!(gh.read_back(&FingerprintKey::from_bytes([0; 32])).unwrap(), None);
    }
}
