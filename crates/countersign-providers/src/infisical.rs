//! Infisical as the store: the one place that remembers values, so rollback
//! can read the old one back.
//!
//! Signs in with a machine identity (universal auth: client id and client
//! secret) and reads and writes one secret through the v4 secrets API.
//! Infisical keeps every version of a secret; `read_previous` asks for the
//! version before the current one.
//!
//! Checked against Infisical's API reference in Nov 2026: universal-auth
//! login, and get and update under `/api/v4/secrets/{name}`. Not checked
//! against a live project: that `version=N-1` returns that version's value.
//! If it doesn't, rollback after a restart has no old value, and the engine
//! holds with both keys alive instead of guessing.
//!
//! A write that Infisical routes to an approval policy hasn't changed the
//! secret, so it's treated as refused.

use std::cell::RefCell;

use countersign_core::{Consumer, Fingerprint, FingerprintKey, Health, ProviderError, SecretValue, Store};
use serde_json::{Value, json};

use crate::http::{Method, Request, Transport, enc};

pub const DEFAULT_HOST: &str = "us.infisical.com";

pub struct Infisical<T: Transport> {
    t: T,
    name: String,
    host: String,
    client_id: String,
    client_secret: SecretValue,
    pub project_id: String,
    pub environment: String,
    pub path: String,
    pub secret_name: String,
    token: RefCell<Option<SecretValue>>,
}

struct Read {
    value: SecretValue,
    version: Option<u64>,
}

impl<T: Transport> Infisical<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        t: T,
        host: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: SecretValue,
        project_id: impl Into<String>,
        environment: impl Into<String>,
        path: impl Into<String>,
        secret_name: impl Into<String>,
    ) -> Self {
        let (environment, path, secret_name) = (environment.into(), path.into(), secret_name.into());
        Self {
            t,
            name: format!("infisical:{environment}{path}{}{secret_name}", if path.ends_with('/') { "" } else { "/" }),
            host: host.into(),
            client_id: client_id.into(),
            client_secret,
            project_id: project_id.into(),
            environment,
            path,
            secret_name,
            token: RefCell::new(None),
        }
    }

    fn base(&self) -> String {
        format!("https://{}", self.host)
    }

    fn token(&self) -> Result<SecretValue, ProviderError> {
        if let Some(t) = self.token.borrow().as_ref() {
            return Ok(t.clone());
        }
        let body = json!({ "clientId": self.client_id, "clientSecret": self.client_secret.expose() });
        let resp =
            self.t.send(Request::new(Method::Post, format!("{}/api/v1/auth/universal-auth/login", self.base())).json(&body))?;
        if !resp.ok() {
            return Err(resp.error("Infisical login"));
        }
        let token = resp
            .json()?
            .get("accessToken")
            .and_then(Value::as_str)
            .map(|s| SecretValue::new(s.to_string()))
            .ok_or_else(|| ProviderError::Transient("Infisical login: no access token".into()))?;
        *self.token.borrow_mut() = Some(token.clone());
        Ok(token)
    }

    fn secret_url(&self, query: &str) -> String {
        format!("{}/api/v4/secrets/{}{query}", self.base(), enc(&self.secret_name))
    }

    fn read(&self, version: Option<u64>) -> Result<Option<Read>, ProviderError> {
        let mut q = format!(
            "?projectId={}&environment={}&secretPath={}&type=shared&viewSecretValue=true&expandSecretReferences=false&includeImports=false",
            enc(&self.project_id),
            enc(&self.environment),
            enc(&self.path)
        );
        if let Some(v) = version {
            q.push_str(&format!("&version={v}"));
        }
        let resp = self.t.send(Request::new(Method::Get, self.secret_url(&q)).bearer(self.token()?.expose()))?;
        if resp.status == 404 {
            return Ok(None);
        }
        if !resp.ok() {
            return Err(resp.error("read secret"));
        }
        let v = resp.json()?;
        let Some(secret) = v.get("secret") else { return Err(ProviderError::Transient("read secret: no secret".into())) };
        let Some(value) = secret.get("secretValue").and_then(Value::as_str) else {
            return Err(ProviderError::Rejected("read secret: value hidden; the identity needs read-value access".into()));
        };
        Ok(Some(Read {
            value: SecretValue::new(value.to_string()),
            version: secret.get("version").and_then(Value::as_u64),
        }))
    }
}

impl<T: Transport> Consumer for Infisical<T> {
    fn name(&self) -> &str {
        &self.name
    }

    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        let body = json!({
            "projectId": self.project_id,
            "environment": self.environment,
            "secretPath": self.path,
            "type": "shared",
            "secretValue": value.expose(),
        });
        let resp = self.t.send(Request::new(Method::Patch, self.secret_url("")).bearer(self.token()?.expose()).json(&body))?;
        if !resp.ok() {
            return Err(resp.error("update secret"));
        }
        let v = resp.json()?;
        if v.get("approval").is_some_and(|a| !a.is_null()) {
            return Err(ProviderError::Rejected("update secret: Infisical sent it for approval instead of applying it".into()));
        }
        Ok(())
    }

    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        Ok(self.read(None)?.map(|r| fk.fingerprint(&r.value)))
    }

    fn reload(&mut self) -> Result<(), ProviderError> {
        Ok(())
    }

    fn healthy(&self, _since: u64) -> Result<Health, ProviderError> {
        Ok(Health::Healthy)
    }
}

impl<T: Transport> Store for Infisical<T> {
    fn read_current(&self) -> Result<Option<SecretValue>, ProviderError> {
        Ok(self.read(None)?.map(|r| r.value))
    }

    fn read_previous(&self) -> Result<Option<SecretValue>, ProviderError> {
        let Some(current) = self.read(None)? else { return Ok(None) };
        let Some(n) = current.version.filter(|n| *n > 1) else { return Ok(None) };
        let Some(prev) = self.read(Some(n - 1))? else { return Ok(None) };
        // If the API ignored `version` and sent the current value back,
        // that is not the previous value.
        match prev.version {
            Some(v) if v == n - 1 => Ok(Some(prev.value)),
            _ => Err(ProviderError::Unsupported("this Infisical doesn't return old versions by number")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fake, Response};
    use std::rc::Rc;

    fn store(fake: &Fake) -> Infisical<Fake> {
        Infisical::new(
            fake.clone(),
            DEFAULT_HOST,
            "mock-client",
            SecretValue::new("mock-client-secret"),
            "proj-1",
            "prod",
            "/myapp",
            "OPENROUTER_API_KEY",
        )
    }

    /// A tiny Infisical: a login and one secret's version history.
    fn fake_infisical(history: Rc<RefCell<Vec<String>>>, honour_version: bool) -> Fake {
        Fake::new(move |r| {
            if r.path.starts_with("/api/v1/auth/universal-auth/login") {
                assert_eq!(r.body.as_ref().unwrap()["clientSecret"], "mock-client-secret");
                return Response::new(200, r#"{"accessToken":"mock-token","expiresIn":7200}"#);
            }
            assert_eq!(r.header("authorization"), Some("Bearer mock-token"));
            let h = history.borrow().clone();
            match r.method {
                Method::Get => {
                    let n = h.len();
                    let want = r
                        .path
                        .split("version=")
                        .nth(1)
                        .filter(|_| honour_version)
                        .map(|v| v.parse::<usize>().unwrap())
                        .unwrap_or(n);
                    if want == 0 || want > n {
                        return Response::new(404, r#"{"message":"not found"}"#);
                    }
                    Response::new(200, json!({"secret": {"secretKey": "OPENROUTER_API_KEY", "secretValue": h[want - 1], "version": want}}).to_string())
                }
                Method::Patch => {
                    history.borrow_mut().push(r.body.as_ref().unwrap()["secretValue"].as_str().unwrap().to_string());
                    Response::new(200, r#"{"secret":{"version":2}}"#)
                }
                _ => Response::new(405, ""),
            }
        })
    }

    #[test]
    fn writes_reads_back_and_finds_the_previous_version() {
        let history = Rc::new(RefCell::new(vec!["mock-old".to_string()]));
        let fake = fake_infisical(history.clone(), true);
        let mut s = store(&fake);
        assert_eq!(s.read_current().unwrap().unwrap().expose(), "mock-old");
        s.write(&SecretValue::new("mock-new")).unwrap();
        assert_eq!(s.read_current().unwrap().unwrap().expose(), "mock-new");
        assert_eq!(s.read_previous().unwrap().unwrap().expose(), "mock-old");
        let fk = FingerprintKey::from_bytes([1; 32]);
        assert_eq!(s.read_back(&fk).unwrap(), Some(fk.fingerprint(&SecretValue::new("mock-new"))));
        let logins = fake.requests().iter().filter(|r| r.path.contains("login")).count();
        assert_eq!(logins, 1, "token reused for the run");
        let patch = fake.requests().into_iter().find(|r| r.method == Method::Patch).unwrap();
        assert_eq!(patch.path, "/api/v4/secrets/OPENROUTER_API_KEY");
        assert_eq!(patch.body.unwrap()["secretPath"], "/myapp");
        assert_eq!(s.name(), "infisical:prod/myapp/OPENROUTER_API_KEY");
    }

    #[test]
    fn an_api_that_ignores_version_gives_no_previous_value() {
        let history = Rc::new(RefCell::new(vec!["mock-old".to_string(), "mock-new".to_string()]));
        let s = store(&fake_infisical(history, false));
        assert!(matches!(s.read_previous(), Err(ProviderError::Unsupported(_))));
    }

    #[test]
    fn a_write_held_for_approval_counts_as_refused() {
        let fake = Fake::new(|r| {
            if r.path.contains("login") {
                return Response::new(200, r#"{"accessToken":"mock-token"}"#);
            }
            Response::new(200, r#"{"approval":{"id":"apr-1","status":"open"}}"#)
        });
        let mut s = store(&fake);
        assert!(matches!(s.write(&SecretValue::new("mock-new")), Err(ProviderError::Rejected(_))));
    }

    #[test]
    fn missing_secret_reads_as_none() {
        let fake = Fake::new(|r| {
            if r.path.contains("login") {
                return Response::new(200, r#"{"accessToken":"mock-token"}"#);
            }
            Response::new(404, r#"{"message":"Secret not found"}"#)
        });
        assert!(store(&fake).read_current().unwrap().is_none());
    }
}
