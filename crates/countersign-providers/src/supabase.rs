//! Supabase secret API keys as an issuer, through the Management API.
//!
//! Needs a personal access token, or a fine-grained token with permission
//! to read and write API gateway keys and to read their secret values.
//!
//! Supabase keeps no per-key usage record that this API exposes, so this
//! issuer is blind: the old key is revoked after the grace period, not on
//! proof. Pair it with consumers you have fully listed. Only keys of type
//! `secret` are rotated and counted in the census; publishable and legacy
//! keys are left alone.
//!
//! Checked against Supabase's Management API reference in Nov 2026:
//! create, list and delete under `/v1/projects/{ref}/api-keys`, with
//! `reveal=true` to get the secret back. Name rules aren't documented, so
//! labels are reduced to lowercase letters, digits and underscores.

use countersign_core::{Activity, IssuedKey, Issuer, IssuerCaps, KeyId, Minted, ProviderError, SecretValue};
use serde_json::{Value, json};

use crate::http::{Method, Request, Transport, enc};

pub const HOST: &str = "api.supabase.com";
const BASE: &str = "https://api.supabase.com/v1";

pub struct Supabase<T: Transport> {
    t: T,
    token: SecretValue,
    project_ref: String,
}

/// `countersign/myapp-db/g3` becomes `countersign_myapp_db_g3`.
pub fn key_name(label: &str) -> String {
    let mut name = countersign_core::normalize_label(label);
    name.truncate(64);
    name
}

impl<T: Transport> Supabase<T> {
    pub fn new(t: T, token: SecretValue, project_ref: impl Into<String>) -> Self {
        Self { t, token, project_ref: project_ref.into() }
    }

    fn url(&self, rest: &str) -> String {
        format!("{BASE}/projects/{}/api-keys{rest}", enc(&self.project_ref))
    }

    fn keys(&self, reveal: bool) -> Result<Vec<Value>, ProviderError> {
        let q = if reveal { "?reveal=true" } else { "" };
        let resp = self.t.send(Request::new(Method::Get, self.url(q)).bearer(self.token.expose()))?;
        if !resp.ok() {
            return Err(resp.error("list API keys"));
        }
        Ok(resp
            .json()?
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|k| k.get("type").and_then(Value::as_str) == Some("secret"))
            .collect())
    }
}

impl<T: Transport> Issuer for Supabase<T> {
    fn name(&self) -> &str {
        "supabase"
    }

    fn caps(&self) -> IssuerCaps {
        IssuerCaps { usage_meter: false, cap: false }
    }

    fn mint(&mut self, label: &str) -> Result<Minted, ProviderError> {
        let body = json!({
            "type": "secret",
            "name": key_name(label),
            "description": format!("Minted by Countersign ({label})"),
        });
        let resp = self.t.send(Request::new(Method::Post, self.url("?reveal=true")).bearer(self.token.expose()).json(&body))?;
        if !resp.ok() {
            return Err(resp.error("create API key"));
        }
        let v = resp.json()?;
        match (v.get("api_key").and_then(Value::as_str), v.get("id").and_then(Value::as_str)) {
            (Some(secret), Some(id)) if !secret.is_empty() => {
                Ok(Minted { key_id: KeyId(id.to_string()), value: SecretValue::new(secret.to_string()) })
            }
            _ => Err(ProviderError::Transient("create API key: response had no key or id".into())),
        }
    }

    fn usage(&self, _key: &KeyId) -> Result<Activity, ProviderError> {
        Err(ProviderError::Unsupported("Supabase exposes no per-key usage"))
    }

    fn list(&self) -> Result<Vec<IssuedKey>, ProviderError> {
        Ok(self
            .keys(false)?
            .iter()
            .filter_map(|k| {
                Some(IssuedKey {
                    key_id: KeyId(k.get("id")?.as_str()?.to_string()),
                    label: k.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                    disabled: false,
                })
            })
            .collect())
    }

    fn cap(&mut self, _key: &KeyId) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported("Supabase keys have no spend limit"))
    }

    fn revoke(&mut self, key: &KeyId) -> Result<(), ProviderError> {
        let url = self.url(&format!("/{}?reason={}", enc(&key.0), enc("rotated by countersign")));
        let resp = self.t.send(Request::new(Method::Delete, url).bearer(self.token.expose()))?;
        if resp.ok() || resp.status == 404 {
            return Ok(());
        }
        Err(resp.error("delete API key"))
    }

    /// Match the value against the project's secret keys. This reads every
    /// secret key's value into memory once, during `init` only.
    fn identify(&self, value: &SecretValue) -> Result<Option<KeyId>, ProviderError> {
        let matches: Vec<KeyId> = self
            .keys(true)?
            .iter()
            .filter(|k| k.get("api_key").and_then(Value::as_str) == Some(value.expose()))
            .filter_map(|k| Some(KeyId(k.get("id")?.as_str()?.to_string())))
            .collect();
        Ok(if matches.len() == 1 { matches.into_iter().next() } else { None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fake, Response};

    fn sb(fake: &Fake) -> Supabase<Fake> {
        Supabase::new(fake.clone(), SecretValue::new("mock-pat"), "abcdefghijklmnop")
    }

    #[test]
    fn mint_asks_for_a_revealed_secret_key_with_a_safe_name() {
        let fake = Fake::new(|_| Response::new(201, r#"{"id":"k-1","api_key":"mock-sb-secret-1","type":"secret"}"#));
        let m = sb(&fake).mint("countersign/myapp-db/g3").unwrap();
        assert_eq!((m.key_id.0.as_str(), m.value.expose()), ("k-1", "mock-sb-secret-1"));
        let r = &fake.requests()[0];
        assert_eq!(r.path, "/v1/projects/abcdefghijklmnop/api-keys?reveal=true");
        assert_eq!(r.body.as_ref().unwrap()["name"], "countersign_myapp_db_g3");
        assert_eq!(r.body.as_ref().unwrap()["type"], "secret");
    }

    #[test]
    fn census_sees_only_secret_keys() {
        let fake = Fake::new(|_| {
            Response::new(
                200,
                r#"[{"id":"a","type":"publishable","name":"default"},{"id":"b","type":"secret","name":"countersign_x_g1"},{"id":"c","type":"legacy","name":"service_role"}]"#,
            )
        });
        let keys = sb(&fake).list().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, KeyId("b".into()));
        assert!(!fake.requests()[0].path.contains("reveal"), "census never asks for values");
    }

    #[test]
    fn has_no_meter_so_the_engine_falls_back_to_a_grace_period() {
        let fake = Fake::new(|_| Response::new(500, ""));
        let p = sb(&fake);
        assert!(!p.caps().usage_meter);
        assert!(matches!(p.usage(&KeyId("b".into())), Err(ProviderError::Unsupported(_))));
        assert!(fake.requests().is_empty());
    }

    #[test]
    fn revoke_tolerates_404_and_identify_needs_exactly_one_match() {
        let fake = Fake::new(|_| Response::new(404, ""));
        sb(&fake).revoke(&KeyId("b".into())).unwrap();
        let fake = Fake::new(|_| {
            Response::new(200, r#"[{"id":"b","type":"secret","api_key":"mock-live"},{"id":"c","type":"secret","api_key":"mock-other"}]"#)
        });
        assert_eq!(sb(&fake).identify(&SecretValue::new("mock-live")).unwrap(), Some(KeyId("b".into())));
        assert_eq!(sb(&fake).identify(&SecretValue::new("mock-nope")).unwrap(), None);
    }
}
