//! OpenRouter as an issuer, through its key management API.
//!
//! Needs a provisioning (management) key, which can create and delete
//! inference keys but can't run inference itself.
//!
//! The meter is the key's own record at OpenRouter: lifetime spend
//! (`usage` plus `byok_usage`, in USD, read as micro-dollars) and
//! `last_used_at`. Spend alone misses free-model calls, which cost
//! nothing; `last_used_at` catches those.
//!
//! Checked against OpenRouter's API reference in Nov 2026: create, list,
//! get, update and delete under `/api/v1/keys`, keys addressed by `hash`.
//! Not checked against a live account: whether `last_used_at` moves on a
//! request that a key's limit refuses, and how quickly spend shows up. The
//! tripwire cap leaves a cent of headroom so a thief's first call succeeds
//! and moves the meter either way.

use countersign_core::{Activity, IssuedKey, Issuer, IssuerCaps, KeyId, Minted, ProviderError, SecretValue};
use serde_json::{Value, json};

use crate::http::{Method, Request, Transport, enc};
use crate::time::{format_rfc3339, parse_rfc3339};

pub const HOST: &str = "openrouter.ai";
const BASE: &str = "https://openrouter.ai/api/v1";

/// Headroom left on a capped key, in USD.
const TRIPWIRE_HEADROOM_USD: f64 = 0.01;

pub struct OpenRouter<T: Transport> {
    t: T,
    management_key: SecretValue,
    /// Spend limit for each minted key, in USD. `None` for no limit.
    pub limit_usd: Option<f64>,
    /// "daily", "weekly" or "monthly"; unset, the limit is lifetime.
    pub limit_reset: Option<String>,
    /// Give each minted key an expiry this long after minting, as a
    /// dead-man's switch. Off by default: if Countersign stops for longer
    /// than this, production keys die.
    pub expire_after_secs: Option<u64>,
    pub workspace_id: Option<String>,
    now: fn() -> u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl<T: Transport> OpenRouter<T> {
    pub fn new(t: T, management_key: SecretValue) -> Self {
        Self { t, management_key, limit_usd: None, limit_reset: None, expire_after_secs: None, workspace_id: None, now: unix_now }
    }

    pub fn with_clock(mut self, now: fn() -> u64) -> Self {
        self.now = now;
        self
    }

    fn req(&self, method: Method, path: &str) -> Request {
        Request::new(method, format!("{BASE}{path}")).bearer(self.management_key.expose())
    }

    fn get_key(&self, key: &KeyId) -> Result<Value, ProviderError> {
        let resp = self.t.send(self.req(Method::Get, &format!("/keys/{}", enc(&key.0))))?;
        if !resp.ok() {
            return Err(resp.error("read key"));
        }
        resp.json()?.get("data").cloned().ok_or_else(|| ProviderError::Transient("read key: no data".into()))
    }

    fn list_page(&self, offset: usize) -> Result<Vec<Value>, ProviderError> {
        let mut path = format!("/keys?include_disabled=true&offset={offset}");
        if let Some(ws) = &self.workspace_id {
            path.push_str(&format!("&workspace_id={}", enc(ws)));
        }
        let resp = self.t.send(self.req(Method::Get, &path))?;
        if !resp.ok() {
            return Err(resp.error("list keys"));
        }
        Ok(resp.json()?.get("data").and_then(Value::as_array).cloned().unwrap_or_default())
    }

    fn all_keys(&self) -> Result<Vec<Value>, ProviderError> {
        let mut out = Vec::new();
        for _ in 0..50 {
            let page = self.list_page(out.len())?;
            let n = page.len();
            out.extend(page);
            if n < 100 {
                return Ok(out);
            }
        }
        Err(ProviderError::Transient("list keys: more than 5000 keys; refusing to guess".into()))
    }
}

fn spend_usd(data: &Value) -> f64 {
    let n = |k: &str| data.get(k).and_then(Value::as_f64).unwrap_or(0.0);
    n("usage") + n("byok_usage")
}

fn activity(data: &Value) -> Activity {
    Activity {
        counter: (spend_usd(data) * 1_000_000.0).round().max(0.0) as u64,
        last_used: data.get("last_used_at").and_then(Value::as_str).and_then(parse_rfc3339),
    }
}

fn issued(data: &Value) -> Option<IssuedKey> {
    Some(IssuedKey {
        key_id: KeyId(data.get("hash")?.as_str()?.to_string()),
        label: data.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        disabled: data.get("disabled").and_then(Value::as_bool).unwrap_or(false),
    })
}

impl<T: Transport> Issuer for OpenRouter<T> {
    fn name(&self) -> &str {
        "openrouter"
    }

    fn caps(&self) -> IssuerCaps {
        IssuerCaps { usage_meter: true, cap: true }
    }

    fn mint(&mut self, label: &str) -> Result<Minted, ProviderError> {
        let mut body = json!({ "name": label, "include_byok_in_limit": true });
        if let Some(limit) = self.limit_usd {
            body["limit"] = json!(limit);
            if let Some(reset) = &self.limit_reset {
                body["limit_reset"] = json!(reset);
            }
        }
        if let Some(after) = self.expire_after_secs {
            body["expires_at"] = json!(format_rfc3339((self.now)() + after));
        }
        if let Some(ws) = &self.workspace_id {
            body["workspace_id"] = json!(ws);
        }
        let resp = self.t.send(self.req(Method::Post, "/keys").json(&body))?;
        if !resp.ok() {
            return Err(resp.error("create key"));
        }
        let v = resp.json()?;
        let secret = v.get("key").or_else(|| v.pointer("/data/key")).and_then(Value::as_str);
        let hash = v.pointer("/data/hash").and_then(Value::as_str);
        match (secret, hash) {
            (Some(s), Some(h)) if !s.is_empty() => {
                Ok(Minted { key_id: KeyId(h.to_string()), value: SecretValue::new(s.to_string()) })
            }
            // The key may exist anyway; the engine's mint marker reaps it.
            _ => Err(ProviderError::Transient("create key: response had no key or hash".into())),
        }
    }

    fn usage(&self, key: &KeyId) -> Result<Activity, ProviderError> {
        Ok(activity(&self.get_key(key)?))
    }

    fn list(&self) -> Result<Vec<IssuedKey>, ProviderError> {
        Ok(self.all_keys()?.iter().filter_map(issued).collect())
    }

    fn cap(&mut self, key: &KeyId) -> Result<(), ProviderError> {
        let data = self.get_key(key)?;
        let limit = ((spend_usd(&data) + TRIPWIRE_HEADROOM_USD) * 100.0).ceil() / 100.0;
        let body = json!({ "limit": limit, "limit_reset": null, "include_byok_in_limit": true });
        let resp = self.t.send(self.req(Method::Patch, &format!("/keys/{}", enc(&key.0))).json(&body))?;
        if !resp.ok() {
            return Err(resp.error("cap key"));
        }
        Ok(())
    }

    fn revoke(&mut self, key: &KeyId) -> Result<(), ProviderError> {
        let resp = self.t.send(self.req(Method::Delete, &format!("/keys/{}", enc(&key.0))))?;
        if resp.ok() || resp.status == 404 {
            return Ok(());
        }
        Err(resp.error("delete key"))
    }

    /// Ask OpenRouter which key this is: `GET /key` with the key itself
    /// returns its masked label, and exactly one listed key must carry it.
    /// Unverified against a live account; `init --key-id` always works.
    fn identify(&self, value: &SecretValue) -> Result<Option<KeyId>, ProviderError> {
        let resp = self.t.send(Request::new(Method::Get, format!("{BASE}/key")).bearer(value.expose()))?;
        if !resp.ok() {
            return Ok(None);
        }
        let Some(label) = resp.json()?.pointer("/data/label").and_then(Value::as_str).map(str::to_string) else {
            return Ok(None);
        };
        let matches: Vec<KeyId> = self
            .all_keys()?
            .iter()
            .filter(|k| k.get("label").and_then(Value::as_str) == Some(label.as_str()))
            .filter_map(|k| issued(k).map(|i| i.key_id))
            .collect();
        Ok(if matches.len() == 1 { matches.into_iter().next() } else { None })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fake, Response};

    fn or(fake: &Fake) -> OpenRouter<Fake> {
        OpenRouter::new(fake.clone(), SecretValue::new("mock-mgmt")).with_clock(|| 1_795_906_800)
    }

    #[test]
    fn mint_sends_the_label_and_reads_key_and_hash() {
        let fake = Fake::new(|_| {
            Response::new(201, r#"{"data":{"hash":"h1","name":"countersign/x/g1"},"key":"mock-or-key-1"}"#)
        });
        let mut p = or(&fake);
        p.limit_usd = Some(25.0);
        p.limit_reset = Some("monthly".into());
        p.expire_after_secs = Some(86_400);
        let m = p.mint("countersign/x/g1").unwrap();
        assert_eq!(m.key_id, KeyId("h1".into()));
        assert_eq!(m.value.expose(), "mock-or-key-1");
        let r = &fake.requests()[0];
        assert_eq!((r.method, r.path.as_str()), (Method::Post, "/api/v1/keys"));
        assert_eq!(r.header("authorization"), Some("Bearer mock-mgmt"));
        let b = r.body.as_ref().unwrap();
        assert_eq!(b["name"], "countersign/x/g1");
        assert_eq!(b["limit"], 25.0);
        assert_eq!(b["limit_reset"], "monthly");
        assert_eq!(b["expires_at"], "2026-11-29T23:00:00Z");
    }

    #[test]
    fn mint_also_accepts_the_key_inside_data() {
        let fake = Fake::new(|_| Response::new(201, r#"{"data":{"hash":"h2","key":"mock-or-key-2"}}"#));
        assert_eq!(or(&fake).mint("l").unwrap().value.expose(), "mock-or-key-2");
    }

    #[test]
    fn meter_is_spend_plus_byok_in_micro_dollars_and_last_used() {
        let fake = Fake::new(|_| {
            Response::new(
                200,
                r#"{"data":{"hash":"h1","usage":1.25,"byok_usage":0.000003,"last_used_at":"2026-11-28T22:59:00Z"}}"#,
            )
        });
        let a = or(&fake).usage(&KeyId("h1".into())).unwrap();
        assert_eq!(a, Activity { counter: 1_250_003, last_used: Some(1_795_906_740) });
    }

    #[test]
    fn list_pages_until_a_short_page() {
        let fake = Fake::new(|r| {
            let offset: usize = r.path.split("offset=").nth(1).unwrap().split('&').next().unwrap().parse().unwrap();
            let n = if offset == 0 { 100 } else { 3 };
            let keys: Vec<Value> =
                (0..n).map(|i| json!({"hash": format!("h{}", offset + i), "name": "n", "disabled": i == 0})).collect();
            Response::new(200, json!({ "data": keys }).to_string())
        });
        let keys = or(&fake).list().unwrap();
        assert_eq!(keys.len(), 103);
        assert!(keys[0].disabled && !keys[1].disabled);
        assert_eq!(fake.requests().len(), 2);
    }

    #[test]
    fn cap_leaves_a_cent_of_headroom_over_lifetime_spend() {
        let fake = Fake::new(|r| match r.method {
            Method::Get => Response::new(200, r#"{"data":{"hash":"h1","usage":3.411,"byok_usage":0.5}}"#),
            _ => Response::new(200, r#"{"data":{}}"#),
        });
        or(&fake).cap(&KeyId("h1".into())).unwrap();
        let patch = &fake.requests()[1];
        assert_eq!((patch.method, patch.path.as_str()), (Method::Patch, "/api/v1/keys/h1"));
        let b = patch.body.as_ref().unwrap();
        assert_eq!(b["limit"], 3.93);
        assert_eq!(b["limit_reset"], Value::Null);
        assert_eq!(b["include_byok_in_limit"], true);
    }

    #[test]
    fn revoking_a_key_thats_already_gone_is_fine() {
        let fake = Fake::new(|_| Response::new(404, r#"{"error":{"message":"not found"}}"#));
        or(&fake).revoke(&KeyId("h1".into())).unwrap();
        let fake = Fake::new(|_| Response::new(401, r#"{"error":{"message":"bad key"}}"#));
        assert!(matches!(or(&fake).revoke(&KeyId("h1".into())), Err(ProviderError::Rejected(_))));
    }

    #[test]
    fn identify_matches_one_masked_label() {
        let fake = Fake::new(|r| {
            if r.path == "/api/v1/key" {
                assert_eq!(r.header("authorization"), Some("Bearer mock-live"));
                return Response::new(200, r#"{"data":{"label":"sk-or-v1-abc...xyz"}}"#);
            }
            Response::new(
                200,
                r#"{"data":[{"hash":"h1","label":"sk-or-v1-abc...xyz"},{"hash":"h2","label":"sk-or-v1-def...uvw"}]}"#,
            )
        });
        assert_eq!(or(&fake).identify(&SecretValue::new("mock-live")).unwrap(), Some(KeyId("h1".into())));
    }
}
