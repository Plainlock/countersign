//! A Railway service's variable as a consumer, through Railway's public
//! GraphQL API.
//!
//! Write sets the variable without deploying. Reload redeploys the
//! service's current deployment, so the new value is picked up without
//! shipping any new code. Health follows that deployment until Railway
//! reports it live, and counts as pending until then, so a slow build is
//! waited for rather than rolled back.
//!
//! UNVERIFIED: Railway documents the endpoint, the auth headers and the
//! deployment statuses, but the exact mutation and query shapes below
//! (`variableUpsert`, `variables`, `serviceInstanceRedeploy`,
//! `deployments`) come from its docs' examples and community schema dumps,
//! not from a run against a live project. Run `countersign check` against a
//! throwaway project before trusting this consumer with production.

use countersign_core::{Consumer, Fingerprint, FingerprintKey, Health, ProviderError, SecretValue};
use serde_json::{Value, json};

use crate::http::{Method, Request, Transport};
use crate::time::parse_rfc3339;

pub const HOST: &str = "backboard.railway.com";
const ENDPOINT: &str = "https://backboard.railway.com/graphql/v2";

/// Railway tokens come in two kinds, sent in different headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    /// Account or workspace token: `Authorization: Bearer`.
    Account,
    /// Project token: `Project-Access-Token`.
    Project,
}

pub struct Railway<T: Transport> {
    t: T,
    name: String,
    token: SecretValue,
    kind: TokenKind,
    pub project_id: String,
    pub environment_id: String,
    pub service_id: String,
    pub variable: String,
}

impl<T: Transport> Railway<T> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        t: T,
        name: impl Into<String>,
        token: SecretValue,
        kind: TokenKind,
        project_id: impl Into<String>,
        environment_id: impl Into<String>,
        service_id: impl Into<String>,
        variable: impl Into<String>,
    ) -> Self {
        Self {
            t,
            name: name.into(),
            token,
            kind,
            project_id: project_id.into(),
            environment_id: environment_id.into(),
            service_id: service_id.into(),
            variable: variable.into(),
        }
    }

    fn gql(&self, what: &str, query: &str, variables: Value) -> Result<Value, ProviderError> {
        let req = Request::new(Method::Post, ENDPOINT).json(&json!({ "query": query, "variables": variables }));
        let req = match self.kind {
            TokenKind::Account => req.bearer(self.token.expose()),
            TokenKind::Project => req.header("Project-Access-Token", self.token.expose()),
        };
        let resp = self.t.send(req)?;
        if !resp.ok() {
            return Err(resp.error(what));
        }
        let v = resp.json()?;
        // Railway reports some failures, "Not Authorized" among them, as
        // HTTP 200 with an errors array.
        if let Some(errors) = v.get("errors").and_then(Value::as_array).filter(|e| !e.is_empty()) {
            let msg: String = errors
                .iter()
                .filter_map(|e| e.get("message").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("; ")
                .chars()
                .filter(|c| !c.is_control())
                .take(160)
                .collect();
            let lower = msg.to_ascii_lowercase();
            return Err(if lower.contains("rate limit") || lower.contains("timeout") || lower.contains("internal") {
                ProviderError::Transient(format!("{what}: {msg}"))
            } else {
                ProviderError::Rejected(format!("{what}: {msg}"))
            });
        }
        v.get("data").cloned().ok_or_else(|| ProviderError::Transient(format!("{what}: no data")))
    }
}

impl<T: Transport> Consumer for Railway<T> {
    fn name(&self) -> &str {
        &self.name
    }

    fn write(&mut self, value: &SecretValue) -> Result<(), ProviderError> {
        let q = "mutation($input: VariableUpsertInput!) { variableUpsert(input: $input) }";
        let input = json!({ "input": {
            "projectId": self.project_id,
            "environmentId": self.environment_id,
            "serviceId": self.service_id,
            "name": self.variable,
            "value": value.expose(),
            "skipDeploys": true,
        }});
        let data = self.gql("set variable", q, input)?;
        if data.get("variableUpsert").and_then(Value::as_bool) == Some(true) {
            Ok(())
        } else {
            Err(ProviderError::Transient("set variable: Railway didn't confirm the write".into()))
        }
    }

    fn read_back(&self, fk: &FingerprintKey) -> Result<Option<Fingerprint>, ProviderError> {
        let q = "query($projectId: String!, $environmentId: String!, $serviceId: String) { \
                 variables(projectId: $projectId, environmentId: $environmentId, serviceId: $serviceId) }";
        let vars = json!({
            "projectId": self.project_id,
            "environmentId": self.environment_id,
            "serviceId": self.service_id,
        });
        let data = self.gql("read variables", q, vars)?;
        let value = data.pointer("/variables").and_then(|m| m.get(&self.variable)).and_then(Value::as_str);
        Ok(value.map(|v| fk.fingerprint(&SecretValue::new(v.to_string()))))
    }

    fn reload(&mut self) -> Result<(), ProviderError> {
        let q = "mutation($serviceId: String!, $environmentId: String!) { \
                 serviceInstanceRedeploy(serviceId: $serviceId, environmentId: $environmentId) }";
        let vars = json!({ "serviceId": self.service_id, "environmentId": self.environment_id });
        self.gql("redeploy", q, vars)?;
        Ok(())
    }

    fn healthy(&self, since: u64) -> Result<Health, ProviderError> {
        let q = "query($input: DeploymentListInput!) { \
                 deployments(first: 1, input: $input) { edges { node { id status createdAt } } } }";
        let vars = json!({ "input": {
            "projectId": self.project_id,
            "environmentId": self.environment_id,
            "serviceId": self.service_id,
        }});
        let data = self.gql("read deployments", q, vars)?;
        let Some(node) = data.pointer("/deployments/edges/0/node") else {
            return Ok(Health::Pending("no deployment listed yet".into()));
        };
        let created = node.get("createdAt").and_then(Value::as_str).and_then(parse_rfc3339).unwrap_or(0);
        // Allow two minutes of clock skew between this host and Railway.
        if created + 120 < since {
            return Ok(Health::Pending("the redeploy hasn't shown up yet".into()));
        }
        let status = node.get("status").and_then(Value::as_str).unwrap_or("UNKNOWN");
        Ok(match status {
            "SUCCESS" | "SLEEPING" => Health::Healthy,
            "BUILDING" | "DEPLOYING" | "INITIALIZING" | "QUEUED" | "WAITING" => {
                Health::Pending(format!("deploy {}", status.to_ascii_lowercase()))
            }
            "FAILED" | "CRASHED" | "REMOVED" | "SKIPPED" => {
                Health::Unhealthy(format!("deploy {}", status.to_ascii_lowercase()))
            }
            other => Health::Pending(format!("deploy status {other}")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fake, Response};

    fn rw(fake: &Fake, kind: TokenKind) -> Railway<Fake> {
        Railway::new(fake.clone(), "railway:myapp", SecretValue::new("mock-rw"), kind, "p1", "e1", "s1", "OPENROUTER_API_KEY")
    }

    #[test]
    fn write_upserts_without_deploying_and_uses_the_right_auth_header() {
        let fake = Fake::new(|_| Response::new(200, r#"{"data":{"variableUpsert":true}}"#));
        rw(&fake, TokenKind::Project).write(&SecretValue::new("mock-new")).unwrap();
        let r = &fake.requests()[0];
        assert_eq!(r.url, ENDPOINT);
        assert_eq!(r.header("project-access-token"), Some("mock-rw"));
        assert_eq!(r.header("authorization"), None);
        let input = &r.body.as_ref().unwrap()["variables"]["input"];
        assert_eq!(input["skipDeploys"], true);
        assert_eq!(input["name"], "OPENROUTER_API_KEY");

        let fake = Fake::new(|_| Response::new(200, r#"{"data":{"variableUpsert":true}}"#));
        rw(&fake, TokenKind::Account).write(&SecretValue::new("mock-new")).unwrap();
        assert_eq!(fake.requests()[0].header("authorization"), Some("Bearer mock-rw"));
    }

    #[test]
    fn not_authorized_with_http_200_is_a_refusal() {
        let fake = Fake::new(|_| Response::new(200, r#"{"errors":[{"message":"Not Authorized"}],"data":null}"#));
        let err = rw(&fake, TokenKind::Account).write(&SecretValue::new("mock-new")).unwrap_err();
        assert!(matches!(err, ProviderError::Rejected(ref m) if m.contains("Not Authorized")), "{err}");
    }

    #[test]
    fn read_back_fingerprints_the_variable() {
        let fake = Fake::new(|_| Response::new(200, r#"{"data":{"variables":{"OPENROUTER_API_KEY":"mock-new","OTHER":"x"}}}"#));
        let fk = FingerprintKey::from_bytes([2; 32]);
        let fp = rw(&fake, TokenKind::Account).read_back(&fk).unwrap();
        assert_eq!(fp, Some(fk.fingerprint(&SecretValue::new("mock-new"))));
    }

    #[test]
    fn health_follows_the_redeploy_until_it_is_live() {
        let since = 1_795_906_800;
        let cases = [
            ("SUCCESS", "2026-11-28T23:00:30Z", Health::Healthy),
            ("BUILDING", "2026-11-28T23:00:30Z", Health::Pending("deploy building".into())),
            ("CRASHED", "2026-11-28T23:00:30Z", Health::Unhealthy("deploy crashed".into())),
            ("SUCCESS", "2026-11-28T20:00:00Z", Health::Pending("the redeploy hasn't shown up yet".into())),
        ];
        for (status, created, want) in cases {
            let body = json!({"data":{"deployments":{"edges":[{"node":{"id":"d1","status":status,"createdAt":created}}]}}});
            let fake = Fake::new(move |_| Response::new(200, body.to_string()));
            assert_eq!(rw(&fake, TokenKind::Account).healthy(since).unwrap(), want, "{status} {created}");
        }
    }
}
