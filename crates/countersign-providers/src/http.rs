//! The one way providers reach the network.
//!
//! - `UreqTransport`: rustls with the bundled web PKI roots, HTTPS only, no
//!   redirects, no proxy from the environment, a hard timeout.
//! - `Pinned`: refuses any request whose host isn't on its list. Every
//!   provider gets its own, so a compromised config or a bug can't send an
//!   OpenRouter management key to some other host.
//! - `Fake`: scripted responses for tests.
//!
//! Request and response bodies can hold secrets (a minted key comes back in
//! a response body), so both are zeroed on drop and never put in errors.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use countersign_core::ProviderError;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }
}

pub struct Request {
    pub method: Method,
    pub url: String,
    pub headers: Vec<(String, Zeroizing<String>)>,
    pub body: Option<Zeroizing<String>>,
}

impl Request {
    pub fn new(method: Method, url: impl Into<String>) -> Self {
        Self { method, url: url.into(), headers: Vec::new(), body: None }
    }

    pub fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), Zeroizing::new(value.into())));
        self
    }

    pub fn bearer(self, token: &str) -> Self {
        self.header("Authorization", format!("Bearer {token}"))
    }

    pub fn json(mut self, body: &serde_json::Value) -> Self {
        self.headers.push(("Content-Type".into(), Zeroizing::new("application/json".into())));
        self.body = Some(Zeroizing::new(body.to_string()));
        self
    }

    pub fn host(&self) -> Option<&str> {
        host_of(&self.url)
    }

    /// Path and query, for tests and errors. Never includes the body.
    pub fn path(&self) -> &str {
        let rest = self.url.split_once("://").map(|(_, r)| r).unwrap_or(&self.url);
        rest.find('/').map(|i| &rest[i..]).unwrap_or("/")
    }
}

pub struct Response {
    pub status: u16,
    pub body: Zeroizing<String>,
}

impl Response {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self { status, body: Zeroizing::new(body.into()) }
    }

    pub fn json(&self) -> Result<serde_json::Value, ProviderError> {
        serde_json::from_str(&self.body)
            .map_err(|_| ProviderError::Transient(format!("HTTP {}: response was not JSON", self.status)))
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Map a non-2xx response to an error, keeping only the status and a
    /// short message field from the body.
    pub fn error(&self, what: &str) -> ProviderError {
        let msg = self.message();
        let text = if msg.is_empty() {
            format!("{what}: HTTP {}", self.status)
        } else {
            format!("{what}: HTTP {}: {msg}", self.status)
        };
        match self.status {
            408 | 425 | 429 | 500..=599 => ProviderError::Transient(text),
            _ => ProviderError::Rejected(text),
        }
    }

    fn message(&self) -> String {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&self.body) else { return String::new() };
        let m = v
            .pointer("/error/message")
            .or_else(|| v.get("message"))
            .or_else(|| v.get("error"))
            .and_then(|m| m.as_str())
            .unwrap_or("");
        m.chars().filter(|c| !c.is_control()).take(160).collect()
    }
}

pub fn host_of(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

pub trait Transport {
    fn send(&self, req: Request) -> Result<Response, ProviderError>;
}

/// The real network.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("countersign/", env!("CARGO_PKG_VERSION")))
            .build();
        Self { agent: ureq::Agent::new_with_config(config) }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for UreqTransport {
    fn send(&self, req: Request) -> Result<Response, ProviderError> {
        let mut builder = ureq::http::Request::builder().method(req.method.as_str()).uri(req.url.as_str());
        for (name, value) in &req.headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let body: Vec<u8> = req.body.as_ref().map(|b| b.as_bytes().to_vec()).unwrap_or_default();
        let body = Zeroizing::new(body);
        let http_req = builder
            .body(body.as_slice())
            .map_err(|_| ProviderError::Rejected(format!("bad request to {}", req.host().unwrap_or("?"))))?;
        let host = req.host().unwrap_or("?").to_string();
        let mut resp = self
            .agent
            .run(http_req)
            .map_err(|e| ProviderError::Transient(format!("{host}: {}", short(&e.to_string()))))?;
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(4 * 1024 * 1024)
            .read_to_string()
            .map_err(|e| ProviderError::Transient(format!("{host}: reading response: {}", short(&e.to_string()))))?;
        Ok(Response { status, body: Zeroizing::new(text) })
    }
}

fn short(s: &str) -> String {
    s.chars().take(160).collect()
}

/// Only lets requests through to the listed hosts, over HTTPS.
pub struct Pinned<T> {
    inner: T,
    hosts: Vec<String>,
}

impl<T: Transport> Pinned<T> {
    pub fn new(inner: T, hosts: &[&str]) -> Self {
        Self { inner, hosts: hosts.iter().map(|h| h.to_ascii_lowercase()).collect() }
    }
}

impl<T: Transport> Transport for Pinned<T> {
    fn send(&self, req: Request) -> Result<Response, ProviderError> {
        let host = req.host().map(str::to_ascii_lowercase);
        let allowed = req.url.starts_with("https://") && host.as_ref().is_some_and(|h| self.hosts.contains(h));
        if !allowed {
            return Err(ProviderError::Rejected(format!(
                "egress to {} is not allowed for this provider",
                host.as_deref().unwrap_or("an unparseable URL")
            )));
        }
        self.inner.send(req)
    }
}

/// What a test sees of a request that went out.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: Method,
    pub url: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<serde_json::Value>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

type Handler = Box<dyn FnMut(&Seen) -> Response>;

/// Scripted transport for tests. `log` keeps every request.
#[derive(Clone)]
pub struct Fake {
    handler: Rc<RefCell<Handler>>,
    pub log: Rc<RefCell<Vec<Seen>>>,
}

impl Fake {
    pub fn new(handler: impl FnMut(&Seen) -> Response + 'static) -> Self {
        Self { handler: Rc::new(RefCell::new(Box::new(handler))), log: Rc::default() }
    }

    pub fn requests(&self) -> Vec<Seen> {
        self.log.borrow().clone()
    }
}

impl Transport for Fake {
    fn send(&self, req: Request) -> Result<Response, ProviderError> {
        let seen = Seen {
            method: req.method,
            url: req.url.clone(),
            path: req.path().to_string(),
            headers: req.headers.iter().map(|(n, v)| (n.clone(), v.to_string())).collect(),
            body: req.body.as_ref().map(|b| serde_json::from_str(b).unwrap_or(serde_json::Value::Null)),
        };
        self.log.borrow_mut().push(seen.clone());
        Ok((self.handler.borrow_mut())(&seen))
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn send(&self, req: Request) -> Result<Response, ProviderError> {
        (**self).send(req)
    }
}

impl<T: Transport + ?Sized> Transport for Rc<T> {
    fn send(&self, req: Request) -> Result<Response, ProviderError> {
        (**self).send(req)
    }
}

/// Percent-encode a path segment or query value.
pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_refuses_other_hosts_plain_http_and_userinfo_tricks() {
        let fake = Fake::new(|_| Response::new(200, "{}"));
        let pinned = Pinned::new(fake.clone(), &["openrouter.ai"]);
        assert!(pinned.send(Request::new(Method::Get, "https://openrouter.ai/api/v1/keys")).is_ok());
        for url in [
            "https://evil.example/api/v1/keys",
            "http://openrouter.ai/api/v1/keys",
            "https://openrouter.ai@evil.example/",
            "https://openrouter.ai.evil.example/",
        ] {
            assert!(
                matches!(pinned.send(Request::new(Method::Get, url)), Err(ProviderError::Rejected(_))),
                "{url}"
            );
        }
        assert_eq!(fake.requests().len(), 1, "nothing else left the box");
    }

    #[test]
    fn errors_keep_status_and_message_but_never_the_body() {
        let r = Response::new(401, r#"{"error":{"message":"bad key"},"key":"sk-or-v1-leak"}"#);
        let e = r.error("list keys").to_string();
        assert!(e.contains("401") && e.contains("bad key"));
        assert!(!e.contains("sk-or"));
        assert!(matches!(Response::new(429, "").error("x"), ProviderError::Transient(_)));
        assert!(matches!(Response::new(503, "").error("x"), ProviderError::Transient(_)));
        assert!(matches!(Response::new(422, "").error("x"), ProviderError::Rejected(_)));
    }

    #[test]
    fn encodes_path_segments() {
        assert_eq!(enc("a/b c"), "a%2Fb%20c");
        assert_eq!(enc("OPENROUTER_API_KEY"), "OPENROUTER_API_KEY");
    }
}
