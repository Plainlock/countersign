//! Smoke checks: after every consumer reports its deploy is live, ask the
//! app itself whether it works. A failing check rolls the rotation back
//! while the old key is still alive.

use countersign_core::{Check, Health, ProviderError};

use crate::http::{Method, Request, Transport};

/// GET a URL and expect one status code, 200 unless set.
///
/// A wrong status is unhealthy. A network error counts as pending, so a
/// blip doesn't roll back a good rotation; the verify timeout still bounds
/// how long that can last.
pub struct HttpCheck<T: Transport> {
    t: T,
    name: String,
    pub url: String,
    pub expect_status: u16,
}

impl<T: Transport> HttpCheck<T> {
    pub fn new(t: T, url: impl Into<String>, expect_status: u16) -> Self {
        let url = url.into();
        Self { t, name: format!("check:{url}"), url, expect_status }
    }
}

impl<T: Transport> Check for HttpCheck<T> {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self) -> Result<Health, ProviderError> {
        match self.t.send(Request::new(Method::Get, self.url.clone())) {
            Ok(r) if r.status == self.expect_status => Ok(Health::Healthy),
            Ok(r) => Ok(Health::Unhealthy(format!("{} returned {}, expected {}", self.url, r.status, self.expect_status))),
            Err(ProviderError::Transient(m)) => Ok(Health::Pending(m)),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fake, Response};

    #[test]
    fn status_decides_and_network_blips_wait() {
        let ok = HttpCheck::new(Fake::new(|_| Response::new(200, "ok")), "https://app.example/health", 200);
        assert_eq!(ok.check().unwrap(), Health::Healthy);
        let bad = HttpCheck::new(Fake::new(|_| Response::new(500, "")), "https://app.example/health", 200);
        assert!(matches!(bad.check().unwrap(), Health::Unhealthy(_)));

        struct Down;
        impl Transport for Down {
            fn send(&self, _: Request) -> Result<Response, ProviderError> {
                Err(ProviderError::Transient("connection refused".into()))
            }
        }
        assert!(matches!(HttpCheck::new(Down, "https://app.example/health", 200).check().unwrap(), Health::Pending(_)));
    }
}
