//! One webhook attempt over HTTP, and the URL rules (auth.md "Webhooks"):
//! `https` to public addresses only (private, loopback and link-local
//! addresses refused, checked on every attempt against the address that is
//! connected to); `http://<service>.internal` goes to the HTTP router's
//! `internal` listener so it wakes a sleeping app and never leaves the
//! fleet. Redirects are not followed (a `3xx` is a failure).

use std::net::SocketAddr;
use std::time::Instant;

use hyper::body::Bytes;
use time::OffsetDateTime;

use crate::outbound::{self, FetchError, Request};
use crate::repo;
use crate::repo::webhooks::AttemptRow;
use crate::state::AppState;
use crate::webhooks::{ATTEMPT_TIMEOUT, keys};

const URL_MAX: usize = 500;
/// Response bodies are read (and dropped) up to this size.
const RESPONSE_MAX: usize = 64 * 1024;
/// The HTTP router's `internal` listener port.
const INTERNAL_PORT: u16 = 80;

/// Where a URL is delivered.
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// `https://…` from the control plane.
    Public,
    /// `http://<service>.internal[:port]/…` through an HTTP router.
    Internal,
}

/// Static checks of an endpoint URL; the code is the `errors[].code` of a
/// `422` on `url`.
pub fn classify(raw: &str) -> Result<Target, &'static str> {
    if raw.len() > URL_MAX || raw.chars().any(char::is_control) {
        return Err("invalid_format");
    }
    let url = url::Url::parse(raw).map_err(|_| "invalid_format")?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err("invalid_format");
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return match (url.scheme(), url.host()) {
            ("https", Some(_)) => Ok(Target::Public),
            _ => Err("invalid_format"),
        };
    };
    if let Some(service) = host.strip_suffix(".internal") {
        let label = !service.is_empty()
            && service.len() <= 63
            && !service.contains('.')
            && service.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        return match (url.scheme(), label) {
            ("http", true) => Ok(Target::Internal),
            _ => Err("invalid_format"),
        };
    }
    if url.scheme() == "https" { Ok(Target::Public) } else { Err("invalid_format") }
}

/// The checks of [`classify`] plus, for public URLs, name resolution: every
/// address must be public (`private_address`). Operator-exempted hosts
/// (`OUTBOUND_ALLOW_HOSTS`) pass, `http` included.
pub async fn check_url(state: &AppState, raw: &str) -> Result<Target, &'static str> {
    let exempt = url::Url::parse(raw).ok().is_some_and(|u| {
        u.host_str()
            .zip(u.port_or_known_default())
            .is_some_and(|(h, p)| outbound::allowed(&state.config.outbound_allow, h, p))
    });
    if exempt && raw.len() <= URL_MAX {
        return Ok(Target::Public);
    }
    let target = classify(raw)?;
    if target == Target::Public {
        match outbound::check(state, raw).await {
            Ok(()) => {}
            Err(FetchError::Blocked) => return Err("private_address"),
            Err(FetchError::Url(_)) => return Err("invalid_format"),
            // Not resolvable now: checked again on every attempt.
            Err(_) => {}
        }
    }
    Ok(target)
}

/// What one attempt gave.
pub struct Sent {
    pub delivered: bool,
    pub status: Option<i32>,
    pub duration_ms: i32,
    pub error: Option<&'static str>,
}

fn error_code(err: &FetchError) -> &'static str {
    match err {
        FetchError::Url(_) => "invalid_url",
        FetchError::Blocked => "private_address",
        FetchError::Timeout => "timeout",
        FetchError::TooLarge => "response_too_large",
        FetchError::Io(message) => {
            let m = message.to_ascii_lowercase();
            if m.contains("refused") {
                "connection_refused"
            } else if m.contains("certificate") || m.contains("tls") || m.contains("handshake") {
                "tls_error"
            } else if m.contains("lookup") || m.contains("resolve") || m.contains("no address") || m.contains("name") {
                "dns_error"
            } else {
                "connection_error"
            }
        }
    }
}

/// An HTTP router overlay address for internal deliveries (spread by event).
async fn internal_router(state: &AppState, spread: u128) -> Option<SocketAddr> {
    let routers = repo::compute::router_overlays(&state.db, crate::compute::ROUTER_WORKLOAD).await.ok()?;
    if routers.is_empty() {
        return None;
    }
    let pick = routers.get((spread % routers.len() as u128) as usize)?;
    pick.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, INTERNAL_PORT))
}

/// Signs and sends one attempt of `row` (`X-Timestamp` = now).
pub async fn deliver(state: &AppState, row: &AttemptRow) -> Sent {
    let started = Instant::now();
    let elapsed = |started: Instant| i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
    let fail = |error: &'static str, started: Instant| Sent {
        delivered: false,
        status: None,
        duration_ms: elapsed(started),
        error: Some(error),
    };
    let signer = match keys::current_signer(state, row.project_id, row.preview).await {
        Ok(signer) => signer,
        Err(err) => {
            tracing::warn!(error = %err, project_id = %row.project_id, "webhook signing key unavailable");
            return fail("signing_key_unavailable", started);
        }
    };
    let timestamp = OffsetDateTime::now_utc().unix_timestamp();
    let signature = signer.sign(timestamp, row.body.as_bytes());
    let mut request = Request::post(&row.url, "application/json", Bytes::from(row.body.clone()))
        .header("x-event-id", super::event_id(row.event_id))
        .header("x-timestamp", timestamp.to_string())
        .header("x-signature", signature)
        .header("x-signature-key", signer.key_id.clone());
    request.max_bytes = RESPONSE_MAX;
    request.timeout = ATTEMPT_TIMEOUT;
    let exempt = url::Url::parse(&row.url).ok().is_some_and(|u| {
        u.host_str()
            .zip(u.port_or_known_default())
            .is_some_and(|(h, p)| outbound::allowed(&state.config.outbound_allow, h, p))
    });
    let result = match (exempt, classify(&row.url)) {
        (true, _) | (false, Ok(Target::Public)) => outbound::fetch(state, request).await,
        (false, Ok(Target::Internal)) => match internal_router(state, row.event_id.as_u128()).await {
            Some(addr) => {
                // The router knows instances by address; the control plane names the environment.
                let source =
                    crate::crypto::internal_source(state.keyring.internal_source_key(), row.environment_id, timestamp);
                outbound::fetch_at(addr, request.header("x-oxarium-source", source)).await
            }
            None => return fail("no_router", started),
        },
        (false, Err(_)) => return fail("invalid_url", started),
    };
    match result {
        Ok(response) => {
            let status = response.status.as_u16();
            Sent {
                delivered: (200..300).contains(&status),
                status: Some(i32::from(status)),
                duration_ms: elapsed(started),
                error: None,
            }
        }
        Err(err) => fail(error_code(&err), started),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_urls() {
        assert_eq!(classify("https://api.example.com/hooks"), Ok(Target::Public));
        assert_eq!(classify("https://203.0.113.9/x"), Ok(Target::Public));
        assert_eq!(classify("http://api.internal/webhooks/oxarium"), Ok(Target::Internal));
        assert_eq!(classify("http://api.internal:8080/x"), Ok(Target::Internal));
        for bad in [
            "http://api.example.com/x",
            "https://user:pw@api.example.com/",
            "https://api.example.com/#frag",
            "ftp://api.example.com/",
            "https://a.b.internal/x",
            "https://api.internal/x",
            "http://API.internal/x/\u{7}",
            "not a url",
        ] {
            assert!(classify(bad).is_err(), "{bad}");
        }
        assert!(classify(&format!("https://e.com/{}", "a".repeat(500))).is_err());
    }
}
