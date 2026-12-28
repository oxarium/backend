//! Cross-cutting middleware: request ids, access log, problem+json rendering,
//! security headers and CSRF protection.

use std::time::Instant;

use axum::body::Body;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ORIGIN, TRANSFER_ENCODING, UPGRADE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use tracing::Instrument;
use uuid::Uuid;

use crate::error::{AppError, Problem};
use crate::http::extract::{has_bearer, is_json_content_type};
use crate::state::AppState;

pub const REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// AG-05: free-text intent of a mutating request, recorded in the audit log.
pub const CHANGE_REASON: HeaderName = HeaderName::from_static("x-change-reason");
pub const AGENT_NAME: HeaderName = HeaderName::from_static("x-agent-name");
pub const AGENT_PROMPT: HeaderName = HeaderName::from_static("x-agent-prompt");

/// Marks responses produced by the static dashboard (they get their own
/// cache and CSP headers instead of the API ones).
#[derive(Clone, Copy, Debug)]
pub struct SpaResponse;

/// Marks an error response whose body is a protocol's own (OAuth 2.0 errors
/// are `{"error": …}` JSON, RFC 6749 5.2): it is not turned into a problem.
#[derive(Clone, Copy, Debug)]
pub struct ProtocolError;

/// Request extension of an upgrade: its request id. What such a request is refused with after its answer names it too.
#[derive(Clone, Debug)]
pub struct RequestId(pub String);

fn incoming_request_id(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(&REQUEST_ID)?.to_str().ok()?;
    let ok = (8..=64).contains(&value.len())
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    ok.then(|| value.to_owned())
}

/// Outermost middleware: assigns the request id, opens the request span,
/// renders problems (with `request_id`), sets security headers, logs.
pub async fn envelope(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let started = Instant::now();
    let request_id = incoming_request_id(req.headers()).unwrap_or_else(|| Uuid::now_v7().simple().to_string());
    let method = req.method().clone();
    // The route template, never the raw URI: paths can carry secrets
    // (invitation tokens).
    let route = req.extensions().get::<MatchedPath>().map(|p| p.as_str().to_owned());
    let span = tracing::info_span!(
        "request",
        request_id = %request_id,
        method = %method,
        route = route.as_deref().unwrap_or("-"),
    );
    if req.headers().contains_key(UPGRADE) {
        req.extensions_mut().insert(RequestId(request_id.clone()));
    }

    let response = next.run(req).instrument(span.clone()).await;
    let mut response = render_problem(response, &request_id);
    let status = response.status();
    let spa = response.extensions().get::<SpaResponse>().is_some();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        headers.insert(REQUEST_ID, value);
    }
    set_default(headers, "x-content-type-options", "nosniff");
    if state.config.cookie_secure {
        set_default(headers, "strict-transport-security", "max-age=63072000; includeSubDomains");
    }
    if !spa {
        set_default(headers, CACHE_CONTROL.as_str(), "no-store");
        set_default(headers, "content-security-policy", "default-src 'none'; frame-ancestors 'none'");
        set_default(headers, "x-frame-options", "DENY");
        set_default(headers, "referrer-policy", "no-referrer");
        set_default(headers, "cross-origin-resource-policy", "same-site");
    }

    if state.config.access_log {
        let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
        span.in_scope(|| {
            if status == StatusCode::SERVICE_UNAVAILABLE {
                // Shed or timed out: expected under overload, not a fault.
                tracing::warn!(status = status.as_u16(), latency_ms, "request completed");
            } else if status.is_server_error() {
                tracing::error!(status = status.as_u16(), latency_ms, "request completed");
            } else {
                tracing::info!(status = status.as_u16(), latency_ms, "request completed");
            }
        });
    }
    response
}

fn set_default(headers: &mut HeaderMap, name: &'static str, value: &'static str) {
    let name = HeaderName::from_static(name);
    if !headers.contains_key(&name) {
        headers.insert(name, HeaderValue::from_static(value));
    }
}

/// Serialises the `Problem` attached by `AppError`, or synthesises one for
/// error responses produced elsewhere (router 405, timeouts, panics...).
fn render_problem(mut response: Response, request_id: &str) -> Response {
    let problem = match response.extensions_mut().remove::<Problem>() {
        Some(problem) => problem,
        None if response.status().is_client_error() || response.status().is_server_error() => {
            // A problem already, or a page made for a person (the checkout
            // page shows a refusal as HTML with its status).
            let already = response.headers().get(CONTENT_TYPE).is_some_and(|v| {
                v.as_bytes().starts_with(b"application/problem+json") || v.as_bytes().starts_with(b"text/html")
            });
            if already || response.extensions().get::<ProtocolError>().is_some() {
                return response;
            }
            Problem::from_status(response.status())
        }
        None => return response,
    };
    let (mut parts, _) = response.into_parts();
    parts.status = problem.status;
    parts.headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    parts.headers.remove(CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(problem.to_json(request_id)))
}

fn has_body(headers: &HeaderMap) -> bool {
    headers.contains_key(TRANSFER_ENCODING)
        || headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .is_some_and(|len| len > 0)
}

/// CSRF protection for every unsafe request not authenticated by a bearer
/// token: a body must be `application/json`, and the request must come from
/// an allowed `Origin` or carry `Sec-Fetch-Site: same-origin`.
pub async fn csrf(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    let allowed = match req.uri().path() {
        // GitHub's deliveries carry no cookie and are verified by their signature.
        "/webhooks/github" => true,
        // Nor do the pushes of any other Git: the secret of the link proves them.
        path if path.starts_with("/webhooks/git/") => true,
        // Telegram's updates neither: checked by `X-Telegram-Bot-Api-Secret-Token`.
        "/webhooks/telegram" => true,
        // The button of an alert confirmation link's page: no cookie is read,
        // the token in the form is the only credential.
        "/alerts/confirm" => true,
        // Registry clients (docker, BuildKit) are no browsers: the token
        // service reads HTTP Basic credentials and never the session cookie,
        // and its POST only answers 404.
        "/v1/registry/token" => true,
        // A same-origin HTML form post (the hand-off page to GitHub): the
        // origin is checked, the content type is a form's.
        "/v1/admin/github/app/manifest" => origin_allowed(req.headers(), &state.csrf_origins),
        path if takes_a_file(req.method(), path) => {
            has_bearer(req.headers()) || origin_allowed(req.headers(), &state.csrf_origins)
        }
        _ => has_bearer(req.headers()) || csrf_allowed(req.headers(), &state.csrf_origins),
    };
    if unsafe_method && !allowed {
        tracing::warn!("csrf check rejected an unsafe request");
        return AppError::csrf_rejected().into_response();
    }
    next.run(req).await
}

/// Validates `X-Change-Reason` on unsafe requests (`422` when not UTF-8 or
/// longer than 500 characters) and makes it the change reason of everything
/// the request audits; `X-Agent-Name` and `X-Agent-Prompt` likewise (AG-05).
pub async fn change_reason(req: Request, next: Next) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    let mut values = req.headers().get_all(&CHANGE_REASON).iter();
    let reason = match (values.next(), values.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return AppError::field("X-Change-Reason", "invalid_format").into_response();
        }
        (Some(value), None) => match crate::service::normalize_change_reason(value.as_bytes()) {
            Ok(reason) => reason.map(std::sync::Arc::<str>::from),
            Err(code) => return AppError::field("X-Change-Reason", code).into_response(),
        },
    };
    let mut note = crate::service::AgentNote::default();
    for (name, label, max, slot) in [
        (&AGENT_NAME, "X-Agent-Name", crate::service::AGENT_NAME_MAX, &mut note.agent),
        (&AGENT_PROMPT, "X-Agent-Prompt", crate::service::AGENT_PROMPT_MAX, &mut note.prompt),
    ] {
        let mut values = req.headers().get_all(name).iter();
        *slot = match (values.next(), values.next()) {
            (None, _) => None,
            (Some(_), Some(_)) => return AppError::field(label, "invalid_format").into_response(),
            (Some(value), None) => match crate::service::normalize_note(value.as_bytes(), max) {
                Ok(text) => text,
                Err(code) => return AppError::field(label, code).into_response(),
            },
        };
    }
    let note = (note != crate::service::AgentNote::default()).then(|| std::sync::Arc::new(note));
    crate::service::with_change_reason(reason, crate::service::with_agent_note(note, next.run(req))).await
}

/// The bytes of a file may be of any type. No page sends a `PUT` elsewhere before it is told that it may, so the origin
/// says enough.
fn takes_a_file(method: &Method, path: &str) -> bool {
    *method == Method::PUT && path.starts_with("/v1/sandboxes/") && path.ends_with("/files")
}

pub fn csrf_allowed(headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    // HTML forms and "simple" fetches can only send form/text content types.
    let declares_body = has_body(headers) || headers.contains_key(CONTENT_TYPE);
    if declares_body && !is_json_content_type(headers) {
        return false;
    }
    origin_allowed(headers, allowed_origins)
}

/// The request comes from the dashboard: an allowed `Origin`, or the
/// browser says same-origin.
pub fn origin_allowed(headers: &HeaderMap, allowed_origins: &[String]) -> bool {
    let origin_ok = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::config::normalize_origin)
        .is_some_and(|origin| allowed_origins.contains(&origin));
    let same_origin = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("same-origin"));
    origin_ok || same_origin
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn csrf_rules() {
        let allowed = vec!["http://localhost:5180".to_owned()];
        assert!(csrf_allowed(&headers(&[("origin", "http://localhost:5180")]), &allowed));
        assert!(csrf_allowed(&headers(&[("sec-fetch-site", "same-origin")]), &allowed));
        assert!(!csrf_allowed(&headers(&[("origin", "https://evil.example")]), &allowed));
        assert!(!csrf_allowed(&headers(&[]), &allowed));
        assert!(!csrf_allowed(&headers(&[("sec-fetch-site", "cross-site")]), &allowed));
        // Bodies must be JSON even from an allowed origin.
        assert!(!csrf_allowed(
            &headers(&[("origin", "http://localhost:5180"), ("content-length", "4"), ("content-type", "text/plain")]),
            &allowed
        ));
        assert!(csrf_allowed(
            &headers(&[
                ("origin", "http://localhost:5180"),
                ("content-length", "4"),
                ("content-type", "application/json; charset=utf-8")
            ]),
            &allowed
        ));
    }

    #[test]
    fn request_id_validation() {
        assert_eq!(incoming_request_id(&headers(&[("x-request-id", "abc-123_456")])).as_deref(), Some("abc-123_456"));
        assert_eq!(incoming_request_id(&headers(&[("x-request-id", "bad id with spaces")])), None);
        assert_eq!(incoming_request_id(&headers(&[("x-request-id", "short")])), None);
    }
}
