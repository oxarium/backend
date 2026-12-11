//! Session cookie: `__Host-sid` over HTTPS (`sid` in local HTTP development),
//! HttpOnly, SameSite=Lax, Path=/. The value is an opaque 256-bit token whose
//! SHA-256 is the only thing stored server-side.

use axum::response::{IntoResponse, Response};
use http::HeaderValue;
use http::header::SET_COOKIE;

use crate::config::Config;
use crate::repo::sessions::ABSOLUTE_TTL_DAYS;

fn build(config: &Config, value: &str, max_age: i64) -> Option<HeaderValue> {
    let secure = if config.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}",
        config.cookie_name()
    ))
    .ok()
}

pub fn set_session(config: &Config, token: &str) -> Option<HeaderValue> {
    build(config, token, i64::from(ABSOLUTE_TTL_DAYS) * 86_400)
}

pub fn clear_session(config: &Config) -> Option<HeaderValue> {
    build(config, "", 0)
}

/// Adds a `Set-Cookie` header to any response.
pub fn with_cookie(response: impl IntoResponse, cookie: Option<HeaderValue>) -> Response {
    let mut response = response.into_response();
    if let Some(cookie) = cookie {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}
