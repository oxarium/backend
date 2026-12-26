//! RFC 6238 TOTP (SHA-1, 6 digits, 30 s step, +/-1 step skew), the de-facto
//! authenticator-app profile. Verification returns the matched time step so
//! callers can reject reuse of a step (replay protection).

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use totp_rs::{Builder, Secret};

use crate::error::{AppError, AppResult};

pub const SECRET_LEN: usize = 20;

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn totp(secret: [u8; SECRET_LEN]) -> AppResult<totp_rs::Totp> {
    Builder::new()
        .with_secret(Secret::from(secret))
        .build()
        .map_err(|e| AppError::internal(format_args!("totp: {e:?}")))
}

/// Returns the matched time step when `code` is valid at `unix_time`.
pub fn verify(secret: [u8; SECRET_LEN], code: &str, unix_time: u64) -> AppResult<Option<u64>> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    Ok(totp(secret)?.check(code, unix_time))
}

/// Current code, used by tests and tooling.
pub fn generate(secret: [u8; SECRET_LEN], unix_time: u64) -> AppResult<String> {
    Ok(totp(secret)?.generate(unix_time).to_string())
}

pub fn encode_secret(secret: &[u8; SECRET_LEN]) -> String {
    BASE32_NOPAD.encode(secret)
}

pub fn decode_secret(encoded: &str) -> Option<[u8; SECRET_LEN]> {
    BASE32_NOPAD.decode(encoded.as_bytes()).ok().and_then(|b| b.try_into().ok())
}

/// The address that an authenticator app reads from the QR code. The issuer
/// ends at the first colon there, so neither name keeps one.
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8; SECRET_LEN]) -> String {
    let name = |text: &str| percent_encode(text.replace(':', " ").trim());
    let issuer = name(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm=SHA1&digits=6&period=30",
        name(account),
        encode_secret(secret)
    )
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'@') {
            out.push(char::from(b));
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
    fn rfc6238_vector_and_step() {
        // RFC 6238 appendix B, SHA-1 secret "12345678901234567890", T=59 -> 94287082 (8 digits);
        // the 6-digit truncation is 287082.
        let secret = *b"12345678901234567890";
        assert_eq!(generate(secret, 59).ok().as_deref(), Some("287082"));
        assert_eq!(verify(secret, "287082", 59).ok().flatten(), Some(1));
        // Accepted one step later (skew), rejected two steps later.
        assert_eq!(verify(secret, "287082", 89).ok().flatten(), Some(1));
        assert_eq!(verify(secret, "287082", 121).ok().flatten(), None);
        assert_eq!(verify(secret, "28708", 59).ok().flatten(), None);
    }

    #[test]
    fn uri_and_base32() {
        let secret = [0u8; SECRET_LEN];
        let encoded = encode_secret(&secret);
        assert_eq!(decode_secret(&encoded), Some(secret));
        let uri = otpauth_uri("My Oxarium", "a@b.c", &secret);
        assert!(uri.starts_with("otpauth://totp/My%20Oxarium:a@b.c?secret="));
        let uri = otpauth_uri("Shop: Bandung", "a:b", &secret);
        assert!(uri.starts_with("otpauth://totp/Shop%20%20Bandung:a%20b?secret="), "{uri}");
        assert!(uri.contains("&issuer=Shop%20%20Bandung&"), "{uri}");
    }
}
