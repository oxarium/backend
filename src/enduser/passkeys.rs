//! Passkeys (auth.md "Phase B: passkeys"): what they are bound to. Whether a device's answer is right is
//! [`webauthn`](super::webauthn)'s, which knows nothing of workspaces and projects.

use crate::config::{Config, is_domain_name};
use crate::names::below;

/// They answer every name below them with the address that stands in it.
const OF_ADDRESSES: [&str; 2] = ["nip.io", "sslip.io"];

/// Whether passkeys can be bound to `name`: a name of its own, not an address. One that is made from an address goes
/// with the server's first real domain, and every passkey with it.
pub fn bindable(name: &str) -> bool {
    is_domain_name(name)
        && name.rsplit('.').next().is_some_and(|last| last.bytes().any(|b| b.is_ascii_lowercase()))
        && !OF_ADDRESSES.iter().any(|service| name == *service || below(name, service).is_some())
}

/// Whether this server's sign-in pages, one host for each workspace, can have passkeys.
pub fn on_pages(config: &Config) -> bool {
    config.auth.domain.as_deref().is_some_and(bindable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_passkey_is_bound_to_a_name_that_lasts() {
        for name in ["auth.example.com", "kopi.auth.example.com", "shop.example", "nip.io.example.com", "xnip.io"] {
            assert!(bindable(name), "{name}");
        }
        for name in [
            "203.0.113.5",
            "2001:db8::5",
            "[2001:db8::5]",
            "localhost",
            "auth.203-0-113-5.nip.io",
            "kopi.auth.10.0.0.1.sslip.io",
            "nip.io",
            "auth.example.com.",
            "Auth.example.com",
            "auth.example.com:8443",
            "https://auth.example.com",
            "",
        ] {
            assert!(!bindable(name), "{name}");
        }
    }
}
