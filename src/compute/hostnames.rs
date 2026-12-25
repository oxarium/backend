//! Default hostnames under `APPS_DOMAIN` (compute.md "Hostnames, domains and
//! TLS"): one DNS label per service and environment, so one wildcard
//! certificate covers all of them.

/// The hostname of a service in an environment, from its `service_runtimes.label`:
/// - production: `<service>-<project ref>`;
/// - preview: `<service>-<environment name>-<project ref>`, cut and hashed when that is longer
///   than 63 characters or somebody else's.
///
/// The database decides the label with the runtime (`0111_app_labels.sql`): only there is it known
/// which ones are taken.
pub fn hostname(label: &str, apps_domain: &str) -> String {
    format!("{label}.{apps_domain}")
}

/// Whether a certificate for `names` covers `hostname` (exact name or a
/// wildcard one label deep).
pub fn covered_by(names: &[String], hostname: &str) -> bool {
    names.iter().any(|name| match name.strip_prefix("*.") {
        Some(parent) => hostname.split_once('.').is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
        None => name == hostname,
    })
}

/// Whether a host is an IPv4 address: the console's on a server without a domain.
pub fn is_address(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_cover() {
        let names = vec!["*.apps.example.com".to_owned(), "shop.example.com".to_owned()];
        assert!(covered_by(&names, "web-p4k9x2m7qa.apps.example.com"));
        assert!(covered_by(&names, "shop.example.com"));
        assert!(!covered_by(&names, "a.b.apps.example.com"));
        assert!(!covered_by(&names, "apps.example.com"));
        assert!(!covered_by(&names, "other.example.com"));
    }
}
