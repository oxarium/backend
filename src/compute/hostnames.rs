//! Default hostnames under `APPS_DOMAIN` (compute.md "Hostnames, domains and
//! TLS"): one DNS label per service and environment, so one wildcard
//! certificate covers all of them.

use data_encoding::HEXLOWER;

use crate::crypto::sha256;
use crate::domain::EnvironmentKind;

const LABEL_MAX: usize = 63;
const HASH_LEN: usize = 6;

/// The label left of `APPS_DOMAIN`:
/// - production: `<service>-<project ref>`;
/// - preview: `<service>-<environment name>-<project ref>`. When that would
///   pass 63 characters the environment part is cut and ends in `-` plus the
///   first 6 hex characters of SHA-256(environment name).
pub fn label(service: &str, environment: &str, kind: EnvironmentKind, project_ref: &str) -> String {
    if kind == EnvironmentKind::Production {
        return format!("{service}-{project_ref}");
    }
    let full = format!("{service}-{environment}-{project_ref}");
    if full.len() <= LABEL_MAX {
        return full;
    }
    // service + '-' + environment part + '-' + ref
    let budget = LABEL_MAX.saturating_sub(service.len() + project_ref.len() + 2);
    let hash = &HEXLOWER.encode(&sha256(environment.as_bytes()))[..HASH_LEN];
    let keep = budget.saturating_sub(HASH_LEN + 1);
    let head: String = environment.chars().take(keep).collect();
    let head = head.trim_end_matches('-');
    if head.is_empty() {
        format!("{service}-{hash}-{project_ref}")
    } else {
        format!("{service}-{head}-{hash}-{project_ref}")
    }
}

pub fn hostname(
    service: &str,
    environment: &str,
    kind: EnvironmentKind,
    project_ref: &str,
    apps_domain: &str,
) -> String {
    format!("{}.{apps_domain}", label(service, environment, kind, project_ref))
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

    const REF: &str = "p4k9x2m7qa";

    #[test]
    fn production_and_preview() {
        assert_eq!(
            hostname("web", "production", EnvironmentKind::Production, REF, "apps.example.com"),
            "web-p4k9x2m7qa.apps.example.com"
        );
        assert_eq!(
            hostname("api", "pr-12", EnvironmentKind::Preview, REF, "apps.example.com"),
            "api-pr-12-p4k9x2m7qa.apps.example.com"
        );
    }

    #[test]
    fn long_previews_are_shortened_with_a_hash() {
        let service = "a-twenty-char-servic";
        assert_eq!(service.len(), 20);
        let env = "feature-a-very-long-branch-name-number-4";
        assert_eq!(env.len(), 40);
        let label_a = label(service, env, EnvironmentKind::Preview, REF);
        assert_eq!(label_a.len(), LABEL_MAX, "{label_a}");
        assert!(label_a.starts_with("a-twenty-char-servic-feature-a-very-long-bran-"), "{label_a}");
        assert!(label_a.ends_with("-p4k9x2m7qa"));
        // Another long name with the same head gets another hash.
        let label_b = label(service, "feature-a-very-long-branch-name-number-5", EnvironmentKind::Preview, REF);
        assert_ne!(label_a, label_b);
        // Exactly 63 characters is not shortened.
        let env_31 = "e".repeat(31);
        let exact = label(service, &env_31, EnvironmentKind::Preview, REF);
        assert_eq!(exact.len(), 63);
        assert!(exact.contains(&env_31));
        // One more is.
        let cut = label(service, &"e".repeat(32), EnvironmentKind::Preview, REF);
        assert_eq!(cut.len(), 63);
        assert!(!cut.contains(&"e".repeat(32)));
        // Never a double dash where the cut meets the hash.
        let dashed = label(service, &format!("{}-{}", "e".repeat(23), "f".repeat(16)), EnvironmentKind::Preview, REF);
        assert!(!dashed.contains("--"), "{dashed}");
        assert!(dashed.len() <= 63);
    }

    #[test]
    fn no_app_label_is_an_api_host_label() {
        // The API host is `<ref>.<APPS_DOMAIN>` (or a Supabase ref): no app's
        // default hostname may ever have that shape, whatever its names.
        let names = ["a", "web", "x1", "production", "pr-12", &"e".repeat(40), &"s".repeat(20), "abcdefghij"];
        for service in names {
            for environment in names {
                for kind in [EnvironmentKind::Production, EnvironmentKind::Preview] {
                    let label = label(service, environment, kind, REF);
                    assert!(label.contains('-'), "{label}");
                    assert!(!crate::enduser::is_api_label(&label), "{label}");
                }
            }
        }
        assert!(crate::enduser::is_api_label(REF));
        assert!(crate::enduser::is_api_label("abcdefghijklmnopqrst"));
        assert!(!crate::enduser::is_api_label("1bcdefghij"));
        assert!(!crate::enduser::is_api_label("abcdefghijklmnopqrs1"));
    }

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
