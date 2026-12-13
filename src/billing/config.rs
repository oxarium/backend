//! Billing settings of the instance (billing.md "Ledger", "Development
//! stack").

/// `LEDGER`, `BILLING_*_URL` and the bounds of the control plane's own
/// connections to Workspace DBs.
#[derive(Clone, Debug)]
pub struct BillingConfig {
    /// Balances are offered (`LEDGER=on`); off by default (decision 13).
    pub ledger: bool,
    /// Base URLs of the providers' APIs, replaced by a stand-in for
    /// development and tests. A `live` connection never uses them.
    pub midtrans_url: Option<String>,
    pub xendit_url: Option<String>,
    pub stripe_url: Option<String>,
    /// Connections this replica keeps to one Workspace DB as `platform`.
    pub workspace_db_pool: usize,
    /// The same across all workspaces.
    pub workspace_db_connections: usize,
}

impl Default for BillingConfig {
    fn default() -> Self {
        Self {
            ledger: false,
            midtrans_url: None,
            xendit_url: None,
            stripe_url: None,
            workspace_db_pool: 4,
            workspace_db_connections: 64,
        }
    }
}

/// `http(s)://host[:port]` without path, query or credentials.
fn base_url(raw: &str) -> Option<String> {
    let url: url::Url = raw.parse().ok()?;
    let plain = matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && matches!(url.path(), "" | "/");
    plain.then(|| raw.trim_end_matches('/').to_owned())
}

fn number(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    default: usize,
    range: std::ops::RangeInclusive<usize>,
    errors: &mut Vec<String>,
) -> usize {
    match get(name) {
        None => default,
        Some(raw) => match raw.parse::<usize>() {
            Ok(value) if range.contains(&value) => value,
            _ => {
                errors.push(format!("{name} must be a number between {} and {}", range.start(), range.end()));
                default
            }
        },
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> BillingConfig {
    let ledger = match get("LEDGER").map(|v| v.to_ascii_lowercase()).as_deref() {
        None | Some("off") => false,
        Some("on") => true,
        Some(_) => {
            errors.push("LEDGER must be on or off".into());
            false
        }
    };
    let mut url = |name: &str| match get(name) {
        None => None,
        Some(raw) => {
            let parsed = base_url(&raw);
            if parsed.is_none() {
                errors.push(format!("{name} must be a base URL such as http://127.0.0.1:9101"));
            }
            parsed
        }
    };
    let (midtrans_url, xendit_url, stripe_url) =
        (url("BILLING_MIDTRANS_URL"), url("BILLING_XENDIT_URL"), url("BILLING_STRIPE_URL"));
    BillingConfig {
        ledger,
        midtrans_url,
        xendit_url,
        stripe_url,
        workspace_db_pool: number(get, "WORKSPACE_DB_POOL_SIZE", 4, 1..=32, errors),
        workspace_db_connections: number(get, "WORKSPACE_DB_MAX_CONNECTIONS", 64, 1..=1000, errors),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(vars: &[(&str, &str)]) -> (BillingConfig, Vec<String>) {
        let mut errors = Vec::new();
        let get = |k: &str| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned());
        (parse(&get, &mut errors), errors)
    }

    #[test]
    fn balances_are_off_unless_the_operator_turns_them_on() {
        let (config, errors) = parsed(&[]);
        assert!(!config.ledger && errors.is_empty());
        assert_eq!((config.workspace_db_pool, config.workspace_db_connections), (4, 64));
        assert!(parsed(&[("LEDGER", "on")]).0.ledger);
        assert!(!parsed(&[("LEDGER", "OFF")]).0.ledger);
        assert_eq!(parsed(&[("LEDGER", "yes")]).1, ["LEDGER must be on or off"]);
    }

    #[test]
    fn provider_urls_are_bare_base_urls() {
        let (config, errors) = parsed(&[
            ("BILLING_MIDTRANS_URL", "http://127.0.0.1:9101/"),
            ("BILLING_XENDIT_URL", "https://xendit.test"),
            ("BILLING_STRIPE_URL", "https://user:pw@stripe.test"),
            ("WORKSPACE_DB_POOL_SIZE", "0"),
        ]);
        assert_eq!(config.midtrans_url.as_deref(), Some("http://127.0.0.1:9101"));
        assert_eq!(config.xendit_url.as_deref(), Some("https://xendit.test"));
        assert_eq!(config.stripe_url, None);
        assert_eq!(errors.len(), 2, "{errors:?}");
        for bad in ["ftp://x", "http://x/path", "http://x?y=1", "nonsense"] {
            assert_eq!(parsed(&[("BILLING_XENDIT_URL", bad)]).1.len(), 1, "{bad}");
        }
    }
}
