//! ACME certificates for the platform's own hosts (compute.md "Platform hosts", `ACME_HOSTS=true`):
//! the console host, every default hostname and every sign-in host get a certificate for exactly
//! their name. The fallback (`APPS_TLS_CERT_FILE`, self-signed on a self-hosted box) serves a name
//! until then, since the routes prefer a host's own certificate.

use time::OffsetDateTime;
use uuid::Uuid;

use super::domains::Issued;
use super::{hostnames, routes};
use crate::crypto::Aad;
use crate::error::AppResult;
use crate::names::Names;
use crate::repo;
use crate::state::AppState;

/// A name that has failed for the first time is asked for once more after this long (the next
/// minute's sweep): what stopped it, a name server that did not answer for example, is often over.
const ONCE_MORE_S: f64 = 30.0;
/// After that it is asked for again after as long as it has been known, within these bounds: soon
/// while its DNS record may be on its way, rarely later. The CA takes five failures an hour.
pub const RETRY_FAILED_AT_LEAST_S: f64 = 900.0;
pub const RETRY_FAILED_AT_MOST_S: f64 = 86_400.0;
/// The same for what does not wait a day: an address (its certificate lives six), and a used-up
/// limit of the name's registered domain, which frees a place every few seconds or minutes.
pub const RETRY_SOON_AT_MOST_S: f64 = 3600.0;
/// Until a name for which no order could be made is looked at again (the next minute's sweep).
const LATER_S: f64 = 30.0;

/// How long a new certificate serves before the next one is asked for (Let's Encrypt's advice):
/// until a third of its lifetime is left, or half of it when that is under ten days.
fn renew_in(lifetime: time::Duration) -> f64 {
    let s = lifetime.as_seconds_f64();
    let used = if lifetime < time::Duration::days(10) { s / 2.0 } else { s * 2.0 / 3.0 };
    used.max(3600.0)
}

/// The platform's names in the routes snapshot: under `APPS_DOMAIN` or the sign-in domain, or the
/// console host, and the same of the names the server had before (custom domains are never under
/// one of these).
pub fn names_in(
    snapshot: &[u8],
    apps_domain: &str,
    auth_domain: Option<&str>,
    console: Option<&str>,
    former: &[&Names],
) -> Vec<String> {
    #[derive(serde::Deserialize)]
    struct Hosts {
        #[serde(default)]
        hosts: Vec<Host>,
    }
    #[derive(serde::Deserialize)]
    struct Host {
        hostname: String,
    }
    let under = |name: &str, parent: &str| {
        !parent.is_empty() && name.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.') && rest.len() > 1)
    };
    let mut names: Vec<String> = serde_json::from_slice::<Hosts>(snapshot)
        .map(|h| h.hosts)
        .unwrap_or_default()
        .into_iter()
        .map(|h| h.hostname)
        .filter(|n| {
            under(n, apps_domain)
                || auth_domain.is_some_and(|d| under(n, d))
                || Some(n.as_str()) == console
                || former.iter().any(|names| names.has(n))
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The minute job: names in step with the routes, then the due ones, until `deadline`.
pub async fn sweep(state: &AppState, deadline: tokio::time::Instant) {
    if !state.config.compute.acme_hosts || !state.compute.domains.can_issue() {
        return;
    }
    if let Err(err) = step_all(state, deadline).await {
        tracing::warn!(error = ?err, "platform host certificates: sweep failed");
    }
}

async fn step_all(state: &AppState, deadline: tokio::time::Instant) -> AppResult<()> {
    let snapshot = routes::snapshot(state).await?;
    let apps_domain = state.config.compute.apps_domain.as_deref().unwrap_or_default();
    let console = state.config.console_host();
    let former: Vec<&Names> = state.config.former().collect();
    let names = names_in(&snapshot.body, apps_domain, state.config.auth.domain.as_deref(), console.as_deref(), &former);
    let mut tx = state.db.begin().await?;
    let (added, gone) = repo::platform_hosts::sync(&mut tx, &names).await?;
    tx.commit().await?;
    if added > 0 || !gone.is_empty() {
        tracing::info!(added, removed = gone.len(), "platform host certificates: names in step with the routes");
    }
    if !gone.is_empty() {
        routes::changed(state).await;
        for chain in &gone {
            super::domains::revoke(state, chain).await;
        }
    }
    // The CA would find nobody on port 80: a new server's first minute, before its node has the
    // router. The names stay due.
    if !repo::platform_hosts::router_serves(&state.db, super::ROUTER_WORKLOAD).await? {
        return Ok(());
    }
    let issuer = state.compute.domains.issuer()?;
    for hostname in repo::platform_hosts::due(&state.db, 20).await? {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        let issued = issuer.issue(state, &hostname).await;
        let routes_changed = record(state, &hostname, issued).await?;
        if routes_changed {
            routes::changed(state).await;
        }
    }
    Ok(())
}

/// Writes a step's outcome; whether the routes changed.
async fn record(state: &AppState, hostname: &str, issued: Issued) -> AppResult<bool> {
    match issued {
        Issued::Pending(challenges) => {
            let mut changed = false;
            for c in &challenges {
                changed |=
                    repo::platform_hosts::put_challenge(&state.db, hostname, &c.token, &c.key_authorization).await?;
            }
            // The CA is waiting: look again in the next round.
            repo::platform_hosts::wait(&state.db, hostname, super::domains::ROUND_GAP.as_secs_f64()).await?;
            Ok(changed)
        }
        Issued::Later => {
            repo::platform_hosts::wait(&state.db, hostname, LATER_S).await?;
            Ok(false)
        }
        Issued::Ready { chain_pem, key_pem, not_after } => {
            let certificate_id = Uuid::now_v7();
            let sealed = state.keyring.seal(key_pem.as_bytes(), Aad::CertificateKey { certificate_id })?;
            drop(key_pem);
            let renew_in = renew_in(not_after - OffsetDateTime::now_utc());
            let mut tx = state.db.begin().await?;
            repo::platform_hosts::set_certificate(
                &mut tx,
                hostname,
                certificate_id,
                &chain_pem,
                &sealed,
                not_after,
                renew_in,
            )
            .await?;
            tx.commit().await?;
            tracing::info!(hostname, %not_after, "platform host certificate issued");
            Ok(true)
        }
        Issued::Failed(reason, detail) => {
            let at_most = if hostnames::is_address(hostname) { RETRY_SOON_AT_MOST_S } else { RETRY_FAILED_AT_MOST_S };
            failed(state, hostname, reason, &detail, Some(ONCE_MORE_S), at_most).await
        }
        Issued::Limited(detail) => failed(state, hostname, "rate_limited", &detail, None, RETRY_SOON_AT_MOST_S).await,
    }
}

async fn failed(
    state: &AppState,
    hostname: &str,
    reason: &str,
    detail: &str,
    once_more_s: Option<f64>,
    at_most_s: f64,
) -> AppResult<bool> {
    tracing::warn!(hostname, reason, detail, "platform host certificate failed; the fallback serves it");
    repo::platform_hosts::failed(&state.db, hostname, reason, once_more_s, RETRY_FAILED_AT_LEAST_S, at_most_s).await?;
    Ok(repo::platform_hosts::clear_challenges(&state.db, hostname).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_platform_names_are_the_console_default_and_sign_in_hosts() {
        let body = br#"{"services":[],"hosts":[
            {"hostname":"web-abc.apps.oxa.example","service_id":"x"},
            {"hostname":"abcdefghij.apps.oxa.example","service_id":"y"},
            {"hostname":"acme.auth.oxa.example","service_id":"y"},
            {"hostname":"console.oxa.example","service_id":"z"},
            {"hostname":"shop.example.org","service_id":"x"},
            {"hostname":"apps.oxa.example","service_id":"x"},
            {"hostname":"evilapps.oxa.example","service_id":"x"},
            {"hostname":"web-abc.apps.oxa.example","service_id":"x"}],"certificates":[]}"#;
        assert_eq!(
            names_in(body, "apps.oxa.example", Some("auth.oxa.example"), Some("console.oxa.example"), &[]),
            // A project's API host is a name under the apps' domain too.
            ["abcdefghij.apps.oxa.example", "acme.auth.oxa.example", "console.oxa.example", "web-abc.apps.oxa.example"]
        );
        assert!(names_in(b"not json", "apps.oxa.example", None, None, &[]).is_empty());
    }

    #[test]
    fn a_console_at_the_servers_address_is_one_of_them() {
        let body = br#"{"hosts":[{"hostname":"203.0.113.5"},{"hostname":"web-abc.apps.203-0-113-5.nip.io"}]}"#;
        assert_eq!(
            names_in(body, "apps.203-0-113-5.nip.io", None, Some("203.0.113.5"), &[]),
            ["203.0.113.5", "web-abc.apps.203-0-113-5.nip.io"]
        );
        // After the move to a domain they keep their certificates as long as they lead here.
        let was = Names {
            console: "203.0.113.5".to_owned(),
            apps: "apps.203-0-113-5.nip.io".to_owned(),
            auth: None,
            registry: None,
            port: 443,
        };
        assert_eq!(names_in(body, "apps.example.com", None, Some("console.example.com"), &[&was]).len(), 2);
        assert!(names_in(body, "apps.example.com", None, Some("console.example.com"), &[]).is_empty());
    }

    #[test]
    fn certificates_are_renewed_in_time_whatever_their_lifetime() {
        let day = 86_400.0;
        assert_eq!(renew_in(time::Duration::days(90)), 60.0 * day);
        assert_eq!(renew_in(time::Duration::days(45)), 30.0 * day);
        // An address's certificate.
        assert_eq!(renew_in(time::Duration::hours(160)), 80.0 * 3600.0);
        assert_eq!(renew_in(time::Duration::minutes(10)), 3600.0);
    }
}
