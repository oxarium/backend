//! ACME certificates for the platform's own hosts (compute.md "Platform hosts", `ACME_HOSTS=true`):
//! the console host, every default hostname and every sign-in host get a certificate for exactly
//! their name. The fallback (`APPS_TLS_CERT_FILE`, self-signed on a self-hosted box) serves a name
//! until then, since the routes prefer a host's own certificate.

use time::OffsetDateTime;
use uuid::Uuid;

use super::domains::Issued;
use super::routes;
use crate::crypto::Aad;
use crate::error::AppResult;
use crate::repo;
use crate::state::AppState;

/// A failed name is asked for again after as long as it has been known, within these bounds: soon
/// while its DNS record may be on its way, rarely later. The CA takes five failures an hour.
const RETRY_FAILED_AT_LEAST_S: f64 = 900.0;
const RETRY_FAILED_AT_MOST_S: f64 = 86_400.0;
const RENEW_BEFORE: time::Duration = time::Duration::days(30);

/// The platform's names in the routes snapshot: under `APPS_DOMAIN` or the sign-in domain, or the
/// console host (custom domains are never under the first two).
pub fn names_in(snapshot: &[u8], apps_domain: &str, auth_domain: Option<&str>, console: Option<&str>) -> Vec<String> {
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
        .filter(|n| under(n, apps_domain) || auth_domain.is_some_and(|d| under(n, d)) || Some(n.as_str()) == console)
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
    let names = names_in(&snapshot.body, apps_domain, state.config.auth.domain.as_deref(), console.as_deref());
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
            // The CA is waiting: look again soon (the next minute's sweep).
            repo::platform_hosts::wait(&state.db, hostname, if challenges.is_empty() { 30.0 } else { 5.0 }).await?;
            Ok(changed)
        }
        Issued::Ready { chain_pem, key_pem, not_after } => {
            let certificate_id = Uuid::now_v7();
            let sealed = state.keyring.seal(key_pem.as_bytes(), Aad::CertificateKey { certificate_id })?;
            drop(key_pem);
            let renew_in = ((not_after - RENEW_BEFORE - OffsetDateTime::now_utc()).as_seconds_f64()).max(3600.0);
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
            tracing::warn!(hostname, reason, %detail, "platform host certificate failed; the fallback serves it");
            repo::platform_hosts::failed(&state.db, hostname, reason, RETRY_FAILED_AT_LEAST_S, RETRY_FAILED_AT_MOST_S)
                .await?;
            Ok(repo::platform_hosts::clear_challenges(&state.db, hostname).await?)
        }
    }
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
            names_in(body, "apps.oxa.example", Some("auth.oxa.example"), Some("console.oxa.example")),
            // A project's API host is a name under the apps' domain too.
            ["abcdefghij.apps.oxa.example", "acme.auth.oxa.example", "console.oxa.example", "web-abc.apps.oxa.example"]
        );
        assert!(names_in(b"not json", "apps.oxa.example", None, None).is_empty());
    }
}
