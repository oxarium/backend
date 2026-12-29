//! Names for ports of sandboxes, made before somebody asks for one (contract sandboxes.md "An address for a port"). Where
//! no certificate is good for all names below the apps' domain each one has to stand in a certificate, and a CA gives
//! only some dozens a week for one domain. So a certificate has many names, and each of them is given once.

use std::sync::atomic::Ordering;
use std::time::Duration;

use sqlx::{PgConnection, PgExecutor};
use tokio::time::{Instant, sleep};
use uuid::Uuid;

use super::numbers::{CERTIFICATES_A_WEEK, NAMES_GOOD_FOR, NAMES_IN_ONE, NAMES_LEFT};
use crate::compute::domains::Issued;
use crate::compute::platform_hosts::{RETRY_FAILED_AT_LEAST_S, RETRY_FAILED_AT_MOST_S, RETRY_SOON_AT_MOST_S};
use crate::compute::{ROUTER_WORKLOAD, hostnames, routes};
use crate::crypto::{self, Aad};
use crate::error::{AppError, AppResult, ErrorCode};
use crate::repo;
use crate::repo::sandbox_names::Ordered;
use crate::state::AppState;

/// So long a call waits for names that are on their way, and so often it looks for them.
const WAIT: Duration = Duration::from_secs(25);
const LOOK: Duration = Duration::from_millis(500);
/// Between two steps of an order, and after one for which the CA could not be asked.
const PACE: Duration = Duration::from_secs(1);
const SLOWLY: Duration = Duration::from_secs(5);
/// So long one task goes on with an order. The minute job begins the next.
const GO_ON_FOR: Duration = Duration::from_secs(50);
/// So long after it has refused for the first time the CA is asked once more, for the same names. It looks at all of
/// them at the same time and from several places, and one answer that it did not get in time makes it refuse them all.
const ONCE_MORE_S: f64 = 5.0;

/// The apps' domain, where each name below it needs a certificate from a CA.
fn domain(state: &AppState) -> Option<&str> {
    let compute = &state.config.compute;
    compute.apps_domain.as_deref().filter(|_| compute.acme_hosts && state.compute.domains.can_issue())
}

fn none(detail: impl Into<String>) -> AppError {
    AppError::conflict(ErrorCode::NoAddress, detail)
}

/// There is no certificate that is good for such names, and nobody can be asked for one.
pub fn no_certificate() -> AppError {
    none(
        "Each port of a sandbox has a name of its own, and this server has no certificate that is good for all names \
         below the domain of its apps.",
    )
}

/// The certificate for the next ones is being made.
pub fn not_yet() -> AppError {
    none(
        "Each port of a sandbox has a name of its own, and the certificate for the next names is being made. Ask again \
         in a moment.",
    )
    .after(10)
}

/// A name that nobody has had, if there is one now. When few are left the next ones are ordered with it: [`go_on`] does
/// what is to be done for them, after the commit.
pub async fn take(state: &AppState, conn: &mut PgConnection) -> AppResult<Option<String>> {
    let domain = domain(state).ok_or_else(no_certificate)?;
    let Some((hostname, left)) = repo::sandbox_names::take(&mut *conn, domain).await? else { return Ok(None) };
    if left <= NAMES_LEFT {
        order(conn, domain).await?;
    }
    Ok(Some(hostname))
}

/// Orders the next ones, unless some are on their way or the week has had its certificates.
async fn order(db: impl PgExecutor<'_>, domain: &str) -> AppResult<()> {
    let name = |_| -> AppResult<String> { Ok(hostnames::hostname(&crypto::new_sandbox_label()?, domain)) };
    let names = (0..NAMES_IN_ONE).map(name).collect::<AppResult<Vec<String>>>()?;
    Ok(repo::sandbox_names::order(db, domain, &names, CERTIFICATES_A_WEEK).await?)
}

/// Waits until there is one to be taken: the first ones are made when somebody asks for them.
pub async fn wait(state: &AppState) -> AppResult<()> {
    let domain = domain(state).ok_or_else(no_certificate)?;
    let until = Instant::now() + WAIT;
    loop {
        let mut now = repo::sandbox_names::standing(&state.db, domain).await?;
        if !now.there && !now.ordered {
            order(&state.db, domain).await?;
            now = repo::sandbox_names::standing(&state.db, domain).await?;
        }
        if now.there {
            return Ok(());
        }
        let again = now.again_s.unwrap_or_default().ceil().max(1.0) as u64;
        if !now.ordered {
            let detail = format!(
                "The names for ports of sandboxes are used up for now. A CA gives only so many certificates a week for \
                 one domain, and with them this server has {} names in seven days. A certificate that is good for all \
                 names below the domain of its apps has no such limit.",
                NAMES_IN_ONE as i64 * CERTIFICATES_A_WEEK
            );
            return Err(none(detail).after(again));
        }
        // For a CA that is asked again in a few seconds it is worth waiting.
        if let Some(words) = now.refused.filter(|_| again as f64 > ONCE_MORE_S) {
            let detail = format!(
                "Each port of a sandbox has a name of its own, and the CA has refused the certificate for the next \
                 names: {words}"
            );
            return Err(none(detail).after(again));
        }
        if Instant::now() >= until {
            return Err(not_yet());
        }
        go_on(state);
        sleep(LOOK).await;
    }
}

/// Goes on with what is ordered, in a task of its own: a caller who leaves takes nothing along. One at a time in this
/// process.
pub fn go_on(state: &AppState) {
    if domain(state).is_none() || state.compute.names_ordered.swap(true, Ordering::AcqRel) {
        return;
    }
    /// However it ends (a panic included).
    struct Done(AppState);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.compute.names_ordered.store(false, Ordering::Release);
        }
    }
    let done = Done(state.clone());
    tokio::spawn(async move {
        if let Err(err) = steps(&done.0).await {
            tracing::warn!(error = ?err, "names for ports of sandboxes: a step failed");
        }
        drop(done);
    });
}

async fn steps(state: &AppState) -> AppResult<()> {
    let until = Instant::now() + GO_ON_FOR;
    while let Some(order) = repo::sandbox_names::due(&state.db).await? {
        // The CA would find nobody on port 80.
        if !repo::platform_hosts::router_serves(&state.db, ROUTER_WORKLOAD).await? {
            return Ok(());
        }
        let issued = state.compute.domains.issuer()?.issue_for_all(state, &order.names).await;
        let pause = match issued {
            Issued::Pending(_) => PACE,
            Issued::Later => SLOWLY,
            // Nothing is due any more, unless somebody has ordered the next ones.
            Issued::Ready { .. } | Issued::Failed(..) | Issued::Limited(_) => Duration::ZERO,
        };
        if record(state, &order, issued).await? {
            routes::changed(state).await;
        }
        if Instant::now() + pause >= until {
            return Ok(());
        }
        sleep(pause).await;
    }
    Ok(())
}

/// Writes what has come of a step; whether the routers have to hear of it.
async fn record(state: &AppState, order: &Ordered, issued: Issued) -> AppResult<bool> {
    let (reason, words, once_more_s, at_most_s) = match issued {
        Issued::Later => return Ok(false),
        Issued::Pending(challenges) => {
            let hostnames: Vec<&str> = challenges.iter().map(|c| c.hostname.as_str()).collect();
            let tokens: Vec<&str> = challenges.iter().map(|c| c.token.as_str()).collect();
            let answers: Vec<&str> = challenges.iter().map(|c| c.key_authorization.as_str()).collect();
            return Ok(repo::sandbox_names::put_challenges(&state.db, order, &hostnames, &tokens, &answers).await?);
        }
        Issued::Ready { chain_pem, key_pem, not_after } => {
            let certificate_id = Uuid::now_v7();
            let sealed = state.keyring.seal(key_pem.as_bytes(), Aad::CertificateKey { certificate_id })?;
            drop(key_pem);
            let until = not_after - NAMES_GOOD_FOR;
            let mut tx = state.db.begin().await?;
            repo::sandbox_names::good(&mut tx, order, certificate_id, &chain_pem, &sealed, not_after, until).await?;
            tx.commit().await?;
            tracing::info!(names = order.names.len(), %not_after, "certificate for names of sandboxes issued");
            return Ok(true);
        }
        Issued::Failed(reason, words) => (reason, words, Some(ONCE_MORE_S), RETRY_FAILED_AT_MOST_S),
        Issued::Limited(words) => ("rate_limited", words, None, RETRY_SOON_AT_MOST_S),
    };
    tracing::warn!(reason, detail = words, "the CA has refused the certificate for names of sandboxes");
    let mut tx = state.db.begin().await?;
    let at_least_s = RETRY_FAILED_AT_LEAST_S;
    let changed = repo::sandbox_names::refused(&mut tx, order, &words, once_more_s, at_least_s, at_most_s).await?;
    tx.commit().await?;
    Ok(changed)
}

/// Every minute ([`super::maintenance`]).
pub async fn maintenance(state: &AppState) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let changed = repo::sandbox_names::let_go(&mut tx, domain(state)).await?;
    tx.commit().await?;
    if changed {
        routes::changed(state).await;
    }
    go_on(state);
    Ok(())
}
