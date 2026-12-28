//! Custom domains (compute.md "Hostnames, domains and TLS"): the state
//! machine `pending_verification → pending_dns → issuing → active` (or
//! `failed`), driven by DNS lookups and a certificate issuer.
//!
//! Both sit behind traits. DNS is asked over DNS-over-HTTPS
//! (`DNS_RESOLVER_URL`, JSON answers) through the outbound client. The
//! issuer is the ACME client; without one configured a verified domain
//! waits in `issuing`. HTTP-01 challenges an issuer returns go to the HTTP
//! routers in the routes snapshot (`acme_challenges`).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::compute::{hostnames, routes};
use crate::crypto::Aad;
use crate::error::{AppError, AppResult};
use crate::outbound;
use crate::repo::domains::{Checked, DomainRow};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Ownership and DNS are retried this long, then the domain fails.
const VERIFY_FOR: time::Duration = time::Duration::hours(72);
/// A certificate is renewed this long before it expires.
const RENEW_BEFORE: time::Duration = time::Duration::days(30);
/// How often the console's name is looked up (see [`edge_addresses`]), and for how long at most.
const CONSOLE_LOOKUP_EVERY: Duration = Duration::from_secs(60);
const CONSOLE_LOOKUP_MAX: Duration = Duration::from_secs(3);
pub const TXT_PREFIX: &str = "_oxarium.";
pub const TXT_VALUE_PREFIX: &str = "oxarium-verify=";

pub trait Resolver: Send + Sync {
    /// The records of `kind` (`TXT`, `CNAME`, `A`, `AAAA`) at `name`; an
    /// empty list when there are none.
    fn lookup<'a>(
        &'a self,
        state: &'a AppState,
        name: &'a str,
        kind: &'static str,
    ) -> BoxFut<'a, Result<Vec<String>, String>>;
}

pub struct Challenge {
    /// The name that the CA asks for it at.
    pub hostname: String,
    pub token: String,
    pub key_authorization: String,
}

pub enum Issued {
    /// The order is under way: these HTTP-01 challenges must be answered (none when the CA still
    /// knows the name from an order before).
    Pending(Vec<Challenge>),
    /// No order could be made now (the CA is silent, a budget is spent): asked again later.
    Later,
    Ready {
        chain_pem: String,
        key_pem: String,
        not_after: OffsetDateTime,
    },
    /// `acme_failed` or `caa_forbids`, and what the CA said.
    Failed(&'static str, String),
    /// The CA takes no order for this name for now (a limit of its registered domain or of its own
    /// tries), and what it said.
    Limited(String),
}

pub trait Issuer: Send + Sync {
    /// One step of getting a certificate for `hostname`; called again until
    /// it answers `Ready`, `Failed` or `Limited`.
    fn issue<'a>(&'a self, state: &'a AppState, hostname: &'a str) -> BoxFut<'a, Issued>;
    /// The same for one certificate that names all of these. Its order goes by the first of them.
    fn issue_for_all<'a>(&'a self, _state: &'a AppState, _names: &'a [String]) -> BoxFut<'a, Issued> {
        Box::pin(async { Issued::Later })
    }
    /// Best effort.
    fn revoke<'a>(&'a self, state: &'a AppState, chain_pem: &'a str) -> BoxFut<'a, ()>;
}

/// No ACME account is configured: nothing is issued.
struct NoIssuer;

impl Issuer for NoIssuer {
    fn issue<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, Issued> {
        Box::pin(async { Issued::Later })
    }
    fn revoke<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async {})
    }
}

/// DNS over HTTPS with JSON answers (`application/dns-json`).
struct DohResolver;

fn record_type(kind: &str) -> u64 {
    match kind {
        "A" => 1,
        "CNAME" => 5,
        "TXT" => 16,
        "AAAA" => 28,
        _ => 0,
    }
}

/// The values of the `kind` records in a DoH JSON answer.
pub fn parse_doh(body: &Value, kind: &str) -> Result<Vec<String>, String> {
    match body.get("Status").and_then(Value::as_u64) {
        Some(0) => {}
        // NXDOMAIN: no such name, so no records.
        Some(3) => return Ok(Vec::new()),
        other => return Err(format!("the resolver answered status {other:?}")),
    }
    let wanted = record_type(kind);
    let answers = body.get("Answer").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    Ok(answers
        .iter()
        .filter(|a| a.get("type").and_then(Value::as_u64) == Some(wanted))
        .filter_map(|a| a.get("data").and_then(Value::as_str))
        .take(50)
        .map(|data| match kind {
            // `"part one" "part two"`: the strings of one record, joined.
            "TXT" => data.split("\" \"").map(|part| part.trim_matches('"')).collect::<String>(),
            _ => data.trim_end_matches('.').to_ascii_lowercase(),
        })
        .collect())
}

impl Resolver for DohResolver {
    fn lookup<'a>(
        &'a self,
        state: &'a AppState,
        name: &'a str,
        kind: &'static str,
    ) -> BoxFut<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let mut url: url::Url = state.config.compute.dns_resolver_url.parse().map_err(|_| "resolver URL")?;
            url.query_pairs_mut().append_pair("name", name).append_pair("type", kind);
            let request = outbound::Request::get(url.as_str()).header("accept", "application/dns-json");
            let answer = outbound::fetch(state, request).await.map_err(|e| e.to_string())?;
            if !answer.status.is_success() {
                return Err(format!("the resolver answered {}", answer.status.as_u16()));
            }
            parse_doh(&answer.json().ok_or("the resolver did not answer JSON")?, kind)
        })
    }
}

/// The resolver and issuer in use (tests put doubles here).
pub struct Hooks {
    resolver: RwLock<Arc<dyn Resolver>>,
    issuer: RwLock<Arc<dyn Issuer>>,
    /// An issuer other than the placeholder is in place.
    issuing: std::sync::atomic::AtomicBool,
    /// A sweep is running (one at a time per replica; it may take most of a minute).
    sweeping: std::sync::atomic::AtomicBool,
    /// Where the console's name led, and when that was looked up.
    console: Mutex<Option<(Instant, Vec<String>)>>,
}

impl Default for Hooks {
    fn default() -> Self {
        Self {
            resolver: RwLock::new(Arc::new(DohResolver)),
            issuer: RwLock::new(Arc::new(NoIssuer)),
            issuing: std::sync::atomic::AtomicBool::new(false),
            sweeping: std::sync::atomic::AtomicBool::new(false),
            console: Mutex::default(),
        }
    }
}

impl Hooks {
    pub fn set_resolver(&self, resolver: Arc<dyn Resolver>) {
        if let Ok(mut slot) = self.resolver.write() {
            *slot = resolver;
        }
    }

    /// Certificates can be issued (`Meta.features: domains`).
    pub fn can_issue(&self) -> bool {
        self.issuing.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_issuer(&self, issuer: Arc<dyn Issuer>) {
        if let Ok(mut slot) = self.issuer.write() {
            *slot = issuer;
            self.issuing.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn resolver(&self) -> AppResult<Arc<dyn Resolver>> {
        self.resolver.read().map(|r| r.clone()).map_err(|_| AppError::internal("resolver lock poisoned"))
    }

    pub(crate) fn issuer(&self) -> AppResult<Arc<dyn Issuer>> {
        self.issuer.read().map(|i| i.clone()).map_err(|_| AppError::internal("issuer lock poisoned"))
    }
}

/// A lower-case DNS name of at least two labels: no wildcard, no address,
/// no trailing dot (IDNs as punycode).
pub fn is_hostname(name: &str) -> bool {
    let labels: Vec<&str> = name.split('.').collect();
    name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        // A top-level label of digits would be an IPv4 address.
        && labels.last().is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

/// The service's default hostname (what a CNAME points at).
pub fn default_hostname(state: &AppState, row: &DomainRow) -> String {
    hostnames::hostname(&row.label, state.config.compute.apps_domain.as_deref().unwrap_or_default())
}

/// The addresses that lead to the HTTP routers from the internet: what an apex domain points at.
/// Behind address translation a server knows only its private one; the internet comes in where the
/// console's name leads.
pub async fn edge_addresses(state: &AppState) -> AppResult<Vec<String>> {
    let own = repo::domains::edge_addresses(&state.db).await?;
    let Some(console) = state.config.console_host() else { return Ok(own) };
    if own.iter().any(|address| address.parse().is_ok_and(outbound::is_public)) {
        return Ok(own);
    }
    if hostnames::is_address(&console) {
        return Ok(vec![console]);
    }
    let known =
        || state.compute.domains.console.lock().map_err(|_| AppError::internal("console address lock poisoned"));
    let fresh = known()?.clone().filter(|(at, _)| at.elapsed() < CONSOLE_LOOKUP_EVERY);
    let found = match fresh {
        Some((_, found)) => found,
        None => {
            let resolver = state.compute.domains.resolver()?;
            let lookup = tokio::time::timeout(CONSOLE_LOOKUP_MAX, resolver.lookup(state, &console, "A"));
            let found = lookup.await.ok().and_then(Result::ok).unwrap_or_default();
            *known()? = Some((Instant::now(), found.clone()));
            found
        }
    };
    Ok(if found.is_empty() { own } else { found })
}

/// How long until the next automatic check of a domain of this age.
fn backoff_s(age: time::Duration) -> f64 {
    if age < time::Duration::minutes(10) {
        30.0
    } else if age < time::Duration::hours(1) {
        120.0
    } else {
        600.0
    }
}

async fn routing_found(state: &AppState, resolver: &dyn Resolver, row: &DomainRow) -> Result<bool, String> {
    let target = default_hostname(state, row);
    let leads_here = |name: &String| {
        *name == target
            || crate::names::Names::of(&state.config).is_some_and(|now| {
                state.config.former().any(|was| was.host_among(&now, name).as_deref() == Some(target.as_str()))
            })
    };
    if resolver.lookup(state, &row.hostname, "CNAME").await?.iter().any(leads_here) {
        return Ok(true);
    }
    let edge = edge_addresses(state).await.map_err(|e| e.to_string())?;
    let mut addresses = resolver.lookup(state, &row.hostname, "A").await?;
    addresses.extend(resolver.lookup(state, &row.hostname, "AAAA").await?);
    // Every address: a record left pointing elsewhere would fail HTTP-01
    // some of the time.
    Ok(!addresses.is_empty() && addresses.iter().all(|a| edge.contains(a)))
}

/// One step of a domain's state machine. Lookups and the issuer run outside
/// any transaction; the outcome is written under the row's lock.
pub async fn advance(state: &AppState, domain_id: Uuid) -> AppResult<Option<DomainRow>> {
    step(state, domain_id, true).await
}

/// `/verify`: the DNS checks now; a certificate step is left to the minute sweep
/// (it calls the CA, which must not hold up an API request).
pub async fn check_dns(state: &AppState, domain_id: Uuid) -> AppResult<Option<DomainRow>> {
    step(state, domain_id, false).await
}

async fn step(state: &AppState, domain_id: Uuid, may_issue: bool) -> AppResult<Option<DomainRow>> {
    let Some(row) = repo::domains::get(&state.db, domain_id).await? else { return Ok(None) };
    let now = OffsetDateTime::now_utc();
    let age = now - row.created_at;
    let resolver = state.compute.domains.resolver()?;
    let mut txt_found = row.txt_found;
    let mut routing = row.routing_found;
    let mut status = row.status.clone();
    let mut message: Option<&'static str> = None;
    let mut issued = None;

    if status == "failed" {
        // A failed domain is checked again only on request (`/verify`).
        status = if row.txt_found { "pending_dns".to_owned() } else { "pending_verification".to_owned() };
    }
    if status == "pending_verification" {
        let wanted = format!("{TXT_VALUE_PREFIX}{}", row.verification_token);
        match resolver.lookup(state, &format!("{TXT_PREFIX}{}", row.hostname), "TXT").await {
            Ok(values) => txt_found = values.iter().any(|v| v.trim() == wanted),
            Err(reason) => {
                tracing::debug!(domain = %row.hostname, %reason, "TXT lookup failed");
            }
        }
        if txt_found {
            status = "pending_dns".to_owned();
        } else if age > VERIFY_FOR {
            (status, message) = ("failed".to_owned(), Some("verification_timeout"));
        }
    }
    if status == "pending_dns" {
        match routing_found(state, resolver.as_ref(), &row).await {
            Ok(found) => routing = found,
            Err(reason) => {
                tracing::debug!(domain = %row.hostname, %reason, "routing lookup failed");
            }
        }
        if routing {
            status = "issuing".to_owned();
        } else if age > VERIFY_FOR {
            (status, message) = ("failed".to_owned(), Some("dns_mismatch"));
        }
    }
    let renew = status == "active" && row.certificate_expires_at.is_none_or(|at| at - now < RENEW_BEFORE);
    let wants_issue = status == "issuing" || renew;
    if wants_issue && may_issue {
        issued = Some(state.compute.domains.issuer()?.issue(state, &row.hostname).await);
    }

    let mut tx = state.db.begin().await?;
    // Removed meanwhile: nothing to write.
    let Some(locked) = repo::domains::lock(&mut tx, domain_id).await? else { return Ok(None) };
    let mut routes_changed = locked.status != status && (status == "issuing" || locked.status == "issuing");
    let mut next = Some(backoff_s(age));
    let asked = issued.is_some();
    match issued {
        Some(Issued::Pending(challenges)) => {
            for c in &challenges {
                routes_changed |=
                    repo::domains::put_challenge(&mut *tx, domain_id, &row.hostname, &c.token, &c.key_authorization)
                        .await?;
            }
            // The CA is waiting: look again soon.
            next = Some(ROUND_GAP.as_secs_f64());
        }
        Some(Issued::Later) => {}
        Some(Issued::Ready { chain_pem, key_pem, not_after }) => {
            let certificate_id = Uuid::now_v7();
            let sealed = state.keyring.seal(key_pem.as_bytes(), Aad::CertificateKey { certificate_id })?;
            drop(key_pem);
            repo::domains::set_certificate(
                &mut tx,
                domain_id,
                certificate_id,
                &row.hostname,
                &chain_pem,
                &sealed,
                not_after,
            )
            .await?;
            repo::domains::clear_challenges(&mut *tx, domain_id).await?;
            let event = AuditCtx::system();
            repo::audit::insert(
                &mut *tx,
                &event
                    .event(Some(row.workspace_id), "domain.certificate_issued")
                    .resource(Resource::new("domain", row.id, &row.hostname))
                    .project(row.project_id)
                    .meta(serde_json::json!({ "environment_id": row.environment_id, "not_after": not_after.unix_timestamp() })),
            )
            .await?;
            status = "active".to_owned();
            routes_changed = true;
            // Looked at again when the renewal is due.
            next = Some(((not_after - RENEW_BEFORE - now).as_seconds_f64()).max(3600.0));
        }
        Some(Issued::Limited(detail)) => {
            tracing::warn!(domain = %row.hostname, reason = "rate_limited", %detail, "the CA takes no order now");
            next = Some(3600.0);
        }
        Some(Issued::Failed(reason, detail)) => {
            tracing::warn!(domain = %row.hostname, reason, %detail, "certificate issuance failed");
            routes_changed |= repo::domains::clear_challenges(&mut *tx, domain_id).await?;
            if status == "active" {
                // The current certificate still serves: try again in a day.
                next = Some(86_400.0);
            } else {
                (status, message) = ("failed".to_owned(), Some(reason));
                routes_changed = true;
            }
        }
        None => {}
    }
    if status == "failed" {
        next = None;
    } else if wants_issue && !may_issue {
        // The sweep takes the certificate step within the minute.
        next = Some(0.0);
    } else if status == "active" && !asked {
        // Nothing to do until the renewal is due.
        next = locked.certificate_expires_at.map(|at| ((at - RENEW_BEFORE - now).as_seconds_f64()).max(3600.0));
    }
    repo::domains::set_checked(
        &mut *tx,
        domain_id,
        &Checked { status: &status, status_message: message, txt_found, routing_found: routing, next_check_s: next },
    )
    .await?;
    tx.commit().await?;
    if routes_changed {
        routes::changed(state).await;
    }
    Ok(repo::domains::get(&state.db, domain_id).await?)
}

/// How long one sweep starts new domain steps.
const SWEEP_FOR: std::time::Duration = std::time::Duration::from_secs(50);
/// How soon a step the CA is waiting on is taken again within a sweep.
pub(super) const ROUND_GAP: std::time::Duration = std::time::Duration::from_secs(5);

/// Starts [`maintenance`] beside the minute job (its rounds must not hold up the jobs after it),
/// unless the last one is still running.
pub fn spawn_maintenance(state: &AppState) {
    use std::sync::atomic::Ordering;
    if state.compute.domains.sweeping.swap(true, Ordering::AcqRel) {
        return;
    }
    /// Clears the flag however the sweep ends (a panic included).
    struct Done(AppState);
    impl Drop for Done {
        fn drop(&mut self) {
            self.0.compute.domains.sweeping.store(false, Ordering::Release);
        }
    }
    let done = Done(state.clone());
    tokio::spawn(async move {
        maintenance(&done.0).await;
        drop(done);
    });
}

/// Checks the domains that are due (the minute job calls this). A step the CA is waiting on
/// (next check within `ROUND_GAP`) is taken again every `ROUND_GAP` until `SWEEP_FOR` runs out,
/// so a certificate takes a few rounds, not a step a minute.
pub async fn maintenance(state: &AppState) {
    // A slow CA must not make the sweep overrun its minute: the rest waits for the next one.
    let deadline = tokio::time::Instant::now() + SWEEP_FOR;
    loop {
        if !round(state, deadline).await {
            return;
        }
        if tokio::time::Instant::now() + ROUND_GAP >= deadline {
            return;
        }
        match repo::domains::due_within(&state.db, ROUND_GAP.as_secs_f64()).await {
            Ok(true) => tokio::time::sleep(ROUND_GAP).await,
            Ok(false) => return,
            Err(err) => {
                tracing::warn!(error = %err, "looking for waiting certificate steps failed");
                return;
            }
        }
    }
}

/// The due domains, then the platform hosts; false when the domains cannot be listed.
async fn round(state: &AppState, deadline: tokio::time::Instant) -> bool {
    let due = match repo::domains::due(&state.db, 20).await {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!(error = %err, "listing domains to check failed");
            return false;
        }
    };
    for id in due {
        if tokio::time::Instant::now() >= deadline {
            tracing::info!("domain sweep out of time; the rest is checked next minute");
            return true;
        }
        if let Err(err) = advance(state, id).await {
            tracing::warn!(domain_id = %id, error = ?err, "checking a domain failed");
        }
    }
    super::platform_hosts::sweep(state, deadline).await;
    true
}

/// Revokes (best effort) the certificate of a removed domain.
pub async fn revoke(state: &AppState, chain_pem: &str) {
    if let Ok(issuer) = state.compute.domains.issuer() {
        issuer.revoke(state, chain_pem).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hostnames_are_plain_dns_names() {
        for ok in ["example.com", "www.example.com", "a-b.example.co.uk", "xn--mnchen-3ya.de", "1.example.com"] {
            assert!(is_hostname(ok), "{ok}");
        }
        for bad in [
            "",
            "localhost",
            "Example.com",
            "*.example.com",
            "example.com.",
            "-a.example.com",
            "a-.example.com",
            "a..example.com",
            "a_b.example.com",
            "exa mple.com",
            "192.168.1.1",
            "münchen.de",
            "example.com/path",
            "example.com:443",
        ] {
            assert!(!is_hostname(bad), "{bad}");
        }
        assert!(!is_hostname(&format!("{}.com", "a".repeat(64))));
        assert!(!is_hostname(&format!("{}com", "a.".repeat(127))));
    }

    #[test]
    fn doh_answers_are_filtered_by_type() {
        let body = json!({ "Status": 0, "Answer": [
            { "name": "www.example.com", "type": 5, "data": "Web-Abc.Apps.Example.com." },
            { "name": "web-abc.apps.example.com", "type": 1, "data": "203.0.113.7" },
            { "name": "_oxarium.example.com", "type": 16, "data": "\"oxarium-verify=abc\" \"def\"" },
        ] });
        assert_eq!(parse_doh(&body, "CNAME"), Ok(vec!["web-abc.apps.example.com".to_owned()]));
        assert_eq!(parse_doh(&body, "A"), Ok(vec!["203.0.113.7".to_owned()]));
        assert_eq!(parse_doh(&body, "TXT"), Ok(vec!["oxarium-verify=abcdef".to_owned()]));
        assert_eq!(parse_doh(&body, "AAAA"), Ok(vec![]));
        assert_eq!(parse_doh(&json!({ "Status": 3 }), "TXT"), Ok(vec![]));
        assert_eq!(parse_doh(&json!({ "Status": 0 }), "TXT"), Ok(vec![]));
        assert!(parse_doh(&json!({ "Status": 2 }), "TXT").is_err());
        assert!(parse_doh(&json!({}), "TXT").is_err());
    }

    #[test]
    fn checks_back_off_with_age() {
        assert_eq!(backoff_s(time::Duration::minutes(1)), 30.0);
        assert_eq!(backoff_s(time::Duration::minutes(30)), 120.0);
        assert_eq!(backoff_s(time::Duration::hours(5)), 600.0);
    }
}
