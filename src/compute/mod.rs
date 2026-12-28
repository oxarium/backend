//! Compute and deploy (iteration 4, `contract/compute.md`), slice 1:
//! services, deployments of pre-built images, the release controller, app
//! instance specs, default hostnames, the operator's wildcard certificate
//! and the routes snapshot for HTTP routers.

pub mod acme;
pub mod builders;
pub mod builds;
pub mod choice;
pub mod config;
pub mod controller;
pub mod domains;
pub mod exec;
pub mod hostnames;
pub mod image_lookup;
pub mod jobs;
pub mod logs;
pub mod model;
pub mod needs;
pub mod pieces;
pub mod platform_hosts;
pub mod reached;
pub mod registry;
pub mod release;
pub mod retention;
pub mod routes;
pub mod sizes;
pub mod spec;
pub mod terminal;

use std::collections::BTreeMap;
use std::path::Path;

use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Aad;
use crate::db::controller::RoutesDirty;
use crate::db::routes::RoutesHub;
use crate::domain::Pool;
use crate::error::{AppError, AppResult};
use crate::fleet::model::{ContainerSpec, HealthSpec, HostPort, Resources};
use crate::repo;
use crate::state::AppState;

#[derive(Default)]
pub struct Compute {
    /// The calls of this process that wait for a command in a container.
    pub exec: exec::Exec,
    /// The HTTP routes generation and its cached snapshot.
    pub routes: RoutesHub,
    /// Which of the HTTP routers have what a release has switched.
    pub reached: reached::Reached,
    /// Which snapshot each HTTP router has.
    pub routes_taken: routes::Taken,
    /// The controller owes the HTTP routers a routes-generation bump.
    pub routes_dirty: RoutesDirty,
    /// Post-commit bumps of the HTTP routes generation, shared by concurrent changes.
    pub bumper: crate::coalesce::Coalescer,
    /// Status and health of every node as the controller last saw them: a
    /// node that changed has its environments looked at.
    pub nodes:
        std::sync::Mutex<std::collections::HashMap<Uuid, (crate::domain::NodeStatus, crate::domain::NodeHealth)>>,
    /// Deployments with a job ([`jobs`]) running in this process.
    pub jobs: std::sync::Mutex<std::collections::HashSet<Uuid>>,
    /// The registry token signer (its key is loaded on first use).
    pub signer: tokio::sync::OnceCell<registry::Signer>,
    /// Pull tokens from external registries, kept for a minute.
    pub pulls: registry::PullCache,
    /// Images of other registries that compose files name.
    pub images: image_lookup::Images,
    /// The images that sandboxes were made from by their tags.
    pub sandbox_tags: crate::sandboxes::images::Tags,
    /// Whoever waits for the place of a sandbox that has just ended looks for it alone, and the next one after them.
    pub next_sandbox: tokio::sync::Mutex<()>,
    /// A task of this process goes on with the certificate that is ordered for names of sandboxes.
    pub names_ordered: std::sync::atomic::AtomicBool,
    /// When this process last ran image retention.
    pub retention_ran: std::sync::Mutex<Option<std::time::Instant>>,
    /// The DNS resolver and certificate issuer of custom domains.
    pub domains: domains::Hooks,
    /// Log storage and live-tail subscribers.
    pub logs: logs::Logs,
    /// The key that signs GitHub flow states (loaded on first use).
    pub github_state_key: tokio::sync::OnceCell<[u8; 32]>,
}

/// The built-in HTTP router workload's name and service identity.
pub const ROUTER_WORKLOAD: &str = "http-router";
const ROUTER_HEALTH_PORT: u16 = 9480;
/// `image.prune` is queued for a node with app instances this often.
const PRUNE_EVERY_H: i32 = 168;

pub fn not_ready() -> AppError {
    AppError::conflict(
        crate::error::ErrorCode::ComputeNotReady,
        "Compute is not configured on this installation (APPS_DOMAIN and HTTP_ROUTER_IMAGE).",
    )
}

pub fn ensure_enabled(state: &AppState) -> AppResult<()> {
    if state.config.compute.enabled() { Ok(()) } else { Err(not_ready()) }
}

/// The `http-router` system workload as configured (`HTTP_ROUTER_IMAGE`):
/// host network, `http-router` identity; `https` and `http` on the
/// advertise address, `internal` on the overlay (fleet ranges only), health
/// on loopback. It gets no environment of its own: the identity variables
/// come from the agent, everything else from the routes snapshot.
pub fn router_spec(state: &AppState, image: &str) -> ContainerSpec {
    let ipam = state.fleet.ipam;
    let fleet_ranges = vec![ipam.instances.to_string(), ipam.overlay.to_string()];
    // The limit it must stay under: its caps follow from it (fleet-protocol.md "The routers
    // bound themselves").
    let memory_bytes = i64::from(state.config.compute.http_router_memory_mb) << 20;
    let env = BTreeMap::from([("OXARIUM_HTTP_ROUTER_MEMORY_BYTES".to_owned(), memory_bytes.to_string())]);
    ContainerSpec {
        image: image.to_owned(),
        command: None,
        args: None,
        env,
        resources: Resources { cpu_millis: 500, memory_bytes },
        ports: Vec::new(),
        sandbox: "runc".to_owned(),
        health: Some(HealthSpec {
            http_path: "/healthz".to_owned(),
            port: ROUTER_HEALTH_PORT,
            interval_s: 10,
            timeout_s: 2,
            failure_threshold: 3,
        }),
        identity: Some(ROUTER_WORKLOAD.to_owned()),
        network: "host".to_owned(),
        host_ports: vec![
            HostPort { port: 443, interface: "advertise".to_owned(), allow_from: Vec::new() },
            HostPort { port: 80, interface: "advertise".to_owned(), allow_from: Vec::new() },
            HostPort { port: 80, interface: "overlay".to_owned(), allow_from: fleet_ranges },
            HostPort { port: ROUTER_HEALTH_PORT, interface: "loopback".to_owned(), allow_from: Vec::new() },
        ],
        egress_to: None,
    }
}

/// Creates or updates the built-in `http-router` workload (idempotent;
/// every replica may run it at boot). Nothing when compute is not configured.
pub async fn ensure_router_workload(state: &AppState) -> AppResult<()> {
    if !state.config.compute.enabled() {
        return Ok(());
    }
    let Some(image) = state.config.compute.http_router_image.as_deref() else { return Ok(()) };
    let desired = router_spec(state, image);
    let replicas = i32::try_from(state.config.compute.http_router_replicas).unwrap_or(1);
    let mut tx = state.db.begin().await?;
    let audit = crate::service::AuditCtx::system();
    match repo::workloads::lock_by_name(&mut tx, ROUTER_WORKLOAD).await? {
        None => {
            let id = Uuid::now_v7();
            match repo::workloads::insert(&mut *tx, id, ROUTER_WORKLOAD, Pool::Edge, replicas, &desired).await {
                Ok(()) => {}
                // Another replica created it first.
                Err(err) if crate::error::unique_violation(&err).is_some() => return Ok(()),
                Err(err) => return Err(err.into()),
            }
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.created")
                    .resource(repo::audit::Resource::new("workload", id, ROUTER_WORKLOAD))
                    .meta(serde_json::json!({ "builtin": true, "replicas": replicas, "image": image })),
            )
            .await?;
        }
        Some((id, current_replicas, spec)) => {
            let stored: Option<ContainerSpec> = serde_json::from_value(spec).ok();
            let spec_changed = stored.as_ref() != Some(&desired);
            if !spec_changed && current_replicas == replicas {
                return Ok(());
            }
            repo::workloads::update(&mut tx, id, replicas, spec_changed.then_some(&desired)).await?;
            repo::audit::insert(
                &mut *tx,
                &audit
                    .event(None, "workload.updated")
                    .resource(repo::audit::Resource::new("workload", id, ROUTER_WORKLOAD))
                    .meta(serde_json::json!({
                        "builtin": true,
                        "replicas": { "from": current_replicas, "to": replicas },
                        "spec_changed": spec_changed,
                    })),
            )
            .await?;
        }
    }
    repo::fleet::notify_scheduler(&mut tx).await?;
    tx.commit().await?;
    state.fleet.kick_scheduler();
    Ok(())
}

/// A certificate chain and its key as the operator supplied them.
/// Which operator certificate: the apps one (`APPS_TLS_*`) or the sign-in
/// hosts' one (`AUTH_TLS_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorOrigin {
    Apps,
    Auth,
}

impl OperatorOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apps => "operator",
            Self::Auth => "operator_auth",
        }
    }

    fn vars(self) -> (&'static str, &'static str) {
        match self {
            Self::Apps => ("APPS_TLS_CERT_FILE", "APPS_TLS_KEY_FILE"),
            Self::Auth => ("AUTH_TLS_CERT_FILE", "AUTH_TLS_KEY_FILE"),
        }
    }
}

pub struct OperatorCertificate {
    pub names: Vec<String>,
    pub chain_pem: String,
    pub key_pem: String,
    pub not_after: OffsetDateTime,
}

/// Checks an operator-supplied certificate: a PEM chain whose leaf carries
/// DNS names and a PEM private key that belongs to it.
pub fn parse_operator_certificate(
    chain_pem: &str,
    key_pem: &str,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<OperatorCertificate, String> {
    parse_certificate_files(chain_pem, key_pem, provider, OperatorOrigin::Apps)
}

fn parse_certificate_files(
    chain_pem: &str,
    key_pem: &str,
    provider: &rustls::crypto::CryptoProvider,
    origin: OperatorOrigin,
) -> Result<OperatorCertificate, String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let (cert_var, key_var) = origin.vars();

    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert_var} is not a PEM certificate chain: {e}"))?;
    let Some(leaf) = chain.first() else { return Err(format!("{cert_var} holds no certificate")) };
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("{key_var} is not a PEM private key: {e}"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref())
        .map_err(|e| format!("{cert_var}: the first certificate does not parse: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = parsed.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(dns) => names.push(dns.to_ascii_lowercase()),
                // A server without a domain: its console is at its address.
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    names.extend(<[u8; 4]>::try_from(*bytes).ok().map(|v4| std::net::Ipv4Addr::from(v4).to_string()));
                }
                _ => {}
            }
        }
    }
    if names.is_empty() {
        return Err(format!("{cert_var}: the certificate has no DNS names"));
    }
    names.truncate(100);
    let not_after = parsed.validity().not_after.to_datetime();
    let signing_key =
        provider.key_provider.load_private_key(key).map_err(|e| format!("{key_var}: unsupported private key: {e}"))?;
    let certified = rustls::sign::CertifiedKey::new(chain.clone(), signing_key);
    certified.keys_match().map_err(|e| format!("{key_var} does not belong to {cert_var}: {e}"))?;
    Ok(OperatorCertificate { names, chain_pem: chain_pem.to_owned(), key_pem: key_pem.to_owned(), not_after })
}

/// Stores the operator's certificate (sealed key) so every replica and
/// router serves the same one. Replaces a stored one whose chain differs.
pub async fn store_operator_certificate(state: &AppState, cert: &OperatorCertificate) -> AppResult<Uuid> {
    store_certificate(state, cert, OperatorOrigin::Apps).await
}

async fn store_certificate(state: &AppState, cert: &OperatorCertificate, origin: OperatorOrigin) -> AppResult<Uuid> {
    let existing = repo::compute::operator_certificate(&state.db, origin.as_str()).await?;
    if let Some(row) = &existing
        && row.chain_pem == cert.chain_pem
    {
        let stored =
            state.keyring.open(&row.key_key_id, &row.key_sealed, Aad::CertificateKey { certificate_id: row.id });
        if stored.is_ok_and(|key| key == cert.key_pem.as_bytes()) {
            return Ok(row.id);
        }
    }
    let id = existing.as_ref().map_or_else(Uuid::now_v7, |row| row.id);
    let sealed = state.keyring.seal(cert.key_pem.as_bytes(), Aad::CertificateKey { certificate_id: id })?;
    if existing.is_some() {
        repo::compute::update_certificate(&state.db, id, &cert.names, &cert.chain_pem, &sealed, cert.not_after).await?;
    } else if !repo::compute::insert_operator_certificate(
        &state.db,
        origin.as_str(),
        id,
        &cert.names,
        &cert.chain_pem,
        &sealed,
        cert.not_after,
    )
    .await?
    {
        // Another replica stored it between the read and the insert.
        return repo::compute::operator_certificate(&state.db, origin.as_str())
            .await?
            .map(|row| row.id)
            .ok_or_else(|| AppError::internal("operator certificate vanished"));
    }
    repo::audit::insert(
        &state.db,
        &crate::service::AuditCtx::system()
            .event(None, "certificate.stored")
            .resource(repo::audit::Resource::new("certificate", id, cert.names.first().map_or("", String::as_str)))
            .meta(
                serde_json::json!({ "origin": origin.as_str(), "names": cert.names, "replaced": existing.is_some() }),
            ),
    )
    .await?;
    routes::changed(state).await;
    Ok(id)
}

/// Startup: reads `APPS_TLS_CERT_FILE` / `APPS_TLS_KEY_FILE` and stores the
/// certificate. An error is fatal (the operator asked for this certificate).
pub async fn load_operator_certificate(state: &AppState) -> Result<(), String> {
    let compute = &state.config.compute;
    let files = compute.tls_cert_file.as_deref().zip(compute.tls_key_file.as_deref());
    load_certificate(state, files, compute.apps_domain.as_deref(), OperatorOrigin::Apps).await
}

/// Startup: the same for the sign-in hosts (`AUTH_TLS_CERT_FILE` /
/// `AUTH_TLS_KEY_FILE`, covering `*.AUTH_DOMAIN`).
pub async fn load_auth_certificate(state: &AppState) -> Result<(), String> {
    let auth = &state.config.auth;
    let files = auth.tls_cert_file.as_deref().zip(auth.tls_key_file.as_deref());
    load_certificate(state, files, auth.domain.as_deref(), OperatorOrigin::Auth).await
}

/// The CA that the installer has made for its self-signed certificate `cert` lies beside it. Clients of the server trust
/// it, and new ones ask for it after a restore. An operator's own certificate has none.
pub fn own_ca(cert: &Path) -> Option<Vec<u8>> {
    let path = cert.with_file_name("ca.pem");
    match std::fs::read(&path) {
        Ok(ca) => Some(ca),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(file = %path.display(), error = %e, "the server's own CA cannot be read");
            }
            None
        }
    }
}

async fn load_certificate(
    state: &AppState,
    files: Option<(&str, &str)>,
    domain: Option<&str>,
    origin: OperatorOrigin,
) -> Result<(), String> {
    let Some((cert_file, key_file)) = files else { return Ok(()) };
    let (cert_var, key_var) = origin.vars();
    let chain = std::fs::read_to_string(cert_file).map_err(|e| format!("{cert_var} {cert_file}: {e}"))?;
    let key = std::fs::read_to_string(key_file).map_err(|e| format!("{key_var}: {e}"))?;
    let cert = parse_certificate_files(&chain, &key, &state.fleet.provider, origin)?;
    if let Some(domain) = domain
        && !hostnames::covered_by(&cert.names, &format!("x.{domain}"))
    {
        tracing::warn!(names = ?cert.names, origin = origin.as_str(), "the operator certificate does not cover its domain's subdomains");
    }
    if cert.not_after < OffsetDateTime::now_utc() + time::Duration::days(30) {
        tracing::warn!(not_after = %cert.not_after, origin = origin.as_str(), "the operator certificate expires within 30 days");
    }
    let id = store_certificate(state, &cert, origin).await.map_err(|e| format!("storing the certificate: {e:?}"))?;
    tracing::info!(certificate_id = %id, names = ?cert.names, origin = origin.as_str(), "operator certificate ready");
    Ok(())
}

/// Boot: the router workload, the operator certificate, a look at every
/// environment (anything owed from before a restart), and what the servers'
/// sandboxes may have.
pub async fn startup(state: &AppState) -> Result<(), String> {
    if !state.config.compute.enabled() {
        return Ok(());
    }
    ensure_router_workload(state).await.map_err(|e| format!("http-router workload: {e:?}"))?;
    load_operator_certificate(state).await?;
    acme::install(state)?;
    if state.config.auth_enabled() {
        load_auth_certificate(state).await?;
    }
    resync(state).await;
    if let Err(err) = crate::sandboxes::startup(state).await {
        tracing::warn!(error = ?err, "telling the servers what their sandboxes may have failed");
    }
    Ok(())
}

/// Queues every environment with services or an unfinished deployment.
pub async fn resync(state: &AppState) {
    match repo::compute::enqueue_all(&state.db).await {
        Ok(_) => state.fleet.kick_scheduler(),
        Err(err) => tracing::warn!(error = %err, "compute resync failed"),
    }
}

/// Call after a committed change the controller must act on.
pub async fn attention(state: &AppState, environment_ids: &[Uuid]) {
    if environment_ids.is_empty() {
        return;
    }
    if let Err(err) = repo::compute::enqueue(&state.db, environment_ids, 0.0).await {
        // The periodic resync picks the environment up.
        tracing::warn!(error = %err, "queueing an environment for the deployment controller failed");
    }
    state.fleet.kick_scheduler();
}

/// What [`suspend`] applies to.
#[derive(Clone, Copy, Debug)]
pub enum SuspendTarget {
    Project(Uuid),
    Environment(Uuid),
}

/// Suspends or resumes a project or one environment: its routed services
/// answer `503` (`suspended`) at the HTTP routers until it is resumed
/// (compute.md "The HTTP router", failure mapping). Instances are left as
/// they are. No API calls this yet; billing and operators will.
pub async fn suspend(state: &AppState, target: SuspendTarget, suspended: bool) -> AppResult<bool> {
    let changed = match target {
        SuspendTarget::Project(id) => repo::compute::set_project_suspended(&state.db, id, suspended).await?,
        SuspendTarget::Environment(id) => repo::compute::set_environment_suspended(&state.db, id, suspended).await?,
    };
    if changed {
        routes::changed(state).await;
    }
    Ok(changed)
}

/// Periodic compute maintenance (from [`crate::jobs`], every minute):
/// deployments whose approval expired fail; lost notifications are made up
/// for; nodes with app instances get a weekly `image.prune`.
pub async fn maintenance(state: &AppState) {
    if !state.config.compute.enabled() {
        return;
    }
    if let Err(err) = controller::fail_expired(state).await {
        tracing::warn!(error = ?err, "failing deployments with expired approvals failed");
    }
    resync(state).await;
    if let Err(err) = queue_prunes(state).await {
        tracing::warn!(error = ?err, "queueing image prunes failed");
    }
    retention::maintenance(state).await;
    exec::maintenance(state).await;
    crate::sandboxes::maintenance(state).await;
    domains::spawn_maintenance(state);
    logs::maintenance(state).await;
    if let Err(err) = crate::service::git::catch_up(state).await {
        tracing::warn!(error = ?err, "deploying the pushes that waited failed");
    }
    if let Err(err) = builds::end_strays(state).await {
        tracing::warn!(error = ?err, "ending builds whose deployment is gone failed");
    }
    builds::run(state).await;
    if let Err(err) = crate::service::previews::expire(state).await {
        tracing::warn!(error = ?err, "removing idle previews failed");
    }
    // Every 10 minutes (the job runs every minute): hours and retention of
    // the service series (OB-01).
    if time::OffsetDateTime::now_utc().minute().is_multiple_of(10) {
        let rolled = async {
            let mut conn = state.db.acquire().await?;
            crate::repo::service_metrics::roll_up(&mut conn).await?;
            conn.done();
            Ok::<(), sqlx::Error>(())
        };
        if let Err(err) = rolled.await {
            tracing::warn!(error = ?err, "rolling up service metrics failed");
        }
    }
}

async fn queue_prunes(state: &AppState) -> AppResult<()> {
    let nodes = repo::compute::nodes_due_for_prune(&state.db, PRUNE_EVERY_H, 20).await?;
    let mut effects = crate::effects::Effects::default();
    for node in nodes {
        let mut tx = state.db.begin().await?;
        repo::fleet::lock_nodes(&mut tx, &[node]).await?;
        if repo::compute::insert_prune_operation(&mut tx, node).await? {
            effects.bumped.extend(repo::fleet::bump_generations(&mut tx, &[node], false).await?);
        }
        tx.commit().await?;
    }
    effects.apply(state).await;
    Ok(())
}

/// The parts of Compute that depend on how this instance is set up
/// (`Meta.features`): the dashboard hides what is off, and the endpoints
/// of a part that is off answer `501 not_supported`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Custom domains: needs a certificate issuer.
    Domains,
    /// Logs: needs object storage.
    Logs,
    /// Deploy settings and previews.
    Deploys,
    /// Credentials for private registries.
    Registries,
}

impl Part {
    pub const ALL: [Part; 4] = [Part::Domains, Part::Logs, Part::Deploys, Part::Registries];

    pub fn name(self) -> &'static str {
        match self {
            Part::Domains => "domains",
            Part::Logs => "logs",
            Part::Deploys => "deploys",
            Part::Registries => "registries",
        }
    }

    pub fn on(self, state: &crate::state::AppState) -> bool {
        state.config.compute.enabled()
            && match self {
                Part::Domains => state.compute.domains.can_issue(),
                Part::Logs => logs::storage(state).is_some(),
                Part::Deploys | Part::Registries => true,
            }
    }

    pub fn require(self, state: &crate::state::AppState) -> crate::error::AppResult<()> {
        if self.on(state) { Ok(()) } else { Err(crate::error::AppError::not_supported(self.name())) }
    }
}
