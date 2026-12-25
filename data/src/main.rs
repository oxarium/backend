//! `oxa-data`: the Data API service (`fleet-protocol.md` "Data API service").
//!
//! Environment: `OXARIUM_DATA_LISTEN` (`0.0.0.0:8080`), `OXARIUM_DATA_CONTROL_PLANE` (the control
//! plane's `data` listener, `address:port`), `OXARIUM_CONTROL_PLANE_URL` (its host is the name in
//! its certificate) and `OXARIUM_IDENTITY_DIR` (`ca.pem`, `cert.pem`, `key.pem`).

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use oxa_data::control::{Control, follow_projects, follow_revocations};
use oxa_data::revocations::Revocations;
use oxa_data::router::{Routers, Shared};
use oxa_data::server::Service;
use oxa_data::snapshot::Routes;
use oxa_data::tls::Identity;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// How often the identity files are read again (the certificate renews at 2/3 of 24 h).
const IDENTITY_EVERY: Duration = Duration::from_secs(600);
/// How often the counts go to the control plane.
const REPORT_EVERY: Duration = Duration::from_secs(10);
/// How often idle connections past their time are closed.
const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// A request's head must arrive within this, and may be this large.
const HEAD_WITHIN: Duration = Duration::from_secs(10);
const HEAD_MAX: usize = 64 << 10;
/// After `SIGTERM`, how long requests in flight may finish.
const STOP_GRACE: Duration = Duration::from_secs(10);
/// Client connections at once (each holds buffers; the HTTP routers keep theirs alive).
const MAX_CONNECTIONS: u32 = 1024;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("version") {
        println!("oxa-data {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    tracing_subscriber::fmt().json().with_current_span(false).init();
    if let Err(e) = start() {
        tracing::error!(error = %e, "oxa-data stopped");
        std::process::exit(1);
    }
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn start() -> Result<(), String> {
    let listen: SocketAddr = std::env::var("OXARIUM_DATA_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:8080".to_owned())
        .parse()
        .map_err(|e| format!("OXARIUM_DATA_LISTEN: {e}"))?;
    let control_addr: SocketAddr =
        env("OXARIUM_DATA_CONTROL_PLANE")?.parse().map_err(|e| format!("OXARIUM_DATA_CONTROL_PLANE: {e}"))?;
    let url = env("OXARIUM_CONTROL_PLANE_URL")?;
    let identity_dir =
        PathBuf::from(std::env::var("OXARIUM_IDENTITY_DIR").unwrap_or_else(|_| "/run/oxarium/identity".to_owned()));
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(1, 4));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(serve(listen, control_addr, &url, identity_dir))
}

async fn serve(listen: SocketAddr, control_addr: SocketAddr, url: &str, identity_dir: PathBuf) -> Result<(), String> {
    // A bad certificate stops the start before anything else.
    let identity = Identity::load(&identity_dir).map_err(|e| e.to_string())?;
    let shared = Arc::new(Shared::default());
    *shared.tls.write().unwrap_or_else(PoisonError::into_inner) =
        Some(identity.router_client().map_err(|e| e.to_string())?);
    let control = Arc::new(
        Control::new(identity.control_plane_client().map_err(|e| e.to_string())?, control_addr, url)
            .map_err(|e| e.to_string())?,
    );
    let revocations = Arc::new(RwLock::new(Revocations::new()));
    let service = Arc::new(Service::new(Routers::new(shared.clone()), revocations.clone()));

    tokio::spawn({
        let (control, service, shared) = (control.clone(), service.clone(), shared.clone());
        async move {
            follow_projects(&control, |snapshot| {
                let routers: Vec<SocketAddr> = snapshot
                    .db_routers
                    .iter()
                    .filter_map(|r| Some(SocketAddr::new(r.address.parse::<IpAddr>().ok()?, r.port)))
                    .collect();
                *shared.routers.write().unwrap_or_else(PoisonError::into_inner) = routers;
                let routes = Routes::new(snapshot);
                tracing::info!(generation = routes.generation, databases = routes.databases(), "snapshot taken");
                service.set_routes(routes);
            })
            .await;
        }
    });
    tokio::spawn({
        let control = control.clone();
        async move { follow_revocations(&control, &revocations, unix_now).await }
    });
    tokio::spawn({
        let (service, control) = (service.clone(), control.clone());
        async move {
            let mut every = tokio::time::interval(REPORT_EVERY);
            every.tick().await;
            loop {
                every.tick().await;
                let body = service.report().take(env!("CARGO_PKG_VERSION"), |db_ref| service.pool_counts(db_ref));
                let sent = control.post("/agent/v1/data/report", body.to_string().into(), REPORT_EVERY).await;
                if let Err(e) = sent {
                    tracing::warn!(error = %e, "the report could not be sent");
                    service.report().give_back(&body);
                }
            }
        }
    });
    tokio::spawn({
        let (service, shared, control) = (service.clone(), shared.clone(), control.clone());
        async move {
            let mut sweep = tokio::time::interval(SWEEP_EVERY);
            let mut identity = tokio::time::interval(IDENTITY_EVERY);
            identity.tick().await;
            loop {
                tokio::select! {
                    _ = sweep.tick() => service.sweep(),
                    _ = identity.tick() => match reload(&identity_dir) {
                        Ok((router, control_tls)) => {
                            *shared.tls.write().unwrap_or_else(PoisonError::into_inner) = Some(router);
                            control.set_tls(control_tls);
                        }
                        Err(e) => tracing::warn!(error = %e, "the identity could not be read again; the old one stays"),
                    },
                }
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| format!("bind {listen}: {e}"))?;
    tracing::info!(%listen, version = env!("CARGO_PKG_VERSION"), "oxa-data serves");
    let mut term =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
    let open = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS as usize));
    let (stop, stopping) = tokio::sync::watch::channel(false);
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = term.recv() => break,
        };
        let Ok((tcp, _)) = accepted else { continue };
        let _ = tcp.set_nodelay(true);
        let service = service.clone();
        // Past the bound a connection is closed at once: the router tries another instance.
        let Ok(permit) = open.clone().try_acquire_owned() else { continue };
        let mut stopping = stopping.clone();
        tokio::spawn(async move {
            let _permit = permit;
            // A client that does not take its answer for this long loses the connection.
            let tcp = oxa_data::budget::Timed::new(tcp, oxa_data::budget::UNREAD);
            let ledger = tcp.ledger();
            let svc = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                let service = service.clone();
                req.extensions_mut().insert(ledger.clone());
                async move { service.handle(req).await }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEAD_WITHIN)
                .max_buf_size(HEAD_MAX)
                .serve_connection(TokioIo::new(tcp), svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stopping.changed() => {
                    // The request in flight finishes; keep-alive ends after it.
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    // Stop: no new connections; those open finish what they are doing, for a while.
    drop(listener);
    let _ = stop.send(true);
    let _ = tokio::time::timeout(STOP_GRACE, open.acquire_many(MAX_CONNECTIONS)).await;
    Ok(())
}

fn reload(dir: &std::path::Path) -> Result<(Arc<rustls::ClientConfig>, Arc<rustls::ClientConfig>), String> {
    let identity = Identity::load(dir).map_err(|e| e.to_string())?;
    Ok((
        identity.router_client().map_err(|e| e.to_string())?,
        identity.control_plane_client().map_err(|e| e.to_string())?,
    ))
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
