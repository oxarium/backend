//! `oxa-analytics`: web analytics v2, one shard (contract/insights.md "Web
//! analytics v2"). Embedded DuckDB stages forwarded events and writes them to
//! Parquet per environment and day; the backend is its only client.

// Linked for its malloc override (Cargo.toml); Rust's allocations go through it as well.
#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod attribution;
mod compact;
mod config;
mod counts;
mod erase;
mod event;
mod export;
mod extensions;
mod http;
mod journeys;
mod live;
mod query;
mod read;
mod remote;
mod rollup;
mod schema;
mod sql;
mod store;
mod sync;
mod tls;
mod users;

use std::os::unix::fs::PermissionsExt;

use config::{Config, Listen};

fn main() {
    let logs = tracing_subscriber::fmt().json().with_current_span(false);
    if std::env::args().nth(1).as_deref() == Some("fingerprint") {
        // stdout carries only the pin, for `PIN=$(oxa-analytics fingerprint)`.
        logs.with_writer(std::io::stderr).init();
    } else {
        logs.init();
    }
    if let Err(err) = run() {
        tracing::error!(error = %err, "oxa-analytics stopped");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    if std::env::args().nth(1).as_deref() == Some("version") {
        println!("oxa-analytics {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("fingerprint") {
        // The SHA-256 to pin when registering this shard (makes the
        // certificate if needed); before the shard has its token.
        let files =
            config::tls_from_env()?.ok_or("no TLS: OXA_ANALYTICS_LISTEN is not tcp: or OXA_ANALYTICS_TLS=off")?;
        println!("{}", tls::load(&files)?.1);
        return Ok(());
    }
    let cfg = Config::from_env()?;
    // A bad certificate stops the start before anything else.
    let tls = cfg.tls.as_ref().map(tls::load).transpose()?;
    extensions::register()?;
    let (writer, handle, reader) = store::start(cfg.clone())?;
    let readers = read::Readers::new(reader, cfg.data_dir.clone());
    let sync = match &cfg.remote {
        Some(remote) => Some(std::sync::Arc::new(sync::Sync::new(
            remote::Remote::new(remote)?,
            writer.clone(),
            cfg.data_dir.clone(),
        ))),
        None => None,
    };
    let app = http::App::new(writer, readers, cfg.token.clone(), cfg.shard.clone(), sync.clone());
    // DuckDB works on the writer thread; HTTP needs one thread.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    rt.block_on(async {
        // The uploader stops with the runtime; what it had not copied is copied at the next start.
        let uploader = sync.map(|s| tokio::spawn(s.run()));
        let served = serve(&cfg, app, tls).await;
        if let Some(task) = uploader {
            // Its writer handle must be gone before the writer can stop.
            task.abort();
            let _ = task.await;
        }
        served
    })?;
    // Every sender is gone with the server: the writer flushes and stops.
    handle.join().map_err(|_| "the writer thread panicked".to_owned())?;
    tracing::info!("stopped");
    Ok(())
}

async fn shutdown() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
    }
}

async fn serve(
    cfg: &Config,
    app: http::App,
    tls: Option<(std::sync::Arc<rustls::ServerConfig>, String)>,
) -> Result<(), String> {
    let router = http::router(app);
    match &cfg.listen {
        Listen::Unix(path) => {
            let _ = std::fs::remove_file(path);
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            }
            let listener = tokio::net::UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            tracing::info!(socket = %path.display(), shard = %cfg.shard, "listening");
            axum::serve(listener, router).with_graceful_shutdown(shutdown()).await.map_err(|e| e.to_string())
        }
        Listen::Tcp(addr) => {
            let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("{addr}: {e}"))?;
            match tls {
                Some((config, pin)) => {
                    tracing::info!(%addr, shard = %cfg.shard, tls_sha256 = %pin, "listening (TLS)");
                    let listener = tls::TlsListener::new(listener, config).map_err(|e| e.to_string())?;
                    axum::serve(listener, router).with_graceful_shutdown(shutdown()).await.map_err(|e| e.to_string())
                }
                None => {
                    tracing::info!(%addr, shard = %cfg.shard, "listening (plain HTTP, loopback)");
                    axum::serve(listener, router).with_graceful_shutdown(shutdown()).await.map_err(|e| e.to_string())
                }
            }
        }
    }
}
