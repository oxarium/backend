//! `oxa-analytics`: web analytics v2, one shard (contract/insights.md "Web
//! analytics v2"). Embedded DuckDB stages forwarded events and writes them to
//! Parquet per environment and day; the backend is its only client.

mod attribution;
mod config;
mod event;
mod extensions;
mod http;
mod journeys;
mod query;
mod read;
mod remote;
mod schema;
mod sql;
mod store;
mod sync;

use std::os::unix::fs::PermissionsExt;

use config::{Config, Listen};

fn main() {
    tracing_subscriber::fmt().json().with_current_span(false).init();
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
    let cfg = Config::from_env()?;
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
        let served = serve(&cfg, app).await;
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

async fn serve(cfg: &Config, app: http::App) -> Result<(), String> {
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
            tracing::info!(%addr, shard = %cfg.shard, "listening");
            axum::serve(listener, router).with_graceful_shutdown(shutdown()).await.map_err(|e| e.to_string())
        }
    }
}
