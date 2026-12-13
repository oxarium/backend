//! `oxarium-backend [serve]` runs the API; `oxarium-backend healthcheck` probes a
//! running instance (used by the container HEALTHCHECK: the image has no shell).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

use oxarium_backend::config::{Config, healthcheck_target};
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use oxarium_backend::{connect, fleet, http, jobs, prepare_database, server, telemetry};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => serve(),
        Some("healthcheck") => healthcheck(),
        Some("version" | "--version") => {
            println!("oxarium-backend {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown command {other:?}; usage: oxarium-backend [serve|healthcheck|version]");
            ExitCode::from(2)
        }
    }
}

fn serve() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    if let Err(err) = telemetry::init(config.log_format, &config.log_level) {
        eprintln!("{err}");
        return ExitCode::from(2);
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("cannot start the async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "fatal");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config) -> Result<(), String> {
    let db = connect(&config, Duration::from_secs(60)).await.map_err(|e| format!("database: {e}"))?;
    prepare_database(&config, &db, Duration::from_secs(60)).await?;
    tracing::info!("database migrations applied");
    if !config.require_mfa {
        tracing::warn!("REQUIRE_MFA=false: operators and workspace owners/admins may act without TOTP");
    }

    let passwords =
        PasswordService::new(config.password_hash_concurrency).await.map_err(|e| format!("password hasher: {e}"))?;
    let open_files = oxarium_backend::server::raise_open_files_limit();
    tracing::info!(open_files = ?open_files, "open-files limit");
    let bind_addr = config.bind_addr;
    let agent_addr = config.fleet.bind_addr;
    let state = AppState::new(config, db, passwords).await.map_err(|e| format!("startup: {e}"))?;
    let listener =
        tokio::net::TcpListener::bind(bind_addr).await.map_err(|e| format!("cannot bind {bind_addr}: {e}"))?;
    let agent_listener =
        tokio::net::TcpListener::bind(agent_addr).await.map_err(|e| format!("cannot bind {agent_addr}: {e}"))?;
    tracing::info!(addr = %bind_addr, version = env!("CARGO_PKG_VERSION"), "listening");
    tracing::info!(
        addr = %agent_addr,
        public_url = %state.config.fleet.public_url,
        ca_pin = %state.fleet.ca.pin,
        "agent listener ready"
    );

    if state.config.databases.enabled() {
        oxarium_backend::db::ensure_router_workload(&state).await.map_err(|e| format!("db-router workload: {e}"))?;
        tracing::info!("managed databases enabled");
    } else {
        tracing::info!("managed databases disabled (set POSTGRES_IMAGE, ROUTER_IMAGE and BACKUP_S3_*)");
    }
    if state.config.compute.enabled() {
        oxarium_backend::compute::startup(&state).await?;
        tracing::info!("compute enabled");
    } else {
        tracing::info!("compute disabled (set APPS_DOMAIN and HTTP_ROUTER_IMAGE)");
    }
    let maintenance = tokio::spawn(jobs::run(state.clone()));
    let mut background = fleet::spawn_background(&state);
    background.extend(oxarium_backend::db::spawn_background(&state));
    // Webhook attempts are leased: an attempt cut off by shutdown is retried
    // by another replica (or this one) after the lease.
    background.push(oxarium_backend::webhooks::spawn_worker(&state));
    // Imports are leased the same way: a job cut off here is taken over
    // after its lease and run again (migration.md).
    background.push(oxarium_backend::imports::spawn_worker(&state));
    let analytics = oxarium_backend::analytics::spawn_worker(&state);
    background.extend(oxarium_backend::mailer::spawn_worker(&state));
    // One signal stops both listeners; each drains its own connections
    // (held agent long-polls answer 204 at once).
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let agents = tokio::spawn(fleet::listener::serve(agent_listener, state.clone(), stopped(stop_rx.clone())));
    // `user.*` events from the Workspace DBs to the webhook queue.
    let auth_relay =
        state.config.auth_enabled().then(|| oxarium_backend::enduser::relay::spawn(&state, stop_rx.clone()));
    // The auth runtime (sign-in hosts), when end-user sign-in is usable.
    let auth_runtime = if state.config.auth_enabled() {
        let addr = state.config.auth.bind_addr;
        let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("cannot bind {addr}: {e}"))?;
        tracing::info!(addr = %addr, domain = ?state.config.auth.domain, "auth runtime listening");
        let app = oxarium_backend::enduser::runtime::router(state.clone());
        Some(tokio::spawn(server::serve(listener, app, stopped(stop_rx.clone()))))
    } else {
        tracing::info!("end-user sign-in disabled (set AUTH_DOMAIN; needs databases and compute)");
        None
    };
    tokio::spawn(async move {
        server::shutdown_signal().await;
        stop_tx.send_replace(true);
    });
    server::serve(listener, http::router(state.clone()), stopped(stop_rx)).await;
    if let Err(err) = agents.await {
        tracing::warn!(error = %err, "agent listener task ended abnormally");
    }
    if let Some(task) = auth_runtime
        && let Err(err) = task.await
    {
        tracing::warn!(error = %err, "auth runtime task ended abnormally");
    }
    if let Some(task) = auth_relay
        && let Err(err) = task.await
    {
        tracing::warn!(error = %err, "auth outbox relay ended abnormally");
    }
    // The listeners are closed: count the analytics events still queued.
    oxarium_backend::analytics::shutdown(&state, analytics).await;
    for task in background {
        task.abort();
    }
    maintenance.abort();
    state.db.close().await;
    tracing::info!("stopped");
    Ok(())
}

/// Minimal HTTP/1.1 probe of `GET /healthz` on the configured port.
fn healthcheck() -> ExitCode {
    let target = healthcheck_target();
    let probe = || -> std::io::Result<bool> {
        let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(2))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.set_write_timeout(Some(Duration::from_secs(2)))?;
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut head = [0u8; 16];
        let mut read = 0;
        while read < head.len() {
            match stream.read(&mut head[read..])? {
                0 => break,
                n => read += n,
            }
        }
        Ok(head[..read].starts_with(b"HTTP/1.1 200"))
    };
    match probe() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => {
            eprintln!("unhealthy: unexpected response from {target}");
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("unhealthy: {target}: {err}");
            ExitCode::FAILURE
        }
    }
}
