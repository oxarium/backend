//! `oxarium-backend [serve]` runs the API; `oxarium-backend healthcheck` probes a
//! running instance (used by the container HEALTHCHECK: the image has no shell);
//! `oxarium-backend join-token` makes a join token for the self-host installer;
//! `oxarium-backend storage` serves backups and logs from this server's disk.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

use uuid::Uuid;

use oxarium_backend::config::{Config, healthcheck_target};
use oxarium_backend::crypto::new_join_token;
use oxarium_backend::domain::{Actor, Pool};
use oxarium_backend::password::PasswordService;
use oxarium_backend::repo::{self, audit::Resource};
use oxarium_backend::service::AuditCtx;
use oxarium_backend::state::AppState;
use oxarium_backend::{connect, fleet, http, prepare_database, server, telemetry};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        None | Some("serve") => serve(),
        Some("healthcheck") => healthcheck(),
        Some("join-token") => join_token(),
        Some("cloud-switch") => cloud_switch(),
        Some("platform-backup") => platform_backup(),
        Some("recover") => recover(),
        Some("platform-open") => platform_open(),
        Some("recovery-key") => recovery_key(),
        Some("storage") => storage(),
        Some("apps") => apps(),
        Some("version" | "--version") => {
            println!("oxarium-backend {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!(
                "unknown command {other:?}; usage: oxarium-backend \
                 [serve|healthcheck|join-token|cloud-switch|platform-backup|platform-open|recover|recovery-key|storage|apps|version]"
            );
            ExitCode::from(2)
        }
    }
}

/// `oxarium-backend apps`: the catalogue of apps that this binary carries (the release workflow looks at it).
fn apps() -> ExitCode {
    match oxarium_backend::apps::catalogue::carried() {
        Ok((catalogue, left_out)) => {
            left_out.iter().for_each(|(app, why)| eprintln!("left out: {app}: {why}"));
            println!("{} apps", catalogue.len());
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("no catalogue of apps: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `oxarium-backend platform-backup [--now | --to <file>] [--key <file>] [--env <file>]`
/// (self-host.md "The platform's own backup, and a lost server"): one run of the timer. The
/// recovery key and the environment file come from systemd's credentials (`LoadCredential=
/// recovery.key`, `backend.env`) unless named. Exit 0: written, unchanged or another run under
/// way; 1: failed or stopped (recorded in `platform_backups`); 2: the command couldn't run.
fn platform_backup() -> ExitCode {
    use oxarium_backend::platform_backup::run::{self, Options, Outcome, Trigger};
    const USAGE: &str =
        "usage: oxarium-backend platform-backup [--now [--drop-older] | --to <file>] [--key <file>] [--env <file>]";
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    let mut trigger = Trigger::Timer;
    let mut drop_older = false;
    let mut key_path = credentials.as_ref().map(|d| d.join("recovery.key"));
    let mut env_path = credentials.as_ref().map(|d| d.join("backend.env"));
    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--now" if trigger == Trigger::Timer => trigger = Trigger::Now,
            "--drop-older" => drop_older = true,
            "--to" if trigger == Trigger::Timer => match args.next() {
                Some(file) => trigger = Trigger::File(file.into()),
                None => return usage(USAGE),
            },
            "--key" => match args.next() {
                Some(file) => key_path = Some(file.into()),
                None => return usage(USAGE),
            },
            "--env" => match args.next() {
                Some(file) => env_path = Some(file.into()),
                None => return usage(USAGE),
            },
            _ => return usage(USAGE),
        }
    }
    let (Some(key_path), Some(env_path)) = (key_path, env_path) else {
        eprintln!("platform-backup: no credentials directory: name --key and --env");
        return ExitCode::from(2);
    };
    let key = match run::read_key(&key_path) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("platform-backup: {err}");
            return ExitCode::from(2);
        }
    };
    let mut config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    // The lock's connection and one for the queries: the server keeps the rest.
    config.db_max_connections = 2;
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("cannot start the async runtime: {err}");
            return ExitCode::from(2);
        }
    };
    // On disk (systemd's CacheDirectory=), never tmpfs: a dump there would be memory of the unit.
    let work_dir = std::env::var_os("CACHE_DIRECTORY").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let pg_dump = std::env::var_os("PG_DUMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| "/usr/lib/postgresql/18/bin/pg_dump".into());
    runtime.block_on(async {
        let db = match connect(&config, Duration::from_secs(10)).await {
            Ok(db) => db,
            Err(err) => {
                eprintln!("platform-backup: database: {err}");
                return ExitCode::from(2);
            }
        };
        // The bucket may be set with `oxa settings storage`: read it the way the server does.
        let config = oxarium_backend::service::instance_settings::apply(config, &db).await;
        let release = std::env::var("OXARIUM_RELEASE")
            .ok()
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        if drop_older && trigger != Trigger::Now {
            return usage(USAGE);
        }
        let opts = Options {
            trigger,
            key,
            backend_env: env_path,
            work_dir,
            pg_dump,
            release,
            drop_older,
            disk_reserve: None,
            turn_within: run::TURN_WITHIN,
        };
        match run::run(&config, &db, &opts).await {
            Ok(Outcome::Busy) => {
                println!("another platform backup is under way");
                ExitCode::SUCCESS
            }
            Ok(Outcome::Unchanged) => {
                println!("nothing changed since the last backup");
                ExitCode::SUCCESS
            }
            Ok(Outcome::NoBucket) => {
                println!("no bucket is set: nothing to do (oxarium-install backup --to <file> writes one to a file)");
                ExitCode::SUCCESS
            }
            Ok(Outcome::Written { object, bytes, deleted }) => {
                println!("platform backup written: {object} ({bytes} bytes); {deleted} older deleted");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("platform-backup: {err}");
                ExitCode::FAILURE
            }
        }
    })
}

/// `oxarium-backend recover --backup-time <RFC 3339> [--registry-was <host>]` (self-host.md
/// "Getting a server back"): after `pg_restore` of a platform backup, before the first start.
/// Prints what it did as JSON.
/// Exit 0: done (or done before for this backup); 1: failed, nothing changed; 2: usage.
fn recover() -> ExitCode {
    use time::format_description::well_known::Rfc3339;
    const USAGE: &str = "usage: oxarium-backend recover --backup-time <RFC 3339> [--registry-was <host>]";
    let args: Vec<String> = std::env::args().skip(2).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (at, registry_was) = match args.as_slice() {
        ["--backup-time", at] => (*at, None),
        ["--backup-time", at, "--registry-was", host] => (*at, Some(*host)),
        _ => return usage(USAGE),
    };
    let Ok(backup_time) = time::OffsetDateTime::parse(at, &Rfc3339) else { return usage(USAGE) };
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("cannot start the async runtime: {err}");
            return ExitCode::from(2);
        }
    };
    runtime.block_on(async {
        let db = match connect(&config, Duration::from_secs(30)).await {
            Ok(db) => db,
            Err(err) => {
                eprintln!("recover: database: {err}");
                return ExitCode::FAILURE;
            }
        };
        // The restored dump is at the backup's last migration: this release's migrations and the
        // runtime role's grants (the installer restores without owners and grants) first.
        if let Err(err) = prepare_database(&config, &db, Duration::from_secs(30)).await {
            eprintln!("recover: {err}");
            return ExitCode::FAILURE;
        }
        let config = oxarium_backend::service::instance_settings::apply(config, &db).await;
        match oxarium_backend::platform_backup::recover::recover(&config, &db, backup_time, registry_was).await {
            Ok(done) => {
                if let Some(err) = &done.owner_error {
                    eprintln!("recover: platform/owner.json not written ({err}); the first backup run writes it");
                }
                println!(
                    "{}",
                    serde_json::json!({
                        "epoch": done.epoch,
                        "again": done.again,
                        "nodes_removed": done.nodes,
                        "databases_restoring": done.databases,
                        "no_backup": done.no_backup,
                        "operations_ended": done.ended,
                        "image_lost": done.image_lost,
                        "disk_lost": done.disk_lost,
                    })
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("recover: {err}");
                ExitCode::FAILURE
            }
        }
    })
}

/// `oxarium-backend platform-open --key <file> (--file <object> | --download <file> [--at <RFC 3339>])
/// [--extract <dir>]` (self-host.md "Getting a server back", step 1): reads a platform backup
/// whole, every chunk checked, and prints its meta.json and entries as JSON; `--download` takes
/// the newest object (at or before `--at`) from the bucket of `BACKUP_S3_*` first. With
/// `--extract`, then a second read writes the entries into that new directory. Exit 0: whole and
/// opened; 1: refused or unreadable (nothing extracted); 2: usage.
fn platform_open() -> ExitCode {
    use oxarium_backend::platform_backup::{open, run};
    use time::format_description::well_known::Rfc3339;
    const USAGE: &str = "usage: oxarium-backend platform-open --key <file> (--file <object> | --download <file> \
                         [--at <RFC 3339>]) [--extract <dir>]";
    let (mut key, mut file, mut download, mut at, mut extract) = (None, None, None, None, None);
    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        let Some(value) = args.next() else { return usage(USAGE) };
        match flag.as_str() {
            "--key" => key = Some(std::path::PathBuf::from(value)),
            "--file" => file = Some(std::path::PathBuf::from(value)),
            "--download" => download = Some(std::path::PathBuf::from(value)),
            "--extract" => extract = Some(std::path::PathBuf::from(value)),
            "--at" => match time::OffsetDateTime::parse(&value, &Rfc3339) {
                Ok(t) => at = Some(t),
                Err(_) => return usage(USAGE),
            },
            _ => return usage(USAGE),
        }
    }
    let Some(key) = key else { return usage(USAGE) };
    if file.is_some() == download.is_some() || (at.is_some() && download.is_none()) {
        return usage(USAGE);
    }
    let key = match run::read_key(&key) {
        Ok(key) => key,
        Err(err) => {
            eprintln!("platform-open: {err}");
            return ExitCode::from(2);
        }
    };
    let (path, object) = match (file, download) {
        (Some(file), _) => (file, None),
        (None, Some(target)) => {
            let mut errors = Vec::new();
            let storage = oxarium_backend::config::backup_storage(&|name| std::env::var(name).ok(), &mut errors);
            let Some(storage) = storage.filter(|_| errors.is_empty()) else {
                eprintln!("platform-open: the bucket (BACKUP_S3_*): {}", errors.join("; "));
                return ExitCode::from(2);
            };
            let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(runtime) => runtime,
                Err(err) => {
                    eprintln!("cannot start the async runtime: {err}");
                    return ExitCode::from(2);
                }
            };
            let fetched = runtime.block_on(async {
                let s3 = oxarium_backend::db::s3::S3Client::new(&storage, fleet::tls::provider())
                    .map_err(|e| format!("bucket: {e}"))?;
                let object = open::pick(&s3, at).await?;
                open::fetch(&s3, &object, &target).await?;
                Ok::<_, String>(object)
            });
            match fetched {
                Ok(object) => (target, Some(object)),
                Err(err) => {
                    eprintln!("platform-open: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
        (None, None) => return usage(USAGE),
    };
    let checked = match open::check(&path, &key, object.as_deref()) {
        Ok(checked) => checked,
        Err(err) => {
            eprintln!("platform-open: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(dir) = &extract
        && let Err(err) = open::extract(&path, &key, dir)
    {
        eprintln!("platform-open: {err}");
        return ExitCode::FAILURE;
    }
    println!(
        "{}",
        serde_json::json!({
            "object": object,
            "file": path.display().to_string(),
            "meta": checked.meta,
            "entries": checked.entries.iter().map(|(n, l)| serde_json::json!({ "name": n, "bytes": l })).collect::<Vec<_>>(),
            "extracted": extract.map(|d| d.display().to_string()),
        })
    );
    ExitCode::SUCCESS
}

/// `oxarium-backend recovery-key (--new <file> | --show <file>)` (self-host.md "The recovery key"):
/// `--new` makes a key and writes its text form to a new file (0600, never over one) and prints
/// its id; `--show` prints the text form of a key file (also of one with the 32 raw bytes).
fn recovery_key() -> ExitCode {
    use oxarium_backend::platform_backup::{RecoveryKey, run};
    const USAGE: &str = "usage: oxarium-backend recovery-key (--new <file> | --show <file>)";
    let args: Vec<String> = std::env::args().skip(2).collect();
    match args.as_slice() {
        [flag, file] if flag == "--new" => {
            use std::os::unix::fs::OpenOptionsExt;
            let key = match RecoveryKey::generate() {
                Ok(key) => key,
                Err(err) => {
                    eprintln!("recovery-key: no random bytes: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let written =
                std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(file).and_then(|mut f| {
                    f.write_all(format!("{}\n", key.to_text()).as_bytes())?;
                    f.sync_all()
                });
            match written {
                Ok(()) => {
                    println!("{}", key.id_hex());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("recovery-key: {file}: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        [flag, file] if flag == "--show" => match run::read_key(std::path::Path::new(file)) {
            Ok(key) => {
                println!("{}", key.to_text());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("recovery-key: {err}");
                ExitCode::FAILURE
            }
        },
        _ => usage(USAGE),
    }
}

/// `oxarium-backend storage [--data <dir>] [--bucket <name>] [--root <file>] [--listen <addr>]...`
/// (self-host.md "Backups on this server"): the S3 the platform's own clients use, from files under
/// the data root (`$STATE_DIRECTORY` under systemd). Every key's secret is derived from the root
/// secret, 64 hex digits on the one line of the credential `storage.root` systemd passes: without it
/// the storage does not start, and it never makes one. The sockets come from systemd, then the
/// process exits a minute after its last connection; without them it binds `--listen` and stays.
fn storage() -> ExitCode {
    use oxarium_backend::objects::{keys, server};
    const USAGE: &str =
        "usage: oxarium-backend storage [--data <dir>] [--bucket <name>] [--root <file>] [--listen <addr>]...";
    let credentials = std::env::var_os("CREDENTIALS_DIRECTORY").map(std::path::PathBuf::from);
    let mut root_path = credentials.map(|dir| dir.join("storage.root"));
    let mut data = std::env::var_os("STATE_DIRECTORY")
        .map_or_else(|| std::path::PathBuf::from("/var/lib/oxarium/storage"), std::path::PathBuf::from);
    let mut bucket = keys::BUCKET.to_owned();
    let mut listen = Vec::new();
    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        let Some(value) = args.next() else { return usage(USAGE) };
        match flag.as_str() {
            "--data" => data = std::path::PathBuf::from(value),
            "--bucket" => bucket = value,
            "--root" => root_path = Some(std::path::PathBuf::from(value)),
            "--listen" => match value.parse::<std::net::SocketAddr>() {
                Ok(addr) => listen.push(addr),
                Err(_) => return usage(USAGE),
            },
            _ => return usage(USAGE),
        }
    }
    let format = match std::env::var("LOG_FORMAT").as_deref() {
        Ok("pretty") => oxarium_backend::config::LogFormat::Pretty,
        _ => oxarium_backend::config::LogFormat::Json,
    };
    if let Err(err) = telemetry::init(format, &std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_owned())) {
        eprintln!("storage: {err}");
        return ExitCode::from(2);
    }
    let Some(root_path) = root_path else {
        eprintln!("storage: no root secret: systemd passes the credential storage.root, or name --root");
        return ExitCode::from(2);
    };
    let root = match keys::Root::from_file(&root_path) {
        Ok(root) => root,
        Err(err) => {
            eprintln!("storage: {err}");
            return ExitCode::from(2);
        }
    };
    let mut passed = listenfd::ListenFd::from_env();
    let mut listeners = Vec::new();
    for index in 0..passed.len() {
        match passed.take_tcp_listener(index) {
            Ok(Some(socket)) => listeners.push(socket),
            Ok(None) => {}
            Err(err) => {
                eprintln!("storage: socket {index} from systemd: {err}");
                return ExitCode::from(2);
            }
        }
    }
    let activated = !listeners.is_empty();
    if !activated {
        for addr in &listen {
            match std::net::TcpListener::bind(addr) {
                Ok(socket) => listeners.push(socket),
                Err(err) => {
                    eprintln!("storage: cannot bind {addr}: {err}");
                    return ExitCode::from(2);
                }
            }
        }
    }
    if listeners.is_empty() {
        eprintln!("storage: no socket from systemd and no --listen");
        return ExitCode::from(2);
    }
    let settings = server::Settings {
        data,
        bucket,
        root,
        idle_exit: activated.then_some(server::IDLE_EXIT),
        tuning: server::Tuning::default(),
    };
    match server::run(settings, listeners) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "storage stopped");
            ExitCode::FAILURE
        }
    }
}

fn usage(text: &str) -> ExitCode {
    eprintln!("{text}");
    ExitCode::from(2)
}

/// `oxarium-backend cloud-switch [--dry-run]` (cloud-operations.md section 6): checks the
/// cloud edition's settings in this environment (the new `backend.env`, before the restart)
/// and prints what is missing; without `--dry-run`, then puts the workspaces made with
/// platform billing off on `enterprise`, once. Exit 0: nothing missing; 1: something is;
/// 2: the command couldn't run.
fn cloud_switch() -> ExitCode {
    use oxarium_backend::platform::cloud_switch::{self, Switched};
    let dry_run = match std::env::args().skip(2).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--dry-run" => true,
        _ => {
            eprintln!("usage: oxarium-backend cloud-switch [--dry-run]");
            return ExitCode::from(2);
        }
    };
    let print = |lines: &[cloud_switch::Line]| {
        for l in lines {
            println!("{:<8} {}: {}", l.status.label(), l.check, l.text);
        }
    };
    let (config, mut lines) = cloud_switch::settings(&|name| std::env::var(name).ok());
    let Some(config) = config else {
        print(&lines);
        println!("\nThe backend would not start with these settings; fix the lines above first.");
        return ExitCode::from(1);
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("cannot start the async runtime: {err}");
            return ExitCode::from(2);
        }
    };
    print(&lines);
    runtime.block_on(async {
        let db = match connect(&config, Duration::from_secs(10)).await {
            Ok(db) => db,
            Err(err) => {
                eprintln!("database: {err}");
                return ExitCode::from(2);
            }
        };
        match cloud_switch::database(&db, &config).await {
            Ok(more) => {
                print(&more);
                lines.extend(more);
            }
            Err(err) => {
                eprintln!("database: {err}");
                return ExitCode::from(2);
            }
        }
        if cloud_switch::blocked(&lines) {
            println!("\nNot ready: set what is missing, then run this again.");
            return ExitCode::from(1);
        }
        if dry_run {
            println!("\nReady. Run `oxarium-backend cloud-switch` without --dry-run, then restart the backend.");
            return ExitCode::SUCCESS;
        }
        match cloud_switch::migrated(&db).await {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "This database predates the command: start this version of the backend once, then run it again."
                );
                return ExitCode::from(2);
            }
            Err(err) => {
                eprintln!("database: {err}");
                return ExitCode::from(2);
            }
        }
        match cloud_switch::switch(&db).await {
            Ok(Switched::Already(at)) => {
                println!("\nAlready switched at {at}; nothing changed. Workspaces made since keep their own plan.");
            }
            Ok(Switched::Now { enterprise, kept }) => {
                println!("\nSwitched. On enterprise from now: {}", list(&enterprise));
                for (slug, why) in &kept {
                    println!("  left as it is: {slug} ({why})");
                }
            }
            Err(err) => {
                eprintln!("database: {err}; nothing changed");
                return ExitCode::from(2);
            }
        }
        println!("Now restart the backend (systemctl restart oxarium-backend).");
        ExitCode::SUCCESS
    })
}

fn list(slugs: &[String]) -> String {
    if slugs.is_empty() { "none".to_owned() } else { slugs.join(", ") }
}

/// `oxarium-backend join-token [--pool system] [--minutes 30]`: makes a join
/// token as the system actor and prints `{"token", "ca_pin", "server"}`.
/// Reads the same environment as `serve` (database access, so root only on a
/// self-host install): the installer joins the server before any account
/// exists (self-host.md).
fn join_token() -> ExitCode {
    const USAGE: &str = "usage: oxarium-backend join-token [--pool <pool>] [--minutes <5-1440>]";
    let mut pool = Pool::System;
    let mut minutes: i32 = 30;
    let mut args = std::env::args().skip(2);
    while let Some(flag) = args.next() {
        match (flag.as_str(), args.next()) {
            ("--pool", Some(value)) if Pool::parse(&value).is_some() => pool = Pool::parse(&value).unwrap_or(pool),
            ("--minutes", Some(value)) if value.parse().is_ok_and(|m: i32| (5..=1440).contains(&m)) => {
                minutes = value.parse().unwrap_or(minutes);
            }
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("cannot start the async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(make_join_token(&config, pool, minutes)) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("join-token: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn make_join_token(config: &Config, pool: Pool, minutes: i32) -> Result<serde_json::Value, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let db = connect(config, Duration::from_secs(10)).await.map_err(|e| format!("database: {e}"))?;
    let ca = repo::fleet::load_ca(&db)
        .await
        .map_err(|e| format!("database: {e}"))?
        .ok_or("no fleet CA yet: start the backend once first")?;
    let der = CertificateDer::from_pem_slice(ca.cert_pem.as_bytes()).map_err(|e| format!("fleet CA: {e}"))?;
    let ca_pin = fleet::pki::spki_pin(der.as_ref()).ok_or("fleet CA: no public key")?;
    let id = Uuid::now_v7();
    let (token, hash) = new_join_token(id).map_err(|e| format!("{e:?}"))?;
    let mut tx = db.begin().await.map_err(|e| format!("database: {e}"))?;
    repo::fleet::insert_join_token(&mut *tx, id, &hash, pool, minutes, &Actor::system())
        .await
        .map_err(|e| format!("database: {e}"))?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::system()
            .event(None, "join_token.created")
            .resource(Resource::new("join_token", id, pool.as_str()))
            .meta(serde_json::json!({ "pool": pool, "expires_in_minutes": minutes, "via": "join-token command" })),
    )
    .await
    .map_err(|e| format!("database: {e}"))?;
    tx.commit().await.map_err(|e| format!("database: {e}"))?;
    Ok(serde_json::json!({ "token": token, "ca_pin": ca_pin, "server": config.fleet.public_url }))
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

/// What [`start`] leaves: the state of the console, and the sockets of its API and of the agents.
struct Started {
    state: AppState,
    listener: tokio::net::TcpListener,
    agent_listener: tokio::net::TcpListener,
}

/// What a start does before anything answers.
async fn start(config: Config) -> Result<Started, String> {
    let db = connect(&config, Duration::from_secs(60)).await.map_err(|e| format!("database: {e}"))?;
    prepare_database(&config, &db, Duration::from_secs(60)).await?;
    tracing::info!("database migrations applied");
    let config = oxarium_backend::service::instance_settings::apply(config, &db).await;
    let config = oxarium_backend::names::settle(config, &db).await;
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
    let listener = server::listener("api", bind_addr).await?;
    let agent_listener = server::listener("agent", agent_addr).await?;
    tracing::info!(addr = %bind_addr, version = env!("CARGO_PKG_VERSION"), "listening");
    tracing::info!(
        addr = %agent_addr,
        public_url = %state.config.fleet.public_url,
        ca_pin = %state.fleet.ca.pin,
        "agent listener ready"
    );

    if state.config.databases.enabled() {
        oxarium_backend::db::ensure_router_workload(&state).await.map_err(|e| format!("db-router workload: {e}"))?;
        oxarium_backend::service::data_workload::maintenance(&state).await;
        match oxarium_backend::db::controller::apply_self_host_windows(&state).await {
            Ok(0) => {}
            Ok(n) => tracing::info!(databases = n, "self-hosted restore window applied"),
            Err(err) => tracing::warn!(error = %err, "self-hosted restore window not applied (next start)"),
        }
        tracing::info!("managed databases enabled");
        if state.config.databases.backup.is_none() {
            tracing::warn!("no backup storage: databases have no backups (`oxa settings storage`, or BACKUP_S3_*)");
        }
    } else {
        tracing::info!("managed databases disabled (set POSTGRES_IMAGE and ROUTER_IMAGE)");
    }
    if state.config.compute.enabled() {
        oxarium_backend::compute::startup(&state).await?;
        tracing::info!("compute enabled");
    } else {
        tracing::info!("compute disabled (set APPS_DOMAIN and HTTP_ROUTER_IMAGE)");
    }
    Ok(Started { state, listener, agent_listener })
}

async fn run(config: Config) -> Result<(), String> {
    // Said once: nothing of it stays prepared.
    let Started { state, listener, agent_listener } = oxarium_backend::pool::seldom(start(config)).await?;
    let oxarium_backend::background::Background { tasks: background, analytics } =
        oxarium_backend::background::spawn(&state);
    oxarium_backend::names::spawn_restarts(&state);
    oxarium_backend::service::enduser_auth::spawn_new_addresses(&state);
    // One signal stops both listeners; each drains its own connections
    // (held agent long-polls answer 204 at once).
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = |mut rx: tokio::sync::watch::Receiver<bool>| async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    let agents = tokio::spawn(fleet::listener::serve(agent_listener, state.clone(), stopped(stop_rx.clone())));
    // The overlay address may come up after us (the agent brings up its link): the data listener
    // binds when it can, the rest does not wait for it.
    let data = state.config.fleet.data_addr.map(|addr| {
        tokio::spawn(fleet::listener::serve_data_when_bound(addr, state.clone(), stopped(stop_rx.clone())))
    });
    // `user.*` events from the Workspace DBs to the webhook queue.
    let auth_relay =
        state.config.auth_enabled().then(|| oxarium_backend::enduser::relay::spawn(&state, stop_rx.clone()));
    // The auth runtime (sign-in hosts), when end-user sign-in is usable.
    let auth_runtime = if state.config.auth_enabled() {
        let addr = state.config.auth.bind_addr;
        let listener = server::listener("auth", addr).await?;
        tracing::info!(addr = %addr, domain = ?state.config.auth.domain, "auth runtime listening");
        let app = oxarium_backend::enduser::runtime::router(state.clone());
        Some(tokio::spawn(server::serve(listener, app, stopped(stop_rx.clone()))))
    } else {
        tracing::info!("end-user sign-in disabled (set AUTH_DOMAIN; needs databases and compute)");
        None
    };
    let mut restart = state.restart.subscribe();
    tokio::spawn(async move {
        tokio::select! {
            () = server::shutdown_signal() => {}
            _ = restart.wait_for(|asked| *asked) => {
                tracing::info!("restarting to apply instance settings");
            }
        }
        stop_tx.send_replace(true);
    });
    server::serve(listener, http::router(state.clone()), stopped(stop_rx)).await;
    if let Some(task) = data
        && let Err(err) = task.await
    {
        tracing::warn!(error = %err, "data listener task ended abnormally");
    }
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
    // And write the audit events still queued.
    state.audit_queue.flushed_within(std::time::Duration::from_secs(10)).await;
    for task in background {
        task.abort();
    }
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
