//! The names people reach a self-hosted server by (self-host.md "How people reach the server"):
//! the console's host, the domains of the apps and of the sign-in pages, the registry's host.
//!
//! They are settings of the server, and whatever is computed from them follows by itself.
//! `oxarium-install domain` writes other ones; the first start with them ([`settle`]) carries them
//! into what the database holds: image names, the apps' variables, addresses that people typed.
//! Then the apps start again, one environment after another ([`restart_apps`]), and take their
//! new addresses.
//!
//! The former names go on for 90 days. Whoever opens a page there is sent to its new name; what
//! programs call there (webhooks, a project's API) is served as before.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgConnection;
use sqlx::types::Json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::{Config, edge_url};
use crate::crypto::Keyring;
use crate::domain::Pool;
use crate::error::AppResult;
use crate::platform_backup::recover::IMAGE_LOST;
use crate::pool::Db;
use crate::repo;
use crate::service::{AuditCtx, deployments, enduser_auth};
use crate::state::AppState;

const FORMER_FOR: time::Duration = time::Duration::days(90);
/// Of how many moves: each has certificates of its own.
const FORMER_MAX: usize = 2;
/// The next environment starts again when this one's restart has ended, or after this long.
const RESTART_MAX: Duration = Duration::from_secs(180);
const RESTART_LOOK: Duration = Duration::from_secs(2);
const RESTART_AGAIN: Duration = Duration::from_secs(30);
/// How often it looks whether a server is ready: after a restore one joins later.
const SERVER_LOOK: Duration = Duration::from_secs(5);
/// What the columns of typed addresses hold (migrations 0015 and 0017).
const URL_MAX: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// The console's host: a name, or the server's address.
    pub console: String,
    /// `APPS_DOMAIN`.
    pub apps: String,
    /// `AUTH_DOMAIN`.
    pub auth: Option<String>,
    /// `REGISTRY_HOST`.
    pub registry: Option<String>,
    /// `PUBLIC_EDGE_PORT`.
    pub port: u16,
}

/// Names this server had before, and until when they lead here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Former {
    pub names: Names,
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
}

/// What stands in front of `.<parent>` in a name below it.
pub(crate) fn below<'a>(name: &'a str, parent: &str) -> Option<&'a str> {
    let rest = name.strip_suffix(parent)?.strip_suffix('.')?;
    (!parent.is_empty() && !rest.is_empty()).then_some(rest)
}

impl Names {
    /// `None` where the edge publishes no console or no apps, and in the cloud edition, whose
    /// names do not change.
    pub fn of(config: &Config) -> Option<Self> {
        if config.cloud() {
            return None;
        }
        Some(Self {
            console: config.console_host()?,
            apps: config.compute.apps_domain.clone()?,
            auth: config.auth.domain.clone(),
            registry: config.compute.registry_host.clone(),
            port: config.public_edge_port,
        })
    }

    /// Whether `host` is one of these names.
    pub fn has(&self, host: &str) -> bool {
        host == self.console
            || below(host, &self.apps).is_some()
            || self.auth.as_deref().is_some_and(|auth| below(host, auth).is_some())
    }

    /// What `host`, one of these names, is called among `others`.
    pub fn host_among(&self, others: &Names, host: &str) -> Option<String> {
        if host == self.console {
            return Some(others.console.clone());
        }
        if let Some(rest) = below(host, &self.apps) {
            return Some(format!("{rest}.{}", others.apps));
        }
        let rest = below(host, self.auth.as_deref()?)?;
        Some(format!("{rest}.{}", others.auth.as_deref()?))
    }

    /// The same for an address. What follows the host stays as it was written: such addresses are
    /// compared letter by letter.
    pub fn url_among(&self, others: &Names, url: &str) -> Option<String> {
        let rest = url.strip_prefix("https://")?;
        let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse().ok()?),
            None => (authority, 443),
        };
        if port != self.port {
            return None;
        }
        Some(format!("{}{tail}", edge_url(others.port, &self.host_among(others, host)?)))
    }
}

/// What `host`, one of the server's names, was called before.
pub fn former_hosts(config: &Config, host: &str) -> Vec<String> {
    let Some(now) = Names::of(config) else { return Vec::new() };
    let mut hosts: Vec<String> = Vec::new();
    for was in config.former() {
        if let Some(old) = now.host_among(was, host)
            && old != host
            && !hosts.contains(&old)
        {
            hosts.push(old);
        }
    }
    hosts
}

/// Whether `issuer`, from a token of ours, is `now`'s, or was before the names changed.
pub fn is_issuer(config: &Config, issuer: &str, now: &str) -> bool {
    issuer == now
        || Names::of(config)
            .is_some_and(|names| config.former().any(|was| was.url_among(&names, issuer).as_deref() == Some(now)))
}

/// Before anything is served: the configuration, with the names this server had before. When new
/// names cannot be carried into the data, nothing of it has changed, the server starts all the
/// same and leads people here from the names its data still has, and its next start tries again.
pub async fn settle(mut config: Config, db: &Db) -> Config {
    let Some(now) = Names::of(&config) else { return config };
    config.former = match carry(&config, db, &now).await {
        Ok(former) => former,
        Err(err) => {
            tracing::error!(error = ?err, "the server's new names are not in its data yet");
            still_there(db, &now).await.unwrap_or_default()
        }
    };
    config
}

async fn still_there(db: &Db, now: &Names) -> Result<Vec<Former>, sqlx::Error> {
    let (was, Json(mut former)): (Option<Json<Names>>, Json<Vec<Former>>) =
        sqlx::query_as("SELECT names, former_names FROM platform_installation").fetch_one(db).await?;
    if let Some(Json(was)) = was {
        former.insert(0, Former { names: was, until: OffsetDateTime::now_utc() + FORMER_FOR });
    }
    former.retain(|f| f.names != *now);
    Ok(former)
}

async fn carry(config: &Config, db: &Db, now: &Names) -> AppResult<Vec<Former>> {
    let mut tx = db.begin().await?;
    let (was, Json(mut former)): (Option<Json<Names>>, Json<Vec<Former>>) =
        sqlx::query_as("SELECT names, former_names FROM platform_installation FOR UPDATE").fetch_one(&mut *tx).await?;
    let at = OffsetDateTime::now_utc();
    former.retain(|f| f.until > at && f.names != *now);
    let Some(Json(was)) = was else {
        // The first start of a release that remembers them.
        store(&mut tx, Some(now), &former).await?;
        tx.commit().await?;
        return Ok(former);
    };
    if was == *now {
        tx.rollback().await?;
        return Ok(former);
    }
    let images = match (&was.registry, &now.registry) {
        (Some(was), Some(now)) if was != now => repo::compute::rename_registry(&mut tx, was, now).await?,
        _ => 0,
    };
    let keyring = Keyring::new(&config.encryption_key, &config.previous_encryption_keys);
    let variables = enduser_auth::rename_issuers(&mut tx, config, &keyring, enduser_auth::Running::StartsAgain).await?;
    let addresses = readdress(&mut tx, &was, now).await?;
    // An add-on has no address, and none is in its values: it keeps running.
    let restarts: i32 = sqlx::query_scalar(
        "UPDATE platform_installation SET names_restart = ARRAY(\
           SELECT e.id FROM environments e WHERE EXISTS (\
             SELECT 1 FROM service_runtimes r WHERE r.environment_id = e.id AND r.deployment_id IS NOT NULL \
                AND r.runtime IS DISTINCT FROM 'static' AND r.status_message IS DISTINCT FROM $1) \
             AND NOT EXISTS (SELECT 1 FROM addons a WHERE a.inside_id = e.id) \
           ORDER BY (e.kind = 'production') DESC, e.id) \
         RETURNING cardinality(names_restart)",
    )
    .bind(IMAGE_LOST)
    .fetch_one(&mut *tx)
    .await?;
    former.insert(0, Former { names: was.clone(), until: at + FORMER_FOR });
    former.truncate(FORMER_MAX);
    store(&mut tx, Some(now), &former).await?;
    repo::audit::insert(
        &mut *tx,
        &AuditCtx::system().event(None, "platform.names_changed").meta(json!({
            "was": was, "now": now, "images": images, "variables": variables, "addresses": addresses,
            "environments": restarts,
        })),
    )
    .await?;
    repo::compute::bump_http_routes(&mut tx).await?;
    // The Data API's hosts and issuers.
    repo::data_api::bump_generation(&mut *tx).await?;
    tx.commit().await?;
    tracing::info!(
        was = was.console,
        now = now.console,
        apps = now.apps,
        images,
        variables,
        addresses,
        restarts,
        "the server has new names"
    );
    Ok(former)
}

async fn store(conn: &mut PgConnection, now: Option<&Names>, former: &[Former]) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE platform_installation SET names = $1, former_names = $2")
        .bind(now.map(Json))
        .bind(Json(former))
        .execute(conn)
        .await
        .map(|_| ())
}

/// The addresses under the former names that people typed: a project's redirect addresses and
/// links, webhook endpoints, the target of a redirecting domain, the name of a project's
/// passkeys. One that would grow too long stays: it leads here as long as the former names do.
/// Returns how many changed.
async fn readdress(conn: &mut PgConnection, was: &Names, now: &Names) -> AppResult<usize> {
    let moved = |typed: Vec<String>, to: &dyn Fn(&str) -> Option<String>| -> (Vec<String>, Vec<String>) {
        typed.into_iter().filter_map(|old| to(&old).filter(|new| *new != old).map(|new| (old, new))).unzip()
    };
    let fits = |url: &String| url.chars().count() <= URL_MAX;
    let urls = moved(repo::platform_names::typed_urls(&mut *conn).await?, &|url| was.url_among(now, url).filter(fits));
    repo::platform_names::replace_urls(&mut *conn, &urls.0, &urls.1).await?;
    let hosts = moved(repo::platform_names::redirect_targets(&mut *conn).await?, &|host| was.host_among(now, host));
    repo::platform_names::replace_redirect_targets(&mut *conn, &hosts.0, &hosts.1).await?;
    let passkeys = moved(repo::platform_names::passkey_names(&mut *conn).await?, &|name| was.host_among(now, name));
    repo::platform_names::replace_passkey_names(&mut *conn, &passkeys.0, &passkeys.1).await?;
    Ok(urls.0.len() + hosts.0.len() + passkeys.0.len())
}

/// `recover`'s step, inside its transaction. Nothing runs yet, so what the apps' releases took
/// changes at once; and the lost server's names do not lead here. The containers of compose files
/// have their addresses in the values of the file: those are made again after the start. Returns in
/// how many environments the sign-in address changed.
pub async fn recovered(conn: &mut PgConnection, config: &Config, keyring: &Keyring) -> AppResult<usize> {
    let now = Names::of(config);
    let was: Option<Json<Names>> =
        sqlx::query_scalar("SELECT names FROM platform_installation").fetch_one(&mut *conn).await?;
    let mut others = false;
    if let (Some(Json(was)), Some(now)) = (&was, &now)
        && was != now
    {
        readdress(&mut *conn, was, now).await?;
        others = true;
    }
    store(&mut *conn, now.as_ref(), &[]).await?;
    sqlx::query(
        "UPDATE platform_installation SET names_restart = ARRAY( \
           SELECT DISTINCT r.environment_id FROM service_runtimes r \
           WHERE $1 AND r.deployment_id IS NOT NULL AND jsonb_typeof(r.config->'compose') = 'object' \
             AND NOT EXISTS (SELECT 1 FROM addons a WHERE a.inside_id = r.environment_id))",
    )
    .bind(others)
    .execute(&mut *conn)
    .await?;
    enduser_auth::rename_issuers(conn, config, keyring, enduser_auth::Running::Nothing).await
}

/// After the start: the restarts that a change of names left, also those an earlier start began.
pub fn spawn_restarts(state: &AppState) {
    if !state.config.compute.enabled() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        while let Err(err) = restart_apps(&state).await {
            tracing::warn!(error = ?err, "restarting the apps under their new names; again in 30 s");
            tokio::time::sleep(RESTART_AGAIN).await;
        }
    });
}

/// One environment after another: on a small server not all apps fit beside their old instances
/// at once. Without a server that is ready a restart would find no place and be over: it waits.
pub async fn restart_apps(state: &AppState) -> AppResult<()> {
    loop {
        let next: Option<Uuid> =
            sqlx::query_scalar("SELECT names_restart[1] FROM platform_installation").fetch_one(&state.db).await?;
        let Some(id) = next else { return Ok(()) };
        let mut conn = state.db.acquire().await?;
        let room = crate::db::controller::free_room(&mut conn, Pool::Compute).await?;
        conn.done();
        if room.alone_memory <= 0 {
            tokio::time::sleep(SERVER_LOOK).await;
            continue;
        }
        deployments::restart_after_rotation(state, &[id]).await;
        let give_up = tokio::time::Instant::now() + RESTART_MAX;
        while repo::compute::rotation_restart_open(&state.db, id).await? && tokio::time::Instant::now() < give_up {
            // It waits for its disks from a backup, and that takes as long as they are large.
            if repo::app_restores::is_on_its_way(&state.db, id).await? {
                break;
            }
            tokio::time::sleep(RESTART_LOOK).await;
        }
        sqlx::query("UPDATE platform_installation SET names_restart = array_remove(names_restart, $1)")
            .bind(id)
            .execute(&state.db)
            .await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(console: &str, domain: &str, port: u16) -> Names {
        Names {
            console: console.to_owned(),
            apps: format!("apps.{domain}"),
            auth: Some(format!("auth.{domain}")),
            registry: Some(console.to_owned()),
            port,
        }
    }

    #[test]
    fn a_host_has_the_same_place_among_other_names() {
        let was = names("203.0.113.5", "203-0-113-5.nip.io", 443);
        let now = names("console.example.com", "example.com", 443);
        for (old, new) in [
            ("203.0.113.5", "console.example.com"),
            ("web-abc.apps.203-0-113-5.nip.io", "web-abc.apps.example.com"),
            ("kopi.auth.203-0-113-5.nip.io", "kopi.auth.example.com"),
        ] {
            assert_eq!(was.host_among(&now, old).as_deref(), Some(new));
            assert_eq!(now.host_among(&was, new).as_deref(), Some(old));
            assert!(was.has(old) && !now.has(old));
        }
        for other in ["shop.example.org", "apps.203-0-113-5.nip.io", "xapps.203-0-113-5.nip.io", "203.0.113.50", ""] {
            assert_eq!(was.host_among(&now, other), None, "{other}");
            assert!(!was.has(other), "{other}");
        }
    }

    #[test]
    fn an_address_changes_only_its_host_and_port() {
        let was = names("203.0.113.5", "203-0-113-5.nip.io", 443);
        let now = names("console.example.com", "example.com", 8443);
        let web = "web-abc.apps.203-0-113-5.nip.io";
        for (old, new) in [
            (format!("https://{web}/auth/callback"), "https://web-abc.apps.example.com:8443/auth/callback"),
            (format!("https://{web}/Cb?next=%2Fa#x"), "https://web-abc.apps.example.com:8443/Cb?next=%2Fa#x"),
            (format!("https://{web}?a=b"), "https://web-abc.apps.example.com:8443?a=b"),
            (format!("https://{web}:443"), "https://web-abc.apps.example.com:8443"),
        ] {
            assert_eq!(was.url_among(&now, &old).as_deref(), Some(new));
        }
        for other in [
            format!("http://{web}/"),
            format!("https://{web}:8443/"),
            format!("https://{web}.example.org/"),
            format!("https://example.org/{web}"),
            "http://localhost:3000/auth/callback".to_owned(),
            "com.example.app:/callback".to_owned(),
        ] {
            assert_eq!(was.url_among(&now, &other), None, "{other}");
        }
    }
}
