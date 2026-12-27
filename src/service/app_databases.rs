//! One Postgres for the apps of a workspace (contract `apps.md` "Managed services"): a role and a
//! database in it for each service of a compose file that is a plain Postgres.
//!
//! A release says what its file wants ([`ensure`]) until that is there, and at its end which
//! services it uses ([`release`]). What the app says and what its role is called in Postgres have
//! nothing to do with each other: the database routers lead from one to the other. So a new user,
//! password or name of the database changes a row here and nothing in Postgres.

use std::borrow::Cow;

use serde::Serialize;
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::config::Edition;
use crate::crypto::{Aad, Sealed, new_app_database_name, random_array};
use crate::db::model::{Database, present};
use crate::db::scram::{self, ScramKeys};
use crate::domain::Extension;
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::repo;
use crate::repo::app_backups::AppRow;
use crate::repo::app_databases::{AppDatabaseRow, ListRow, Login, NewAppDatabase, Wished};
use crate::repo::app_restores::{ComesDatabase, RestoreRow};
use crate::state::AppState;

/// The Postgres of a compose file, in the words that the app will say to it.
pub struct Wish<'a> {
    pub user: &'a str,
    pub database: &'a str,
    pub password: &'a str,
    /// Extensions that only an administrator can create.
    pub extensions: &'a [&'a str],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is being made: ask again in the next pass.
    Pending,
    /// It is there with everything in the wish.
    Ready,
    /// In words for a person. Asking again may give another answer.
    Failed(String),
    /// Databases are off on this server, and this service has none here yet.
    Off,
}

/// The Postgres that the apps of a workspace share, and what each of them has in it.
#[derive(Serialize)]
pub struct AppsDatabase {
    database: Database,
    apps: Vec<ListRow>,
}

/// `GET /v1/workspaces/{id}/apps/database` (`404` until the first app needs it).
pub async fn shared(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<AppsDatabase> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceDatabaseRead)?;
    let id = repo::app_databases::instance_of(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let row = repo::databases::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let apps = repo::app_databases::list(&state.db, id).await?;
    Ok(AppsDatabase { database: present(&row, &state.config), apps })
}

/// Whether this server can give an app a database of the shared Postgres.
pub fn available(state: &AppState) -> bool {
    state.config.databases.enabled()
}

/// Why no Postgres could be made for the apps of a workspace.
pub(super) const NO_ROOM: &str = "No server has room for the Postgres of the apps.";

/// How long a database is kept after its project or its environment, in hours. As a volume.
const KEPT_H: i32 = 24;

/// The database that `service` of this environment wants. The environment's row is locked by the
/// caller; no row of `databases` is, before or after.
///
/// It opens what the service had, or makes one, and says how far that is. The login of the release
/// before works beside the new one until [`release`], also when this release fails.
pub async fn ensure(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    environment_id: Uuid,
    service: &str,
    wish: &Wish<'_>,
) -> AppResult<Outcome> {
    let failed = |why: &str| Ok(Outcome::Failed(format!("{service}: {why}")));
    if let Some(why) = refused(wish) {
        return failed(&why);
    }
    let extensions = extensions(wish);

    let mut rows = repo::app_databases::of_environment(&mut *conn, environment_id).await?;
    let gone: Vec<Uuid> = rows.extract_if(.., |r| r.status == "deleting").map(|r| r.id).collect();
    if !gone.is_empty() {
        // A person deleted their Postgres while a release wrote them.
        repo::app_databases::forget(&mut *conn, &gone).await?;
    }
    let row = match choose(&rows, service, wish) {
        Choice::Is(row) => row,
        Choice::Taken(other) => return failed(&taken(other)),
        Choice::New => return create(conn, state, effects, environment_id, service, wish, &extensions).await,
    };

    let said = login(wish, &row.salt, row.iterations);
    let current = row.login();
    let locked = row.locked_at.is_some();
    let tell = locked || row.extensions != extensions;
    if tell || said != current || row.service != service {
        if !available(state) {
            return failed("Databases are off on this server, and this release needs a change of its database.");
        }
        let previous = previous(conn, environment_id, row, &said).await?;
        let wished = Wished { service, login: &said, previous: previous.as_ref(), extensions: &extensions, tell };
        repo::app_databases::update(&mut *conn, row.id, &wished).await?;
        effects.routes_changed |= locked || said != current;
        effects.kick |= tell;
    }

    let outcome = standing(conn, state, row, !tell).await?;
    if outcome == Outcome::Pending
        && row.asked_at.is_none_or(|at| at < OffsetDateTime::now_utc() - Duration::minutes(5))
    {
        repo::app_databases::asked(&mut *conn, row.id).await?;
    }
    match outcome {
        Outcome::Failed(why) => failed(&why),
        other => Ok(other),
    }
}

/// Locks and keeps every database of this environment whose service is not in `keep`, and ends the
/// logins of the release before. Its sessions end, so the containers that used it are gone by then.
pub async fn release(
    conn: &mut PgConnection,
    effects: &mut Effects,
    environment_id: Uuid,
    keep: &[&str],
) -> AppResult<()> {
    let (changed, tell) = repo::app_databases::release(conn, environment_id, keep).await?;
    effects.routes_changed |= changed;
    effects.kick |= tell;
    Ok(())
}

/// A project or an environment is deleted: nobody gets into its databases any more, and a day later
/// they are dropped.
pub async fn end(
    conn: &mut PgConnection,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
) -> AppResult<Effects> {
    let ended = repo::app_databases::end(conn, project_id, environment_id, KEPT_H).await?;
    Ok(Effects { kick: ended, routes_changed: ended, ..Effects::default() })
}

/// What no database can be made of, in the words of the plan (`oxa_compose`), which asks first.
fn refused(wish: &Wish<'_>) -> Option<Cow<'static, str>> {
    let names = [wish.user, wish.database];
    if wish.password.is_empty() {
        return Some("It has no password.".into());
    }
    if names.iter().any(|n| n.is_empty() || n.contains('\0')) {
        return Some("It has no user or no database.".into());
    }
    if names.iter().any(|n| n.len() > 63) {
        return Some("The name of its user or its database is longer than 63 characters.".into());
    }
    if ours(wish.user) {
        return Some("Its user is named like the logins that Oxarium makes.".into());
    }
    // What this one shows of every database in the server is not for one app.
    let known = |name: &str| Extension::parse(name).is_some_and(|e| e != Extension::PgStatStatements);
    let unknown = wish.extensions.iter().find(|e| !known(e))?;
    Some(format!("Its extension `{unknown}` is not one that Oxarium has for apps.").into())
}

/// `<name>.<ref of a database>`: the routers look for such a login in the database it names.
fn ours(user: &str) -> bool {
    user.rsplit_once('.').is_some_and(|(name, id)| {
        let small = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        !name.is_empty() && id.len() == 14 && id.starts_with(|c: char| c.is_ascii_lowercase()) && id.bytes().all(small)
    })
}

/// Why a service does not get its database while another one has the same login.
fn taken(other: &str) -> String {
    format!(
        "Its user and its database are those of `{other}`. Give it others, or change `{other}` in a release before \
         this one."
    )
}

enum Choice<'r> {
    Is(&'r AppDatabaseRow),
    New,
    /// This service of the release that runs has the same user and the same database.
    Taken(&'r str),
}

/// Which of an environment's databases (the last locked first) a service means. The one that is
/// open under its name; else the one that is open under another name and has the same login, for a
/// service that was renamed; else the one that it had last.
fn choose<'r>(rows: &'r [AppDatabaseRow], service: &str, wish: &Wish<'_>) -> Choice<'r> {
    let is = |user: &str, database: &str| (user, database) == (wish.user, wish.database);
    let (own, others): (Vec<_>, Vec<_>) =
        rows.iter().filter(|r| r.locked_at.is_none()).partition(|r| r.service == service);
    let own = own.first().copied();
    for other in others {
        if is(&other.app_user, &other.app_database) {
            return if own.is_none() { Choice::Is(other) } else { Choice::Taken(&other.service) };
        }
        // What runs still comes in with it.
        if other.previous_user.as_deref().zip(other.previous_database.as_deref()).is_some_and(|(u, d)| is(u, d)) {
            return Choice::Taken(&other.service);
        }
    }
    own.or_else(|| rows.iter().find(|r| r.service == service)).map_or(Choice::New, Choice::Is)
}

/// The login that works beside `said`: what the containers that run say. They are of the release
/// that said `current`, unless that one never got so far.
async fn previous(
    conn: &mut PgConnection,
    environment_id: Uuid,
    row: &AppDatabaseRow,
    said: &Login,
) -> AppResult<Option<Login>> {
    let current = row.login();
    if *said == current || row.locked_at.is_some() {
        return Ok(row.previous());
    }
    // Back to the one of before: what runs is of either of the two.
    let Some(before) = row.previous().filter(|p| p != said) else { return Ok(Some(current)) };
    let ran = repo::app_databases::released_since(conn, environment_id, row.wished_at).await?;
    Ok(Some(if ran { current } else { before }))
}

/// How far the Postgres is with one that is open; `told`: this call changed nothing that it has to
/// be told.
async fn standing(conn: &mut PgConnection, state: &AppState, row: &AppDatabaseRow, told: bool) -> AppResult<Outcome> {
    let failed = |why: &str| Ok(Outcome::Failed(why.to_owned()));
    match (row.status.as_str(), row.status_message.as_deref()) {
        ("ready", _) if told && row.told && row.settled => match row.state.as_deref() {
            Some("ready") => {
                // Right after an update a router may still be there that leads no app anywhere.
                let routers = repo::app_databases::routers(conn).await?;
                let all = routers.iter().all(|v| crate::db::routes::understands_apps(v));
                Ok(if all { Outcome::Ready } else { Outcome::Pending })
            }
            Some("failed") => failed(row.message.as_deref().unwrap_or("Its database could not be made.")),
            _ => Ok(Outcome::Pending),
        },
        ("failed", Some("node_down")) => failed("The server with the Postgres of the apps does not answer."),
        ("failed", Some("image_pull_failed")) => failed("The image of the Postgres of the apps could not be loaded."),
        ("failed", Some("restore_failed")) => failed("The Postgres of the apps could not be restored."),
        ("failed", _) => failed("The Postgres of the apps does not start."),
        ("archived", _) => failed("The Postgres of the apps is archived."),
        // In the cloud another server comes. An agent that is too old for it is updated soon.
        (_, Some("unschedulable")) if state.config.console.edition == Edition::SelfHost => {
            let agents = repo::app_databases::agents(&mut *conn).await?;
            let knows = |v: &Option<String>| crate::fleet::agent_knows(v.as_deref(), crate::fleet::APPS_SINCE);
            if agents.iter().any(|(_, version)| knows(version)) {
                let full = crate::db::controller::full_disks(conn).await?;
                failed(full.as_deref().unwrap_or(NO_ROOM))
            } else {
                Ok(Outcome::Pending)
            }
        }
        _ => Ok(Outcome::Pending),
    }
}

/// The first of a service, and with the first of a workspace the Postgres for all of them.
async fn create(
    conn: &mut PgConnection,
    state: &AppState,
    effects: &mut Effects,
    environment_id: Uuid,
    service: &str,
    wish: &Wish<'_>,
    extensions: &[String],
) -> AppResult<Outcome> {
    let failed = |why: &str| Ok(Outcome::Failed(format!("{service}: {why}")));
    if !available(state) {
        return Ok(Outcome::Off);
    }
    let env = repo::environments::get_ref(&mut *conn, environment_id).await?.ok_or_else(AppError::not_found)?;
    let database_id = match postgres_of(conn, state, env.workspace_id).await {
        Ok(Some(id)) => id,
        Ok(None) => return Ok(Outcome::Pending),
        Err(err) if err.code() == ErrorCode::Capacity => {
            return failed(err.detail().unwrap_or("There is no room for another database now."));
        }
        Err(err) => return Err(err),
    };
    if repo::app_databases::count(&mut *conn, database_id).await? >= repo::app_databases::MAX_IN_ONE {
        return failed("The Postgres of the apps has as many databases as one can have.");
    }
    let keys = keys(wish.password, &random_array::<{ scram::SALT_LEN }>()?, scram::ITERATIONS);
    let (name, role, client_key) = new_role(state, database_id)?;
    let new = NewAppDatabase {
        id: Uuid::now_v7(),
        workspace_id: env.workspace_id,
        project_id: env.project_id,
        environment_id,
        service,
        database_id,
        name: &name,
        user: wish.user,
        database: wish.database,
        keys: &keys,
        role: &role,
        client_key: &client_key,
        extensions,
        filled_by: None,
    };
    repo::app_databases::insert(&mut *conn, &new).await?;
    effects.kick = true;
    effects.routes_changed = true;
    Ok(Outcome::Pending)
}

/// The name of a new one, what checks its role, and with what the routers log in. The role's own password is
/// forgotten here: that key is what is left of it.
fn new_role(state: &AppState, database_id: Uuid) -> AppResult<(String, ScramKeys, Sealed)> {
    let role = scram::new_credential()?.keys;
    let name = new_app_database_name()?;
    let client_key = state.keyring.seal(&role.client_key, Aad::DbClientKey { database_id, role: &name })?;
    Ok((name, role, client_key))
}

// ------------------------------------------------------------------ back from a backup

/// Empty ones in this Postgres of the apps, for what a restore brings back. A server that fills them gets in, and
/// until the app starts with them ([`change_over`]) nobody else.
pub async fn add_for(
    conn: &mut PgConnection,
    state: &AppState,
    app: &AppRow,
    restore: &RestoreRow,
    database_id: Uuid,
) -> AppResult<()> {
    for of in restore.databases.iter() {
        let Some(id) = of.new else { continue };
        let (name, role, client_key) = new_role(state, database_id)?;
        let new = NewAppDatabase {
            id,
            workspace_id: app.workspace_id,
            project_id: app.project_id,
            environment_id: restore.environment_id,
            service: &of.service,
            database_id,
            name: &name,
            user: "",
            database: "",
            // Of a password that nobody has.
            keys: &scram::new_credential()?.keys,
            role: &role,
            client_key: &client_key,
            // The backup says which ones it has.
            extensions: &[],
            filled_by: Some(restore.id),
        };
        repo::app_databases::insert(&mut *conn, &new).await?;
    }
    Ok(())
}

/// Why a service cannot get the database that has come back for it, in words for a person.
pub async fn refusal(
    conn: &mut PgConnection,
    environment_id: Uuid,
    service: &str,
    wish: &Wish<'_>,
) -> AppResult<Option<String>> {
    if let Some(why) = refused(wish) {
        return Ok(Some(why.into_owned()));
    }
    let rows = repo::app_databases::of_environment(&mut *conn, environment_id).await?;
    Ok(if let Choice::Taken(other) = choose(&rows, service, wish) { Some(taken(other)) } else { None })
}

/// The databases that have come back take the places of those that the app has: the logins of its file lead to them
/// from now on, and nobody gets into the others. No container of the app runs, and the caller holds the environment
/// and their server. Answers with whose place each has taken. Err: nothing has changed, and why, in words for a
/// person.
pub async fn change_over(
    conn: &mut PgConnection,
    effects: &mut Effects,
    environment_id: Uuid,
    come: &[ComesDatabase],
    wishes: &[(&str, Wish<'_>)],
) -> AppResult<Result<Vec<ComesDatabase>, String>> {
    let new: Vec<Uuid> = come.iter().filter_map(|of| of.new).collect();
    let filled = repo::app_databases::filled(&mut *conn, &new).await?;
    if filled.len() < new.len() {
        return Ok(Err("the databases that came back are gone again".to_owned()));
    }
    let rows = repo::app_databases::of_environment(&mut *conn, environment_id).await?;
    let wish_of = |service: &str| wishes.iter().find(|(of, _)| *of == service).map(|(_, wish)| wish);
    let mut changed = Vec::with_capacity(come.len());
    let mut opened: Vec<(Uuid, &str, Login, Vec<String>)> = Vec::with_capacity(come.len());
    for of in come {
        let service = &*of.service;
        let old = match (of.new, wish_of(service)) {
            (Some(new), Some(wish)) => {
                let Some((id, _, salt, iterations)) = filled.iter().find(|(id, ..)| *id == new) else { continue };
                let login = login(wish, salt, *iterations);
                let same = |(_, _, one, _): &&(Uuid, &str, Login, Vec<String>)| {
                    (&one.user, &one.database) == (&login.user, &login.database)
                };
                if let Some((_, other, ..)) = opened.iter().find(same) {
                    return Ok(Err(format!("{service}: {}", taken(other))));
                }
                opened.push((*id, service, login, extensions(wish)));
                match choose(&rows, service, wish) {
                    Choice::Taken(other) => return Ok(Err(format!("{service}: {}", taken(other)))),
                    // The one of another service goes with that one, if it gets one back as well.
                    Choice::Is(row) if row.service != service && come.iter().any(|of| of.service == row.service) => {
                        None
                    }
                    Choice::Is(row) => Some(row),
                    Choice::New => None,
                }
            }
            // The app had none before the restore that is taken back.
            (None, None) => rows.iter().find(|row| row.service == service),
            // This version has no such service after all.
            _ => None,
        };
        let old = old.filter(|row| row.locked_at.is_none()).map(|row| row.id);
        changed.push(ComesDatabase { old, ..of.clone() });
    }
    // First: a service has one at a time, and so has a login.
    let old: Vec<Uuid> = changed.iter().filter_map(|of| of.old).collect();
    repo::app_databases::give_way(&mut *conn, &old).await?;
    for (id, service, login, extensions) in &opened {
        repo::app_databases::take_place(&mut *conn, *id, service, login, extensions).await?;
    }
    effects.kick = true;
    effects.routes_changed = true;
    Ok(Ok(changed))
}

/// The workspace's Postgres for its apps, made now if it has none. `None`: another release makes it
/// right now. Nobody waits for that one here: this release may hold a server that it needs.
async fn postgres_of(conn: &mut PgConnection, state: &AppState, workspace_id: Uuid) -> AppResult<Option<Uuid>> {
    if let Some(id) = repo::app_databases::instance_of(&mut *conn, workspace_id).await? {
        return Ok(Some(id));
    }
    if !repo::app_databases::try_make(&mut *conn, workspace_id).await? {
        return Ok(None);
    }
    // One that was made between the two is there now.
    if let Some(id) = repo::app_databases::instance_of(&mut *conn, workspace_id).await? {
        return Ok(Some(id));
    }
    crate::service::databases::create_for_apps(conn, state, workspace_id).await.map(Some)
}

/// In the order in which they are kept.
fn extensions(wish: &Wish<'_>) -> Vec<String> {
    let mut extensions: Vec<String> = wish.extensions.iter().map(|e| (*e).to_owned()).collect();
    extensions.sort_unstable();
    extensions.dedup();
    extensions
}

fn login(wish: &Wish<'_>, salt: &[u8], iterations: i32) -> Login {
    let keys = keys(wish.password, salt, u32::try_from(iterations).unwrap_or(scram::ITERATIONS));
    Login {
        user: wish.user.to_owned(),
        database: wish.database.to_owned(),
        stored_key: keys.stored_key.to_vec(),
        server_key: keys.server_key.to_vec(),
    }
}

/// What checks a password. It is prepared as a client prepares it before it proves that it has it
/// (SASLprep, RFC 4013), and one that the rules do not allow is taken as it is: as in Postgres.
fn keys(password: &str, salt: &[u8], iterations: u32) -> ScramKeys {
    let prepared = stringprep::saslprep(password).ok().filter(|p| !p.is_empty());
    ScramKeys::derive(prepared.as_deref().unwrap_or(password), salt, iterations)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wish<'a>(user: &'a str, database: &'a str) -> Wish<'a> {
        Wish { user, database, password: "secret", extensions: &[] }
    }

    fn row(service: &str, login: (&str, &str), previous: Option<(&str, &str)>, locked: bool) -> AppDatabaseRow {
        let now = OffsetDateTime::now_utc();
        AppDatabaseRow {
            id: Uuid::now_v7(),
            database_id: Uuid::nil(),
            service: service.to_owned(),
            name: "a_00000000".to_owned(),
            app_user: login.0.to_owned(),
            app_database: login.1.to_owned(),
            iterations: 4096,
            salt: vec![0; 16],
            stored_key: vec![0; 32],
            server_key: vec![0; 32],
            wished_at: now,
            previous_user: previous.map(|p| p.0.to_owned()),
            previous_database: previous.map(|p| p.1.to_owned()),
            previous_stored_key: previous.map(|_| vec![1; 32]),
            previous_server_key: previous.map(|_| vec![1; 32]),
            extensions: Vec::new(),
            asked_at: None,
            locked_at: locked.then_some(now),
            told: true,
            status: "ready".to_owned(),
            status_message: None,
            settled: true,
            state: Some("ready".to_owned()),
            message: None,
        }
    }

    #[test]
    fn a_service_finds_its_database() {
        let rows = [
            row("db", ("app", "app"), Some(("app", "old")), false),
            row("other", ("n8n", "n8n"), None, false),
            row("cache", ("app", "app"), None, true),
            row("cache", ("app", "older"), None, true),
        ];
        let found = |service: &str, user: &str, database: &str| match choose(&rows, service, &wish(user, database)) {
            Choice::Is(row) => rows.iter().position(|r| r.id == row.id).map_or(-1, |n| n as i32).to_string(),
            Choice::New => "new".to_owned(),
            Choice::Taken(by) => format!("taken by {by}"),
        };
        assert_eq!(found("db", "app", "app"), "0");
        assert_eq!(found("db", "app", "new"), "0", "another login of the same service");
        assert_eq!(found("postgres", "app", "app"), "0", "renamed: it takes its database along");
        assert_eq!(found("cache", "app", "older"), "2", "what it had last, whatever its login was");
        assert_eq!(found("more", "app", "more"), "new");
        assert_eq!(found("db", "n8n", "n8n"), "taken by other");
        assert_eq!(found("other", "app", "old"), "taken by db", "containers that run still come in with it");
        assert_eq!(found("more", "app", "old"), "taken by db");
        assert_eq!(found("db", "app", "old"), "0", "its own login of before");
    }

    #[test]
    fn what_no_database_is_made_of() {
        let long = "é".repeat(32);
        let with = |password, extensions| Wish { user: "app", database: "app", password, extensions };
        assert_eq!(refused(&with("p", &["vector", "citext"])), None);
        for (wish, word) in [
            (with("", &[]), "password"),
            (with("p", &["vector", "postgis"]), "postgis"),
            (with("p", &["pg_stat_statements"]), "pg_stat_statements"),
            (wish("", "app"), "no user"),
            (wish("app", "a\0b"), "no database"),
            (wish("app", &long), "63"),
            (wish("app.abcdefghij0123", "app"), "Oxarium"),
        ] {
            let why = refused(&wish).unwrap_or_default();
            assert!(why.contains(word) && why.ends_with('.'), "{word}: {why}");
        }
    }

    #[test]
    fn a_password_is_prepared_as_clients_do() {
        let same = |a: &str, b: &str| keys(a, b"salt", 1) == keys(b, b"salt", 1);
        assert!(same("I\u{ad}X", "IX"), "RFC 4013: a soft hyphen is nothing");
        assert!(same("\u{2168}", "IX"), "and a Roman nine two letters");
        assert!(!same("ix", "IX"));
        // Not allowed, or nothing is left of it: as it is.
        assert!(!same("a\u{7}", "a") && !same("\u{ad}", ""));
    }
}
