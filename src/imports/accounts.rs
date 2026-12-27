//! Writes the users of a source as accounts of a project (docs/auth-parity.md section 7). Each account is held by a row
//! of its own without an address, so nothing that the workspace knows of a person is read or written: they join it with
//! a proof, as everywhere. A batch is one transaction, and a user is there with everything or not at all.
//!
//! The workspace's other projects sign their users in meanwhile: a batch takes a connection of the pool and gives it
//! back, and the import rests as long as the batch took.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use super::report::{ApiHost, AuthReport, ProviderToSetUp};
use super::source::{Source, SourceConn};
use super::users::{NewUser, Reader};
use super::{JobError, sessions};
use crate::db::pgwire::{Statement, StatementResult};
use crate::enduser::flow::{self, Macs};
use crate::enduser::member::{LEDGER_TABLES, OTHER_TABLES, PERSON_TABLES, PROJECT_TABLES};
use crate::enduser::users::id_taken;
use crate::enduser::{self, gotrue, providers, schema};
use crate::params;
use crate::repo;
use crate::repo::imports::ImportRow;
use crate::service::enduser_auth;
use crate::state::AppState;
use crate::wsdb::{DbError, affected, rows, statement};

/// How long the Workspace DB may be away while an import writes.
const AWAY_MAX: Duration = Duration::from_secs(60);
/// Attempts at a batch that something else kept from being written.
const TRIES: u32 = 3;
const RETRY_AFTER: Duration = Duration::from_secs(1);
/// The import rests as long as a batch took, at most this long.
const REST_MAX: Duration = Duration::from_secs(1);
/// Accounts that one statement takes back.
const TAKE_BACK: u32 = 500;
/// `made_by` and `set_by` of what an import wrote.
pub(super) const BY: &str = "import";
/// SQL: the import `$2` wrote the account `c` in the project `$1`, and every date of it is from before its holder `h`
/// was made: nobody signed in to it or changed it here since.
pub(super) const UNCHANGED: &str = "c.project_id = $1::uuid AND c.user_id > $2::uuid AND c.made_by = 'import' \
     AND h.email IS NULL AND greatest(c.updated_at, c.last_seen_at) < uuid_extract_timestamp(h.id)";

/// What the project has already of a user of the source.
#[derive(Default, Deserialize)]
pub struct Found {
    id: Uuid,
    /// An account has their id, or had it.
    pub there: bool,
    /// An account has their address or their phone number.
    pub taken: bool,
    /// Our keys of the providers whose login belongs to an account of the project already.
    pub logins: Vec<String>,
}

/// SQL: [`Found`] of the user `n` in the project `$1`, from `n.there` and `n.taken`.
const FOUND: &str = "jsonb_build_object('id', n.id, 'there', n.there, 'taken', n.taken, 'logins', \
     (SELECT coalesce(jsonb_agg(l.provider), '[]'::jsonb) \
        FROM jsonb_to_recordset(n.logins) AS l(provider text, subject text) \
        JOIN auth.identities i ON i.provider = l.provider AND coalesce(i.issuer, '') = '' \
                              AND i.subject = l.subject AND i.project_id = $1::uuid))";

/// SQL of the two columns that [`FOUND`] reads, for the user `n`.
fn there_and_taken() -> String {
    format!(
        "{there} AS there, \
         (EXISTS (SELECT 1 FROM auth.consents t WHERE t.project_id = $1::uuid AND t.email = n.email) \
          OR EXISTS (SELECT 1 FROM auth.consents t WHERE t.project_id = $1::uuid AND t.phone = n.phone)) AS taken",
        there = id_taken("$1::uuid", "n.id"),
    )
}

/// The project that an import writes to.
pub(super) struct Target<'a> {
    pub(super) state: &'a AppState,
    pub(super) row: &'a ImportRow,
}

/// Whether the same statement may pass when it is sent again: the database went away, or something else held a row or
/// took an address in between. Nothing of a batch that failed is there, and what a lost answer hides is found.
fn may_pass(err: &DbError) -> bool {
    matches!(err, DbError::Unavailable(_))
        || matches!(err.sqlstate(), Some("23505" | "40P01" | "53300" | "55P03" | "57014" | "57P01" | "57P03"))
}

impl Target<'_> {
    /// Runs `statements` in one transaction on a connection that nobody else waits for afterwards, and again after what
    /// may pass. The answer is the last one's.
    pub(super) async fn run(&self, statements: &[Statement<'_>]) -> Result<StatementResult, JobError> {
        let since = Instant::now();
        let mut tries = 0;
        loop {
            match enduser::connect(self.state, self.row.workspace_id).await {
                Ok(mut conn) => match conn.run(statements).await {
                    Ok(mut results) => return results.pop().ok_or_else(|| JobError::internal("no result")),
                    Err(err) => {
                        // Its text only: the detail beside it holds the row's values.
                        tracing::warn!(error = %err, import = %self.row.id, "import: the Workspace DB refused a batch");
                        tries += 1;
                        if tries == TRIES || !may_pass(&err) {
                            return Err(JobError::new("internal", "Writing to the Workspace DB failed."));
                        }
                    }
                },
                Err(_) if since.elapsed() >= AWAY_MAX => {
                    return Err(JobError::new("database_not_ready", "The Workspace DB could not be reached."));
                }
                Err(_) => {}
            }
            tokio::time::sleep(RETRY_AFTER).await;
        }
    }

    /// Whether the workspace has a database for its end users, and whether it can be asked now.
    pub(super) async fn database(&self) -> Result<Option<bool>, JobError> {
        let database = repo::enduser::workspace_database(&self.state.db, self.row.workspace_id, schema::LATEST).await?;
        Ok(database.map(|(_, status, migrated)| status == "ready" && migrated))
    }

    /// Whether the project has or had an account.
    async fn has_accounts(&self) -> Result<bool, JobError> {
        let sql = "SELECT to_jsonb(EXISTS (SELECT 1 FROM auth.consents WHERE project_id = $1::uuid) \
                                   OR EXISTS (SELECT 1 FROM auth_private.ended_accounts WHERE project_id = $1::uuid))";
        let known: Vec<bool> = decoded(&self.run(&[statement(sql, params![self.row.project_id])]).await?)?;
        Ok(known == [true])
    }

    /// Looks what the project has of `users` already; writes nothing.
    async fn look(&self, users: &[NewUser]) -> Result<HashMap<Uuid, Found>, JobError> {
        let sql = format!(
            "SELECT {FOUND} FROM (SELECT n.*, {looked} \
                                    FROM jsonb_to_recordset($2::jsonb) \
                                         AS n(id uuid, email text, phone text, logins jsonb)) n",
            looked = there_and_taken(),
        );
        let asked: Vec<Value> = users.iter().map(NewUser::asked).collect();
        let asked = Value::Array(asked).to_string();
        by_id(&self.run(&[statement(&sql, params![self.row.project_id, asked])]).await?)
    }

    /// Writes those of `users` whom the project does not have, and says what it had of the others.
    async fn write(&self, users: &[NewUser]) -> Result<HashMap<Uuid, Found>, JobError> {
        let input = serde_json::to_string(users).map_err(JobError::internal)?;
        let sql = write_sql();
        let written = self
            .run(&[
                statement(LOCK, params![self.row.project_id]),
                statement(&sql, params![self.row.project_id, input, gotrue::SCOPE]),
            ])
            .await?;
        by_id(&written)
    }

    /// Takes back what an earlier run of this import wrote and nobody used or changed here since. Between two runs the
    /// source goes on: a password that was changed there, a role that was taken away, a ban, a deleted user count as
    /// they are there now.
    async fn take_back(&self) -> Result<u64, JobError> {
        let sql = take_back_sql();
        let mut gone = 0;
        loop {
            let began = Instant::now();
            let deleted = self
                .run(&[
                    statement(LOCK, params![self.row.project_id]),
                    // Every id that this import made is later than its own.
                    statement(&sql, params![self.row.project_id, self.row.id]),
                ])
                .await?;
            let taken = affected(&deleted);
            gone += taken;
            if taken < u64::from(TAKE_BACK) {
                return Ok(gone);
            }
            rest(began).await;
        }
    }
}

pub(super) fn decoded<T: DeserializeOwned>(answer: &StatementResult) -> Result<Vec<T>, JobError> {
    rows(answer).map_err(JobError::internal)
}

fn by_id(answer: &StatementResult) -> Result<HashMap<Uuid, Found>, JobError> {
    Ok(decoded::<Found>(answer)?.into_iter().map(|found| (found.id, found)).collect())
}

/// Leaves the database to others for as long as the work since `began` took.
pub(super) async fn rest(began: Instant) {
    tokio::time::sleep(began.elapsed().min(REST_MAX)).await;
}

/// Holds the project's imported users until the transaction ends: one run writes at a time, also while a worker that
/// lost its lease does not know it yet.
pub(super) const LOCK: &str = "SELECT pg_advisory_xact_lock(hashtextextended('import_users:' || $1::text, 0))";

/// Writes the users `$2` ([`NewUser`]) to the project `$1` with the scopes `$3`, but for those of whom it has something
/// ([`Found`], the answer).
///
/// - A date stays between 1970 and the moment when the user was read, which the holder's id tells: what is later was
///   changed here ([`take_back_sql`]).
/// - An account that comes without its `app_metadata` is closed, and so is one with a ban that the project kept for the
///   address.
/// - A code that an authenticator showed before now passes no more: it may have been used at the source.
/// - A passkey comes without the name that it is bound to ([`super::passkeys`]).
fn write_sql() -> String {
    let date = |sql: &str| {
        format!(
            "CASE WHEN {sql} IS NOT NULL THEN least(greatest({sql}, 'epoch'::timestamptz), \
                                                    uuid_extract_timestamp(n.holder) - interval '1 second') END"
        )
    };
    let made = format!("coalesce({}, uuid_extract_timestamp(n.holder) - interval '1 second')", date("n.created_at"));
    let seen = date("n.last_sign_in_at");
    let factor_made = format!("coalesce({}, {made})", date("f.created_at"));
    let passkey_made = format!("coalesce({}, {made})", date("p.created_at"));
    format!(
        "WITH looked AS MATERIALIZED ( \
           SELECT n.*, {looked} \
             FROM jsonb_to_recordset($2::jsonb) AS n( \
                    holder uuid, id uuid, email text, email_confirmed_at timestamptz, proven boolean, phone text, \
                    phone_confirmed_at timestamptz, anonymous boolean, invited_at timestamptz, \
                    created_at timestamptz, updated_at timestamptz, last_sign_in_at timestamptz, \
                    banned_until timestamptz, closed boolean, user_metadata jsonb, app_metadata jsonb, hash text, \
                    logins jsonb, factors jsonb, passkeys jsonb, kept text)), \
         new AS MATERIALIZED (SELECT * FROM looked WHERE NOT there AND NOT taken), \
         holders AS (INSERT INTO auth.users (id, email, email_verified, created_at, last_seen_at) \
                     SELECT n.holder, NULL, false, {made}, {seen} FROM new n), \
         kept AS (DELETE FROM auth_private.kept_bans k USING new n \
                   WHERE k.project_id = $1::uuid AND k.address_hash = decode(n.kept, 'hex') \
                  RETURNING n.id, k.banned_until), \
         accounts AS ( \
           INSERT INTO auth.consents (user_id, project_id, subject, scopes, email, email_confirmed_at, confirmed_by, \
                                      phone, phone_confirmed_at, is_anonymous, invited_at, granted_at, last_seen_at, \
                                      updated_at, banned_until, banned_reason, user_metadata, app_metadata, made_by) \
           SELECT n.holder, $1::uuid, n.id, string_to_array($3, ' '), n.email, {confirmed_at}, \
                  CASE WHEN n.proven AND n.email_confirmed_at IS NOT NULL THEN 'source' END, \
                  n.phone, {phone_confirmed_at}, n.anonymous, {invited_at}, {made}, coalesce({seen}, {made}), \
                  greatest({made}, {updated_at}), \
                  greatest(CASE WHEN n.closed OR n.banned_until >= '9000-01-01' THEN 'infinity' \
                                WHEN n.banned_until > now() THEN n.banned_until END, \
                           (SELECT k.banned_until FROM kept k WHERE k.id = n.id AND k.banned_until > now())), \
                  CASE WHEN n.closed THEN 'Imported without app_metadata, which is over 1 KiB at the source' END, \
                  coalesce(n.user_metadata, '{{}}'::jsonb), coalesce(n.app_metadata, '{{}}'::jsonb), '{BY}' \
             FROM new n), \
         passwords AS (INSERT INTO auth_private.project_passwords (project_id, user_id, hash, set_by) \
                       SELECT $1::uuid, n.holder, n.hash, '{BY}' FROM new n WHERE n.hash IS NOT NULL), \
         logins AS (INSERT INTO auth.identities (user_id, project_id, provider, subject, email, created_at, \
                                                 last_sign_in_at, set_by) \
                    SELECT n.holder, $1::uuid, l.provider, l.subject, l.email, coalesce({login_made}, {made}), \
                           {login_used}, '{BY}' \
                      FROM new n CROSS JOIN LATERAL jsonb_to_recordset(n.logins) \
                           AS l(provider text, subject text, email text, created_at timestamptz, \
                                last_sign_in_at timestamptz) \
                    ON CONFLICT DO NOTHING), \
         steps AS MATERIALIZED ( \
           SELECT n.holder, f.kind, f.name, f.key_id, f.codes, {factor_made} AS made, \
                  greatest({factor_made}, {factor_changed}) AS changed, {challenged} AS challenged, \
                  CASE WHEN o.there THEN f.other_id ELSE f.id END AS id, \
                  CASE WHEN o.there THEN f.other_sealed ELSE f.sealed END AS sealed \
             FROM new n CROSS JOIN LATERAL jsonb_to_recordset(n.factors) \
                  AS f(id uuid, other_id uuid, kind text, name text, created_at timestamptz, updated_at timestamptz, \
                       challenged_at timestamptz, key_id text, sealed text, other_sealed text, codes jsonb) \
            CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM auth_private.factors x WHERE x.id = f.id) AS there) o), \
         factors AS (INSERT INTO auth_private.factors (id, user_id, project_id, kind, name, set_by, created_at, \
                                                       updated_at, verified_at, last_challenged_at, key_id, sealed, \
                                                       last_step) \
                     SELECT s.id, s.holder, $1::uuid, s.kind, s.name, '{BY}', s.made, s.changed, s.changed, \
                            s.challenged, s.key_id, decode(s.sealed, 'hex'), \
                            floor(extract(epoch FROM now()) / 30)::bigint \
                       FROM steps s), \
         codes AS (INSERT INTO auth_private.recovery_codes (factor_id, hash) \
                   SELECT s.id, c.hash FROM steps s CROSS JOIN LATERAL jsonb_array_elements_text(s.codes) c(hash) \
                   ON CONFLICT DO NOTHING), \
         passkeys AS (INSERT INTO auth_private.factors (id, user_id, project_id, kind, name, set_by, created_at, \
                                                        updated_at, verified_at, last_used_at, credential_id, \
                                                        public_key, sign_count, transports, aaguid, \
                                                        backup_eligible, backed_up, holder_checked) \
                      SELECT CASE WHEN o.there THEN p.other_id ELSE p.id END, n.holder, $1::uuid, 'passkey', p.name, \
                             '{BY}', {passkey_made}, {passkey_made}, {passkey_made}, {passkey_used}, \
                             decode(p.credential_id, 'hex'), decode(p.public_key, 'hex'), p.sign_count, \
                             p.transports, p.aaguid, p.backup_eligible, p.backed_up, false \
                        FROM new n CROSS JOIN LATERAL jsonb_to_recordset(n.passkeys) \
                             AS p(id uuid, other_id uuid, name text, credential_id text, public_key text, \
                                  aaguid uuid, sign_count bigint, transports jsonb, backup_eligible boolean, \
                                  backed_up boolean, created_at timestamptz, last_used_at timestamptz) \
                       CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM auth_private.factors x \
                                                           WHERE x.id = p.id) AS there) o \
                      ON CONFLICT DO NOTHING) \
         SELECT {FOUND} FROM looked n",
        looked = there_and_taken(),
        confirmed_at = date("n.email_confirmed_at"),
        phone_confirmed_at = date("n.phone_confirmed_at"),
        invited_at = date("n.invited_at"),
        updated_at = date("n.updated_at"),
        login_made = date("l.created_at"),
        login_used = date("l.last_sign_in_at"),
        factor_changed = date("f.updated_at"),
        challenged = date("f.challenged_at"),
        passkey_used = date("p.last_used_at"),
    )
}

/// Deletes accounts ([`UNCHANGED`]) with their holders where nothing hangs on them that an import does not write.
fn take_back_sql() -> String {
    let mut untouched = String::new();
    for table in [PROJECT_TABLES, PERSON_TABLES, OTHER_TABLES, LEDGER_TABLES].concat() {
        let by_import = matches!(table, "auth.identities" | "auth_private.project_passwords" | "auth_private.factors");
        let written = if by_import { format!(" AND x.set_by IS DISTINCT FROM '{BY}'") } else { String::new() };
        if table != "auth.consents" {
            let _ = write!(untouched, " AND NOT EXISTS (SELECT 1 FROM {table} x WHERE x.user_id = h.id{written})");
        }
    }
    format!(
        "WITH gone AS (SELECT h.id FROM auth.users h JOIN auth.consents c ON c.user_id = h.id \
                        WHERE {UNCHANGED}{untouched} \
                        ORDER BY h.id LIMIT {TAKE_BACK} FOR UPDATE OF h, c) \
         DELETE FROM auth.users u USING gone WHERE u.id = gone.id"
    )
}

/// The providers of `logins` (GoTrue's names) that the workspace has not switched on, with the callback that each has
/// to know: without it nobody signs in there after the cutover.
async fn to_set_up(
    state: &AppState,
    workspace: Uuid,
    logins: &BTreeMap<String, u64>,
) -> Result<Vec<ProviderToSetUp>, JobError> {
    if logins.is_empty() {
        return Ok(Vec::new());
    }
    let google = repo::enduser::settings(&state.db, workspace).await?.is_some_and(|s| s.method_google);
    let others = repo::enduser::providers(&state.db, workspace).await?;
    let pages = repo::workspaces::get(&state.db, workspace)
        .await?
        .and_then(|workspace| enduser::sign_in_url(&state.config, &workspace.slug));
    let on = |key: &str| if key == "google" { google } else { others.iter().any(|p| p.key == key && p.enabled) };
    Ok(logins
        .keys()
        .filter_map(|name| Some((name, providers::from_gotrue(name)?)))
        .filter(|(_, key)| !on(key))
        .map(|(name, key)| ProviderToSetUp {
            provider: name.clone(),
            callback: pages.as_ref().map(|pages| format!("{pages}/signin/{key}/callback")),
        })
        .collect())
}

/// What the project's API host is named after the cutover, where the source has a name to keep. `used`: the project has
/// accounts.
async fn api_host(target: &Target<'_>, source: &Source, used: bool) -> Result<Option<ApiHost>, JobError> {
    let state = target.state;
    let Some(label) = source.project_ref() else { return Ok(None) };
    let Some(url) = enduser::api_url(&state.config, &label) else { return Ok(None) };
    let has = match repo::projects::with_api_label(&state.db, &label).await? {
        Some(owner) if owner == target.row.project_id => "set",
        Some(_) => "taken",
        None if used => "in_use",
        None => "free",
    };
    Ok(Some(ApiHost { label, url, state: has.to_owned() }))
}

/// Gives the project's API host the name that the app's users know from the source: the cutover's first step, before
/// there is an account whose tokens name another. The source has let us in.
pub async fn take_api_host(state: &AppState, row: &ImportRow, source: &Source) -> Result<Option<ApiHost>, JobError> {
    let target = Target { state, row };
    if target.database().await?.is_none() {
        return Ok(None);
    }
    let used = target.has_accounts().await?;
    let mut host = api_host(&target, source, used).await?;
    if let Some(free) = host.as_mut().filter(|host| host.state == "free") {
        let taken = enduser_auth::take_api_label(state, row.project_id, &free.label).await?;
        free.state = if taken { "set" } else { "taken" }.to_owned();
    }
    Ok(host)
}

/// Takes back the accounts that this import wrote and nobody has used or changed here since, and says how many these
/// were: for a cutover that is given up before the project's database holds the rows that name them.
pub async fn take_back(state: &AppState, row: &ImportRow) -> Result<u64, JobError> {
    let target = Target { state, row };
    if target.database().await?.is_none() {
        return Ok(0);
    }
    target.take_back().await
}

/// How many accounts that an import wrote the project has.
pub async fn still_here(state: &AppState, row: &ImportRow) -> Result<u64, JobError> {
    let target = Target { state, row };
    if target.database().await?.is_none() {
        return Ok(0);
    }
    let sql = format!("SELECT to_jsonb(count(*)) FROM auth.consents WHERE project_id = $1::uuid AND made_by = '{BY}'");
    let counted: Vec<u64> = decoded(&target.run(&[statement(&sql, params![row.project_id])]).await?)?;
    Ok(counted.into_iter().sum())
}

/// Reads the source's users and their sessions once, for the report before the cutover, and looks what the project has
/// of them. Nothing is written, and no hash or secret is kept.
pub async fn survey(
    state: &AppState,
    row: &ImportRow,
    source: &Source,
    src: &mut SourceConn,
) -> Result<AuthReport, JobError> {
    let target = Target { state, row };
    let mut reader = Reader::new(src).await?;
    let database = target.database().await?;
    // Without a database, or in a new project, there is nothing to find.
    let look = database == Some(true) && target.has_accounts().await?;
    let mut sessions = sessions::Reader::open(src, &reader.columns, sessions::Limits::default()).await?;
    while let Some(users) = reader.next(src).await? {
        let found = if look && !users.is_empty() { target.look(&users).await? } else { HashMap::new() };
        reader.report.count(&users, &found);
        sessions.survey(src, &users, &found).await?;
    }
    sessions.survey_older(src).await?;
    let mut report = reader.report;
    report.sessions = Some(sessions.report);
    report.not_compared = database == Some(false);
    report.providers_to_set_up = to_set_up(state, row.workspace_id, &report.logins).await?;
    report.api_host = api_host(&target, source, look).await?;
    Ok(report)
}

/// Writes the source's users as accounts of the project: the cutover's step. Every run reads the source again and
/// writes all of them again, but for the accounts that are used here already. `alive`: the job's lease still is.
pub async fn import(
    state: &AppState,
    row: &ImportRow,
    src: &mut SourceConn,
    alive: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    let target = Target { state, row };
    let macs = Macs::new(flow::runtime_key(state).await?, row.workspace_id);
    let enabled = target.database().await?.is_some();
    if enabled {
        let gone = target.take_back().await?;
        tracing::info!(import = %row.id, gone, "import: what an earlier run wrote and nobody used is taken back");
    }
    let mut reader = Reader::new(src).await?;
    while let Some(mut users) = reader.next(src).await? {
        alive()?;
        if users.is_empty() {
            continue;
        }
        if !enabled {
            let text = "End-user sign-in is not enabled for the workspace (no Workspace DB).";
            return Err(JobError::new("auth_disabled", text));
        }
        let began = Instant::now();
        for user in &mut users {
            user.kept = user.email.as_deref().map(|address| macs.kept_ban(Some(row.project_id), address));
            user.seal(&state.keyring, row.workspace_id)?;
        }
        let found = target.write(&users).await?;
        reader.report.count(&users, &found);
        drop(users);
        rest(began).await;
    }
    let report = reader.report;
    Ok(json!({
        "users": report.importable + report.existing,
        "inserted": report.importable,
        "existing": report.existing,
        "with_password": report.with_password,
        "not_imported": report.not_imported,
        "address_taken": report.address_taken,
        "login_taken": report.login_taken,
        "app_metadata_left": report.app_metadata_left,
    }))
}
