//! The sessions of a Supabase source (docs/auth-parity.md section 7 point 3): whoever is signed in to the app stays
//! signed in when it moves. They are the cutover's last step, for the accounts that this import wrote, and each batch
//! is read as the source has it at that moment: a browser gets a new token there about every hour. Nothing that is
//! kept of a token opens anything by itself ([`crate::enduser::moved`]).

use std::collections::HashMap;
use std::time::Instant;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::accounts::{BY, Found, LOCK, Target, UNCHANGED, decoded, rest};
use super::report::SessionsReport;
use super::source::{self, Source, SourceConn};
use super::users::{Columns, NewUser};
use super::{JobError, catalog};
use crate::enduser::flow::{self, Macs, SSO_MAX_AGE};
use crate::enduser::gotrue;
use crate::enduser::moved::{KEY_LEN, Opener, Openers};
use crate::params;
use crate::repo;
use crate::repo::imports::ImportRow;
use crate::state::AppState;
use crate::wsdb::statement;

/// Accounts whose sessions are asked for at once.
const BATCH: usize = 250;
/// Sessions of one answer of the source, which are written in one statement.
const ANSWER: usize = 5_000;

/// How many sessions come along, the newest ones: of one account (at most [`ANSWER`]), and of an import as a whole.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub each: usize,
    pub all: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { each: 200, all: 1_000_000 }
    }
}

/// SQL on a session `s` of the source. What an older source does not have is NULL.
struct Terms {
    /// It has not ended.
    live: String,
    /// Another app has it, to which the source signs its users in.
    other_app: String,
    /// When it was used last.
    seen: String,
    /// The rest of a [`SourceSession`], as columns.
    more: String,
}

impl Terms {
    fn new(columns: &Columns) -> Self {
        let s = |column: &str, kind: &str| {
            if columns.has("sessions", column) { format!("s.{column}") } else { format!("NULL::{kind}") }
        };
        let not_after = s("not_after", "timestamptz");
        let counter = s("refresh_token_counter", "bigint");
        Self {
            live: format!("coalesce({not_after} > now(), true)"),
            other_app: format!(
                "coalesce({} <> '00000000-0000-0000-0000-000000000000', false)",
                s("oauth_client_id", "uuid")
            ),
            seen: format!(
                "greatest(s.created_at, {}, {} AT TIME ZONE 'UTC')",
                s("updated_at", "timestamptz"),
                s("refreshed_at", "timestamp")
            ),
            more: format!(
                "coalesce({aal}::text <> 'aal1', false) AS stepped, s.created_at AS started, {not_after} AS not_after, \
                 host({ip}) AS ip, left({user_agent}, 300) AS user_agent, {counter} AS counter, \
                 CASE WHEN {counter} IS NOT NULL THEN left({key}, 400) END AS key",
                aal = s("aal", "text"),
                ip = s("ip", "inet"),
                user_agent = s("user_agent", "text"),
                key = s("refresh_token_hmac_key", "text"),
            ),
        }
    }
}

/// When the newest session was used that is one too many for `limits`; no row when all of them may come.
fn bound_sql(terms: &Terms, limits: Limits) -> String {
    let Terms { live, other_app, seen, .. } = terms;
    format!(
        "SELECT to_jsonb(coalesce(l.seen, '-infinity')) \
           FROM (SELECT {seen} AS seen, \
                        row_number() OVER (PARTITION BY s.user_id ORDER BY {seen} DESC NULLS LAST) AS nth \
                   FROM auth.sessions s WHERE {live} AND NOT {other_app}) l \
          WHERE l.nth <= {each} ORDER BY l.seen DESC NULLS LAST OFFSET {all} LIMIT 1",
        each = limits.each,
        all = limits.all,
    )
}

/// The live sessions of the users `$1` who may sign in there, one row for each user who has any ([`Live`]): how many
/// they are, and those that come, with what opens them. Only what was used after `$2` ([`bound_sql`]) comes. A random
/// token leaves the source only as its SHA-256.
fn sessions_sql(columns: &Columns, terms: &Terms, limits: Limits) -> String {
    let Terms { live, other_app, seen, more } = terms;
    let banned = columns.user("banned_until", "timestamptz");
    let deleted = columns.user("deleted_at", "timestamptz");
    let guarded = if columns.has("mfa_factors", "user_id") {
        "EXISTS (SELECT 1 FROM auth.mfa_factors f WHERE f.user_id = p.user_id AND f.status::text = 'verified')"
    } else {
        "false"
    };
    let hash = |token: &str| format!("encode(sha256(convert_to({token}, 'UTF8')), 'hex')");
    let token = hash("r.token");
    let has_parent = columns.has("refresh_tokens", "parent");
    let parent = if has_parent { hash("nullif(r.parent, '')") } else { "NULL::text".to_owned() };
    let comes = format!(
        "NOT l.other_app AND l.nth <= {} AND ($2::timestamptz IS NULL OR l.seen > $2::timestamptz)",
        limits.each
    );
    format!(
        "WITH live AS MATERIALIZED ( \
           SELECT l.*, row_number() OVER (PARTITION BY l.user_id, l.other_app \
                                          ORDER BY l.seen DESC NULLS LAST, l.id) AS nth \
             FROM (SELECT s.id, s.user_id, {other_app} AS other_app, {seen} AS seen, {more} \
                     FROM auth.sessions s JOIN auth.users u ON u.id = s.user_id \
                    WHERE s.user_id = ANY ($1::uuid[]) AND {live} \
                      AND coalesce({banned} <= now(), true) AND {deleted} IS NULL) l), \
         numbers AS ( \
           SELECT l.user_id, count(*) FILTER (WHERE l.other_app) AS other_apps, \
                  count(*) FILTER (WHERE NOT l.other_app) AS number, count(*) FILTER (WHERE {comes}) AS coming \
             FROM live l GROUP BY l.user_id), \
         pages AS (SELECT n.*, sum(n.coming) OVER (ORDER BY n.user_id) AS total FROM numbers n) \
         SELECT jsonb_build_object( \
                  'user', p.user_id, 'guarded', {guarded}, 'other_apps', p.other_apps, 'number', p.number, \
                  'newest', CASE WHEN p.total <= {ANSWER} THEN ( \
                    SELECT coalesce(jsonb_agg(jsonb_build_object( \
                             'id', l.id, 'stepped', l.stepped, 'started', l.started, 'seen', l.seen, \
                             'not_after', l.not_after, 'ip', l.ip, 'user_agent', l.user_agent, 'key', l.key, \
                             'counter', l.counter, 'token', t.token, 'parent', t.parent) ORDER BY l.nth), '[]'::jsonb) \
                      FROM live l LEFT JOIN LATERAL ( \
                             SELECT {token} AS token, {parent} AS parent FROM auth.refresh_tokens r \
                              WHERE l.key IS NULL AND r.session_id = l.id AND NOT r.revoked \
                              ORDER BY r.id DESC LIMIT 1) t ON true \
                     WHERE l.user_id = p.user_id AND {comes}) END) \
           FROM pages p"
    )
}

/// The sessions of a user at the source.
#[derive(Deserialize)]
struct Live {
    user: Uuid,
    /// They have a second step there.
    guarded: bool,
    /// Sessions of other apps.
    other_apps: u64,
    number: u64,
    /// Those of the `number` that come; `None`: they are to be asked for again, this answer is full.
    newest: Option<Vec<SourceSession>>,
}

/// No `Debug`: its key may stand in no log.
#[derive(Deserialize)]
struct SourceSession {
    id: Uuid,
    /// It passed a second step.
    stepped: bool,
    started: Option<String>,
    seen: Option<String>,
    not_after: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    /// Of signed tokens; else the SHA-256 of the newest random one, and of the one before it (hex).
    key: Option<String>,
    counter: Option<i64>,
    token: Option<String>,
    parent: Option<String>,
}

/// What opens a session.
enum Opens {
    Random { newest: [u8; 32], parent: Option<[u8; 32]> },
    Signed { key: [u8; KEY_LEN], counter: i64 },
}

impl SourceSession {
    /// `None`: no token of it is left. An error says why it stays behind.
    fn opens(&self) -> Result<Option<Opens>, &'static str> {
        let hash = |text: &Option<String>| -> Option<[u8; 32]> {
            HEXLOWER.decode(text.as_deref()?.as_bytes()).ok()?.try_into().ok()
        };
        if let (Some(key), Some(counter)) = (&self.key, self.counter) {
            let key = BASE64URL_NOPAD.decode(key.as_bytes()).ok().and_then(|key| key.try_into().ok());
            return key.map(|key| Some(Opens::Signed { key, counter })).ok_or("encrypted");
        }
        Ok(hash(&self.token).map(|newest| Opens::Random { newest, parent: hash(&self.parent) }))
    }
}

/// An account that may get the sessions of its user.
#[derive(Deserialize)]
struct Owner {
    /// The user's id at the source.
    id: Uuid,
    /// The row that holds the account here (none is there before the cutover).
    holder: Uuid,
    /// It has a second step here.
    step: bool,
}

/// A session that comes along.
struct Coming {
    holder: Uuid,
    session: SourceSession,
    opens: Opens,
}

/// What the source says of some owners.
#[derive(Default)]
struct Answer {
    /// Everybody of whom it says something, or that they have no session.
    holders: Vec<Uuid>,
    coming: Vec<Coming>,
}

/// Reads sessions, and counts what comes and what stays behind.
pub(super) struct Reader {
    pub(super) report: SessionsReport,
    limits: Limits,
    /// [`sessions_sql`]; none where the source has no sessions that can be read.
    sql: Option<String>,
    /// [`bound_sql`]
    after: Option<String>,
}

impl Reader {
    pub(super) async fn open(src: &mut SourceConn, columns: &Columns, limits: Limits) -> Result<Self, JobError> {
        let mut reader = Self { report: SessionsReport::default(), limits, sql: None, after: None };
        if columns.has("sessions", "user_id") && columns.has("refresh_tokens", "session_id") {
            let terms = Terms::new(columns);
            let bound: Vec<String> = catalog::rows_of_a_table(src, &bound_sql(&terms, limits)).await?;
            reader.after = bound.into_iter().next();
            reader.sql = Some(sessions_sql(columns, &terms, limits));
        } else {
            reader.report.unread = true;
        }
        Ok(reader)
    }

    /// The sessions of `owners`, at most [`BATCH`] of them, that come along. Whoever does not fit into the answer stays
    /// in `owners`, to be asked for again.
    async fn next(&mut self, src: &mut SourceConn, owners: &mut Vec<Owner>) -> Result<Answer, JobError> {
        let asked = std::mem::take(owners);
        let mut found = HashMap::new();
        if let Some(sql) = &self.sql {
            let params = vec![Some(array(asked.iter().map(|owner| owner.id))), self.after.clone()];
            let live: Vec<Live> = catalog::rows_with(src, sql, params).await?;
            found.extend(live.into_iter().map(|live| (live.user, live)));
        }
        let mut answer = Answer::default();
        for owner in asked {
            match found.remove(&owner.id) {
                Some(Live { newest: None, .. }) => owners.push(owner),
                live => {
                    answer.holders.push(owner.holder);
                    answer.coming.extend(live.into_iter().flat_map(|live| self.count(&owner, live)));
                }
            }
        }
        // The first one always fits: without this, a server that is no Postgres could go on for ever.
        if answer.holders.is_empty() {
            return Err(JobError::new("source_invalid", "The source does not say which sessions it has."));
        }
        Ok(answer)
    }

    /// Those of `live` that come along to `owner`.
    fn count(&mut self, owner: &Owner, live: Live) -> Vec<Coming> {
        let mut left = |why: &str, n: u64| {
            if n > 0 {
                *self.report.left.entry(why.to_owned()).or_default() += n;
            }
        };
        let mut newest = live.newest.unwrap_or_default();
        newest.truncate(self.limits.each);
        left("other_apps", live.other_apps);
        left("too_many", live.number.saturating_sub(newest.len() as u64));
        let mut coming = Vec::new();
        for session in newest {
            match session.opens() {
                // The password alone opened it, and what held it back there does not come along.
                Ok(Some(_)) if live.guarded && !owner.step && !session.stepped => left("second_step", 1),
                Ok(Some(opens)) => coming.push(Coming { holder: owner.holder, session, opens }),
                Ok(None) => {}
                Err(why) => left(why, 1),
            }
        }
        self.report.users += u64::from(!coming.is_empty());
        self.report.importable += coming.len() as u64;
        coming
    }

    /// Counts the sessions of `users`, for the report before the cutover. `found`: what the project has of them.
    pub(super) async fn survey(
        &mut self,
        src: &mut SourceConn,
        users: &[NewUser],
        found: &HashMap<Uuid, Found>,
    ) -> Result<(), JobError> {
        let comes = |user: &&NewUser| user.gets_in() && !found.get(&user.id).is_some_and(|f| f.there || f.taken);
        let mut users = users.iter().filter(comes).peekable();
        while users.peek().is_some() {
            let owner = |user: &NewUser| Owner { id: user.id, holder: Uuid::nil(), step: user.has_second_step() };
            let mut owners: Vec<Owner> = users.by_ref().take(BATCH).map(owner).collect();
            while !owners.is_empty() {
                self.next(src, &mut owners).await?;
            }
        }
        Ok(())
    }

    /// Counts the sign-ins of the time before the source had sessions (August 2022) that nobody has used since. They
    /// have a token and nothing else, and stay behind.
    pub(super) async fn survey_older(&mut self, src: &mut SourceConn) -> Result<(), JobError> {
        if self.sql.is_some() {
            let sql = "SELECT count(*) FROM auth.refresh_tokens WHERE session_id IS NULL AND NOT revoked";
            let older: Vec<u64> = catalog::rows_of_a_table(src, sql).await?;
            if let Some(n) = older.first().filter(|n| **n > 0) {
                self.report.left.insert("older".to_owned(), *n);
            }
        }
        Ok(())
    }
}

/// `ids` as the text of a Postgres array.
fn array(ids: impl Iterator<Item = Uuid>) -> String {
    let ids: Vec<String> = ids.map(|id| id.to_string()).collect();
    format!("{{{}}}", ids.join(","))
}

/// A session as it is written here.
#[derive(Serialize)]
struct NewSession {
    holder: Uuid,
    id: Uuid,
    /// Its id where another project of the workspace has the source's: a source may be imported into two.
    other_id: Uuid,
    started: Option<String>,
    seen: Option<String>,
    not_after: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    #[serde(flatten)]
    opener: Opener,
}

impl NewSession {
    fn new(openers: &Openers<'_>, coming: Coming) -> Result<Self, JobError> {
        let Coming { holder, session, opens } = coming;
        let opener = match opens {
            Opens::Random { newest, parent } => openers.random(&newest, parent.as_ref()),
            Opens::Signed { key, counter } => openers.signed(session.id, &key, counter)?,
        };
        Ok(Self {
            holder,
            id: session.id,
            other_id: Uuid::now_v7(),
            started: session.started,
            seen: session.seen,
            not_after: session.not_after,
            ip: session.ip,
            user_agent: session.user_agent,
            opener,
        })
    }
}

/// The next accounts ([`Owner`]) after the holder `$2` that this import wrote in the project `$1` and that nobody
/// changed here since, but for banned ones.
fn owners_sql() -> String {
    format!(
        "SELECT jsonb_build_object('id', coalesce(c.subject, c.user_id), 'holder', c.user_id, \
                                   'step', EXISTS (SELECT 1 FROM auth_private.factors f \
                                                    WHERE f.user_id = c.user_id AND f.project_id = c.project_id \
                                                      AND f.verified_at IS NOT NULL)) \
           FROM auth.consents c JOIN auth.users h ON h.id = c.user_id \
          WHERE {UNCHANGED} AND coalesce(c.banned_until <= now(), true) ORDER BY c.user_id LIMIT {BATCH}"
    )
}

/// Holds the accounts `$2` of the project `$1` until the transaction ends. The statements after it see who changed one
/// before: that ended its sessions, also those that are not here yet.
const HOLD: &str = "SELECT 1 FROM auth.consents c JOIN auth.users h ON h.id = c.user_id \
     WHERE c.project_id = $1::uuid AND c.user_id = ANY ($2::uuid[]) ORDER BY h.id FOR NO KEY UPDATE OF h, c";

/// Takes back what an earlier run of this step wrote for the accounts `$2` of the project `$1`: a session may have
/// ended at the source since, and most have another token there by now. An account keeps what it has when somebody used
/// one of its sessions here, or ended one, or is about to; with `all` it keeps only the used ones.
fn take_back_sql(all: bool) -> String {
    let whole = "AND m.sessions = (SELECT count(*) FROM unused u WHERE u.user_id = m.user_id)";
    let whole = if all { "" } else { whole };
    format!(
        "WITH unused AS MATERIALIZED ( \
           SELECT s.id, s.user_id \
             FROM auth_private.sessions s JOIN auth_private.refresh_tokens t ON t.session_id = s.id \
            WHERE s.project_id = $1::uuid AND s.user_id = ANY ($2::uuid[]) \
              AND t.moved IS NOT NULL AND t.rotated_at IS NULL \
              FOR UPDATE OF s, t SKIP LOCKED), \
         noted AS (DELETE FROM auth_private.moved_accounts m \
                    WHERE m.project_id = $1::uuid AND m.user_id = ANY ($2::uuid[]) {whole} RETURNING m.user_id) \
         DELETE FROM auth_private.sessions s USING unused u, noted n WHERE s.id = u.id AND u.user_id = n.user_id"
    )
}

/// Writes the sessions `$3` ([`NewSession`]) of accounts ([`HOLD`]) that the import `$2` wrote in the project `$1`,
/// whose client is `$4`, with the scopes `$5`. An account that has sessions of an earlier run ([`take_back_sql`]) gets
/// no other, and neither does one whose password the project's key has set.
fn write_sql() -> String {
    let days = SSO_MAX_AGE / 86_400;
    let date = |sql: &str| format!("least(greatest({sql}, 'epoch'::timestamptz), now())");
    format!(
        "WITH new AS MATERIALIZED ( \
           SELECT n.*, CASE WHEN x.id IS NULL THEN n.id ELSE n.other_id END AS session_id, \
                  least(now() + interval '{days} days', n.not_after) AS expires_at \
             FROM jsonb_to_recordset($3::jsonb) AS n( \
                    holder uuid, id uuid, other_id uuid, started timestamptz, seen timestamptz, not_after timestamptz, \
                    ip text, user_agent text, token_id uuid, mac text, parent text, kept jsonb) \
             JOIN auth.users h ON h.id = n.holder JOIN auth.consents c ON c.user_id = h.id \
             LEFT JOIN auth_private.sessions x ON x.id = n.id \
            WHERE {UNCHANGED} AND coalesce(c.banned_until <= now(), true) \
              AND NOT EXISTS (SELECT 1 FROM auth_private.project_passwords p \
                               WHERE p.project_id = c.project_id AND p.user_id = c.user_id \
                                 AND p.set_by IS DISTINCT FROM '{BY}') \
              AND NOT EXISTS (SELECT 1 FROM auth_private.moved_accounts m \
                               WHERE m.user_id = c.user_id AND m.project_id = c.project_id) \
              AND x.project_id IS DISTINCT FROM $1::uuid \
              AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t WHERE t.token_hash = decode(n.mac, 'hex'))), \
         opened AS ( \
           INSERT INTO auth_private.sessions (id, user_id, project_id, token_hash, amr, auth_time, created_at, \
                                              last_seen_at, not_after, expires_at, ip, user_agent) \
           SELECT n.session_id, n.holder, $1::uuid, \
                  sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())), '{{{BY}}}', \
                  {started}, {started}, {seen}, n.not_after, n.expires_at, left(n.ip, 45), left(n.user_agent, 300) \
             FROM new n), \
         tokens AS ( \
           INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, parent_hash, moved, user_id, \
                                                    session_id, client_id, project_id, scope, env, expires_at) \
           SELECT n.token_id, n.token_id, decode(n.mac, 'hex'), decode(n.parent, 'hex'), n.kept, n.holder, \
                  n.session_id, $4, $1::uuid, $5, 'production', n.expires_at FROM new n), \
         noted AS (INSERT INTO auth_private.moved_accounts (user_id, project_id, sessions) \
                   SELECT n.holder, $1::uuid, count(*) FROM new n GROUP BY n.holder) \
         SELECT jsonb_build_object('users', count(DISTINCT n.holder), 'written', count(*)) FROM new n",
        started = date("n.started"),
        seen = date("greatest(n.seen, n.started)"),
    )
}

/// What [`write_sql`] wrote.
#[derive(Default, Deserialize)]
struct Written {
    users: u64,
    written: u64,
}

/// Leaves the sessions behind, as the cutover was asked to. Those that an earlier run of it brought end, but for the
/// ones that somebody uses.
pub async fn leave(
    state: &AppState,
    row: &ImportRow,
    alive: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    let target = Target { state, row };
    if target.database().await?.is_some() {
        let next = format!(
            "SELECT to_jsonb(user_id) FROM auth_private.moved_accounts WHERE project_id = $1::uuid \
              ORDER BY user_id LIMIT {BATCH}"
        );
        let take_back = take_back_sql(true);
        loop {
            alive()?;
            let noted: Vec<Uuid> = decoded(&target.run(&[statement(&next, params![row.project_id])]).await?)?;
            if noted.is_empty() {
                break;
            }
            let began = Instant::now();
            let accounts = params![row.project_id, array(noted.into_iter())];
            let batch = [
                statement(LOCK, params![row.project_id]),
                statement(HOLD, accounts.clone()),
                statement(&take_back, accounts),
            ];
            target.run(&batch).await?;
            rest(began).await;
        }
    }
    Ok(json!({ "wanted": false, "users": 0, "written": 0, "left": {} }))
}

/// Forgets which accounts got sessions: the step is through, and nothing repeats it. Without a Workspace DB that
/// answers, `store::purge_expired` does it.
pub async fn forget(state: &AppState, row: &ImportRow) {
    let sql = "DELETE FROM auth_private.moved_accounts WHERE project_id = $1::uuid";
    let target = Target { state, row };
    let forgotten = async {
        if target.database().await?.is_some() {
            target.run(&[statement(sql, params![row.project_id])]).await?;
        }
        Ok::<_, JobError>(())
    };
    if let Err(err) = forgotten.await {
        tracing::warn!(code = err.code, import = %row.id, "import: what the sessions' step noted stays for some days");
    }
}

/// Brings the sessions of the accounts that this import wrote: the cutover's last step. `alive`: the job's lease still
/// is.
pub async fn import(
    state: &AppState,
    row: &ImportRow,
    source: &Source,
    limits: Limits,
    alive: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    let target = Target { state, row };
    let project = repo::projects::get(&state.db, row.project_id)
        .await?
        .ok_or_else(|| JobError::internal("the import's project vanished"))?;
    let macs = Macs::new(flow::runtime_key(state).await?, row.workspace_id);
    let openers =
        Openers { keyring: &state.keyring, macs: &macs, workspace_id: row.workspace_id, project: row.project_id };
    let mut done = Written::default();
    let mut left = Value::Object(serde_json::Map::new());
    // Without a Workspace DB there is no account either.
    if target.database().await?.is_some() {
        let (take_back, write, next) = (take_back_sql(false), write_sql(), owners_sql());
        let sql = "SELECT to_jsonb(EXISTS (SELECT 1 FROM auth_private.moved_accounts WHERE project_id = $1::uuid))";
        let again: Vec<bool> = decoded(&target.run(&[statement(sql, params![row.project_id])]).await?)?;
        let mut src = source::connect(state, source).await?;
        source::newest(&mut src).await.map_err(|e| source::query_error(&e))?;
        let columns = Columns::read(&mut src).await?;
        let mut reader = Reader::open(&mut src, &columns, limits).await?;
        // Every id that this import made is later than its own.
        let mut after = row.id;
        loop {
            let page = target.run(&[statement(&next, params![row.project_id, after])]).await?;
            let mut owners: Vec<Owner> = decoded(&page)?;
            let Some(last) = owners.last() else { break };
            after = last.holder;
            while !owners.is_empty() {
                alive()?;
                let Answer { holders, coming } = reader.next(&mut src, &mut owners).await?;
                if coming.is_empty() && again == [false] {
                    continue;
                }
                let began = Instant::now();
                let new: Result<Vec<_>, _> = coming.into_iter().map(|c| NewSession::new(&openers, c)).collect();
                let new = serde_json::to_string(&new?).map_err(JobError::internal)?;
                let accounts = params![row.project_id, array(holders.into_iter())];
                let batch = [
                    statement(LOCK, params![row.project_id]),
                    statement(HOLD, accounts.clone()),
                    statement(&take_back, accounts),
                    statement(&write, params![row.project_id, row.id, new, project.project_ref, gotrue::SCOPE]),
                ];
                for written in decoded::<Written>(&target.run(&batch).await?)? {
                    done.users += written.users;
                    done.written += written.written;
                }
                rest(began).await;
            }
        }
        catalog::finish(&mut src).await;
        src.close().await;
        left = json!(reader.report.left);
    }
    Ok(json!({ "wanted": true, "users": done.users, "written": done.written, "left": left }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sessions of a user, each what `differs` says from one with a random token.
    fn live(guarded: bool, number: u64, differs: &[Value]) -> Live {
        let newest: Vec<Value> = differs
            .iter()
            .map(|differs| {
                let mut session = json!({
                    "id": Uuid::now_v7(), "stepped": false, "started": "2025-01-01T00:00:00+00:00", "seen": null,
                    "not_after": null, "ip": null, "user_agent": null, "key": null, "counter": null,
                    "token": "ab".repeat(32), "parent": null,
                });
                for (key, value) in differs.as_object().unwrap() {
                    session[key] = value.clone();
                }
                session
            })
            .collect();
        let live = json!({ "user": Uuid::nil(), "guarded": guarded, "other_apps": 2, "number": number,
                           "newest": newest });
        serde_json::from_value(live).unwrap()
    }

    fn reader() -> Reader {
        Reader { report: SessionsReport::default(), limits: Limits::default(), sql: None, after: None }
    }

    #[test]
    fn what_stays_behind_is_counted_by_its_reason() {
        let key = BASE64URL_NOPAD.encode(&[7; KEY_LEN]);
        let sessions = [
            json!({}),
            json!({ "stepped": true, "parent": "cd".repeat(32) }),
            json!({ "stepped": true, "key": key, "counter": 7 }),
            json!({ "stepped": true, "key": "{\"key_id\":\"1\"}", "counter": 7 }),
            // Its last token was revoked: it is no session any more.
            json!({ "token": null }),
        ];
        // What a second step held back there comes only where it holds it back here too.
        for (guarded, step, comes) in [(true, false, 2), (true, true, 3), (false, false, 3)] {
            let mut reader = reader();
            let owner = Owner { id: Uuid::nil(), holder: Uuid::nil(), step };
            let coming = reader.count(&owner, live(guarded, 9, &sessions));
            assert_eq!((coming.len(), reader.report.users, reader.report.importable), (comes, 1, comes as u64));
            let mut left = vec![("encrypted", 1), ("other_apps", 2)];
            if comes == 2 {
                left.push(("second_step", 1));
            }
            left.push(("too_many", 4));
            let counted: Vec<_> = reader.report.left.iter().map(|(why, n)| (why.as_str(), *n)).collect();
            assert_eq!(counted, left, "{guarded} {step}");
            let signed = coming.iter().filter(|c| matches!(c.opens, Opens::Signed { counter: 7, .. })).count();
            assert_eq!(signed, 1);
            assert!(coming.iter().any(|c| matches!(c.opens, Opens::Random { parent: Some(p), .. } if p == [0xcd; 32])));
        }
    }

    #[test]
    fn a_source_that_sends_more_than_it_was_asked_for_gets_no_more() {
        let mut reader = reader();
        let owner = Owner { id: Uuid::nil(), holder: Uuid::nil(), step: false };
        let each = Limits::default().each;
        let coming = reader.count(&owner, live(false, each as u64 + 10, &vec![json!({}); each + 10]));
        assert_eq!((coming.len(), reader.report.left["too_many"]), (each, 10));
    }
}
