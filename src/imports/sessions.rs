//! The sessions of a Supabase source (docs/auth-parity.md section 7 point 3): whoever is signed in to the app stays
//! signed in when it moves. They are the cutover's last step, for the accounts that this import wrote, and each batch
//! is read as the source has it at that moment: a browser gets a new token there about every hour. What becomes of them
//! there after the cutover [`super::follow`] brings. Nothing that is kept of a token opens anything by itself
//! ([`crate::enduser::moved`]).

use std::collections::{HashMap, HashSet};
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
pub(super) const BATCH: usize = 250;
/// Sessions of one answer of the source, which are written in one statement.
const ANSWER: usize = 5_000;
/// Tokens of the source that may be on their way when somebody asks for the newest: they have a lower id, and are there
/// a moment later.
const ON_THEIR_WAY: i64 = 100;

/// How many sessions come along, the newest ones: of one account (at most [`ANSWER`]), and of an import as a whole.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub each: usize,
    pub all: usize,
}

impl Limits {
    /// For the looks at the source: every session that an account has there, and none is opened here.
    pub(super) const LOOK: Self = Self { each: ANSWER, all: 0 };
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
pub(super) struct Owner {
    /// The user's id at the source.
    id: Uuid,
    /// The row that holds the account here (none is there before the cutover).
    pub(super) holder: Uuid,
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

/// The import could read the sessions of the source before. That is no source without any.
pub(super) fn unreadable() -> JobError {
    JobError::new("source_invalid", "The source's sessions can no longer be read. The cutover can go without them.")
}

impl Reader {
    pub(super) fn new(columns: &Columns, limits: Limits) -> Self {
        let mut reader = Self { report: SessionsReport::default(), limits, sql: None, after: None };
        // Second steps are as old as `aal`: where their table is gone, nobody says any more who has one.
        let steps = columns.has("mfa_factors", "user_id") || !columns.has("sessions", "aal");
        if steps && columns.has("sessions", "user_id") && columns.has("refresh_tokens", "session_id") {
            reader.sql = Some(sessions_sql(columns, &Terms::new(columns), limits));
        } else {
            reader.report.unread = true;
        }
        reader
    }

    /// [`Self::new`] of all sessions of the source: where they are more than `limits` lets come, the older ones stay.
    pub(super) async fn open(src: &mut SourceConn, columns: &Columns, limits: Limits) -> Result<Self, JobError> {
        let mut reader = Self::new(columns, limits);
        if reader.sql.is_some() {
            let bound: Vec<String> = catalog::rows_of_a_table(src, &bound_sql(&Terms::new(columns), limits)).await?;
            reader.after = bound.into_iter().next();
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
    /// Its id where another project of the workspace has the source's: a source may be imported into two. The same one
    /// each time.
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
            other_id: openers.macs.moved_session(openers.project, session.id),
            started: session.started,
            seen: session.seen,
            not_after: session.not_after,
            ip: session.ip,
            user_agent: session.user_agent,
            opener,
        })
    }
}

/// SQL: the token `t` is of a session that the import `$3` brought into the project `$1`, and that waits for its
/// browser: nobody has used it here.
const WAITS: &str = "t.project_id = $1::uuid AND t.moved IS NOT NULL AND t.moved->>'import' = $3::uuid::text \
     AND t.rotated_at IS NULL";

/// The next accounts ([`Owner`]) after the holder `$2` that the import `$3` wrote, but for banned ones. Their holders
/// are later than the import.
fn written_sql() -> String {
    let who = format!(
        "c.made_by = '{BY}' AND c.user_id > greatest($2::uuid, $3::uuid) AND coalesce(c.banned_until <= now(), true) \
         ORDER BY c.user_id LIMIT {BATCH}"
    );
    owners(&who)
}

/// The next accounts after the holder `$2` for which a session waits ([`WAITS`]).
fn waiting_sql() -> String {
    let who = format!(
        "c.user_id = ANY (ARRAY( \
           SELECT DISTINCT t.user_id FROM auth_private.refresh_tokens t WHERE {WAITS} AND t.user_id > $2::uuid \
            ORDER BY t.user_id LIMIT {BATCH})) \
         ORDER BY c.user_id"
    );
    owners(&who)
}

/// Those of the users `$2` of the source for whom one waits.
fn waiting_of_sql() -> String {
    let who = format!(
        "coalesce(c.subject, c.user_id) = ANY ($2::uuid[]) \
         AND EXISTS (SELECT 1 FROM auth_private.refresh_tokens t WHERE {WAITS} AND t.user_id = c.user_id)"
    );
    owners(&who)
}

/// SQL: the accounts of the project `$1` that `who` says.
fn owners(who: &str) -> String {
    format!(
        "SELECT jsonb_build_object('id', coalesce(c.subject, c.user_id), 'holder', c.user_id, \
                                   'step', EXISTS (SELECT 1 FROM auth_private.factors f \
                                                    WHERE f.user_id = c.user_id AND f.project_id = c.project_id \
                                                      AND f.verified_at IS NOT NULL AND f.kind <> 'passkey')) \
           FROM auth.consents c WHERE c.project_id = $1::uuid AND {who}"
    )
}

/// Holds the accounts `$2` of the project `$1` until the transaction ends. The statement after it sees who changed one
/// before: that ended its sessions, also those that are not here yet.
const HOLD: &str = "SELECT 1 FROM auth.consents c JOIN auth.users h ON h.id = c.user_id \
     WHERE c.project_id = $1::uuid AND c.user_id = ANY ($2::uuid[]) ORDER BY h.id FOR NO KEY UPDATE OF h, c";

/// Whose sessions ([`WAITS`]) are not as the source says, `$4` ([`NewSession`]), among the accounts `$2`: one has ended
/// there, or its browser has another token by now.
fn apart_sql() -> String {
    format!(
        "SELECT to_jsonb(t.user_id) FROM auth_private.refresh_tokens t \
          WHERE {WAITS} AND t.user_id = ANY ($2::uuid[]) \
            AND NOT EXISTS ( \
              SELECT 1 FROM jsonb_to_recordset($4::jsonb) AS n( \
                       holder uuid, id uuid, other_id uuid, mac text, kept jsonb) \
               WHERE n.holder = t.user_id AND decode(n.mac, 'hex') = t.token_hash \
                 AND t.session_id IN (n.id, n.other_id) \
                 AND n.kept->'key'->>'counter' IS NOT DISTINCT FROM t.moved->'key'->>'counter')"
    )
}

/// Makes the sessions that the import `$2` brought for the accounts `$6` ([`HOLD`]) of the project `$1` what the source
/// says of them now, `$3` ([`NewSession`]): one that nobody has used here gets the token that its browser has by now,
/// or ends if it ended there, and at most `$7` new ones are opened, for the client `$4` with the scopes `$5`. One that
/// somebody has used here is this project's own and stays as it is.
///
/// No session is opened for whoever was signed out here since. `moved_accounts` has how many came along for an account:
/// where one is missing among those that are here, somebody ended it, or is about to use it. Nor for an account that
/// changed here ([`UNCHANGED`]), is banned, or got a password from the project's key.
fn write_sql() -> String {
    let days = SSO_MAX_AGE / 86_400;
    let date = |sql: &str| format!("least(greatest({sql}, 'epoch'::timestamptz), now())");
    format!(
        "WITH told AS MATERIALIZED ( \
           SELECT n.*, n.kept || jsonb_build_object('import', $2::uuid) AS moved, {began} AS began, {used} AS used, \
                  least(now() + interval '{days} days', n.not_after) AS expires_at \
             FROM jsonb_to_recordset($3::jsonb) AS n( \
                    holder uuid, id uuid, other_id uuid, started timestamptz, seen timestamptz, not_after timestamptz, \
                    ip text, user_agent text, token_id uuid, mac text, parent text, kept jsonb)), \
         here AS MATERIALIZED ( \
           SELECT s.id, s.user_id, t.id AS token_id, t.token_hash, t.moved->'key'->>'counter' AS counter, \
                  t.rotated_at IS NULL AS unused \
             FROM auth_private.sessions s JOIN auth_private.refresh_tokens t ON t.session_id = s.id \
            WHERE s.project_id = $1::uuid AND s.user_id = ANY ($6::uuid[]) AND t.moved->>'import' = $2::uuid::text \
              FOR UPDATE OF s, t SKIP LOCKED), \
         known AS MATERIALIZED ( \
           SELECT h.*, n.token_id AS told FROM here h \
             JOIN told n ON n.holder = h.user_id AND h.id IN (n.id, n.other_id)), \
         renewed AS ( \
           UPDATE auth_private.refresh_tokens t \
              SET id = n.token_id, family_id = n.token_id, token_hash = decode(n.mac, 'hex'), \
                  parent_hash = decode(n.parent, 'hex'), moved = n.moved, expires_at = n.expires_at \
             FROM known k JOIN told n ON n.token_id = k.told \
            WHERE t.id = k.token_id AND k.unused \
              AND (k.token_hash, k.counter) IS DISTINCT FROM (decode(n.mac, 'hex'), n.kept->'key'->>'counter') \
           RETURNING t.session_id, n.used, n.not_after, n.expires_at, n.ip, n.user_agent), \
         slid AS ( \
           UPDATE auth_private.sessions s \
              SET last_seen_at = r.used, not_after = r.not_after, expires_at = r.expires_at, \
                  ip = left(r.ip, 45), user_agent = left(r.user_agent, 300) \
             FROM renewed r WHERE s.id = r.session_id), \
         gone AS ( \
           DELETE FROM auth_private.sessions s USING here h \
            WHERE s.id = h.id AND h.unused AND NOT EXISTS (SELECT 1 FROM known k WHERE k.id = h.id) \
           RETURNING s.user_id), \
         may AS MATERIALIZED ( \
           SELECT h.id FROM auth.users h JOIN auth.consents c ON c.user_id = h.id \
            WHERE h.id = ANY ($6::uuid[]) AND {UNCHANGED} AND coalesce(c.banned_until <= now(), true) \
              AND NOT EXISTS (SELECT 1 FROM auth_private.project_passwords p \
                               WHERE p.project_id = c.project_id AND p.user_id = c.user_id \
                                 AND p.set_by IS DISTINCT FROM '{BY}') \
              AND (SELECT count(*) FROM here l WHERE l.user_id = c.user_id) = coalesce( \
                    (SELECT m.sessions FROM auth_private.moved_accounts m \
                      WHERE m.user_id = c.user_id AND m.project_id = c.project_id), 0)), \
         new AS MATERIALIZED ( \
           SELECT n.*, CASE WHEN x.id IS NULL THEN n.id ELSE n.other_id END AS session_id \
             FROM told n JOIN may ON may.id = n.holder LEFT JOIN auth_private.sessions x ON x.id = n.id \
            WHERE x.project_id IS DISTINCT FROM $1::uuid \
              AND NOT EXISTS (SELECT 1 FROM auth_private.sessions y WHERE y.id = n.other_id) \
              AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t WHERE t.token_hash = decode(n.mac, 'hex')) \
            LIMIT $7::bigint), \
         opened AS ( \
           INSERT INTO auth_private.sessions (id, user_id, project_id, token_hash, amr, auth_time, created_at, \
                                              last_seen_at, not_after, expires_at, ip, user_agent) \
           SELECT n.session_id, n.holder, $1::uuid, \
                  sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())), '{{{BY}}}', \
                  n.began, n.began, n.used, n.not_after, n.expires_at, left(n.ip, 45), left(n.user_agent, 300) \
             FROM new n), \
         tokens AS ( \
           INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, parent_hash, moved, user_id, \
                                                    session_id, client_id, project_id, scope, env, expires_at) \
           SELECT n.token_id, n.token_id, decode(n.mac, 'hex'), decode(n.parent, 'hex'), n.moved, n.holder, \
                  n.session_id, $4, $1::uuid, $5, 'production', n.expires_at FROM new n), \
         noted AS ( \
           INSERT INTO auth_private.moved_accounts AS m (user_id, project_id, sessions) \
           SELECT x.user_id, $1::uuid, sum(x.n) \
             FROM (SELECT holder AS user_id, 1 AS n FROM new UNION ALL SELECT user_id, -1 FROM gone) x \
            GROUP BY x.user_id \
           ON CONFLICT (user_id, project_id) DO UPDATE SET sessions = m.sessions + excluded.sessions) \
         SELECT jsonb_build_object( \
                  'users', count(DISTINCT x.user_id), 'sessions', count(*), 'opened', count(*) FILTER (WHERE x.new), \
                  'renewed', (SELECT count(*) FROM renewed), 'ended', (SELECT count(*) FROM gone)) \
           FROM (SELECT user_id, false AS new FROM known UNION ALL SELECT holder, true FROM new) x",
        began = date("n.started"),
        used = date("greatest(n.seen, n.started)"),
    )
}

/// What [`write_sql`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Written {
    /// Whose sessions are here of those that the source told, and how many.
    pub users: u64,
    pub sessions: u64,
    /// Of these the new ones, and those that got another token.
    pub opened: u64,
    pub renewed: u64,
    /// Those that were here and are not at the source any more.
    pub ended: u64,
}

/// Writes the sessions of one import.
pub(super) struct Writer<'a> {
    pub(super) target: Target<'a>,
    macs: Macs,
    /// The project's client, for which they are.
    client: String,
    sql: String,
    /// How many may still be opened.
    room: u64,
    pub(super) done: Written,
}

impl<'a> Writer<'a> {
    pub(super) async fn new(state: &'a AppState, row: &'a ImportRow, room: u64) -> Result<Self, JobError> {
        let project = repo::projects::get(&state.db, row.project_id)
            .await?
            .ok_or_else(|| JobError::internal("the import's project vanished"))?;
        let macs = Macs::new(flow::runtime_key(state).await?, row.workspace_id);
        let target = Target { state, row };
        Ok(Self { target, macs, client: project.project_ref, sql: write_sql(), room, done: Written::default() })
    }

    /// The accounts of the project that `sql` finds by `find` (`$2`; `$3` is the import).
    async fn owners(&self, sql: &str, find: String) -> Result<Vec<Owner>, JobError> {
        let row = self.target.row;
        decoded(&self.target.run(&[statement(sql, params![row.project_id, find, row.id])]).await?)
    }

    /// The next [`BATCH`] accounts after the holder `after` for which a session of this import waits here.
    pub(super) async fn waiting(&self, after: Uuid) -> Result<Vec<Owner>, JobError> {
        self.owners(&waiting_sql(), after.to_string()).await
    }

    /// Those of the users `users` of the source for whom one waits.
    pub(super) async fn waiting_of(&self, users: &[Uuid]) -> Result<Vec<Owner>, JobError> {
        self.owners(&waiting_of_sql(), array(users.iter().copied())).await
    }

    /// Writes what `reader` finds at the source for `owners`. `all`: who has no session there may have one here.
    pub(super) async fn bring(
        &mut self,
        src: &mut SourceConn,
        reader: &mut Reader,
        mut owners: Vec<Owner>,
        all: bool,
        alive: Alive<'_>,
    ) -> Result<(), JobError> {
        while !owners.is_empty() {
            alive()?;
            let Answer { holders, coming } = reader.next(src, &mut owners).await?;
            if all || !coming.is_empty() {
                self.write(holders, &self.told(coming)?).await?;
            }
        }
        Ok(())
    }

    /// Brings the sessions up to date that wait for `owners`. Nearly all of them are as `reader` finds them at the
    /// source, and for these nothing is locked or written.
    pub(super) async fn renew(
        &mut self,
        src: &mut SourceConn,
        reader: &mut Reader,
        mut owners: Vec<Owner>,
    ) -> Result<(), JobError> {
        let row = self.target.row;
        while !owners.is_empty() {
            let Answer { holders, coming } = reader.next(src, &mut owners).await?;
            let mut told = self.told(coming)?;
            let all = serde_json::to_string(&told).map_err(JobError::internal)?;
            let find = params![row.project_id, array(holders.into_iter()), row.id, all];
            let apart = self.target.run(&[statement(&apart_sql(), find)]).await?;
            let apart: HashSet<Uuid> = decoded(&apart)?.into_iter().collect();
            if !apart.is_empty() {
                told.retain(|session| apart.contains(&session.holder));
                self.write(apart.into_iter().collect(), &told).await?;
            }
        }
        Ok(())
    }

    /// The sessions `coming` as they are written.
    fn told(&self, coming: Vec<Coming>) -> Result<Vec<NewSession>, JobError> {
        let row = self.target.row;
        let openers = Openers {
            keyring: &self.target.state.keyring,
            macs: &self.macs,
            workspace_id: row.workspace_id,
            project: row.project_id,
        };
        coming.into_iter().map(|coming| NewSession::new(&openers, coming)).collect()
    }

    /// Writes what the source says of the accounts `holders`: they have the sessions `told` there, and no others.
    async fn write(&mut self, holders: Vec<Uuid>, told: &[NewSession]) -> Result<(), JobError> {
        let began = Instant::now();
        let row = self.target.row;
        let told = serde_json::to_string(told).map_err(JobError::internal)?;
        let holders = array(holders.into_iter());
        let room = self.room.to_string();
        let batch = [
            statement(LOCK, params![row.project_id]),
            statement(HOLD, params![row.project_id, holders]),
            statement(&self.sql, params![row.project_id, row.id, told, self.client, gotrue::SCOPE, holders, room]),
        ];
        for written in decoded::<Written>(&self.target.run(&batch).await?)? {
            self.room = self.room.saturating_sub(written.opened);
            self.done.users += written.users;
            self.done.sessions += written.sessions;
            self.done.opened += written.opened;
            self.done.renewed += written.renewed;
            self.done.ended += written.ended;
        }
        rest(began).await;
        Ok(())
    }
}

/// Whether the job that brings or ends sessions may go on.
type Alive<'a> = &'a (dyn Fn() -> Result<(), JobError> + Sync);

/// What the last step of a cutover did.
pub struct Brought {
    pub report: Value,
    /// The token of the source after which the looks at it begin ([`super::follow`]). None where no session is here.
    pub follow_after: Option<i64>,
}

/// Leaves the sessions behind, as the cutover was asked to. Those that an earlier run of it brought end, but for the
/// ones that somebody uses.
pub async fn leave(state: &AppState, row: &ImportRow, alive: Alive<'_>) -> Result<Value, JobError> {
    let mut writer = Writer::new(state, row, 0).await?;
    if writer.target.database().await?.is_some() {
        let mut after = Uuid::nil();
        loop {
            alive()?;
            let holders: Vec<Uuid> = writer.waiting(after).await?.iter().map(|owner| owner.holder).collect();
            let Some(last) = holders.last() else { break };
            after = *last;
            writer.write(holders, &[]).await?;
        }
    }
    Ok(json!({ "wanted": false, "users": 0, "written": 0, "left": {} }))
}

/// Brings the sessions of the accounts that this import wrote: the cutover's last step.
pub async fn import(
    state: &AppState,
    row: &ImportRow,
    source: &Source,
    limits: Limits,
    alive: Alive<'_>,
) -> Result<Brought, JobError> {
    let mut writer = Writer::new(state, row, limits.all as u64).await?;
    let (mut left, mut follow_after) = (Value::Object(serde_json::Map::new()), None);
    // Without a Workspace DB there is no account either.
    if writer.target.database().await?.is_some() {
        let mut src = source::connect(state, source).await?;
        source::newest(&mut src).await.map_err(|e| source::query_error(&e))?;
        let columns = Columns::read(&mut src).await?;
        let mut reader = Reader::open(&mut src, &columns, limits).await?;
        if reader.report.unread {
            // The approval was for sessions where the import could read them before.
            if super::job::parse_report(row).auth.and_then(|a| a.sessions).is_some_and(|s| !s.unread) {
                return Err(unreadable());
            }
        } else {
            let newest = "SELECT to_jsonb(coalesce(max(id), 0)) FROM auth.refresh_tokens";
            let newest = catalog::rows::<i64>(&mut src, newest).await?.into_iter().next().unwrap_or(0);
            // An earlier run brought some. Who joined a person of the workspace since may be older than the import.
            let (mut after, mut again) = (Uuid::nil(), false);
            loop {
                let mut owners = writer.waiting(after).await?;
                again |= !owners.is_empty();
                owners.retain(|owner| owner.holder < row.id);
                let Some(last) = owners.last() else { break };
                after = last.holder;
                writer.bring(&mut src, &mut reader, owners, true, alive).await?;
            }
            let (next, mut after) = (written_sql(), Uuid::nil());
            loop {
                let owners = writer.owners(&next, after.to_string()).await?;
                let Some(last) = owners.last() else { break };
                after = last.holder;
                writer.bring(&mut src, &mut reader, owners, again, alive).await?;
            }
            follow_after = (writer.done.sessions > 0).then(|| newest.saturating_sub(ON_THEIR_WAY));
        }
        catalog::finish(&mut src).await;
        src.close().await;
        left = json!(reader.report.left);
    }
    let report = json!({ "wanted": true, "users": writer.done.users, "written": writer.done.sessions, "left": left });
    Ok(Brought { report, follow_after })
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
