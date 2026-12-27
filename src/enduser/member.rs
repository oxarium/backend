//! Accounts and people (docs/auth-parity.md section 4): the one place that
//! moves an account's rows from one user to another. Joining (an account's
//! holder to its person) and leaving (a person's account to a holder of its
//! own) are this move with source and target exchanged, so no table can be
//! handled in one direction only. `tests/member.rs` reads the foreign keys to
//! `auth.users` from the catalogue and fails when a table is not listed here.
//!
//! Every row keeps its `project_id`: a move makes nothing the person's, so a
//! password, identity or factor that was set through a project still opens
//! that project only.

use uuid::Uuid;

use crate::billing::ledger::{BalanceMove, move_balances};
use crate::params;
use crate::wsdb::{Conn, DbResult, statement};

/// Tables whose rows of one project move with the account (`project_id`,
/// `user_id`).
pub const PROJECT_TABLES: &[&str] = &[
    "auth.identities",
    "auth_private.project_passwords",
    "auth_private.factors",
    "auth_private.refresh_tokens",
    "auth_private.grants",
    "auth_private.challenges",
    "auth_private.account_events",
    "billing.payments",
    "billing.subscriptions",
    "billing.entitlements",
];

/// Tables of the person, which a move never takes from them: the
/// workspace's own password and the browsers they signed in from. On joining
/// the holder's are carried over (see [`Direction::Join`]).
pub const PERSON_TABLES: &[&str] = &["auth_private.passwords", "auth_private.devices"];

/// Handled by name below: the account itself, its attribute values, and its
/// sessions (`project_id`, or for rows from before it was written, by the
/// tokens that hang on them). `moved_accounts` is about the holder that an
/// import wrote, and goes with it.
pub const OTHER_TABLES: &[&str] =
    &["auth.consents", "auth.user_attributes", "auth_private.sessions", "auth_private.moved_accounts"];

/// Balances and their entries: they move as entries, never rewritten, by
/// [`move_balances`] in the same transaction.
pub const LEDGER_TABLES: &[&str] =
    &["ledger.accounts", "ledger.entries", "ledger.preview_accounts", "ledger.preview_entries"];

/// Events already written for delivery: they stay as they were told.
pub const SENT_TABLES: &[&str] = &["auth_private.outbox", "billing.outbox"];

/// What a stranger may have set on a user whose address nobody proved, by
/// `user_id` (docs/auth-parity.md rule 3): ended when an account nobody
/// vouched for joins, and when a person's address is proven the first time
/// (`store::user_by_verified_email`). One list, so that a table added later
/// is ended in both. Not factors: a second step stays when an account joins
/// ([`move_statements`]), and a person has none before their address is
/// proven, because only a session on the pages adds one.
pub const STRANGER_TABLES: &[&str] = &[
    "auth.identities",
    "auth_private.project_passwords",
    "auth_private.passwords",
    "auth_private.sessions",
    "auth_private.challenges",
];

/// Which way an account moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From its holder to its person. `vouched`: the account's address was
    /// confirmed inside, by a provider, by the project's key or by the source
    /// of an import (`confirmed_by` neither `outside` nor null). Otherwise
    /// what a stranger may have set ends first (rule 3), and the holder's
    /// shared attribute values are dropped (rule 8).
    Join { vouched: bool },
    /// From its person to a new holder of its own. Shared attribute values
    /// and the workspace's password stay with the person.
    Leave,
}

/// The statements that move the account of `project` from user `from` to
/// user `to`, for one pipeline (one transaction). Both users exist; `to`
/// has no account in `project`. The account's id never changes: a missing
/// `subject` is set to the old user's id first.
pub fn move_statements(
    project: Uuid,
    from: Uuid,
    to: Uuid,
    direction: Direction,
) -> Vec<(String, Vec<Option<String>>)> {
    let mut out: Vec<(String, Vec<Option<String>>)> =
        vec![("SELECT 1 FROM auth.users WHERE id IN ($1, $2) ORDER BY id FOR UPDATE".to_owned(), params![from, to])];
    if direction == (Direction::Join { vouched: false }) {
        // Rule 3: an account that was not vouched for loses what anybody may
        // have set on it, before it becomes the person's: a holder holds
        // this account only, so all of its rows of these tables are the
        // account's; its sessions, and its waiting challenges (a stranger's
        // address change or link would otherwise finish after the join).
        for table in STRANGER_TABLES {
            out.push((format!("DELETE FROM {table} WHERE user_id = $1"), params![from]));
        }
        // A second step is a lock and no way in: a stranger's opens nothing
        // now, while ending the owner's here would rid whoever reads the
        // mailbox of it. It is marked until somebody passes it. A passkey is
        // a way in, and what was never verified guards nothing: both go.
        out.push((
            "DELETE FROM auth_private.factors \
              WHERE user_id = $1 AND (verified_at IS NULL OR kind NOT IN ('totp', 'recovery_code'))"
                .to_owned(),
            params![from],
        ));
        out.push(("UPDATE auth_private.factors SET before_proof = true WHERE user_id = $1".to_owned(), params![from]));
    }
    out.push((
        "UPDATE auth.consents SET subject = coalesce(subject, user_id), user_id = $3, updated_at = now() \
          WHERE project_id = $1 AND user_id = $2"
            .to_owned(),
        params![project, from, to],
    ));
    // Sessions of this project, and those only its tokens hang on.
    out.push((
        "UPDATE auth_private.sessions s SET user_id = $3, project_id = $1 \
          WHERE s.user_id = $2 \
            AND (s.project_id = $1 \
                 OR (s.project_id IS NULL \
                     AND EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                  WHERE t.session_id = s.id AND t.project_id = $1) \
                     AND NOT EXISTS (SELECT 1 FROM auth_private.refresh_tokens t \
                                      WHERE t.session_id = s.id AND t.project_id <> $1)))"
            .to_owned(),
        params![project, from, to],
    ));
    // The project's tokens on a session that stays (single sign-on of the
    // person, shared with other projects) end: they would name one user
    // and hang on another's session.
    out.push((
        "DELETE FROM auth_private.refresh_tokens t \
          WHERE t.project_id = $1 AND t.user_id = $2 \
            AND EXISTS (SELECT 1 FROM auth_private.sessions s WHERE s.id = t.session_id AND s.user_id = $2)"
            .to_owned(),
        params![project, from],
    ));
    for table in PROJECT_TABLES {
        out.push((
            format!("UPDATE {table} SET user_id = $3 WHERE project_id = $1 AND user_id = $2"),
            params![project, from, to],
        ));
    }
    // The project's own attribute values; with a vouched join the shared
    // ones too, where the person has no value.
    let shared = matches!(direction, Direction::Join { vouched: true });
    out.push((
        "UPDATE auth.user_attributes a SET user_id = $3 \
          WHERE a.user_id = $2 AND (a.project_id = $1 OR ($4::boolean AND a.project_id IS NULL)) \
            AND NOT EXISTS (SELECT 1 FROM auth.user_attributes t \
                             WHERE t.user_id = $3 AND t.attribute_id = a.attribute_id)"
            .to_owned(),
        params![project, from, to, shared],
    ));
    if let Direction::Join { vouched } = direction {
        // The holder's own password (an import's) becomes the account's
        // password of this project, never the person's.
        if vouched {
            out.push((
                "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
                 SELECT $1, $3, p.hash FROM auth_private.passwords p WHERE p.user_id = $2 \
                 ON CONFLICT (project_id, user_id) DO NOTHING"
                    .to_owned(),
                params![project, from, to],
            ));
        }
        out.push((
            "INSERT INTO auth_private.devices (user_id, hash, last_seen_at, first_seen_at) \
             SELECT $2, hash, last_seen_at, first_seen_at FROM auth_private.devices WHERE user_id = $1 \
             ON CONFLICT DO NOTHING"
                .to_owned(),
            params![from, to],
        ));
    }
    out
}

/// Runs [`move_statements`] in one pipeline.
async fn run(conn: &mut Conn, statements: &[(String, Vec<Option<String>>)]) -> DbResult<()> {
    let pipeline: Vec<_> = statements.iter().map(|(sql, p)| statement(sql, p.clone())).collect();
    conn.run(&pipeline).await.map(|_| ())
}

/// Joins the account of `project` held by `holder` to `person`, with its
/// balances ([`move_balances`]: all of the holder's; a debt only when
/// `vouched`, else written off), and deletes the holder once it holds no
/// account. The person's address is proven, so the account's is from now on,
/// where nobody had confirmed it. One transaction.
pub async fn join(conn: &mut Conn, project: Uuid, holder: Uuid, person: Uuid, vouched: bool) -> DbResult<()> {
    let mut statements = move_statements(project, holder, person, Direction::Join { vouched });
    // Outside: a mailed code tells who reads the mail, not who signed up.
    statements.push((
        "UPDATE auth.consents SET email_confirmed_at = now(), confirmed_by = coalesce(confirmed_by, 'outside') \
          WHERE project_id = $1 AND user_id = $2 AND email_confirmed_at IS NULL"
            .to_owned(),
        params![project, person],
    ));
    statements.extend(move_balances(project, holder, Some(person), BalanceMove::Join { vouched }));
    statements.push((
        "DELETE FROM auth.users u WHERE u.id = $1 AND NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = $1)"
            .to_owned(),
        params![holder],
    ));
    // One pipeline: one transaction, the lock first.
    run(conn, &statements).await
}

/// The values of `consents.confirmed_by` that vouch for an account (rule
/// 3): an allow list, so that a value added later vouches for nothing by
/// accident.
pub const VOUCHED_BY: &str = "('inside', 'provider', 'key', 'source')";

/// What [`join_waiting`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// No account waits for the person's proven address in the project.
    None,
    /// The waiting account joined the person.
    Joined {
        /// The account is banned in the project (its ban came along).
        banned: bool,
    },
    /// The waiting account's holder is banned: nothing joined.
    Banned,
}

/// Signing in with proof joins (docs/auth-parity.md rule 2), and entering a
/// project takes over the account that waits there for the address (rule
/// 5): when `project` has an account for `email` whose user is no person (a
/// holder: an import, a key's `createUser`, a sign-up nobody proved, a left
/// account), it joins `person`. Only when `person`'s own row has that
/// address, proven (`email_verified`): whoever calls it, an unproven
/// address takes nothing over. Vouched for when `confirmed_by` is one of
/// [`VOUCHED_BY`] (rule 3).
pub async fn join_waiting(conn: &mut Conn, project: Uuid, person: Uuid, email: &str) -> DbResult<Waiting> {
    #[derive(serde::Deserialize)]
    struct Found {
        holder: Uuid,
        vouched: bool,
        banned: bool,
        holder_banned: bool,
    }
    let sql = format!(
        "SELECT jsonb_build_object('holder', c.user_id, \
                                   'vouched', coalesce(c.confirmed_by IN {VOUCHED_BY}, false), \
                                   'banned', coalesce(c.banned_until > now(), false), \
                                   'holder_banned', {status} = 'banned') \
           FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND c.email = $2 AND u.email IS NULL AND c.user_id <> $3 \
            AND EXISTS (SELECT 1 FROM auth.users p WHERE p.id = $3 AND p.email = $2 AND p.email_verified)",
        status = crate::enduser::store::PERSON_STATUS,
    );
    let found: Option<Found> = conn.query_opt(&sql, params![project, email, person]).await?;
    let Some(found) = found else {
        return Ok(Waiting::None);
    };
    if found.holder_banned {
        tracing::warn!(%project, "a waiting account's holder is banned: not joined");
        return Ok(Waiting::Banned);
    }
    join(conn, project, found.holder, person, found.vouched).await?;
    tracing::info!(%project, vouched = found.vouched, "an account joined its person");
    Ok(Waiting::Joined { banned: found.banned })
}

/// "Nothing but this account" (docs/auth-parity.md "How leaving is stored"):
/// no other project, no password, identity, second step or shared attribute of
/// the workspace, no balance in a ledger that the workspace shares, and no ban of
/// the person that still lasts (the address would be free of it). SQL with
/// `$1` the person and `$2` the project.
pub fn nothing_but_this_account() -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM auth.users u WHERE u.id = $1 AND {status} = 'banned') AND {rest}",
        status = crate::enduser::store::PERSON_STATUS,
        rest = NOTHING_ELSE
    )
}

const NOTHING_ELSE: &str = "\
    NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = $1 AND c.project_id <> $2) \
    AND NOT EXISTS (SELECT 1 FROM auth_private.passwords p WHERE p.user_id = $1) \
    AND NOT EXISTS (SELECT 1 FROM auth.identities i WHERE i.user_id = $1 AND i.project_id IS NULL) \
    AND NOT EXISTS (SELECT 1 FROM auth_private.factors f WHERE f.user_id = $1 AND f.project_id IS NULL) \
    AND NOT EXISTS (SELECT 1 FROM auth.user_attributes a WHERE a.user_id = $1 AND a.project_id IS NULL) \
    AND NOT EXISTS (SELECT 1 FROM ledger.accounts la JOIN ledger.definitions d ON d.name = la.ledger \
                     WHERE la.user_id = $1 AND d.project_id IS NULL AND la.balance <> 0)";

/// What a leave did.
#[derive(Debug, PartialEq, Eq)]
pub enum Left {
    /// The account now has a holder of its own.
    Holder(Uuid),
    /// The person had nothing but this account: their row lost its address
    /// and is the holder from now on, with everything in place.
    Kept,
    /// No account of `person` in `project`.
    NoAccount,
}

/// Makes the account of `project` leave `person`. A ban of the person that
/// still lasts goes along, and stays with the person too: a project's key
/// must not lift what the workspace decided by changing an address. Two
/// round trips, one transaction: the lock first, then the question, so that
/// the answer is read after the lock was granted.
pub async fn leave(conn: &mut Conn, project: Uuid, person: Uuid) -> DbResult<Left> {
    let left = leave_open(conn, project, person).await?;
    if left != Left::NoAccount {
        conn.commit().await?;
    }
    Ok(left)
}

/// [`leave`] in a transaction left open: the caller's statements that
/// follow commit with it, or an error rolls the leave back too (an admin
/// call writes nothing when it fails). With [`Left::NoAccount`] nothing is
/// open.
pub async fn leave_open(conn: &mut Conn, project: Uuid, person: Uuid) -> DbResult<Left> {
    #[derive(serde::Deserialize)]
    struct Found {
        account: bool,
        alone: bool,
    }
    let ask = format!(
        "SELECT jsonb_build_object( \
           'account', EXISTS (SELECT 1 FROM auth.consents WHERE user_id = $1 AND project_id = $2), \
           'alone', {})",
        nothing_but_this_account()
    );
    let results = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE", params![person]),
            statement(&ask, params![person, project]),
        ])
        .await?;
    let found = results.last().map(crate::wsdb::rows::<Found>).transpose()?.and_then(|r| r.into_iter().next());
    let Some(found) = found.filter(|f| f.account) else {
        conn.rollback().await?;
        return Ok(Left::NoAccount);
    };
    if found.alone {
        // The row is the holder now; its sessions are the account's.
        conn.run(&[
            statement("UPDATE auth.users SET email = NULL, updated_at = now() WHERE id = $1", params![person]),
            statement(
                "UPDATE auth_private.sessions SET project_id = $2 WHERE user_id = $1 AND project_id IS NULL",
                params![person, project],
            ),
        ])
        .await?;
        return Ok(Left::Kept);
    }
    let holder = Uuid::now_v7();
    // Only a ban that still lasts goes along, with all three columns.
    let lasting = format!("{} = 'banned'", crate::enduser::store::PERSON_STATUS);
    let mut statements = vec![(
        format!(
            "INSERT INTO auth.users (id, email, email_verified, status, banned_reason, banned_until) \
             SELECT $1, NULL, false, \
                    CASE WHEN {lasting} THEN 'banned' ELSE 'active' END, \
                    CASE WHEN {lasting} THEN u.banned_reason END, \
                    CASE WHEN {lasting} THEN u.banned_until END \
               FROM auth.users u WHERE u.id = $2",
        ),
        params![holder, person],
    )];
    statements.extend(move_statements(project, person, holder, Direction::Leave));
    // The balances of the project's own ledgers go along; shared ones stay.
    statements.extend(move_balances(project, person, Some(holder), BalanceMove::Leave));
    run(conn, &statements).await?;
    Ok(Left::Holder(holder))
}

/// What [`end_account`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// The account and every row of it in the project are gone.
    Ended,
    /// No account of `user` in the project.
    NoAccount,
}

/// The statements that end what each of `users` (persons or holders) has
/// in `project`, `keys[i]` the key of `users[i]`'s account, for one
/// pipeline (docs/auth-parity.md "How ending is stored"): each account
/// leaves one row in
/// `ended_accounts` under `key`, its id never to be given out again in the
/// project; then the account and every row of the project's tables under
/// the user go, also old rows of an earlier account, so that a next account
/// finds none of them; the user's sessions of the project's API; and a
/// holder with nothing left. What stays for the books (payments, their
/// subscriptions, the project's ledger entries) moves to `key` by
/// `billing::ending::end_accounts`, in the same pipeline.
pub fn end_statements(project: Uuid, users: &[Uuid], keys: &[Uuid]) -> Vec<(String, Vec<Option<String>>)> {
    // `$2`: the users, `$3`: their keys, in the same order, as text lists.
    let (users_ids, keys_ids) = (users, keys);
    let list = |ids: &[Uuid]| ids.iter().map(Uuid::to_string).collect::<Vec<_>>().join(",");
    let (users, keys) = (list(users), list(keys));
    const USERS: &str = "string_to_array($2, ',')::uuid[]";
    let mut statements = vec![
        (
            "SELECT 1 FROM auth.users WHERE id = ANY(string_to_array($1, ',')::uuid[]) ORDER BY id FOR UPDATE"
                .to_owned(),
            params![users],
        ),
        // No ON CONFLICT: an id given out twice must fail aloud, or billing's
        // rows would move to a key without a row.
        (
            "INSERT INTO auth_private.ended_accounts (key, project_id, account_id) \
             SELECT k.key, c.project_id, coalesce(c.subject, c.user_id) \
               FROM unnest(string_to_array($2, ',')::uuid[], string_to_array($3, ',')::uuid[]) AS k (user_id, key) \
               JOIN auth.consents c ON c.user_id = k.user_id AND c.project_id = $1"
                .to_owned(),
            params![project, users, keys],
        ),
    ];
    // What stays for the books moves to the keys written just above; the
    // rest of the account's billing goes (billing.ending).
    statements.extend(crate::billing::ending::end_accounts(project, users_ids, keys_ids));
    let tables = PROJECT_TABLES.iter().filter(|t| !t.starts_with("billing."));
    let others = ["auth_private.sessions", "auth.user_attributes", "auth.consents"];
    for table in tables.chain(others.iter()) {
        statements.push((
            format!("DELETE FROM {table} WHERE project_id = $1 AND user_id = ANY({USERS})"),
            params![project, users],
        ));
    }
    statements.push((
        "DELETE FROM auth.users u WHERE u.id = ANY(string_to_array($1, ',')::uuid[]) AND u.email IS NULL \
            AND NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = u.id)"
            .to_owned(),
        params![users],
    ));
    statements
}

/// Ends the account of `project` of `user` (docs/auth-parity.md "An account
/// ends in one place"): `deleteUser`, the console's deletion and a person's
/// erasure call it; a deleted project's accounts end by the same
/// [`end_statements`]. One transaction: the lock, then the question, then
/// the ending with billing's.
pub async fn end_account(conn: &mut Conn, project: Uuid, user: Uuid) -> DbResult<Ended> {
    end_account_told(conn, project, user, None).await
}

/// [`end_account`] with one more statement in its transaction, run while the
/// account is still there (an admin call's audit event).
pub async fn end_account_told(
    conn: &mut Conn,
    project: Uuid,
    user: Uuid,
    also: Option<(String, Vec<Option<String>>)>,
) -> DbResult<Ended> {
    #[derive(serde::Deserialize)]
    struct Found {
        account: bool,
    }
    let results = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE", params![user]),
            statement(
                "SELECT jsonb_build_object('account', \
                   EXISTS (SELECT 1 FROM auth.consents WHERE user_id = $1 AND project_id = $2))",
                params![user, project],
            ),
        ])
        .await?;
    let found = results.last().map(crate::wsdb::rows::<Found>).transpose()?.and_then(|r| r.into_iter().next());
    if !found.is_some_and(|f| f.account) {
        conn.rollback().await?;
        return Ok(Ended::NoAccount);
    }
    // Told with the id only, while the account is still there to name it.
    let told = crate::enduser::users::events_sql("user.deleted", "c.project_id = $1 AND c.user_id = $2", true);
    let mut statements = vec![(told, params![project, user])];
    statements.extend(also);
    statements.extend(end_statements(project, &[user], &[Uuid::now_v7()]));
    run(conn, &statements).await?;
    conn.commit().await?;
    Ok(Ended::Ended)
}
