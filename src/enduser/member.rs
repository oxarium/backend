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

use crate::params;
use crate::wsdb::{Conn, DbResult, statement};

/// Tables whose rows of one project move with the account (`project_id`,
/// `user_id`).
pub const PROJECT_TABLES: &[&str] = &[
    "auth.identities",
    "auth_private.project_passwords",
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
/// tokens that hang on them).
pub const OTHER_TABLES: &[&str] = &["auth.consents", "auth.user_attributes", "auth_private.sessions"];

/// Balances and their entries: they move as entries, never rewritten, by
/// `billing::ledger::move_balances` (until it is there, a move with a
/// balance is refused).
pub const LEDGER_TABLES: &[&str] =
    &["ledger.accounts", "ledger.entries", "ledger.preview_accounts", "ledger.preview_entries"];

/// Events already written for delivery: they stay as they were told.
pub const SENT_TABLES: &[&str] = &["auth_private.outbox", "billing.outbox"];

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
        // have set on it, before it becomes the person's.
        // A holder's sessions are all of this account.
        for table in ["auth.identities", "auth_private.project_passwords"] {
            out.push((format!("DELETE FROM {table} WHERE project_id = $1 AND user_id = $2"), params![project, from]));
        }
        // Its waiting codes too: a stranger's address change or link would
        // otherwise finish after the join.
        for table in ["auth_private.sessions", "auth_private.passwords", "auth_private.challenges"] {
            out.push((format!("DELETE FROM {table} WHERE user_id = $1"), params![from]));
        }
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
            "INSERT INTO auth_private.devices (user_id, hash, last_seen_at) \
             SELECT $2, hash, last_seen_at FROM auth_private.devices WHERE user_id = $1 ON CONFLICT DO NOTHING"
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

/// Joins the account of `project` held by `holder` to `person`, and deletes
/// the holder once it holds no account. One transaction. `false`: refused,
/// the holder has a balance, which nothing moves yet (`move_balances` of the
/// ledger comes in the same transaction once it is there); logged.
pub async fn join(conn: &mut Conn, project: Uuid, holder: Uuid, person: Uuid, vouched: bool) -> DbResult<bool> {
    #[derive(serde::Deserialize)]
    struct Held {
        held: bool,
    }
    let results = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement("SELECT 1 FROM auth.users WHERE id IN ($1, $2) ORDER BY id FOR UPDATE", params![holder, person]),
            statement(
                "SELECT jsonb_build_object('held', EXISTS (SELECT 1 FROM ledger.accounts \
                                                           WHERE user_id = $1 AND balance <> 0))",
                params![holder],
            ),
        ])
        .await?;
    let held = results.last().map(crate::wsdb::rows::<Held>).transpose()?.and_then(|r| r.into_iter().next());
    if held.is_none_or(|h| h.held) {
        conn.rollback().await?;
        tracing::warn!(%project, %holder, "join refused: the holder has a balance, which cannot move yet");
        return Ok(false);
    }
    let mut statements = move_statements(project, holder, person, Direction::Join { vouched });
    statements.push((
        "DELETE FROM auth.users u WHERE u.id = $1 AND NOT EXISTS (SELECT 1 FROM auth.consents c WHERE c.user_id = $1)"
            .to_owned(),
        params![holder],
    ));
    run(conn, &statements).await?;
    conn.commit().await?;
    Ok(true)
}

/// "Nothing but this account" (docs/auth-parity.md "How leaving is stored"):
/// no other project, no password, identity or shared attribute of the
/// workspace, no balance in a ledger that the workspace shares, and no ban of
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
    /// Refused: the person has a balance in a ledger of the project, which
    /// nothing moves yet; logged.
    HeldBalance,
}

/// Makes the account of `project` leave `person`. A ban of the person that
/// still lasts goes along, and stays with the person too: a project's key
/// must not lift what the workspace decided by changing an address. Two
/// round trips, one transaction: the lock first, then the question, so that
/// the answer is read after the lock was granted.
pub async fn leave(conn: &mut Conn, project: Uuid, person: Uuid) -> DbResult<Left> {
    #[derive(serde::Deserialize)]
    struct Found {
        account: bool,
        alone: bool,
        held: bool,
    }
    let ask = format!(
        "SELECT jsonb_build_object( \
           'account', EXISTS (SELECT 1 FROM auth.consents WHERE user_id = $1 AND project_id = $2), \
           'held', EXISTS (SELECT 1 FROM ledger.accounts la JOIN ledger.definitions d ON d.name = la.ledger \
                            WHERE la.user_id = $1 AND d.project_id = $2 AND la.balance <> 0), \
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
        conn.commit().await?;
        return Ok(Left::Kept);
    }
    if found.held {
        conn.rollback().await?;
        tracing::warn!(%project, %person, "leave refused: a balance of the project's ledger cannot move yet");
        return Ok(Left::HeldBalance);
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
    run(conn, &statements).await?;
    conn.commit().await?;
    Ok(Left::Holder(holder))
}

/// What [`end_account`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended {
    /// The account and every row of it in the project are gone.
    Ended,
    /// No row of `user` in the project.
    NoAccount,
    /// Refused: payments, subscriptions, entitlements or ledger rows of the
    /// project, which the billing side does not end yet; logged.
    HeldBilling,
}

/// The statements that end what each of `users` (persons or holders) has
/// in `project`, `keys[i]` the key of `users[i]`'s account, for one
/// pipeline (docs/auth-parity.md "How ending is stored"): each account
/// leaves one row in
/// `ended_accounts` under `key`, its id never to be given out again in the
/// project; then the account and every row of the project's tables under
/// the user go, also old rows of an earlier account, so that a next account
/// finds none of them; the user's sessions of the project's API; and a
/// holder with nothing left. What stays for the books is billing's, moved to
/// `key` by its own statements (see [`end_account`]).
pub fn end_statements(project: Uuid, users: &[Uuid], keys: &[Uuid]) -> Vec<(String, Vec<Option<String>>)> {
    // `$2`: the users, `$3`: their keys, in the same order, as text lists.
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
/// ends in one place"): `deleteUser`, the console's deletion and a deleted
/// project's accounts call it. Two round trips, one transaction. Until
/// billing ends its rows in the same transaction, an account with any is
/// refused.
pub async fn end_account(conn: &mut Conn, project: Uuid, user: Uuid) -> DbResult<Ended> {
    #[derive(serde::Deserialize)]
    struct Found {
        rows: bool,
        billing: bool,
    }
    let results = conn
        .run(&[
            statement("BEGIN", Vec::new()),
            statement("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE", params![user]),
            statement(
                "SELECT jsonb_build_object( \
                   'rows', EXISTS (SELECT 1 FROM auth.consents WHERE user_id = $1 AND project_id = $2) \
                        OR EXISTS (SELECT 1 FROM auth.identities WHERE user_id = $1 AND project_id = $2) \
                        OR EXISTS (SELECT 1 FROM auth_private.project_passwords \
                                    WHERE user_id = $1 AND project_id = $2), \
                   'billing', EXISTS (SELECT 1 FROM billing.payments WHERE user_id = $1 AND project_id = $2) \
                           OR EXISTS (SELECT 1 FROM billing.subscriptions WHERE user_id = $1 AND project_id = $2) \
                           OR EXISTS (SELECT 1 FROM billing.entitlements WHERE user_id = $1 AND project_id = $2) \
                           OR EXISTS (SELECT 1 FROM ledger.accounts la JOIN ledger.definitions d ON d.name = la.ledger \
                                       WHERE la.user_id = $1 AND d.project_id = $2))",
                params![user, project],
            ),
        ])
        .await?;
    let found = results.last().map(crate::wsdb::rows::<Found>).transpose()?.and_then(|r| r.into_iter().next());
    let Some(found) = found.filter(|f| f.rows) else {
        conn.rollback().await?;
        return Ok(Ended::NoAccount);
    };
    if found.billing {
        conn.rollback().await?;
        tracing::warn!(%project, %user, "account not ended: billing rows of the project cannot end with it yet");
        return Ok(Ended::HeldBilling);
    }
    run(conn, &end_statements(project, &[user], &[Uuid::now_v7()])).await?;
    conn.commit().await?;
    Ok(Ended::Ended)
}
