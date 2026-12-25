//! The second step (auth.md "Phase B: the second step"): a code passes once, how often somebody may guess, and what
//! ends when a factor is passed or removed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::stack::Stack;
use futures_util::future::join_all;
use oxarium_backend::enduser::factors::{self, Ask, Check, Enrolment, Kind, Look, Owner, RecoveryCodes};
use oxarium_backend::enduser::{connect, store};
use oxarium_backend::totp;
use oxarium_backend::wsdb::{Conn, rows};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

/// An authenticator in somebody's hand.
struct Device {
    id: Uuid,
    secret: [u8; totp::SECRET_LEN],
}

impl Device {
    /// The code that it shows now, or so many steps of 30 seconds from now.
    fn code(&self, steps: u64) -> String {
        totp::generate(self.secret, totp::now_unix() + steps * 30).unwrap()
    }

    /// A code that it does not show for minutes to either side.
    fn no_code(&self) -> String {
        let now = totp::now_unix();
        let near: Vec<String> = (0..9).map(|n| totp::generate(self.secret, now - 120 + n * 30).unwrap()).collect();
        (0..).map(|n| format!("{n:06}")).find(|code| !near.contains(code)).unwrap()
    }
}

fn ask(owner: Owner, session: Option<Uuid>) -> Ask {
    Ask { owner, session, preview: None, address: "192.0.2.1".parse().unwrap(), challenge: None }
}

async fn conn(stack: &Stack) -> Conn {
    connect(&stack.app.state, stack.owner.workspace_id).await.unwrap()
}

async fn enrol(stack: &Stack, conn: &mut Conn, ask: &Ask, name: &str) -> Device {
    let look = factors::look(conn, ask).await.unwrap().unwrap();
    let new = Enrolment::new().unwrap();
    let writes = new.store(&stack.app.state.keyring, stack.owner.workspace_id, ask.owner, &look, name).unwrap();
    let _ = writes.commit(conn).await.unwrap();
    Device { id: new.id, secret: totp::decode_secret(&new.secret()).unwrap() }
}

/// What a call does with a code: it looks, checks and writes what follows. Of a right one also the rows that say what
/// ended.
async fn typed(stack: &Stack, conn: &mut Conn, ask: &Ask, device: &Device, code: &str) -> (Check, Vec<Value>) {
    let look = factors::look(conn, ask).await.unwrap().unwrap();
    let factor = look.factor(device.id).unwrap();
    let check = look.check(&stack.app.state.keyring, stack.owner.workspace_id, factor, code).unwrap();
    let mut ended = Vec::new();
    match &check {
        Check::Right(proof) => {
            let (results, _) = factors::passed(ask, &look, proof).commit(conn).await.unwrap();
            if ask.preview.is_none() && matches!(ask.owner, Owner::Account { .. }) {
                ended = rows(&results[results.len() - 2]).unwrap();
            }
        }
        Check::Wrong => {
            factors::wrong(conn, ask, Kind::Totp).await.unwrap();
        }
        Check::Used | Check::Locked(_) => conn.rollback().await.unwrap(),
    }
    (check, ended)
}

async fn sql(admin: &mut PgConnection, sql: &str) -> u64 {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(admin).await.unwrap().rows_affected()
}

/// Codes pass once, over all sessions; wrong ones are counted for the account over all its factors, and apart for
/// previews, addresses and other accounts. Only time and a new password set them back.
#[tokio::test]
async fn a_code_passes_once_and_wrong_ones_count_for_the_account() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (ana, budi) = (stack.account(p, "ana@example.test").await, stack.account(p, "budi@example.test").await);
    let mut admin = stack.admin().await;
    let mut conn = conn(&stack).await;
    let anas = ask(Owner::Account { project: p, id: ana }, None);
    let budis = ask(Owner::Account { project: p, id: budi }, None);
    let phone = enrol(&stack, &mut conn, &anas, "phone").await;
    let look = factors::look(&mut conn, &anas).await.unwrap().unwrap();
    assert!(!look.guarded(), "nobody has proved to have it");
    conn.rollback().await.unwrap();

    // Once: not again, and none of an earlier step.
    let (now, next) = (phone.code(0), phone.code(1));
    assert!(matches!(typed(&stack, &mut conn, &anas, &phone, &now).await.0, Check::Right(_)));
    assert_eq!(typed(&stack, &mut conn, &anas, &phone, &now).await.0, Check::Used);
    assert!(matches!(typed(&stack, &mut conn, &anas, &phone, &next).await.0, Check::Right(_)));
    for _ in 0..7 {
        assert_eq!(typed(&stack, &mut conn, &anas, &phone, &now).await.0, Check::Used, "no guess, not counted");
    }
    let tablet = enrol(&stack, &mut conn, &anas, "tablet").await;
    assert!(matches!(typed(&stack, &mut conn, &anas, &tablet, &tablet.code(0)).await.0, Check::Right(_)));
    let budis_phone = enrol(&stack, &mut conn, &budis, "phone").await;
    let fresh = "UPDATE auth_private.factors SET last_step = 0";

    // Five wrong ones, whichever factor they are for, and right ones are refused as well. The fifth is told.
    for n in 1..=5 {
        let device = if n % 2 == 0 { &phone } else { &tablet };
        let look = factors::look(&mut conn, &anas).await.unwrap().unwrap();
        let factor = look.factor(device.id).unwrap();
        let check = look.check(&app.state.keyring, owner.workspace_id, factor, &device.no_code()).unwrap();
        assert_eq!(check, Check::Wrong, "{n}");
        assert_eq!(factors::wrong(&mut conn, &anas, Kind::Totp).await.unwrap(), n == 5, "{n}");
    }
    sql(&mut admin, fresh).await;
    for device in [&phone, &tablet] {
        let (check, _) = typed(&stack, &mut conn, &anas, device, &device.code(0)).await;
        assert!(matches!(check, Check::Locked(wait) if (880..=900).contains(&wait)), "{check:?}");
    }
    // Neither another account nor a preview is touched by it, nor the other way around.
    assert!(matches!(typed(&stack, &mut conn, &budis, &budis_phone, &budis_phone.code(0)).await.0, Check::Right(_)));
    let preview = Ask { preview: Some(Uuid::now_v7()), ..anas };
    for _ in 0..5 {
        assert_eq!(typed(&stack, &mut conn, &preview, &phone, &phone.no_code()).await.0, Check::Wrong);
    }
    let locked = typed(&stack, &mut conn, &preview, &phone, &phone.code(0)).await.0;
    assert!(matches!(locked, Check::Locked(_)), "previews have one count: {locked:?}");
    sql(&mut admin, "UPDATE auth_private.attempts SET at = at - interval '16 minutes'").await;
    assert!(matches!(typed(&stack, &mut conn, &anas, &phone, &phone.code(0)).await.0, Check::Right(_)), "over");

    // Twenty in a day: the wait is until the oldest of them is a day old, and the purge keeps them that long.
    let key = format!("'\\x{}{}'", p.simple(), ana.simple());
    let more = format!(
        "INSERT INTO auth_private.attempts (kind, key, at) \
         SELECT 'mfa_user', {key}, now() - interval '20 hours' FROM generate_series(1, 15)"
    );
    sql(&mut admin, &more).await;
    store::purge_expired(&mut conn).await.unwrap();
    sql(&mut admin, fresh).await;
    let (check, _) = typed(&stack, &mut conn, &anas, &phone, &phone.code(0)).await;
    let four_hours = 4 * 3600;
    assert!(matches!(check, Check::Locked(wait) if (four_hours - 60..=four_hours).contains(&wait)), "{check:?}");

    // A new password sets them back: the account's own, or the person's where the account has none of its own.
    let count = format!(
        "SELECT count(*) FROM auth_private.attempts WHERE kind = 'mfa_user' AND key IN ({key}, {key} || '\\x01'::bytea)"
    );
    let forgive = async |conn: &mut Conn, owner: Owner| {
        let (sql, params) = factors::forgive(owner);
        conn.execute(&sql, params).await.unwrap()
    };
    assert!(stack.scalar(&count).await > 20, "production's and the previews'");
    assert_eq!(forgive(&mut conn, Owner::Person(budi)).await, 0, "somebody else's");
    let own = "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($1, $2, 'hash')";
    sqlx::query(own).bind(p).bind(ana).execute(&mut admin).await.unwrap();
    assert_eq!(forgive(&mut conn, Owner::Person(ana)).await, 0, "the account has a password of its own");
    sql(&mut admin, "DELETE FROM auth_private.project_passwords").await;
    let rows = stack.scalar(&count).await as u64;
    assert_eq!(forgive(&mut conn, Owner::Person(ana)).await, rows);
    assert!(matches!(typed(&stack, &mut conn, &anas, &phone, &phone.code(0)).await.0, Check::Right(_)));
    typed(&stack, &mut conn, &anas, &phone, &phone.no_code()).await;
    assert_eq!(forgive(&mut conn, anas.owner).await, 1);

    // An address has twenty, whoever it tries.
    sql(&mut admin, "DELETE FROM auth_private.attempts").await;
    let far = Ask { address: "198.51.100.7".parse().unwrap(), ..anas };
    for n in 0..20 {
        let account = stack.account(p, &format!("u{n}@example.test")).await;
        let theirs = Ask { address: far.address, ..ask(Owner::Account { project: p, id: account }, None) };
        let device = enrol(&stack, &mut conn, &theirs, "").await;
        assert_eq!(typed(&stack, &mut conn, &theirs, &device, &device.no_code()).await.0, Check::Wrong, "{n}");
    }
    sql(&mut admin, fresh).await;
    let (check, _) = typed(&stack, &mut conn, &far, &tablet, &tablet.code(0)).await;
    assert!(matches!(check, Check::Locked(_)), "{check:?}");
    assert!(matches!(typed(&stack, &mut conn, &anas, &tablet, &tablet.code(0)).await.0, Check::Right(_)));

    // Whoever is gone has no second step, and no transaction stays open.
    let nobody = ask(Owner::Account { project: p, id: Uuid::now_v7() }, None);
    assert!(factors::look(&mut conn, &nobody).await.unwrap().is_none());
    conn.begin().await.unwrap();
    conn.commit().await.unwrap();
    drop(conn);
    admin.close().await.ok();
    stack.teardown().await;
}

/// The owner's row is locked before anything is read: of requests with one code at the same moment one passes, and of a
/// burst of guesses five are looked at.
#[tokio::test]
async fn at_the_same_moment_one_passes_and_five_are_looked_at() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let ana = stack.account(p, "ana@example.test").await;
    let mut first = conn(&stack).await;
    for whose in [Owner::Account { project: p, id: ana }, Owner::Person(ana)] {
        let ask = ask(whose, None);
        let device = enrol(&stack, &mut first, &ask, "phone").await;
        let (right, wrong) = (device.code(0), device.no_code());
        let (stack, ask, device) = (&stack, &ask, &device);
        let burst = async |code: &str, times: usize| -> Vec<Check> {
            join_all((0..times).map(|_| async move {
                let mut conn = conn(stack).await;
                typed(stack, &mut conn, ask, device, code).await.0
            }))
            .await
        };
        let checks = burst(&right, 12).await;
        assert_eq!(checks.iter().filter(|c| matches!(c, Check::Right(_))).count(), 1, "{whose:?}: {checks:?}");
        assert_eq!(checks.iter().filter(|c| **c == Check::Used).count(), 11, "{whose:?}: {checks:?}");
        let checks = burst(&wrong, 40).await;
        assert_eq!(checks.iter().filter(|c| **c == Check::Wrong).count(), 5, "{whose:?}: {checks:?}");
        assert_eq!(checks.iter().filter(|c| matches!(c, Check::Locked(_))).count(), 35, "{whose:?}: {checks:?}");
        // The address has its own count; the next owner starts anew.
        let mut admin = stack.admin().await;
        sql(&mut admin, "DELETE FROM auth_private.attempts").await;
        admin.close().await.ok();
    }
    drop(first);
    stack.teardown().await;
}

/// A session of `user`: at the API of the project `of`, or a single sign-on; with a chain of refresh tokens for each of
/// `chains`: its project, the kind of environment and the factor that it passed.
async fn session(
    admin: &mut PgConnection,
    user: Uuid,
    of: Option<Uuid>,
    chains: &[(Uuid, &str, Option<Uuid>)],
) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO auth_private.sessions (id, user_id, project_id, token_hash, expires_at) \
         VALUES ($1, $2, $3, sha256($1::text::bytea), now() + interval '1 day')",
    )
    .bind(id)
    .bind(user)
    .bind(of)
    .execute(&mut *admin)
    .await
    .unwrap();
    for (project, env, factor) in chains {
        sqlx::query(
            "INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                      project_id, scope, env, expires_at, step_factor, step_method, \
                                                      step_at) \
             SELECT k, k, sha256(k::text::bytea), $1, $2, 'client', $3, 'openid', $4, now() + interval '1 day', \
                    $5, CASE WHEN $5::uuid IS NOT NULL THEN 'totp' END, CASE WHEN $5::uuid IS NOT NULL THEN now() END \
               FROM gen_random_uuid() k",
        )
        .bind(user)
        .bind(id)
        .bind(project)
        .bind(env)
        .bind(factor)
        .execute(&mut *admin)
        .await
        .unwrap();
    }
    id
}

/// A code of a hosted sign-in that nobody has redeemed; returns its family.
async fn code(
    admin: &mut PgConnection,
    user: Uuid,
    session: Uuid,
    project: Uuid,
    env: &str,
    step: Option<Uuid>,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO auth_private.grants (code_hash, family_id, client_id, project_id, redirect_uri, code_challenge, \
                                          user_id, session_id, scope, env, expires_at, step_factor) \
         SELECT sha256(k::text::bytea), k, 'client', $3, 'https://shop.example.test/cb', repeat('a', 43), $1, $2, \
                'openid', $4, now() + interval '1 minute', $5 \
           FROM gen_random_uuid() k RETURNING family_id",
    )
    .bind(user)
    .bind(session)
    .bind(project)
    .bind(env)
    .bind(step)
    .fetch_one(admin)
    .await
    .unwrap()
}

/// The sessions, the chains as `(session, project, kind of environment)`, and the codes there are.
async fn left(admin: &mut PgConnection) -> (Vec<Uuid>, Vec<(Uuid, Uuid, String)>, Vec<Uuid>) {
    let sessions = "SELECT id FROM auth_private.sessions ORDER BY id";
    let chains = "SELECT session_id, project_id, env FROM auth_private.refresh_tokens ORDER BY 1, 2, 3";
    let codes = "SELECT family_id FROM auth_private.grants ORDER BY 1";
    (
        sqlx::query_scalar(sessions).fetch_all(&mut *admin).await.unwrap(),
        sqlx::query_as(chains).fetch_all(&mut *admin).await.unwrap(),
        sqlx::query_scalar(codes).fetch_all(&mut *admin).await.unwrap(),
    )
}

fn sorted<T: Ord>(items: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut items: Vec<T> = items.into_iter().collect();
    items.sort();
    items
}

/// A right code ends what got into the project without a factor of this very account, and nothing else; at a preview
/// nothing. When the last factor goes, whoever never passed one goes too.
#[tokio::test]
async fn a_right_code_ends_what_got_in_without_one() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (q, _) = app.create_project(&owner.auth, owner.workspace_id, "Blog").await;
    let (ana, budi) = (stack.account(p, "ana@example.test").await, stack.account(p, "budi@example.test").await);
    stack.join(q, &[ana]).await;
    let mut admin = stack.admin().await;
    let mut conn = conn(&stack).await;
    let account = Owner::Account { project: p, id: ana };
    let own = enrol(&stack, &mut conn, &ask(account, None), "phone").await;
    let at_q = enrol(&stack, &mut conn, &ask(Owner::Account { project: q, id: ana }, None), "phone").await;
    let persons = enrol(&stack, &mut conn, &ask(Owner::Person(ana), None), "phone").await;
    for (whose, device) in
        [(account, &own), (Owner::Account { project: q, id: ana }, &at_q), (Owner::Person(ana), &persons)]
    {
        let (check, ended) = typed(&stack, &mut conn, &ask(whose, None), device, &device.code(0)).await;
        assert!(matches!(check, Check::Right(_)), "{whose:?}: {check:?}");
        assert!(ended.is_empty(), "{ended:?}");
    }
    let late = enrol(&stack, &mut conn, &ask(account, None), "left open").await;
    let removed = Uuid::now_v7();

    let live = "production";
    let asking = session(&mut admin, ana, Some(p), &[(p, live, None)]).await;
    let waiting = session(&mut admin, ana, Some(p), &[(p, live, None)]).await;
    let passed = session(&mut admin, ana, Some(p), &[(p, live, Some(own.id))]).await;
    let with_removed = session(&mut admin, ana, Some(p), &[(p, live, Some(removed))]).await;
    let at_preview = session(&mut admin, ana, Some(p), &[(p, "preview", None)]).await;
    let empty = session(&mut admin, ana, Some(p), &[]).await;
    let single = session(&mut admin, ana, None, &[(p, live, Some(persons.id)), (q, live, Some(persons.id))]).await;
    let both = session(&mut admin, ana, None, &[(p, live, Some(own.id)), (p, "preview", None)]).await;
    let elsewhere = session(&mut admin, ana, Some(q), &[(q, live, None)]).await;
    let budis = session(&mut admin, budi, Some(p), &[(p, live, None)]).await;
    code(&mut admin, ana, single, p, live, None).await;
    code(&mut admin, ana, single, p, "preview", Some(persons.id)).await;
    let kept_codes = sorted([
        code(&mut admin, ana, single, p, live, Some(own.id)).await,
        code(&mut admin, ana, single, q, live, None).await,
        code(&mut admin, budi, budis, p, live, None).await,
    ]);

    // Whether the step of a session counts for a call: with a factor of this account that is there, here.
    let step = async |conn: &mut Conn, session: Uuid, preview: bool| -> (bool, bool) {
        let ask = Ask { preview: preview.then(Uuid::now_v7), ..ask(account, Some(session)) };
        let look: Look = factors::look(conn, &ask).await.unwrap().unwrap();
        conn.rollback().await.unwrap();
        (look.passed(), look.passed_recently())
    };
    assert_eq!(step(&mut conn, passed, false).await, (true, true));
    assert_eq!(step(&mut conn, passed, true).await, (false, false), "production's step at a preview");
    assert_eq!(step(&mut conn, both, false).await, (true, true));
    assert_eq!(step(&mut conn, both, true).await, (false, false));
    for (no, why) in [
        (waiting, "it never passed"),
        (with_removed, "its factor is gone"),
        (single, "the person's step"),
        (budis, "another account's session"),
        (empty, "no chain"),
    ] {
        assert_eq!(step(&mut conn, no, false).await, (false, false), "{why}");
    }
    let older = "UPDATE auth_private.refresh_tokens SET step_at = now() - interval '11 minutes' WHERE session_id = ";
    sql(&mut admin, &format!("{older}'{passed}'")).await;
    assert_eq!(step(&mut conn, passed, false).await, (true, false), "it counts and is not recent");
    let rotated = "UPDATE auth_private.refresh_tokens SET rotated_at = now() WHERE session_id = ";
    sql(&mut admin, &format!("{rotated}'{both}' AND env = 'production'")).await;
    assert_eq!(step(&mut conn, both, false).await, (false, false), "the chain has gone on");
    sql(&mut admin, "UPDATE auth_private.refresh_tokens SET rotated_at = NULL").await;

    // At a preview: the time step is used up, the time of the use written, and nothing else.
    let everything = "SELECT jsonb_build_array( \
        (SELECT jsonb_agg(to_jsonb(f) - 'last_step' - 'last_used_at' ORDER BY f.id) FROM auth_private.factors f), \
        (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.user_id, c.project_id) FROM auth.consents c), \
        (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.id) FROM auth.users u), \
        (SELECT jsonb_agg(to_jsonb(s) ORDER BY s.id) FROM auth_private.sessions s), \
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM auth_private.refresh_tokens t), \
        (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.code_hash) FROM auth_private.grants g))";
    let snapshot =
        async |admin: &mut PgConnection| -> Value { sqlx::query_scalar(everything).fetch_one(admin).await.unwrap() };
    sql(&mut admin, "UPDATE auth_private.factors SET last_step = 0, before_proof = (project_id IS NOT NULL)").await;
    let before = snapshot(&mut admin).await;
    let preview = Ask { preview: Some(Uuid::now_v7()), ..ask(account, Some(at_preview)) };
    let used = own.code(0);
    assert!(matches!(typed(&stack, &mut conn, &preview, &own, &used).await.0, Check::Right(_)));
    assert_eq!(snapshot(&mut admin).await, before);
    let production = ask(account, Some(asking));
    let (check, _) = typed(&stack, &mut conn, &production, &own, &used).await;
    assert_eq!(check, Check::Used, "a code that a preview has seen is spent");

    // In production.
    let (check, ended) = typed(&stack, &mut conn, &production, &own, &own.code(1)).await;
    assert!(matches!(check, Check::Right(_)), "{check:?}");
    let (sessions, chains, codes) = left(&mut admin).await;
    assert_eq!(sessions, sorted([asking, passed, single, both, elsewhere, budis]));
    let live = live.to_owned();
    assert_eq!(
        chains,
        sorted([
            (passed, p, live.clone()),
            (single, q, live.clone()),
            (both, p, live.clone()),
            (elsewhere, q, live.clone()),
            (budis, p, live),
        ])
    );
    assert_eq!(codes, kept_codes);
    let told = |rows: Vec<Value>| sorted(rows.iter().map(Value::to_string));
    let gone = |id: Uuid, env: Option<&str>| json!({ "id": id, "project": p, "env": env });
    assert_eq!(
        told(ended),
        told(vec![
            gone(waiting, None),
            gone(with_removed, None),
            gone(at_preview, None),
            gone(empty, None),
            gone(single, Some("production")),
            gone(both, Some("preview")),
        ]),
        "what ended is told, but not of the session that asked: its calls that are under way go on"
    );
    let factors_left = "SELECT array_agg(id ORDER BY id) FROM auth_private.factors";
    let kept: Vec<Uuid> = sqlx::query_scalar(factors_left).fetch_one(&mut admin).await.unwrap();
    assert_eq!(kept, sorted([own.id, at_q.id, persons.id]), "without {}", late.id);
    let marked: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM auth_private.factors WHERE before_proof")
        .fetch_all(&mut admin)
        .await
        .unwrap();
    assert_eq!(marked, [at_q.id], "whoever passed it has it");

    // The last factor goes, and the recovery codes with it.
    let look = factors::look(&mut conn, &production).await.unwrap().unwrap();
    let (codes, writes) = RecoveryCodes::new(account, &look, "Recovery codes").unwrap();
    let _ = writes.commit(&mut conn).await.unwrap();
    let chain = [(p, "production", None)];
    let still_waiting = session(&mut admin, ana, Some(p), &chain).await;
    let look = factors::look(&mut conn, &production).await.unwrap().unwrap();
    assert_eq!(look.go_with(own.id), [own.id, codes.factor]);
    let (results, ended) = factors::remove(&production, &look, own.id).commit(&mut conn).await.unwrap();
    assert!(!ended.is_empty());
    assert_eq!(rows::<Value>(&results[results.len() - 2]).unwrap(), [gone(still_waiting, None)]);
    let (sessions, chains, _) = left(&mut admin).await;
    assert_eq!(sessions, sorted([asking, passed, single, both, elsewhere, budis]));
    assert_eq!(chains.len(), 5, "whoever had passed goes on, without the level: {chains:?}");
    let kept: Vec<Uuid> = sqlx::query_scalar(factors_left).fetch_one(&mut admin).await.unwrap();
    assert_eq!(kept, sorted([at_q.id, persons.id]));
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.recovery_codes").await, 0);
    drop(conn);
    admin.close().await.ok();
    stack.teardown().await;
}

/// A challenge is answered by its session, for its factor, at its address, five minutes long and five times. A recovery
/// code is used up; wrong ones count for the session, and those of an authenticator do not stand in its way.
#[tokio::test]
async fn a_challenge_is_the_sessions_and_a_recovery_code_is_used_up() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (ana, budi) = (stack.account(p, "ana@example.test").await, stack.account(p, "budi@example.test").await);
    let mut admin = stack.admin().await;
    let mut conn = conn(&stack).await;
    let account = Owner::Account { project: p, id: ana };
    let one = session(&mut admin, ana, Some(p), &[]).await;
    let two = session(&mut admin, ana, Some(p), &[]).await;
    let (first, second) = (ask(account, Some(one)), ask(account, Some(two)));
    let phone = enrol(&stack, &mut conn, &first, "phone").await;
    let tablet = enrol(&stack, &mut conn, &first, "tablet").await;
    let person = enrol(&stack, &mut conn, &ask(Owner::Person(ana), None), "phone").await;
    let budis = enrol(&stack, &mut conn, &ask(Owner::Account { project: p, id: budi }, None), "phone").await;
    let new = async |conn: &mut Conn, ask: &Ask, factor: Uuid| -> (Uuid, Option<Kind>, bool) {
        let id = Uuid::now_v7();
        let made = factors::challenge(conn, ask, factor, id).await.unwrap().unwrap();
        assert!(made.live && !made.banned);
        if let Some(at) = made.expires_at {
            let left = at - i64::try_from(totp::now_unix()).unwrap();
            assert!((290..=300).contains(&left), "{left}");
        }
        (id, made.kind, made.expires_at.is_some())
    };
    // Not for a factor of the person, of somebody else or of nobody, all alike; and at a preview only once verified.
    for no in [person.id, budis.id, Uuid::now_v7()] {
        assert_eq!(new(&mut conn, &first, no).await.1, None);
    }
    let preview = Ask { preview: Some(Uuid::now_v7()), ..first };
    let (_, kind, made) = new(&mut conn, &preview, phone.id).await;
    assert_eq!((kind, made), (Some(Kind::Totp), false));
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.challenges").await, 0);
    let asked = format!("SELECT count(last_challenged_at) FROM auth_private.factors WHERE id = '{}'", phone.id);
    assert_eq!(stack.scalar(&asked).await, 0);

    let (challenge, _, made) = new(&mut conn, &first, phone.id).await;
    assert!(made);
    assert_eq!(stack.scalar(&asked).await, 1);
    let shown = "SELECT count(*) FROM auth.consents WHERE factors -> 0 ->> 'last_challenged_at' IS NOT NULL";
    assert_eq!(stack.scalar(shown).await, 1);
    let found = async |conn: &mut Conn, ask: Ask, factor: Uuid| -> Option<(bool, bool)> {
        let ask = Ask { challenge: Some((challenge, factor)), ..ask };
        let look = factors::look(conn, &ask).await.unwrap().unwrap();
        conn.rollback().await.unwrap();
        look.challenge.map(|c| (c.expired, c.over()))
    };
    assert_eq!(found(&mut conn, first, phone.id).await, Some((false, false)));
    assert_eq!(found(&mut conn, second, phone.id).await, None, "another session");
    assert_eq!(found(&mut conn, first, tablet.id).await, None, "another factor");
    assert_eq!(found(&mut conn, preview, phone.id).await, None, "at a preview");
    let answer = Ask { challenge: Some((challenge, phone.id)), ..first };
    let elsewhere = Ask { challenge: Some((challenge, phone.id)), ..second };
    factors::look(&mut conn, &elsewhere).await.unwrap().unwrap();
    factors::wrong(&mut conn, &elsewhere, Kind::Totp).await.unwrap();
    for n in 1..=5 {
        assert_eq!(found(&mut conn, first, phone.id).await, Some((false, false)), "{n}");
        factors::look(&mut conn, &answer).await.unwrap().unwrap();
        factors::wrong(&mut conn, &answer, Kind::Totp).await.unwrap();
    }
    assert_eq!(found(&mut conn, first, phone.id).await, Some((false, true)), "five wrong ones end it");
    sql(&mut admin, "UPDATE auth_private.challenges SET attempts = 0, expires_at = now()").await;
    assert_eq!(found(&mut conn, first, phone.id).await, Some((true, false)));
    sql(&mut admin, "UPDATE auth_private.challenges SET expires_at = now() + interval '1 minute'").await;
    sql(&mut admin, "DELETE FROM auth_private.attempts").await;
    assert!(matches!(typed(&stack, &mut conn, &answer, &phone, &phone.code(0)).await.0, Check::Right(_)));
    assert_eq!(found(&mut conn, first, phone.id).await, None, "answered");
    // The other session had not passed, so it ended; another one begins.
    assert!(factors::look(&mut conn, &second).await.unwrap().unwrap().session.is_none());
    conn.rollback().await.unwrap();
    let second = ask(account, Some(session(&mut admin, ana, Some(p), &[]).await));
    // Ten at a time and session: the oldest goes.
    let mut made = Vec::new();
    for _ in 0..12 {
        made.push(new(&mut conn, &first, phone.id).await.0);
    }
    let others = new(&mut conn, &second, phone.id).await.0;
    let live: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM auth_private.challenges ORDER BY id").fetch_all(&mut admin).await.unwrap();
    assert_eq!(live, sorted(made[2..].iter().copied().chain([others])));
    // Verified now, a preview may ask for it, and writes nothing of it.
    let before = "SELECT coalesce(max(last_challenged_at)::text, '') FROM auth_private.factors".to_owned();
    let at = stack.text(before.clone()).await;
    assert!(new(&mut conn, &preview, phone.id).await.2);
    assert_eq!(stack.text(before).await, at);

    // Recovery codes: ten, each once, however it is typed.
    let look = factors::look(&mut conn, &first).await.unwrap().unwrap();
    let (set, writes) = RecoveryCodes::new(account, &look, "Recovery codes").unwrap();
    let _ = writes.commit(&mut conn).await.unwrap();
    assert_eq!(set.codes.iter().collect::<std::collections::BTreeSet<_>>().len(), 10);
    assert!(!new(&mut conn, &first, set.factor).await.2, "nobody is asked for one");
    let recover = async |conn: &mut Conn, ask: &Ask, code: &str| -> (Check, usize) {
        let look = factors::look(conn, ask).await.unwrap().unwrap();
        let check = look.check_recovery(code);
        match &check {
            Check::Right(proof) => {
                let _ = factors::passed(ask, &look, proof).commit(conn).await.unwrap();
            }
            Check::Wrong => {
                assert!(!factors::wrong(conn, ask, Kind::RecoveryCode).await.unwrap(), "that is no password known");
            }
            Check::Used | Check::Locked(_) => conn.rollback().await.unwrap(),
        }
        (check, look.codes_left())
    };
    let (check, there) = recover(&mut conn, &second, &set.codes[0].to_uppercase().replace('-', " ")).await;
    assert!(matches!(check, Check::Right(_)), "{check:?}");
    assert_eq!(there, 10);
    let one = session(&mut admin, ana, Some(p), &[]).await;
    let first = ask(account, Some(one));
    assert_eq!(recover(&mut conn, &first, &set.codes[0]).await, (Check::Wrong, 9), "used up");
    // Locked for an authenticator's codes, the account still takes a recovery code.
    let lock = "INSERT INTO auth_private.attempts (kind, key) \
                SELECT 'mfa_user', uuid_send(project_id) || uuid_send(user_id) \
                  FROM auth.consents, generate_series(1, 5)";
    sql(&mut admin, lock).await;
    assert!(matches!(typed(&stack, &mut conn, &first, &phone, &phone.code(1)).await.0, Check::Locked(_)));
    let (check, _) = recover(&mut conn, &first, &set.codes[1]).await;
    assert!(matches!(check, Check::Right(_)), "{check:?}");
    // Five wrong ones in a session lock them there, and only there.
    for _ in 0..4 {
        assert_eq!(recover(&mut conn, &first, "aaaa-aaaa-aaaa-aaaa").await.0, Check::Wrong);
    }
    let locked = recover(&mut conn, &first, &set.codes[2]).await.0;
    assert!(matches!(locked, Check::Locked(_)), "{locked:?}");
    let two = session(&mut admin, ana, Some(p), &[]).await;
    let (check, _) = recover(&mut conn, &ask(account, Some(two)), &set.codes[2]).await;
    assert!(matches!(check, Check::Right(_)), "{check:?}");
    // Of two requests with one code at once, one passes.
    let (site, code) = (&stack, &set.codes[3]);
    let checks = join_all((0..6).map(|_| async {
        let mut conn = connect(&site.app.state, site.owner.workspace_id).await.unwrap();
        recover(&mut conn, &ask(account, Some(two)), code).await.0
    }))
    .await;
    assert_eq!(checks.iter().filter(|c| matches!(c, Check::Right(_))).count(), 1, "{checks:?}");
    // A new set: the same factor, and none of the old codes.
    sql(&mut admin, "DELETE FROM auth_private.attempts").await;
    let look = factors::look(&mut conn, &first).await.unwrap().unwrap();
    let (again, writes) = RecoveryCodes::new(account, &look, "another name").unwrap();
    let _ = writes.commit(&mut conn).await.unwrap();
    assert_eq!(again.factor, set.factor);
    let three = ask(account, Some(session(&mut admin, ana, Some(p), &[]).await));
    assert_eq!(recover(&mut conn, &three, &set.codes[4]).await, (Check::Wrong, 10));
    assert!(matches!(recover(&mut conn, &three, &again.codes[4]).await.0, Check::Right(_)));
    let name = format!("SELECT name FROM auth_private.factors WHERE id = '{}'", set.factor);
    assert_eq!(stack.text(name).await, "Recovery codes");
    // Neither a secret nor a code is anywhere in clear.
    let kept = "SELECT concat((SELECT jsonb_agg(to_jsonb(f)) FROM auth_private.factors f), \
                              (SELECT jsonb_agg(to_jsonb(c)) FROM auth_private.recovery_codes c), \
                              (SELECT jsonb_agg(to_jsonb(ch)) FROM auth_private.challenges ch), \
                              (SELECT jsonb_agg(to_jsonb(c)) FROM auth.consents c))";
    let kept = stack.text(kept.to_owned()).await;
    let hex = data_encoding::HEXLOWER.encode(&phone.secret);
    for clear in [hex, totp::encode_secret(&phone.secret), again.codes[5].clone(), again.codes[5].replace('-', "")] {
        assert!(!kept.contains(&clear), "{clear}");
    }
    drop(conn);
    admin.close().await.ok();
    stack.teardown().await;
}
