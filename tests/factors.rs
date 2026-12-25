//! The second step (auth.md "Phase B: the second step"): a code passes once, how often somebody may guess, and what
//! ends when a factor is passed or removed.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use browser::Browser;
use common::stack::{HOST, Stack, api_host};
use futures_util::future::join_all;
use http::{Method, StatusCode};
use oxarium_backend::enduser::factors::{self, Answers, Ask, Check, Enrolment, Kind, Look, Owner, RecoveryCodes};
use oxarium_backend::enduser::flow::token_hash;
use oxarium_backend::enduser::relay::relay_workspace;
use oxarium_backend::enduser::{connect, store};
use oxarium_backend::password::PasswordService;
use oxarium_backend::totp;
use oxarium_backend::wsdb::{Conn, rows};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use two_projects::{Answer, EMAIL, Site, captured_logs, claims_of, github_site, site};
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
    Ask { owner, session, preview: None, address: "192.0.2.1".parse().unwrap(), answers: None }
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
            let results = factors::passed(ask, &look, proof).commit(conn).await.unwrap().results;
            if ask.preview.is_none() && matches!(ask.owner, Owner::Account { .. }) {
                ended = rows(&results[results.len() - 2]).unwrap();
            }
        }
        Check::Wrong => {
            factors::wrong(conn, ask, Kind::Totp).await.unwrap();
        }
        Check::Used | Check::Slow(_) | Check::Locked { .. } => conn.rollback().await.unwrap(),
    }
    (check, ended)
}

async fn sql(admin: &mut PgConnection, sql: &str) -> u64 {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(admin).await.unwrap().rows_affected()
}

/// Codes pass once, over all sessions; wrong ones are counted for the account over all its factors, and apart for
/// previews, addresses and other accounts. Only time and its own new password set them back.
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
        assert!(matches!(check, Check::Locked { limit: "mfa_user", wait: 880..=900 }), "{check:?}");
    }
    // Neither another account nor a preview is touched by it, nor the other way around.
    assert!(matches!(typed(&stack, &mut conn, &budis, &budis_phone, &budis_phone.code(0)).await.0, Check::Right(_)));
    let preview = Ask { preview: Some(Uuid::now_v7()), ..anas };
    for _ in 0..5 {
        assert_eq!(typed(&stack, &mut conn, &preview, &phone, &phone.no_code()).await.0, Check::Wrong);
    }
    let locked = typed(&stack, &mut conn, &preview, &phone, &phone.code(0)).await.0;
    assert!(matches!(locked, Check::Locked { .. }), "previews have one count: {locked:?}");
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
    let Check::Locked { wait, .. } = check else { panic!("{check:?}") };
    assert!((four_hours - 60..=four_hours).contains(&wait), "{wait}");

    // The account's new password sets them back. The person's does not: with the mailbox alone somebody sets that one.
    let count = format!(
        "SELECT count(*) FROM auth_private.attempts WHERE kind = 'mfa_user' AND key IN ({key}, {key} || '\\x01'::bytea)"
    );
    let forgive = async |conn: &mut Conn, owner: Owner| {
        let (sql, params) = factors::forgive(owner);
        conn.execute(&sql, params).await.unwrap()
    };
    let there = u64::try_from(stack.scalar(&count).await).unwrap();
    assert!(there > 20, "production's and the previews'");
    assert_eq!(forgive(&mut conn, Owner::Person(ana)).await, 0, "the person's own step has no wrong codes");
    assert_eq!(forgive(&mut conn, budis.owner).await, 0, "somebody else's");
    assert_eq!(forgive(&mut conn, anas.owner).await, there);
    assert!(matches!(typed(&stack, &mut conn, &anas, &phone, &phone.code(0)).await.0, Check::Right(_)));
    let person = ask(Owner::Person(ana), None);
    let persons = enrol(&stack, &mut conn, &person, "phone").await;
    typed(&stack, &mut conn, &person, &persons, &persons.no_code()).await;
    typed(&stack, &mut conn, &anas, &phone, &phone.no_code()).await;
    assert_eq!(forgive(&mut conn, person.owner).await, 1, "each has its own");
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
    assert!(matches!(check, Check::Locked { limit: "mfa_address", .. }), "{check:?}");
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
        assert_eq!(checks.iter().filter(|c| matches!(c, Check::Locked { .. })).count(), 35, "{whose:?}: {checks:?}");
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
    let removed = factors::remove(&production, &look, own.id).commit(&mut conn).await.unwrap();
    assert!(!removed.ended.is_empty());
    assert_eq!(rows::<Value>(&removed.results[removed.results.len() - 2]).unwrap(), [gone(still_waiting, None)]);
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
        let ask = Ask { answers: Some(Answers::Challenge(challenge, factor)), ..ask };
        let look = factors::look(conn, &ask).await.unwrap().unwrap();
        conn.rollback().await.unwrap();
        look.challenge.map(|c| (c.expired, c.over()))
    };
    assert_eq!(found(&mut conn, first, phone.id).await, Some((false, false)));
    assert_eq!(found(&mut conn, second, phone.id).await, None, "another session");
    assert_eq!(found(&mut conn, first, tablet.id).await, None, "another factor");
    assert_eq!(found(&mut conn, preview, phone.id).await, None, "at a preview");
    let answers = Some(Answers::Challenge(challenge, phone.id));
    let (answer, elsewhere) = (Ask { answers, ..first }, Ask { answers, ..second });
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
            Check::Used | Check::Slow(_) | Check::Locked { .. } => conn.rollback().await.unwrap(),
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
    assert!(matches!(typed(&stack, &mut conn, &first, &phone, &phone.code(1)).await.0, Check::Locked { .. }));
    let (check, _) = recover(&mut conn, &first, &set.codes[1]).await;
    assert!(matches!(check, Check::Right(_)), "{check:?}");
    // Five wrong ones in a session lock them there, and only there.
    for _ in 0..4 {
        assert_eq!(recover(&mut conn, &first, "aaaa-aaaa-aaaa-aaaa").await.0, Check::Wrong);
    }
    let locked = recover(&mut conn, &first, &set.codes[2]).await.0;
    assert!(matches!(locked, Check::Locked { .. }), "{locked:?}");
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

// ------------------------------------------------------------------ the calls of an app

/// The factors' calls for recovery codes.
const CODES: &str = "/factors/recovery-codes";
const PREVIEW: &str = "/preview/pr-7";
const NEW_PASSWORD: &str = "violet lantern orbit seven";

impl Site {
    async fn sql(&self, text: &str) -> u64 {
        let mut admin = self.stack.admin().await;
        let rows = sql(&mut admin, text).await;
        admin.close().await.ok();
        rows
    }

    /// Every authenticator may pass once more with the code that it shows.
    async fn forget_steps(&self) {
        self.sql("UPDATE auth_private.factors SET last_step = 0").await;
    }

    /// Settings of A's calls.
    async fn set(&self, api_auth: Value) {
        let (app, owner) = (&self.stack.app, &self.stack.owner);
        let path = format!("/v1/projects/{}/auth", self.a_id);
        app.patch(&path, &owner.auth, json!({ "api_auth": api_auth })).await.assert(StatusCode::OK, "");
    }

    /// A call of A's server for the account in `path`.
    async fn by_key(&self, method: Method, path: &str) -> Answer {
        let (path, key) = (format!("/auth/v1/admin/users/{path}"), [("apikey", self.a_secret.as_str())]);
        self.call(&api_host(&self.a), method, &path, &key, None).await
    }

    /// The events of all accounts whose kind is like `kind`, each with its way and who did it, sorted.
    async fn events(&self, kind: &str) -> String {
        let sql = "SELECT coalesce(string_agg(e, ', ' ORDER BY e), '') \
                     FROM (SELECT concat_ws(' ', kind, data ->> 'way', data ->> 'by') AS e \
                             FROM auth_private.account_events WHERE kind LIKE '{kind}') events";
        self.stack.text(sql.replace("{kind}", kind)).await
    }

    /// The audit log of `action`: whose account it was and what it says, oldest first.
    async fn audit(&self, action: &str) -> Vec<(String, Value)> {
        sqlx::query_as("SELECT resource_id, metadata FROM audit_events WHERE action = $1 ORDER BY occurred_at, id")
            .bind(action)
            .fetch_all(&self.stack.app.state.db)
            .await
            .unwrap()
    }

    /// The mails about the second step that the person got: their subjects, the newest last.
    fn told(&self) -> Vec<String> {
        let ours = ["authenticator app", "ecovery code", "Wrong codes"];
        let mails = self.stack.app.state.mailer.captured().into_iter();
        mails.filter(|m| m.to == EMAIL && ours.iter().any(|o| m.subject.contains(o))).map(|m| m.subject).collect()
    }
}

/// A session at the API of A, with the tokens that whoever opened it holds.
struct Session<'a> {
    site: &'a Site,
    /// `/preview/<name>` of a preview, empty for production.
    prefix: &'a str,
    access: String,
    refresh: String,
}

impl<'a> Session<'a> {
    fn of(site: &'a Site, prefix: &'a str, answer: &Answer) -> Self {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        let token = |name: &str| answer.body[name].as_str().unwrap().to_owned();
        Self { site, prefix, access: token("access_token"), refresh: token("refresh_token") }
    }

    /// A sign-in with the password.
    async fn at(site: &'a Site, prefix: &'a str) -> Self {
        Self::of(site, prefix, &site.sign_in(&site.a, prefix).await)
    }

    async fn new(site: &'a Site) -> Self {
        Self::at(site, "").await
    }

    /// A sign-in with a password that was set since.
    async fn with(site: &'a Site, password: &str) -> Self {
        let (path, key) = ("/auth/v1/token?grant_type=password", [("apikey", site.a.as_str())]);
        let body = json!({ "email": EMAIL, "password": password });
        Self::of(site, "", &site.call(&api_host(&site.a), Method::POST, path, &key, Some(body)).await)
    }

    /// A sign-in with a mailed code.
    async fn by_mail(site: &'a Site) -> Self {
        let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
        let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": EMAIL }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let body = json!({ "email": EMAIL, "token": site.mail(EMAIL).0, "type": "email" });
        Self::of(site, "", &site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(body)).await)
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let (key, bearer) = (self.site.a.as_str(), format!("Bearer {}", self.access));
        let path = format!("{}/auth/v1{path}", self.prefix);
        let headers = [("apikey", key), ("authorization", bearer.as_str())];
        self.site.call(&api_host(key), method, &path, &headers, body).await
    }

    async fn post(&self, path: &str, body: Value) -> Answer {
        self.call(Method::POST, path, Some(body)).await
    }

    /// The user object, asked for now.
    async fn user(&self) -> Value {
        let r = self.call(Method::GET, "/user", None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    fn level(&self) -> String {
        level(&self.access)
    }

    /// Its id.
    fn id(&self) -> String {
        claims_of(&self.access)["session_id"].as_str().unwrap().to_owned()
    }

    /// Goes on with the refresh token.
    async fn refresh(&mut self) -> Answer {
        let r = self.site.refresh(&self.site.a, self.prefix, &self.refresh).await;
        if r.status == StatusCode::OK {
            *self = Self::of(self.site, self.prefix, &r);
        }
        r
    }

    async fn enroll(&self, name: &str) -> Device {
        let r = self.post("/factors", json!({ "factor_type": "totp", "friendly_name": name })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        Device { id: id_of(&r), secret: totp::decode_secret(r.body["totp"]["secret"].as_str().unwrap()).unwrap() }
    }

    async fn challenge(&self, device: &Device) -> Uuid {
        let r = self.post(&format!("/factors/{}/challenge", device.id), json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        id_of(&r)
    }

    async fn verify(&self, device: &Device, challenge: Uuid, code: &str) -> Answer {
        let body = json!({ "challenge_id": challenge, "code": code });
        self.post(&format!("/factors/{}/verify", device.id), body).await
    }

    /// Answers a new challenge with `code`. With a right one it goes on with the tokens of the answer.
    async fn answer(&mut self, device: &Device, code: &str) -> Answer {
        let r = self.verify(device, self.challenge(device).await, code).await;
        if r.status == StatusCode::OK {
            *self = Self::of(self.site, self.prefix, &r);
        }
        r
    }

    /// Passes `device` with the code that it shows, whether or not that one was used.
    async fn pass(&mut self, device: &Device) {
        self.site.forget_steps().await;
        let r = self.answer(device, &device.code(0)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert!(self.level().starts_with("aal2 totp "), "{}", self.level());
    }

    /// Ten recovery codes.
    async fn codes(&self) -> Vec<String> {
        let r = self.post(CODES, json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        codes_of(&r)
    }
}

/// What an access token says: the level, and the methods from the newest on.
fn level(access: &str) -> String {
    let claims = claims_of(access);
    let methods = claims["amr"].as_array().unwrap().iter().map(|method| method["method"].as_str().unwrap());
    std::iter::once(claims["aal"].as_str().unwrap()).chain(methods).collect::<Vec<_>>().join(" ")
}

/// How a call was refused: its status and its code.
fn refused(r: &Answer) -> String {
    format!("{} {}", r.status.as_u16(), r.body["code"].as_str().unwrap_or(&r.text))
}

fn id_of(r: &Answer) -> Uuid {
    r.body["id"].as_str().unwrap().parse().unwrap()
}

fn codes_of(r: &Answer) -> Vec<String> {
    r.body["codes"].as_array().unwrap().iter().map(|code| code.as_str().unwrap().to_owned()).collect()
}

fn keys(object: &Value) -> Vec<&str> {
    sorted(object.as_object().unwrap().keys().map(String::as_str))
}

/// `mfa.enroll`, `challenge`, `verify` and `unenroll` as supabase-js makes them: what they answer, what the tokens say
/// before and after, and what the user object shows. No refresh token from before the step ever becomes `aal2`.
#[tokio::test]
async fn an_app_adds_passes_and_removes_a_second_step() {
    let site = site().await;
    let mut session = Session::new(&site).await;
    assert_eq!(session.level(), "aal1 password");
    assert_eq!(session.user().await.get("factors"), None, "without any the key is missing");
    let claim = |session: &Session<'_>| claims_of(&session.access).get("factors").cloned();
    assert_eq!(claim(&session), None);

    let r = session.post("/factors", json!({ "factor_type": "totp", "friendly_name": "phone" })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(keys(&r.body), ["friendly_name", "id", "totp", "type"]);
    assert_eq!((&r.body["type"], &r.body["friendly_name"]), (&json!("totp"), &json!("phone")));
    let added = &r.body["totp"];
    assert_eq!(keys(added), ["qr_code", "secret", "uri"]);
    let (picture, secret) = (added["qr_code"].as_str().unwrap(), added["secret"].as_str().unwrap());
    // supabase-js makes an address of it (`data:image/svg+xml;utf-8,…`), which a `#` would end.
    assert!(picture.starts_with("<svg") && !picture.contains('#'), "{picture}");
    let uri = |issuer: &str, secret: &str| {
        let who = format!("{issuer}:{EMAIL}");
        format!("otpauth://totp/{who}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30")
    };
    assert_eq!(added["uri"], uri("Shop", secret));
    let phone = Device { id: id_of(&r), secret: totp::decode_secret(secret).unwrap() };
    let r = session.post("/factors", json!({ "factor_type": "totp", "issuer": "Kopi & Co" })).await;
    assert_eq!(r.body["totp"]["uri"], uri("Kopi%20%26%20Co", r.body["totp"]["secret"].as_str().unwrap()));

    let user = session.user().await;
    let shown = &user["factors"][0];
    let all =
        ["created_at", "factor_type", "friendly_name", "id", "last_challenged_at", "phone", "status", "updated_at"];
    assert_eq!(keys(shown), all);
    assert_eq!((&shown["id"], &shown["factor_type"]), (&json!(phone.id), &json!("totp")));
    assert_eq!((&shown["friendly_name"], &shown["status"]), (&json!("phone"), &json!("unverified")));

    let r = session.post(&format!("/factors/{}/challenge", phone.id), json!({})).await;
    assert_eq!(keys(&r.body), ["expires_at", "id", "type"], "{}", r.text);
    let left = r.body["expires_at"].as_i64().unwrap() - i64::try_from(totp::now_unix()).unwrap();
    assert!((290..=300).contains(&left) && r.body["type"] == "totp", "{}", r.text);
    assert_eq!(refused(&session.answer(&phone, &phone.no_code()).await), "422 mfa_verification_failed");

    // A token that was used a moment ago, the one after it, and the access token of before.
    let used = session.refresh.clone();
    assert_eq!(session.refresh().await.status, StatusCode::OK);
    assert_eq!((session.level(), claim(&session)), ("aal1 password".to_owned(), None), "it guards nothing yet");
    let (latest, access) = (session.refresh.clone(), session.access.clone());
    let r = session.answer(&phone, &phone.code(0)).await;
    assert_eq!(keys(&r.body), ["access_token", "expires_at", "expires_in", "refresh_token", "token_type", "user"]);
    assert_eq!(session.level(), "aal2 totp password");
    // For policies that ask for `aal2` only from those who have a second step: also a session that did not pass it.
    let named = Some(json!([{ "id": phone.id, "factor_type": "totp" }]));
    assert_eq!((claim(&session), claim(&Session::new(&site).await)), (named.clone(), named));
    let factors = r.body["user"]["factors"].as_array().unwrap();
    assert_eq!(factors.len(), 1, "one that is not verified goes: {factors:?}");
    assert_eq!((&factors[0]["id"], &factors[0]["status"]), (&json!(phone.id), &json!("verified")));
    let (before, after) = (claims_of(&access), claims_of(&session.access));
    for same in ["sub", "session_id", "sid", "client_id", "scope", "env", "iss", "aud", "email"] {
        assert_eq!(after[same], before[same], "{same}");
    }
    for old in [&used, &latest] {
        assert_eq!(refused(&site.refresh(&site.a, "", old).await), "400 refresh_token_not_found");
    }
    let r = site.get_user(&site.a, "", &access).await;
    assert_eq!(r.status, StatusCode::OK, "calls that are under way go on: {}", r.text);
    for _ in 0..2 {
        let r = session.refresh().await;
        assert_eq!(r.body["user"]["factors"][0]["status"], "verified", "{}", r.text);
        assert_eq!(session.level(), "aal2 totp password");
    }

    // The project's server sees them at the account, and as at GoTrue not in the list.
    let host = api_host(&site.a);
    let secret_key = format!("Bearer {}", site.a_secret);
    let admin = [("apikey", site.a_secret.as_str()), ("authorization", secret_key.as_str())];
    let path = format!("/auth/v1/admin/users/{}", after["sub"].as_str().unwrap());
    let r = site.call(&host, Method::GET, &path, &admin, None).await;
    assert_eq!(r.body["factors"][0]["id"], json!(phone.id), "{}", r.text);
    let r = site.call(&host, Method::GET, "/auth/v1/admin/users", &admin, None).await;
    assert_eq!((r.status, r.body["users"][0].get("factors")), (StatusCode::OK, None), "{}", r.text);

    // Without its factor the level falls, at the next refresh.
    let r = session.call(Method::DELETE, &format!("/factors/{}", phone.id), None).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({ "id": phone.id })), "{}", r.text);
    assert_eq!(session.user().await.get("factors"), None);
    assert_eq!(session.refresh().await.status, StatusCode::OK);
    assert_eq!((session.level(), claim(&session)), ("aal1 password".to_owned(), None));
    site.stack.teardown().await;
}

/// What changes how an account signs in needs its second step once there is one (auth.md "What needs `aal2`"), and the
/// database is asked, not the token alone: the step must be of a factor of this very account that is still there.
#[tokio::test]
async fn ways_in_change_only_after_the_second_step() {
    let site = site().await;
    site.set(json!({ "manual_linking": true })).await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    let tablet = owner.enroll("tablet").await;
    owner.pass(&tablet).await;
    // Two whose tokens say `aal2`. One passed a factor that is gone since.
    let mut removed = Session::new(&site).await;
    removed.pass(&tablet).await;
    owner.pass(&phone).await;
    let r = owner.call(Method::DELETE, &format!("/factors/{}", tablet.id), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (plain, mailed) = (Session::new(&site).await, Session::by_mail(&site).await);
    assert_eq!((plain.level(), mailed.level()), ("aal1 password".into(), "aal1 otp".into()));
    // The other passed the person's own step, and in another app of the same sign-on the one of the account there.
    let mut persons = Session::new(&site).await;
    let claims = claims_of(&persons.access);
    let (person, of) = (claims["sub"].as_str().unwrap().parse().unwrap(), claims["session_id"].as_str().unwrap());
    let mut conn = conn(&site.stack).await;
    let mut verified = Vec::new();
    for whose in [Owner::Person(person), Owner::Account { project: site.b_id, id: person }] {
        let asking = ask(whose, None);
        let device = enrol(&site.stack, &mut conn, &asking, "mine").await;
        let (check, _) = typed(&site.stack, &mut conn, &asking, &device, &device.code(0)).await;
        assert!(matches!(check, Check::Right(_)), "{check:?}");
        verified.push(device.id);
    }
    drop(conn);
    site.sql(&format!(
        "UPDATE auth_private.refresh_tokens SET step_factor = '{}', step_method = 'totp', step_at = now() \
          WHERE session_id = '{of}'; \
         INSERT INTO auth_private.refresh_tokens (id, family_id, token_hash, user_id, session_id, client_id, \
                                                  project_id, scope, env, confidential, expires_at, step_factor, \
                                                  step_method, step_at) \
         SELECT uuidv7(), uuidv7(), sha256('b'::bytea || token_hash), user_id, session_id, '{}', '{}', scope, env, \
                confidential, expires_at, '{}', 'totp', now() \
           FROM auth_private.refresh_tokens WHERE session_id = '{of}'",
        verified[0], site.b, site.b_id, verified[1]
    ))
    .await;
    assert_eq!(persons.refresh().await.status, StatusCode::OK);
    assert_eq!((removed.level(), persons.level()), ("aal2 totp password".into(), "aal2 totp password".into()));

    let open = owner.enroll("open").await;
    let identity = owner.user().await["identities"][0]["identity_id"].as_str().unwrap().to_owned();
    let login = "/user/identities/authorize?provider=github&skip_http_redirect=true";
    let factor = json!({ "factor_type": "totp", "friendly_name": "one more" });
    let password = json!({ "password": NEW_PASSWORD });
    let both = json!({ "password": NEW_PASSWORD, "email": "new@example.test", "data": { "theme": "dark" } });
    let calls = [
        (Method::PUT, "/user".to_owned(), Some(both), "401 insufficient_aal"),
        (Method::PUT, "/user".to_owned(), Some(json!({ "email": "new@example.test" })), "401 insufficient_aal"),
        (Method::PUT, "/user".to_owned(), Some(password), "401 insufficient_aal"),
        (Method::POST, "/factors".to_owned(), Some(factor), "403 insufficient_aal"),
        (Method::POST, CODES.to_owned(), Some(json!({})), "403 insufficient_aal"),
        (Method::POST, format!("{CODES}/regenerate"), None, "403 insufficient_aal"),
        (Method::DELETE, CODES.to_owned(), None, "403 insufficient_aal"),
        (Method::GET, login.to_owned(), None, "403 insufficient_aal"),
        (Method::DELETE, format!("/user/identities/{identity}"), None, "403 insufficient_aal"),
        (Method::DELETE, format!("/factors/{}", phone.id), None, "422 insufficient_aal"),
    ];
    let ways = "SELECT jsonb_build_array( \
        (SELECT jsonb_agg(to_jsonb(c) - 'factors' ORDER BY c.project_id) FROM auth.consents c), \
        (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.id) FROM auth.identities i), \
        (SELECT jsonb_agg(to_jsonb(p) ORDER BY p.project_id) FROM auth_private.project_passwords p), \
        (SELECT jsonb_agg(to_jsonb(f) - 'last_challenged_at' ORDER BY f.id) FROM auth_private.factors f), \
        (SELECT count(*) FROM auth_private.recovery_codes), \
        (SELECT count(*) FROM auth_private.challenges WHERE kind <> 'factor'))::text";
    let before = site.stack.text(ways.to_owned()).await;
    for (who, session) in [
        ("with the password", &plain),
        ("with the mailbox", &mailed),
        ("with a factor that is gone", &removed),
        ("with the person's step", &persons),
    ] {
        for (method, path, body, refusal) in &calls {
            let r = session.call(method.clone(), path, body.clone()).await;
            assert_eq!(refused(&r), *refusal, "{who}: {method} {path}: {}", r.text);
        }
        let r = session.verify(&open, session.challenge(&open).await, &open.code(0)).await;
        assert_eq!(refused(&r), "403 insufficient_aal", "{who}");
    }
    assert_eq!(site.stack.text(ways.to_owned()).await, before);
    let r = plain.call(Method::PUT, "/user", Some(json!({ "data": { "theme": "dark" } }))).await;
    assert_eq!(r.status, StatusCode::OK, "what it says of itself needs no step: {}", r.text);
    assert_eq!(removed.refresh().await.status, StatusCode::OK);
    assert_eq!(removed.level(), "aal1 password");

    // Whoever passed it may, and the new one passes from then on.
    let r = owner.verify(&open, owner.challenge(&open).await, &open.code(0)).await;
    let owner = Session::of(&site, "", &r);
    for (method, path, body, _) in calls {
        let r = owner.call(method.clone(), &path, body).await;
        assert!(r.status.as_u16() < 500 && !r.text.contains("insufficient_aal"), "{method} {path}: {}", r.text);
    }
    let left = owner.user().await["factors"].as_array().unwrap().iter().map(|f| f["friendly_name"].clone()).collect();
    assert_eq!(Value::Array(left), json!(["open", "one more"]));
    site.stack.teardown().await;
}

/// GoTrue's refusals, with its status and code. An id that is no factor of this account is unknown, whosever it is.
#[tokio::test]
async fn refusals_are_gotrues_and_say_nothing_of_others() {
    let site = site().await;
    site.set(json!({ "anonymous": true })).await;
    let session = Session::new(&site).await;
    let totp = |more: Value| {
        let mut body = json!({ "factor_type": "totp" });
        body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        body
    };
    let long = "a".repeat(121);
    for (body, refusal) in [
        (json!({}), "400 validation_failed"),
        (json!({ "factor_type": "sms" }), "400 validation_failed"),
        (json!({ "factor_type": "phone", "phone": "+6281234567" }), "422 mfa_phone_enroll_not_enabled"),
        (json!({ "factor_type": "webauthn" }), "422 mfa_webauthn_enroll_not_enabled"),
        (totp(json!({ "friendly_name": long })), "400 validation_failed"),
        (totp(json!({ "friendly_name": "a\nb" })), "400 validation_failed"),
        (totp(json!({ "issuer": long })), "400 validation_failed"),
        (totp(json!({ "issuer": "a\u{7}" })), "400 validation_failed"),
    ] {
        assert_eq!(refused(&session.post("/factors", body.clone()).await), refusal, "{body}");
    }
    assert_eq!(refused(&session.call(Method::POST, "/factors", None).await), "400 validation_failed");
    let signup = Some(json!({ "data": {} }));
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api_host(&site.a), Method::POST, "/auth/v1/signup", &key, signup).await;
    let guest = Session::of(&site, "", &r);
    assert_eq!(refused(&guest.post("/factors", totp(json!({}))).await), "403 no_authorization");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.factors").await, 0);

    // 120 characters of any script. No name counts as a name, and each is there once.
    let longest = "\u{1F600}".repeat(120);
    for name in [json!({ "friendly_name": longest, "issuer": longest }), json!({})] {
        let r = session.post("/factors", totp(name.clone())).await;
        assert_eq!(r.body["friendly_name"], name.get("friendly_name").cloned().unwrap_or(json!("")), "{}", r.text);
        assert_eq!(refused(&session.post("/factors", totp(name)).await), "422 mfa_factor_name_conflict");
    }
    // Ten at most. Those that nobody verified in five minutes go as the next one comes.
    for n in 3..=10 {
        session.enroll(&format!("device {n}")).await;
    }
    let r = session.post("/factors", totp(json!({ "friendly_name": "device 11" }))).await;
    assert_eq!(refused(&r), "422 too_many_enrolled_mfa_factors");
    site.sql("UPDATE auth_private.factors SET created_at = created_at - interval '6 minutes'").await;
    let own = session.enroll("device 3").await;
    assert_eq!(session.user().await["factors"].as_array().unwrap().len(), 1);

    // Another project's, the person's, a guest's and a made-up one.
    let mut conn = conn(&site.stack).await;
    let claims = claims_of(&session.access);
    let person = claims["sub"].as_str().unwrap().parse().unwrap();
    let nobody = Device { id: Uuid::now_v7(), secret: own.secret };
    let mut others = vec![nobody.id];
    for whose in [Owner::Person(person), Owner::Account { project: site.b_id, id: person }] {
        others.push(enrol(&site.stack, &mut conn, &ask(whose, None), "device 3").await.id);
    }
    let guests =
        Owner::Account { project: site.a_id, id: claims_of(&guest.access)["sub"].as_str().unwrap().parse().unwrap() };
    others.push(enrol(&site.stack, &mut conn, &ask(guests, None), "").await.id);
    drop(conn);
    let code = json!({ "challenge_id": nobody.id, "code": "123456" });
    let mut answers = std::collections::BTreeSet::new();
    for id in others.iter().map(Uuid::to_string).chain(["mine".to_owned()]) {
        for (method, path, body) in [
            (Method::POST, format!("/factors/{id}/challenge"), Some(json!({}))),
            (Method::POST, format!("/factors/{id}/verify"), Some(code.clone())),
            (Method::DELETE, format!("/factors/{id}"), None),
        ] {
            let r = session.call(method, &path, body).await;
            let (unknown, no_id) = ("404 mfa_factor_not_found", "404 validation_failed");
            assert_eq!(refused(&r), if id == "mine" { no_id } else { unknown }, "{path}: {}", r.text);
            answers.insert(r.text);
        }
    }
    assert_eq!(answers.len(), 2, "one for every id, one for what is none: {answers:?}");

    // A challenge is good for its factor in its session, for five minutes and once.
    let (other, mut second) = (session.enroll("other").await, Session::new(&site).await);
    let challenge = session.challenge(&own).await;
    assert_eq!(refused(&session.verify(&own, challenge, "").await), "400 validation_failed");
    assert_eq!(refused(&session.verify(&own, challenge, &own.no_code()).await), "422 mfa_verification_failed");
    let path = format!("/factors/{}/verify", own.id);
    for body in [json!({ "challenge_id": challenge }), json!({ "code": 123456 }), json!([])] {
        assert_eq!(refused(&session.post(&path, body.clone()).await), "400 validation_failed", "{body}");
    }
    let unknown = "422 mfa_factor_not_found";
    assert_eq!(refused(&session.post(&path, json!({ "code": own.code(0) })).await), unknown);
    assert_eq!(refused(&session.verify(&other, challenge, &other.code(0)).await), unknown);
    assert_eq!(refused(&second.verify(&own, challenge, &own.code(0)).await), unknown);
    site.sql("UPDATE auth_private.challenges SET expires_at = now()").await;
    let r = session.verify(&own, challenge, &own.code(0)).await;
    assert_eq!(refused(&r), "422 mfa_challenge_expired");
    assert!(r.body["message"].as_str().unwrap().contains(&challenge.to_string()), "{}", r.text);
    let challenge = session.challenge(&own).await;
    let session = Session::of(&site, "", &session.verify(&own, challenge, &own.code(0)).await);
    assert_eq!(refused(&session.verify(&own, challenge, &own.code(1)).await), unknown);
    assert_eq!(refused(&second.refresh().await), "400 refresh_token_not_found", "it had not passed");
    site.stack.teardown().await;
}

/// Where a project asks for a recent proof (`secure_password_change`), the first factor needs a sign-in of the last ten
/// minutes, and what comes after it a step of the last ten.
#[tokio::test]
async fn a_change_needs_a_recent_proof_where_the_project_asks_for_one() {
    let site = site().await;
    site.set(json!({ "secure_password_change": true })).await;
    let signed_in = "UPDATE auth_private.sessions SET auth_time = auth_time - interval '11 minutes'";
    let passed = "UPDATE auth_private.refresh_tokens SET step_at = step_at - interval '11 minutes'";
    let late = Session::new(&site).await;
    site.sql(signed_in).await;
    let factor = |name: &str| Some(json!({ "factor_type": "totp", "friendly_name": name }));
    let r = late.call(Method::POST, "/factors", factor("phone")).await;
    assert_eq!(refused(&r), "400 reauthentication_needed");
    let mut session = Session::new(&site).await;
    let phone = session.enroll("phone").await;
    session.pass(&phone).await;
    site.sql(signed_in).await;
    let calls = |phone: &Device, name: &str| {
        [
            (Method::POST, "/factors".to_owned(), factor(name), "403 insufficient_aal"),
            (Method::POST, CODES.to_owned(), Some(json!({})), "403 insufficient_aal"),
            (Method::POST, format!("{CODES}/regenerate"), None, "403 insufficient_aal"),
            (Method::DELETE, CODES.to_owned(), None, "403 insufficient_aal"),
            (Method::DELETE, format!("/factors/{}", phone.id), None, "422 insufficient_aal"),
        ]
    };
    let open = session.enroll("open").await;
    site.sql(passed).await;
    for (method, path, body, refusal) in calls(&phone, "late") {
        assert_eq!(refused(&session.call(method.clone(), &path, body).await), refusal, "{method} {path}");
    }
    let r = session.call(Method::DELETE, &format!("/factors/{}", open.id), None).await;
    assert_eq!(r.status, StatusCode::OK, "one that nobody verified guards nothing: {}", r.text);
    session.pass(&phone).await;
    for (method, path, body, _) in calls(&phone, "in time") {
        let r = session.call(method.clone(), &path, body).await;
        assert_eq!(r.status, StatusCode::OK, "{method} {path}: {}", r.text);
    }
    // Anywhere else the step may be of any age.
    site.set(json!({ "secure_password_change": false })).await;
    let phone = session.enroll("another phone").await;
    session.pass(&phone).await;
    site.sql(passed).await;
    for (method, path, body, _) in calls(&phone, "whenever") {
        let r = session.call(method.clone(), &path, body).await;
        assert_eq!(r.status, StatusCode::OK, "{method} {path}: {}", r.text);
    }
    site.stack.teardown().await;
}

/// Recovery codes stand beside an authenticator and never alone. Each passes once, typed as people type it, and whoever
/// has lost the device removes it with one.
#[tokio::test]
async fn recovery_codes_pass_once_and_never_stand_alone() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let (verify, regenerate) = (format!("{CODES}/verify"), format!("{CODES}/regenerate"));
    assert_eq!(refused(&owner.call(Method::GET, CODES, None).await), "404 mfa_factor_not_found");
    assert_eq!(refused(&owner.post(CODES, json!({})).await), "403 insufficient_aal", "without another factor");
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    for (method, path) in [(Method::GET, CODES), (Method::POST, regenerate.as_str()), (Method::DELETE, CODES)] {
        assert_eq!(refused(&owner.call(method.clone(), path, None).await), "404 mfa_factor_not_found", "{method}");
    }
    // supabase-js sends no body without a name.
    let r = owner.call(Method::POST, CODES, None).await;
    assert_eq!((r.status, &r.headers["cache-control"]), (StatusCode::OK, &"no-store".parse().unwrap()), "{}", r.text);
    assert_eq!(keys(&r.body), ["codes", "friendly_name", "id", "total", "type"]);
    let (id, codes) = (id_of(&r), codes_of(&r));
    assert_eq!((codes.len(), &r.body["total"], &r.body["type"]), (10, &json!(10), &json!("recovery_code")));
    assert_eq!(refused(&owner.post(CODES, json!({})).await), "422 mfa_verified_factor_exists");
    let status = json!({ "id": id, "type": "recovery_code", "total": 10, "remaining": 10 });
    assert_eq!(owner.call(Method::GET, CODES, None).await.body, status);
    let shown = owner.user().await["factors"][1].clone();
    let expected = json!([id, "recovery_code", "verified", "Recovery codes"]);
    assert_eq!(json!([shown["id"], shown["factor_type"], shown["status"], shown["friendly_name"]]), expected);
    // It is no authenticator, and goes by a call of its own.
    let as_device = Device { id, secret: phone.secret };
    let r = owner.post(&format!("/factors/{id}/challenge"), json!({})).await;
    assert_eq!(refused(&r), "400 validation_failed");
    let r = owner.verify(&as_device, Uuid::now_v7(), "123456").await;
    assert_eq!(refused(&r), "400 validation_failed");
    let r = owner.call(Method::DELETE, &format!("/factors/{id}"), None).await;
    assert_eq!(refused(&r), "422 validation_failed");

    let lost = Session::new(&site).await;
    for body in [json!({}), json!({ "code": "" }), json!({ "code": " - " })] {
        assert_eq!(refused(&lost.post(&verify, body.clone()).await), "400 validation_failed", "{body}");
    }
    let r = lost.post(&verify, json!({ "code": "aaaa-aaaa-aaaa-aaaa" })).await;
    assert_eq!(refused(&r), "422 mfa_verification_failed");
    assert_eq!(r.body["message"], "Invalid recovery code entered");
    let typed = codes[0].to_uppercase().replace('-', " ");
    let mut lost = Session::of(&site, "", &lost.post(&verify, json!({ "code": typed })).await);
    assert_eq!(lost.level(), "aal2 mfa/recovery_code password");
    assert_eq!(refused(&lost.post(&verify, json!({ "code": codes[0] })).await), "422 mfa_verification_failed", "used");
    let left = lost.call(Method::GET, CODES, None).await.body;
    assert_eq!((&left["total"], &left["remaining"]), (&json!(10), &json!(9)));
    assert_eq!(refused(&lost.call(Method::DELETE, CODES, None).await), "422 mfa_recovery_codes_in_use");
    // With the device that is lost, the codes go too.
    let r = lost.call(Method::DELETE, &format!("/factors/{}", phone.id), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(lost.user().await.get("factors"), None);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.recovery_codes").await, 0);

    // New ones in place of the old, under the same id.
    let phone = lost.enroll("new phone").await;
    lost.pass(&phone).await;
    let made = lost.post(CODES, json!({ "friendly_name": "in the drawer" })).await;
    let again = lost.call(Method::POST, &regenerate, None).await;
    assert_eq!((id_of(&again), &again.body["friendly_name"]), (id_of(&made), &json!("in the drawer")));
    let (old, new) = (codes_of(&made), codes_of(&again));
    let session = Session::new(&site).await;
    assert_eq!(refused(&session.post(&verify, json!({ "code": old[0] })).await), "422 mfa_verification_failed");
    let session = Session::of(&site, "", &session.post(&verify, json!({ "code": new[0] })).await);
    // Five wrong ones stop the session that typed them, not the others.
    for _ in 1..5 {
        let r = session.post(&verify, json!({ "code": old[1] })).await;
        assert_eq!(refused(&r), "422 mfa_verification_failed");
    }
    let r = session.post(&verify, json!({ "code": new[1] })).await;
    assert_eq!(refused(&r), "429 mfa_recovery_codes_locked");
    let wait: i64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((880..=900).contains(&wait), "{wait}");
    let other = Session::new(&site).await;
    let other = Session::of(&site, "", &other.post(&verify, json!({ "code": new[1] })).await);
    assert_eq!(other.level(), "aal2 mfa/recovery_code password");
    // Whoever has the device deletes them.
    let r = lost.call(Method::DELETE, CODES, None).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({ "id": id_of(&made) })), "{}", r.text);
    assert_eq!(lost.user().await["factors"].as_array().unwrap().len(), 1);
    site.stack.teardown().await;
}

/// Recovery codes that an import brought are kept as their source hashed them. They pass as ours do, at the API, on the
/// pages and in the forms of `/account`. Whoever tries them has five tries for the account, whatever the session, and
/// waits for their turn among the passwords with no connection held.
#[tokio::test]
async fn recovery_codes_of_an_import_pass_here_too() {
    const THEIRS: [&str; 5] =
        ["abil2345opqrstuv", "bbil2345opqrstuv", "cbil2345opqrstuv", "dbil2345opqrstuv", "ebil2345opqrstuv"];
    const WRONG: &str = "zzzz-2345-zzzz-2345";
    let site = site().await;
    let passwords = &site.stack.app.state.passwords;
    let mut ana = Session::new(&site).await;
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    ana.codes().await;
    let source = PasswordService::with_params(1, 64, 1, 1).await.unwrap();
    let mut hashes = Vec::new();
    for code in THEIRS {
        hashes.push(source.hash(code.to_owned()).await.unwrap());
    }
    site.sql(&format!(
        "WITH ours AS (DELETE FROM auth_private.recovery_codes RETURNING factor_id) \
         INSERT INTO auth_private.recovery_codes (factor_id, hash) \
         SELECT DISTINCT factor_id, unnest(ARRAY['{}']) FROM ours",
        hashes.join("', '")
    ))
    .await;
    let path = format!("{CODES}/verify");
    let enter = async |session: &Session<'_>, code: &str| session.post(&path, json!({ "code": code })).await;
    let left = async || ana.call(Method::GET, CODES, None).await.body["remaining"].clone();
    assert_eq!(left().await, json!(5));

    // Twelve at once, more than the workspace has connections: five are looked at, and nobody waits for them.
    let (one, two) = (Session::new(&site).await, Session::new(&site).await);
    let mut slots = Vec::new();
    for _ in 0..4 {
        slots.push(passwords.hold_slot().await.unwrap());
    }
    let before = passwords.hashes();
    let tries = join_all((0..12).map(|n| enter(if n % 2 == 0 { &one } else { &two }, WRONG)));
    let meanwhile = async {
        while passwords.queued() < 5 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(ana.user().await["email"], EMAIL);
        drop(slots);
    };
    let (answers, ()) = tokio::join!(tries, meanwhile);
    let expected = [["422 mfa_verification_failed"; 5].as_slice(), &["429 mfa_recovery_codes_locked"; 7]].concat();
    assert_eq!(sorted(answers.iter().map(refused)), expected);
    assert_eq!(passwords.hashes() - before, 5 * THEIRS.len());
    let r = enter(&two, THEIRS[0]).await;
    assert_eq!(refused(&r), "429 mfa_recovery_codes_locked", "a right one too");
    let wait: i64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((880..=900).contains(&wait), "{wait}");
    assert_eq!(passwords.hashes() - before, 5 * THEIRS.len(), "and it is not looked at");

    let tries_forgotten = "DELETE FROM auth_private.attempts";
    site.sql(tries_forgotten).await;
    let one = Session::of(&site, "", &enter(&one, "ABIL-2345-OPQR-STUV").await);
    assert_eq!(one.level(), "aal2 mfa/recovery_code password");
    assert_eq!(refused(&enter(&one, THEIRS[0]).await), "422 mfa_verification_failed", "used up");
    assert_eq!(left().await, json!(4));
    let sent = join_all((0..3).map(|_| enter(&one, THEIRS[1]))).await;
    assert_eq!(sorted(sent.iter().map(|r| r.status.as_u16())), [200, 422, 422], "one of those at once");

    site.sql(tries_forgotten).await;
    let mut browser = Browser::at(&site, &site.a).await;
    assert_eq!(browser.password().await.onward().await, None, "{}", browser.page.text);
    browser.follow("recovery=1").await.step(WRONG).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    assert!(browser.page.text.contains("This recovery code is not right"), "{}", browser.page.text);
    assert!(browser.step(THEIRS[2]).await.onward().await.is_some(), "{}", browser.page.text);
    let r = browser.redeem(&site.a, &site.a_secret).await;
    assert_eq!(level(r.body["access_token"].as_str().unwrap()), "aal2 mfa/recovery_code password");

    let at_a = format!("code_{}", site.a_id.simple());
    let mut browser = Browser::new(&site);
    browser.open("/account").await.mailed().await.open("/account").await;
    browser.send("/account/export", &[(&at_a, WRONG)]).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    assert!(browser.page.text.contains("The code for Shop is not right"), "{}", browser.page.text);
    browser.open("/account").await.send("/account/export", &[(&at_a, THEIRS[3])]).await;
    let in_file = browser.page.body["consents"].as_array().unwrap().iter().any(|c| c["project_id"] == json!(site.a_id));
    assert!(in_file, "{}", browser.page.text);
    assert_eq!(left().await, json!(1));

    // The fifth try. New codes of ours in their place count for each session again.
    assert_eq!(refused(&enter(&ana, WRONG).await), "422 mfa_verification_failed");
    assert_eq!(refused(&enter(&ana, THEIRS[4]).await), "429 mfa_recovery_codes_locked");
    let ours = codes_of(&ana.call(Method::POST, &format!("{CODES}/regenerate"), None).await);
    let other = Session::new(&site).await;
    let other = Session::of(&site, "", &enter(&other, &ours[0]).await);
    assert_eq!(other.level(), "aal2 mfa/recovery_code password");
    site.stack.teardown().await;
}

/// A preview's code holds the sessions of its visitors. The second step can be passed there, for that preview; nothing
/// of production's changes with it, and a code that it has seen is spent.
#[tokio::test]
async fn at_a_preview_a_code_passes_for_that_preview_only() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    let codes = owner.codes().await;
    let open = owner.enroll("open").await;
    let mut waiting = Session::new(&site).await;
    let (mut visitor, mut other) = (Session::at(&site, PREVIEW).await, Session::at(&site, PREVIEW).await);
    for (method, path, body) in [
        (Method::POST, "/factors".to_owned(), Some(json!({ "factor_type": "totp", "friendly_name": "one more" }))),
        (Method::DELETE, format!("/factors/{}", phone.id), None),
        (Method::DELETE, format!("/factors/{}", open.id), None),
        (Method::GET, CODES.to_owned(), None),
        (Method::POST, CODES.to_owned(), None),
        (Method::DELETE, CODES.to_owned(), None),
        (Method::POST, format!("{CODES}/regenerate"), None),
        (Method::POST, format!("{CODES}/verify"), Some(json!({ "code": codes[0] }))),
        (Method::POST, format!("/factors/{}/challenge", open.id), Some(json!({}))),
    ] {
        let r = visitor.call(method.clone(), &path, body).await;
        assert_eq!(refused(&r), "403 not_in_preview", "{method} {path}");
    }
    let everything = "SELECT jsonb_build_array( \
        (SELECT jsonb_agg(to_jsonb(f) - 'last_step' - 'last_used_at' ORDER BY f.id) FROM auth_private.factors f), \
        (SELECT jsonb_agg(to_jsonb(r) ORDER BY r.hash) FROM auth_private.recovery_codes r), \
        (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.project_id) FROM auth.consents c), \
        (SELECT jsonb_agg(to_jsonb(u) ORDER BY u.id) FROM auth.users u), \
        (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.id) FROM auth.identities i), \
        (SELECT jsonb_agg(to_jsonb(e) ORDER BY e.id) FROM auth_private.account_events e), \
        (SELECT jsonb_agg(to_jsonb(t) ORDER BY t.id) FROM auth_private.refresh_tokens t \
          WHERE t.env = 'production'))::text";
    let used = visitor.refresh.clone();
    assert_eq!(visitor.refresh().await.status, StatusCode::OK);
    let (latest, told) = (visitor.refresh.clone(), site.told());
    let before = site.stack.text(everything.to_owned()).await;
    site.forget_steps().await;
    let code = phone.code(0);
    let r = visitor.answer(&phone, &code).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(
        (visitor.level().as_str(), &claims_of(&visitor.access)["env"]),
        ("aal2 totp password", &json!("preview"))
    );
    for old in [&used, &latest] {
        assert_eq!(refused(&site.refresh(&site.a, PREVIEW, old).await), "400 refresh_token_not_found");
    }
    assert_eq!(site.stack.text(everything.to_owned()).await, before);
    assert_eq!(site.told(), told);
    let r = waiting.answer(&phone, &code).await;
    assert_eq!(refused(&r), "422 mfa_verification_failed", "the preview's code has seen it");
    for (session, level) in [
        (&mut owner, "aal2 totp password"),
        (&mut waiting, "aal1 password"),
        (&mut other, "aal1 password"),
        (&mut visitor, "aal2 totp password"),
    ] {
        assert_eq!(session.refresh().await.status, StatusCode::OK, "{level}");
        assert_eq!(session.level(), level);
    }
    // Its wrong codes lock previews, and nobody at production.
    for _ in 0..5 {
        assert_eq!(refused(&other.answer(&phone, &phone.no_code()).await), "422 mfa_verification_failed");
    }
    site.forget_steps().await;
    assert_eq!(refused(&other.answer(&phone, &phone.code(0)).await), "429 over_request_rate_limit");
    owner.pass(&phone).await;
    // But whoever types them has the password: the owner hears of it.
    assert_eq!(site.told()[told.len()..], ["Was this you? Wrong codes for your Shop account"]);
    site.stack.teardown().await;
}

/// Five wrong codes lock the account's second step, in every session and for right codes too, and its owner hears of it
/// once a day. Whoever has passed ends that with a new password of the account, and so does the project's key.
#[tokio::test]
async fn wrong_codes_lock_the_second_step_and_its_owner_hears_of_it() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    let codes = owner.codes().await;
    let heard = site.told().len();
    let (mut thief, mut other) = (Session::new(&site).await, Session::new(&site).await);
    let five = async |thief: &mut Session<'_>| {
        site.sql("DELETE FROM auth_private.attempts WHERE kind = 'mfa_address'").await;
        for _ in 0..5 {
            assert_eq!(refused(&thief.answer(&phone, &phone.no_code()).await), "422 mfa_verification_failed");
        }
        site.forget_steps().await;
    };
    five(&mut thief).await;
    for session in [&mut thief, &mut other, &mut owner] {
        let r = session.answer(&phone, &phone.code(0)).await;
        assert_eq!(refused(&r), "429 over_request_rate_limit");
        let wait: i64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
        assert!((880..=900).contains(&wait), "{wait}");
    }
    assert_eq!(site.told()[heard..], ["Was this you? Wrong codes for your Shop account"]);
    // Nobody guesses a recovery code, so it still passes.
    let r = other.post(&format!("{CODES}/verify"), json!({ "code": codes[0] })).await;
    let other = Session::of(&site, "", &r);
    let heard = site.told().len();
    let mut thief = Session::new(&site).await;
    site.sql("UPDATE auth_private.attempts SET at = at - interval '16 minutes'").await;
    five(&mut thief).await;
    assert_eq!(refused(&owner.answer(&phone, &phone.code(0)).await), "429 over_request_rate_limit");
    assert_eq!(site.told().len(), heard, "once a day");

    // The person's password, set on the pages with the mailbox alone, would say nothing here. This one needs the step.
    let r = other.call(Method::PUT, "/user", Some(json!({ "password": NEW_PASSWORD }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let mut owner = Session::with(&site, NEW_PASSWORD).await;
    owner.pass(&phone).await;
    five(&mut owner).await;
    assert_eq!(refused(&owner.answer(&phone, &phone.code(0)).await), "429 over_request_rate_limit");
    let secret = format!("Bearer {}", site.a_secret);
    let path = format!("/auth/v1/admin/users/{}", claims_of(&owner.access)["sub"].as_str().unwrap());
    let headers = [("authorization", secret.as_str())];
    let by_key = "amber canyon river twelve";
    let body = Some(json!({ "password": by_key }));
    let r = site.call(&api_host(&site.a), Method::PUT, &path, &headers, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    Session::with(&site, by_key).await.pass(&phone).await;
    site.stack.teardown().await;
}

/// Somebody with the password opens many sessions and sends forty guesses at once: five are looked at. Of two sessions
/// with one code at the same moment one passes.
#[tokio::test]
async fn a_burst_gets_five_guesses_and_a_code_one_session() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    let mut second = Session::new(&site).await;
    second.pass(&phone).await;
    for round in 0..5 {
        let challenges = (owner.challenge(&phone).await, second.challenge(&phone).await);
        site.forget_steps().await;
        let code = phone.code(0);
        let (one, two) =
            tokio::join!(owner.verify(&phone, challenges.0, &code), second.verify(&phone, challenges.1, &code));
        let mut statuses = [one.status.as_u16(), two.status.as_u16()];
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 422], "{round}: {} {}", one.text, two.text);
        let (winner, passed) = if one.status == StatusCode::OK { (&mut owner, one) } else { (&mut second, two) };
        *winner = Session::of(&site, "", &passed);
    }
    let mut thieves = Vec::new();
    for _ in 0..4 {
        let thief = Session::new(&site).await;
        let mut challenges = Vec::new();
        for _ in 0..10 {
            challenges.push(thief.challenge(&phone).await);
        }
        thieves.push((thief, challenges));
    }
    let wrong = phone.no_code();
    let guesses = thieves.iter().flat_map(|(thief, challenges)| challenges.iter().map(move |c| (thief, *c)));
    let answers = join_all(guesses.map(|(thief, challenge)| thief.verify(&phone, challenge, &wrong))).await;
    let count = |refusal: &str| answers.iter().filter(|r| refused(r) == refusal).count();
    assert_eq!((count("422 mfa_verification_failed"), count("429 over_request_rate_limit")), (5, 35));
    site.stack.teardown().await;
}

/// A device that somebody enrolled before the owner's first code never becomes one of the account's, and whoever waits
/// at the question for a code gains nothing when the last factor goes.
#[tokio::test]
async fn whoever_waits_beside_the_second_step_is_out() {
    let site = site().await;
    let thief = Session::new(&site).await;
    let theirs = thief.enroll("mine").await;
    let challenge = thief.challenge(&theirs).await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    assert_eq!(refused(&thief.verify(&theirs, challenge, &theirs.code(0)).await), "403 session_not_found");
    let mut waiting = Session::new(&site).await;
    let r = waiting.post(&format!("/factors/{}/challenge", theirs.id), json!({})).await;
    assert_eq!(refused(&r), "404 mfa_factor_not_found");

    let r = owner.call(Method::DELETE, &format!("/factors/{}", phone.id), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(refused(&site.get_user(&site.a, "", &waiting.access).await), "403 session_not_found");
    assert_eq!(refused(&waiting.refresh().await), "400 refresh_token_not_found");
    assert_eq!(owner.refresh().await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// The first factor ends an address change that waits: it was asked for without a second step and would move the
/// address past the one there is now. One asked for by whoever passed goes on, and the account takes its factors along.
#[tokio::test]
async fn the_first_factor_ends_an_address_change_that_waits() {
    const NEW: &str = "new@example.test";
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let change = async |session: &Session<'_>| -> [(&'static str, String); 2] {
        site.sql("UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'").await;
        let r = session.call(Method::PUT, "/user", Some(json!({ "email": NEW }))).await;
        assert_eq!((r.status, &r.body["new_email"]), (StatusCode::OK, &json!(NEW)), "{}", r.text);
        [(EMAIL, site.mail(EMAIL).0), (NEW, site.mail(NEW).0)]
    };
    let confirm = async |email: &str, code: &str| -> Answer {
        let body = json!({ "email": email, "token": code, "type": "email_change" });
        let key = [("apikey", site.a.as_str())];
        site.call(&api_host(&site.a), Method::POST, "/auth/v1/verify", &key, Some(body)).await
    };
    let halves = change(&owner).await;
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    assert_eq!(owner.user().await.get("new_email"), None);
    for (email, code) in &halves {
        assert_eq!(refused(&confirm(email, code).await), "403 otp_expired", "{email}");
    }
    let halves = change(&owner).await;
    let tablet = owner.enroll("tablet").await;
    owner.pass(&tablet).await;
    for (email, code) in &halves {
        let r = confirm(email, code).await;
        assert_eq!(r.status, StatusCode::OK, "{email}: {}", r.text);
    }
    assert_eq!(owner.refresh().await.status, StatusCode::OK);
    assert_eq!(owner.level(), "aal2 totp password");
    let user = owner.user().await;
    assert_eq!((&user["email"], user["factors"].as_array().unwrap().len()), (&json!(NEW), 2));
    site.stack.teardown().await;
}

/// The owner hears of every change, three times a day of each kind, and the account's events keep what came and went.
#[tokio::test]
async fn the_owner_hears_of_every_change_and_the_events_keep_it() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let phone = owner.enroll("phone").await;
    assert!(site.told().is_empty(), "nobody has it yet");
    owner.pass(&phone).await;
    owner.pass(&phone).await;
    owner.codes().await;
    let r = owner.call(Method::POST, &format!("{CODES}/regenerate"), None).await;
    let lost = Session::new(&site).await;
    let r = lost.post(&format!("{CODES}/verify"), json!({ "code": codes_of(&r)[3] })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    for path in [CODES.to_owned(), format!("/factors/{}", phone.id)] {
        let r = owner.call(Method::DELETE, &path, None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
    }
    let (added, removed) = (
        "An authenticator app was added to your Shop account",
        "An authenticator app was removed from your Shop account",
    );
    let mut expected = vec![
        added,
        "Recovery codes were made for your Shop account",
        "New recovery codes for your Shop account",
        "A recovery code was used for your Shop account",
        "The recovery codes of your Shop account were deleted",
        removed,
    ];
    assert_eq!(site.told(), expected);
    let mails = site.stack.app.state.mailer.captured();
    assert!(mails.iter().any(|mail| mail.text.contains("Codes left: 9.")));
    let events = "SELECT string_agg(concat_ws(' ', kind, data ->> 'way', data ->> 'by'), ', ' ORDER BY at, id) \
                    FROM auth_private.account_events WHERE kind LIKE 'way%'";
    assert_eq!(
        site.stack.text(events.to_owned()).await,
        "way_added totp user, way_added recovery_code user, way_removed recovery_code user, way_removed totp user"
    );

    let again = async |owner: &mut Session<'_>| {
        let phone = owner.enroll("phone").await;
        owner.pass(&phone).await;
        let r = owner.call(Method::DELETE, &format!("/factors/{}", phone.id), None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    };
    again(&mut owner).await;
    again(&mut owner).await;
    expected.extend([added, removed]);
    assert_eq!(site.told(), expected, "each kind three times");
    site.sql("UPDATE auth_private.attempts SET at = at - interval '1 day'").await;
    again(&mut owner).await;
    expected.extend([added, removed]);
    assert_eq!(site.told(), expected);
    site.stack.teardown().await;
}

/// `admin.mfa.listFactors` and `admin.mfa.deleteFactor`: a project's server sees the factors of its own accounts and
/// takes one away. One that was verified ends every session of the account in this project and the address change that
/// one of them asked for, and its owner hears of it. The audit log and the account's events name the kinds only.
#[tokio::test]
async fn a_key_sees_the_factors_of_its_accounts_and_takes_them_away() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let account = claims_of(&owner.access)["sub"].as_str().unwrap().to_owned();
    let list = async || site.by_key(Method::GET, &format!("{account}/factors")).await;
    let r = list().await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!([])), "{}", r.text);
    let phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    owner.codes().await;
    let tablet = owner.enroll("tablet").await;
    let r = list().await;
    assert_eq!(r.body, owner.user().await["factors"], "{}", r.text);
    let shown = |r: &Answer, id: Uuid| r.body.as_array().unwrap().iter().find(|f| f["id"] == json!(id)).cloned();
    let unverified = shown(&r, tablet.id).unwrap();

    // Another project's account and factor, the person's, and what is none.
    let headers = [("apikey", site.b_secret.as_str())];
    let new = Some(json!({ "email": "bo@example.test" }));
    let r = site.call(&api_host(&site.b), Method::POST, "/auth/v1/admin/users", &headers, new).await;
    let bo = r.body["id"].as_str().unwrap().to_owned();
    let person: Uuid = account.parse().unwrap();
    let mut conn = conn(&site.stack).await;
    let mut others = vec![Uuid::now_v7()];
    for whose in [Owner::Person(person), Owner::Account { project: site.b_id, id: person }] {
        others.push(enrol(&site.stack, &mut conn, &ask(whose, None), "theirs").await.id);
    }
    drop(conn);
    for (method, path, refusal) in [
        (Method::GET, format!("{bo}/factors"), "404 user_not_found"),
        (Method::DELETE, format!("{bo}/factors/{}", phone.id), "404 user_not_found"),
        (Method::GET, "me/factors".to_owned(), "404 validation_failed"),
        (Method::DELETE, format!("me/factors/{}", phone.id), "404 validation_failed"),
        (Method::DELETE, format!("{account}/factors/phone"), "404 validation_failed"),
        (Method::DELETE, format!("{account}/factors/{}", others[0]), "404 mfa_factor_not_found"),
        (Method::DELETE, format!("{account}/factors/{}", others[1]), "404 mfa_factor_not_found"),
        (Method::DELETE, format!("{account}/factors/{}", others[2]), "404 mfa_factor_not_found"),
    ] {
        assert_eq!(refused(&site.by_key(method.clone(), &path).await), refusal, "{method} {path}");
    }

    // One that nobody verified has guarded nothing.
    let told = site.told();
    let r = site.by_key(Method::DELETE, &format!("{account}/factors/{}", tablet.id)).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &unverified), "{}", r.text);
    assert_eq!(owner.refresh().await.status, StatusCode::OK);
    assert_eq!((owner.level(), site.told()), ("aal2 totp password".to_owned(), told.clone()));

    let r = owner.call(Method::PUT, "/user", Some(json!({ "email": "new@example.test" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (mut waiting, elsewhere) = (Session::new(&site).await, site.sign_in(&site.b, "").await);
    let verified = shown(&list().await, phone.id).unwrap();
    let r = site.by_key(Method::DELETE, &format!("{account}/factors/{}", phone.id)).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &verified), "{}", r.text);
    assert_eq!(list().await.body, json!([]), "the recovery codes go with the last one");
    for session in [&mut owner, &mut waiting] {
        assert_eq!(refused(&site.get_user(&site.a, "", &session.access).await), "403 session_not_found");
        assert_eq!(refused(&session.refresh().await), "400 refresh_token_not_found");
    }
    let r = site.refresh(&site.b, "", elsewhere.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "another project's go on: {}", r.text);
    let change = "SELECT count(*) FROM auth_private.challenges WHERE kind LIKE 'email_change%'";
    assert_eq!(site.stack.scalar(change).await, 0);
    let removed = "An authenticator app was removed from your Shop account".to_owned();
    assert_eq!(site.told(), [told, vec![removed]].concat());
    assert_eq!(site.events("way_removed").await, "way_removed recovery_code key, way_removed totp key");
    let mut audit = Vec::new();
    for _ in 0..50 {
        // The relay that the call began may have the rows for a moment.
        relay_workspace(&site.stack.app.state, site.stack.owner.workspace_id).await.unwrap();
        audit = site.audit("auth.factor_deleted").await;
        if audit.len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let of = |kinds: Value| (account.clone(), json!({ "fields": [], "kinds": kinds }));
    assert_eq!(audit, [of(json!(["totp"])), of(json!(["recovery_code", "totp"]))]);
    site.stack.teardown().await;
}

/// "Reset the second step" of an account in the console: its page and its export show the factors and no secret; a
/// reset takes them, its sessions and by default its own password, tells its address, and leaves the way back in
/// through the mailbox. An account whose address nobody has proved stays, however old it is.
#[tokio::test]
async fn the_console_resets_the_second_step_of_an_account() {
    const LEE: &str = "lee@example.test";
    let site = site().await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    site.set(json!({ "confirm_email": false })).await;
    let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
    let post = async |path: &str, body: Value| site.call(&host, Method::POST, path, &key, Some(body)).await;
    let sign_in = async |password: &str| {
        post("/auth/v1/token?grant_type=password", json!({ "email": LEE, "password": password })).await
    };
    let r = post("/auth/v1/signup", json!({ "email": LEE, "password": NEW_PASSWORD })).await;
    let mut lee = Session::of(&site, "", &r);
    let id = claims_of(&lee.access)["sub"].as_str().unwrap().to_owned();
    let page = format!("/v1/projects/{}/users/{id}", site.a_id);
    let reset = format!("{page}/second-step/reset");
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");

    let phone = lee.enroll("phone").await;
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");
    lee.pass(&phone).await;
    let codes = lee.codes().await;
    let lost = Session::of(&site, "", &sign_in(NEW_PASSWORD).await);
    let r = lost.post(&format!("{CODES}/verify"), json!({ "code": codes[0] })).await;
    let mut lost = Session::of(&site, "", &r);
    lee.enroll("tablet").await;
    let r = app.get(&page, &admin.auth).await;
    let factors = r.body["factors"].as_array().unwrap();
    let all = ["before_proof", "codes_left", "created_at", "id", "kind", "last_used_at", "name", "set_by"];
    assert_eq!(factors.iter().map(keys).collect::<Vec<_>>(), [all, all], "the verified ones: {}", r.text);
    let said = |f: &Value| json!([f["kind"], f["name"], f["set_by"], f["codes_left"], f["before_proof"]]);
    assert_eq!(said(&factors[0]), json!(["totp", "phone", "user", null, false]));
    assert_eq!(said(&factors[1]), json!(["recovery_code", "Recovery codes", "user", 9, false]));
    assert!(factors.iter().all(|factor| factor["last_used_at"].is_string()), "{}", r.text);
    let export = app.get(&format!("{page}/export"), &admin.auth).await;
    assert_eq!(export.body["factors"], r.body["factors"], "{}", export.text);
    for clear in [&totp::encode_secret(&phone.secret), &codes[1], &codes[1].replace('-', "")] {
        assert!(!r.text.contains(clear) && !export.text.contains(clear), "{clear}");
    }

    let ws = admin.workspace_id;
    let developer = app.add_member(&admin.auth, ws, "dev@example.com", "developer").await.auth;
    let (_, token) = app.create_token(&admin.auth, ws, &["auth:read", "auth:write"], None).await;
    for who in [&developer, &token] {
        app.post(&reset, who, json!({})).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }
    let unknown = format!("/v1/projects/{}/users/{}/second-step/reset", site.a_id, Uuid::now_v7());
    app.post(&unknown, &admin.auth, json!({})).await.assert(StatusCode::NOT_FOUND, "not_found");
    let elsewhere = format!("/v1/projects/{}/users/{id}/second-step/reset", site.b_id);
    app.post(&elsewhere, &admin.auth, json!({})).await.assert(StatusCode::NOT_FOUND, "not_found");
    app.post(&reset, &admin.auth, json!({ "keep_password": "no" })).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");

    // The password stays: it alone is enough again. The wrong codes were for a secret that is gone.
    for _ in 0..5 {
        assert_eq!(refused(&lee.answer(&phone, &phone.no_code()).await), "422 mfa_verification_failed");
    }
    app.post(&reset, &admin.auth, json!({ "keep_password": true })).await.assert(StatusCode::NO_CONTENT, "");
    for session in [&mut lee, &mut lost] {
        assert_eq!(refused(&site.get_user(&site.a, "", &session.access).await), "403 session_not_found");
        assert_eq!(refused(&session.refresh().await), "400 refresh_token_not_found");
    }
    assert_eq!(app.get(&page, &admin.auth).await.body["factors"], json!([]));
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");
    let mails = || site.stack.app.state.mailer.captured().into_iter().filter(|mail| mail.to == LEE);
    let told = || mails().filter(|mail| mail.subject == "The second step of your Shop account was reset");
    let last = told().next_back().unwrap().text;
    assert!(last.contains("Your password is still the same."), "{last}");
    let mut lee = Session::of(&site, "", &sign_in(NEW_PASSWORD).await);
    let phone = lee.enroll("phone").await;
    lee.pass(&phone).await;

    // By default it goes too, and with it whoever knows it.
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(refused(&site.get_user(&site.a, "", &lee.access).await), "403 session_not_found");
    assert_eq!(refused(&sign_in(NEW_PASSWORD).await), "400 invalid_credentials");
    let r = app.get(&page, &admin.auth).await;
    assert_eq!((&r.body["methods"], &r.body["sessions"]), (&json!(["email_code"]), &json!([])), "{}", r.text);
    let last = told().next_back().unwrap().text;
    assert!(last.contains("that one no longer works"), "{last}");
    let gone = "way_removed recovery_code admin, way_removed totp admin, way_removed totp admin";
    assert_eq!(site.events("way_removed").await, gone);
    assert_eq!(site.events("password_ended").await, "password_ended admin", "only when it went");
    let audit = site.audit("user.second_step_reset").await;
    let of = |kinds: Value, keep: bool| (id.clone(), json!({ "kinds": kinds, "keep_password": keep }));
    assert_eq!(audit, [of(json!(["recovery_code", "totp"]), true), of(json!(["totp"]), false)]);

    site.sql(
        "UPDATE auth.consents SET granted_at = granted_at - interval '8 days', \
                                  last_seen_at = last_seen_at - interval '8 days'",
    )
    .await;
    store::purge_expired(&mut conn(&site.stack).await).await.unwrap();
    let r = post("/auth/v1/recover", json!({ "email": LEE })).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let body = json!({ "email": LEE, "token": site.mail(LEE).0, "type": "recovery" });
    let lee = Session::of(&site, "", &post("/auth/v1/verify", body).await);
    assert_eq!(claims_of(&lee.access)["sub"], json!(id));
    let r = lee.call(Method::PUT, "/user", Some(json!({ "password": "copper meadow drum nine" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(sign_in("copper meadow drum nine").await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// The account of somebody who has a password on the workspace's pages: with it, or with a session there, anybody
/// enters the project, so a reset ends both. What other projects have for themselves stays, and so does everything of
/// the person's when a second step of their own guards it.
#[tokio::test]
async fn a_reset_closes_the_way_through_the_pages_too() {
    let site = site().await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    let at_b = async |method: Method, path: &str, key: &str, body: Value| {
        site.call(&api_host(&site.b), method, path, &[("apikey", key)], Some(body)).await
    };
    let mut ana = Session::new(&site).await;
    let person = claims_of(&ana.access)["sub"].as_str().unwrap().to_owned();
    // The account in B has a password of its own and a session opened with it.
    let r = at_b(
        Method::PUT,
        &format!("/auth/v1/admin/users/{person}"),
        &site.b_secret,
        json!({ "password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let own = json!({ "email": EMAIL, "password": NEW_PASSWORD });
    let sign_in_at_b = || at_b(Method::POST, "/auth/v1/token?grant_type=password", &site.b, own.clone());
    let theirs = sign_in_at_b().await;
    // Somebody who knows the person's password has signed in on the pages and entered B.
    let mut thief = Browser::at(&site, &site.b).await;
    assert!(thief.password().await.onward().await.is_some(), "{}", thief.page.text);
    let through = thief.redeem(&site.b, &site.b_secret).await;
    assert_eq!(through.status, StatusCode::OK, "{}", through.text);

    let page = format!("/v1/projects/{}/users/{person}", site.a_id);
    let reset = format!("{page}/second-step/reset");
    let ways = |r: &common::Resp| -> Vec<Value> {
        r.body["ways_in"].as_array().unwrap().iter().map(|way| way["id"].clone()).collect()
    };
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    let r = app.get(&page, &admin.auth).await;
    assert_eq!(r.body["person"], json!({ "id": person, "accounts": 2, "second_step": false }), "{}", r.text);
    assert!(ways(&r).contains(&json!("person_password")), "{}", r.text);
    app.post(&reset, &admin.auth, json!({ "keep_password": true })).await.assert(StatusCode::NO_CONTENT, "");
    assert!(thief.enter(&site.a).await.onward().await.is_some(), "the admin kept it: {}", thief.page.text);
    let mut ana = Session::new(&site).await;
    assert!(site.audit("user.password_ended").await.is_empty());

    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(refused(&site.sign_in(&site.a, "").await), "400 invalid_credentials");
    let mut again = Browser::at(&site, &site.a).await;
    again.password().await;
    assert_eq!(again.page.status, StatusCode::UNAUTHORIZED, "{}", again.page.text);
    assert!(thief.enter(&site.a).await.asks("/signin/password"), "{}: {}", thief.at, thief.page.text);
    // The tokens in B that hang on the pages are gone; B's own password and session stay.
    let live = |token: &Value| {
        let sql = "SELECT 'live' FROM auth_private.refresh_tokens WHERE token_hash = decode('{hash}', 'hex') \
                   UNION ALL SELECT 'gone' LIMIT 1";
        site.stack.text(sql.replace("{hash}", &token_hash(token.as_str().unwrap())))
    };
    assert_eq!(live(&through.body["refresh_token"]).await, "gone");
    let r = site.refresh(&site.b, "", theirs.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(sign_in_at_b().await.status, StatusCode::OK);
    let r = app.get(&page, &admin.auth).await;
    assert!(!ways(&r).contains(&json!("person_password")), "{}", r.text);
    assert_eq!(site.events("password_ended").await, "password_ended admin", "A's: B had its own");
    let gone = [(person.clone(), json!({ "project_id": site.a_id, "account_id": person }))];
    assert_eq!(site.audit("user.password_ended").await, gone);
    let keeps: Vec<Value> =
        site.audit("user.second_step_reset").await.into_iter().map(|(_, said)| said["keep_password"].clone()).collect();
    assert_eq!(keeps, [true, false]);
    let last = || site.stack.app.state.mailer.captured().into_iter().rfind(|mail| mail.to == EMAIL).unwrap().text;
    let pages = "Your password for the sign-in page of Acme no longer works either";
    assert!(last().contains(pages), "{}", last());

    // A new password there, and a second step of the person's own: whoever knows the password is not in with it.
    let mut ana = Session::by_mail(&site).await;
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    again.follow("view=forgot").await.send("/signin/email", &[("email", EMAIL)]).await;
    again.type_code("/signin/code").await.send("/signin/password/set", &[("password", NEW_PASSWORD)]).await;
    assert!(again.sso().is_some(), "{}", again.page.text);
    let tablet = site.of_the_person("tablet").await;
    let mut thief = Browser::at(&site, &site.b).await;
    thief.send("/signin/password", &[("email", EMAIL), ("password", NEW_PASSWORD)]).await;
    assert!(thief.step(&tablet.code(0)).await.sso().is_some(), "{}", thief.page.text);
    let on_the_pages = || {
        site.stack.text(
            "SELECT concat((SELECT string_agg(to_jsonb(p)::text, ' ') FROM auth_private.passwords p), ' ', \
                           (SELECT string_agg(id::text, ' ' ORDER BY id) FROM auth_private.sessions \
                             WHERE project_id IS NULL), ' ', \
                           (SELECT string_agg(id::text, ' ') FROM auth_private.factors WHERE project_id IS NULL))"
                .to_owned(),
        )
    };
    let before = on_the_pages().await;
    let r = app.get(&page, &admin.auth).await;
    assert_eq!(r.body["person"], json!({ "id": person, "accounts": 2, "second_step": true }), "{}", r.text);
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(on_the_pages().await, before);
    assert_eq!(site.audit("user.password_ended").await, gone);
    assert!(!last().contains(pages), "{}", last());
    site.stack.teardown().await;
}

/// The second step that a person set on the sign-in pages is reset on the workspace: every session of theirs ends, in
/// each project, and by default their password. What they set in a project stays there.
#[tokio::test]
async fn the_console_resets_the_second_step_of_a_person() {
    let site = site().await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    let mut ana = Session::new(&site).await;
    let elsewhere = site.sign_in(&site.b, "").await;
    let person: Uuid = claims_of(&ana.access)["sub"].as_str().unwrap().parse().unwrap();
    // As the pages keep a password that somebody sets there.
    site.sql(
        "INSERT INTO auth.identities (user_id, provider, subject, set_by) \
         SELECT user_id, 'password', 'ana', 'user' FROM auth_private.passwords",
    )
    .await;
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    let page = format!("/v1/workspaces/{}/users/{person}", admin.workspace_id);
    let reset = format!("{page}/second-step/reset");
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");
    let theirs = async || {
        let mut conn = conn(&site.stack).await;
        let asking = ask(Owner::Person(person), None);
        let tablet = enrol(&site.stack, &mut conn, &asking, "tablet").await;
        let (check, _) = typed(&site.stack, &mut conn, &asking, &tablet, &tablet.code(0)).await;
        assert!(matches!(check, Check::Right(_)), "{check:?}");
        tablet.id
    };
    let tablet = theirs().await;

    let ids = |r: &common::Resp| -> Vec<Value> {
        r.body["factors"].as_array().unwrap().iter().map(|f| json!([f["id"], f["project_id"]])).collect()
    };
    let r = app.get(&page, &admin.auth).await;
    assert_eq!(ids(&r), [json!([tablet, null])], "{}", r.text);
    let r = app.get(&format!("/v1/projects/{}/users/{person}", site.a_id), &admin.auth).await;
    assert_eq!(ids(&r), [json!([phone.id, null])], "nothing here tells of the person's: {}", r.text);
    let r = app.get(&format!("{page}/export"), &admin.auth).await;
    assert_eq!(ids(&r), [json!([phone.id, site.a_id]), json!([tablet, null])], "{}", r.text);
    let developer = app.add_member(&admin.auth, admin.workspace_id, "dev@example.com", "developer").await.auth;
    let (_, token) = app.create_token(&admin.auth, admin.workspace_id, &["auth:read", "auth:write"], None).await;
    for who in [&developer, &token] {
        app.post(&reset, who, json!({})).await.assert(StatusCode::FORBIDDEN, "forbidden");
    }
    let unknown = format!("/v1/workspaces/{}/users/{}/second-step/reset", admin.workspace_id, Uuid::now_v7());
    app.post(&unknown, &admin.auth, json!({})).await.assert(StatusCode::NOT_FOUND, "not_found");

    app.post(&reset, &admin.auth, json!({ "keep_password": true })).await.assert(StatusCode::NO_CONTENT, "");
    assert_eq!(refused(&site.get_user(&site.a, "", &ana.access).await), "403 session_not_found");
    let r = site.refresh(&site.b, "", elsewhere.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(refused(&r), "400 refresh_token_not_found");
    let r = app.get(&page, &admin.auth).await;
    assert_eq!((ids(&r).len(), &r.body["methods"]), (0, &json!(["password"])), "{}", r.text);
    let ana = Session::new(&site).await;
    assert_eq!(ana.user().await["factors"][0]["id"], json!(phone.id), "the project's own stays");

    theirs().await;
    app.post(&reset, &admin.auth, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    for key in [&site.a, &site.b] {
        assert_eq!(refused(&site.sign_in(key, "").await), "400 invalid_credentials");
    }
    let r = app.get(&page, &admin.auth).await;
    assert_eq!(r.body["methods"], json!([]), "{}", r.text);
    assert_eq!(site.events("%_ended").await, "password_ended admin, password_ended admin", "in each project");
    let mails = site.stack.app.state.mailer.captured();
    let told = mails.iter().filter(|mail| mail.subject == "The second step of your Acme account was reset");
    assert_eq!(told.map(|mail| mail.to.as_str()).collect::<Vec<_>>(), [EMAIL, EMAIL]);
    let of = |keep: bool| (person.to_string(), json!({ "kinds": ["totp"], "keep_password": keep }));
    assert_eq!(site.audit("user.second_step_reset").await, [of(true), of(false)]);
    site.stack.teardown().await;
}

/// Whatever meets a second step at the same moment, over and over: every call gets an answer of its own and one code
/// passes once. No token says `aal2` that did not pass, and none from before the step outlives it.
#[tokio::test]
async fn whatever_meets_a_second_step_leaves_no_token_that_did_not_pass() {
    let site = site().await;
    let mut owner = Session::new(&site).await;
    let mut phone = owner.enroll("phone").await;
    owner.pass(&phone).await;
    let mut passed = std::collections::BTreeSet::from([owner.id()]);
    for round in 0..12 {
        let (mut one, two) = (Session::new(&site).await, Session::new(&site).await);
        let challenges = (one.challenge(&phone).await, two.challenge(&phone).await);
        site.forget_steps().await;
        let code = phone.code(0);
        let (first, second, refreshed, last) = tokio::join!(
            one.verify(&phone, challenges.0, &code),
            two.verify(&phone, challenges.1, &code),
            site.refresh(&site.a, "", &one.refresh),
            async {
                match round % 3 {
                    0 => two.call(Method::POST, "/logout?scope=global", None).await,
                    1 => two.call(Method::POST, "/logout?scope=local", None).await,
                    _ => owner.call(Method::DELETE, &format!("/factors/{}", phone.id), None).await,
                }
            }
        );
        for (what, r) in [("one", &first), ("two", &second), ("refresh", &refreshed), ("last", &last)] {
            assert!(r.status.as_u16() < 500, "{round} {what}: {}", r.text);
        }
        let right: Vec<_> = [&first, &second].into_iter().filter(|r| r.status == StatusCode::OK).collect();
        assert!(right.len() <= 1, "{round}: {} {}", first.text, second.text);
        for r in right {
            let session = Session::of(&site, "", r);
            assert_eq!(session.level(), "aal2 totp password", "{round}");
            passed.insert(session.id());
        }
        if refreshed.status == StatusCode::OK {
            one = Session::of(&site, "", &refreshed);
            assert_eq!(one.level(), "aal1 password", "{round}");
        }
        let before = format!(
            "SELECT count(*) FROM auth_private.refresh_tokens WHERE step_factor IS NULL AND session_id = '{}'",
            one.id()
        );
        assert!(first.status != StatusCode::OK || site.stack.scalar(&before).await == 0, "{round}: it goes with them");
        one.refresh().await;
        assert_eq!(one.level(), "aal1 password", "{round}");
        let sessions = "SELECT coalesce(string_agg(DISTINCT session_id::text, ' '), '') \
                          FROM auth_private.refresh_tokens WHERE step_factor IS NOT NULL";
        let sessions = site.stack.text(sessions.to_owned()).await;
        assert!(sessions.split_whitespace().all(|id| passed.contains(id)), "{round}: {sessions} of {passed:?}");
        // The sign-out of all took the owner's session too, and the removal the factor.
        if round % 3 == 0 {
            owner = Session::new(&site).await;
        } else if round % 3 == 2 {
            assert_eq!(last.status, StatusCode::OK, "{}", last.text);
            phone = owner.enroll(&format!("phone {round}")).await;
        }
        owner.pass(&phone).await;
        passed.insert(owner.id());
    }
    site.stack.teardown().await;
}

/// Whoever only reads the mail of an account signs in with a code and gets no further, whoever confirmed the address
/// before: nobody, a mail of ours, a provider, the project's key or an import. The account joins its person with that
/// sign-in. What nobody vouched for ends then, but not the second step: the mailbox would be a way to get rid of it.
/// The console shows that it is older than the proof, until somebody passes it.
#[tokio::test]
async fn the_mailbox_alone_does_not_get_past_a_second_step() {
    let site = site().await;
    site.set(json!({ "manual_linking": true })).await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
    let post = async |path: &str, body: Value| site.call(&host, Method::POST, path, &key, Some(body)).await;
    let hash = app.state.passwords.hash(NEW_PASSWORD.to_owned()).await.unwrap();
    for by in ["nobody", "outside", "inside", "provider", "key", "source"] {
        let (id, email) = (Uuid::now_v7(), format!("{by}@example.test"));
        site.sql(&format!(
            "INSERT INTO auth.users (id, email, email_verified) VALUES ('{id}', NULL, false); \
             INSERT INTO auth.consents (user_id, project_id, email, confirmed_by, email_confirmed_at) \
             SELECT '{id}', '{project}', '{email}', c, CASE WHEN c IS NOT NULL THEN now() END \
               FROM (SELECT nullif('{by}', 'nobody') AS c) confirmed; \
             INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
             VALUES ('{project}', '{id}', '{hash}')",
            project = site.a_id
        ))
        .await;
        let phone = site.set_up(Owner::Account { project: site.a_id, id }, "phone").await;
        let r = post("/auth/v1/otp", json!({ "email": email })).await;
        assert_eq!(r.status, StatusCode::OK, "{by}: {}", r.text);
        let body = json!({ "email": email, "token": site.mail(&email).0, "type": "email" });
        let mut reader = Session::of(&site, "", &post("/auth/v1/verify", body).await);
        assert_eq!((&claims_of(&reader.access)["sub"], reader.level()), (&json!(id), "aal1 otp".to_owned()), "{by}");
        let factor = reader.user().await["factors"][0].clone();
        assert_eq!((&factor["id"], &factor["status"]), (&json!(phone.id), &json!("verified")), "{by}");

        let login = "/user/identities/authorize?provider=github&skip_http_redirect=true";
        let factor = json!({ "factor_type": "totp", "friendly_name": "mine" });
        for (method, path, body, refusal) in [
            (Method::PUT, "/user".to_owned(), Some(json!({ "password": "a password of theirs" })), "401"),
            (Method::PUT, "/user".to_owned(), Some(json!({ "email": "theirs@example.test" })), "401"),
            (Method::POST, "/factors".to_owned(), Some(factor), "403"),
            (Method::POST, CODES.to_owned(), Some(json!({})), "403"),
            (Method::GET, login.to_owned(), None, "403"),
            (Method::DELETE, format!("/factors/{}", phone.id), None, "422"),
        ] {
            let r = reader.call(method.clone(), &path, body).await;
            assert_eq!(refused(&r), format!("{refusal} insufficient_aal"), "{by}: {method} {path}: {}", r.text);
        }

        // The password of an account that nobody vouched for is gone: whoever signed up could have set it.
        let vouched = !["nobody", "outside"].contains(&by);
        let r = post("/auth/v1/token?grant_type=password", json!({ "email": email, "password": NEW_PASSWORD })).await;
        assert_eq!(r.status == StatusCode::OK, vouched, "{by}: {}", r.text);
        let page = format!("/v1/projects/{}/users/{id}", site.a_id);
        let marked = async || app.get(&page, &admin.auth).await.body["factors"][0]["before_proof"].clone();
        assert_eq!(marked().await, !vouched, "{by}");
        reader.pass(&phone).await;
        assert_eq!(marked().await, false, "{by}");
        let r = reader.call(Method::PUT, "/user", Some(json!({ "password": "the owner's new password" }))).await;
        assert_eq!(r.status, StatusCode::OK, "{by}: {}", r.text);
    }
    site.stack.teardown().await;
}

/// The other way around: a stranger signed up with the address of somebody else, where a project confirms none, and set
/// a second step up. Once the owner of the address signs in with a mailed code, nothing that the stranger has opens the
/// account. The owner sees whom to ask, and the reset leaves nothing of the stranger's.
#[tokio::test]
async fn a_second_step_left_by_a_stranger_opens_nothing_for_them() {
    const LEE: &str = "lee@example.test";
    let site = site().await;
    site.set(json!({ "confirm_email": false })).await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
    let post = async |path: &str, body: Value| site.call(&host, Method::POST, path, &key, Some(body)).await;
    let password =
        async || post("/auth/v1/token?grant_type=password", json!({ "email": LEE, "password": NEW_PASSWORD })).await;
    let by_code = async |ask: &str, kind: &str| {
        let r = post(ask, json!({ "email": LEE })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        post("/auth/v1/verify", json!({ "email": LEE, "token": site.mail(LEE).0, "type": kind })).await
    };
    let r = post("/auth/v1/signup", json!({ "email": LEE, "password": NEW_PASSWORD })).await;
    let mut stranger = Session::of(&site, "", &r);
    let id = claims_of(&stranger.access)["sub"].clone();
    let phone = stranger.enroll("phone").await;
    stranger.pass(&phone).await;
    let codes = stranger.codes().await;
    let mut beside = Session::of(&site, "", &password().await);
    let waits = beside.challenge(&phone).await;

    let owner = Session::of(&site, "", &by_code("/auth/v1/otp", "email").await);
    assert_eq!((&claims_of(&owner.access)["sub"], owner.level()), (&id, "aal1 otp".to_owned()));
    for session in [&mut stranger, &mut beside] {
        assert_eq!(refused(&site.get_user(&site.a, "", &session.access).await), "403 session_not_found");
        assert_eq!(refused(&session.refresh().await), "400 refresh_token_not_found");
        site.forget_steps().await;
        assert_eq!(refused(&session.verify(&phone, waits, &phone.code(0)).await), "403 session_not_found");
        let r = session.post(&format!("{CODES}/verify"), json!({ "code": codes[0] })).await;
        assert_eq!(refused(&r), "403 session_not_found");
    }
    assert_eq!(refused(&password().await), "400 invalid_credentials");
    let r = owner.call(Method::PUT, "/user", Some(json!({ "password": "copper meadow drum nine" }))).await;
    assert_eq!(refused(&r), "401 insufficient_aal");
    site.sql("UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'").await;
    let mut browser = Browser::at(&site, &site.a).await;
    browser.send("/signin/email", &[("email", LEE)]).await;
    browser.send("/signin/code", &[("code", &site.mailed_code(LEE))]).await.onward().await;
    assert!(browser.asks("/signin/step"), "{}", browser.page.text);
    assert!(browser.page.text.contains("If you did not set this up, ask"), "{}", browser.page.text);

    let page = format!("/v1/projects/{}/users/{}", site.a_id, id.as_str().unwrap());
    let r = app.get(&page, &admin.auth).await;
    let factors = r.body["factors"].as_array().unwrap();
    assert_eq!(factors.len(), 2, "{}", r.text);
    assert!(factors.iter().all(|factor| factor["before_proof"] == true), "{}", r.text);
    app.post(&format!("{page}/second-step/reset"), &admin.auth, json!({})).await.assert(StatusCode::NO_CONTENT, "");
    let owner = Session::of(&site, "", &by_code("/auth/v1/recover", "recovery").await);
    let r = owner.call(Method::PUT, "/user", Some(json!({ "password": "copper meadow drum nine" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.body.get("factors"), None, "{}", r.text);
    site.stack.teardown().await;
}

/// A secret is in the answer that gives it, and the recovery codes in theirs. Afterwards they are in no answer, page,
/// file or mail, in no log line and in no row of either database, however they are written.
#[tokio::test]
async fn secrets_and_recovery_codes_are_shown_once_and_kept_nowhere() {
    fn text(r: Answer) -> String {
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.text
    }
    let logs = captured_logs();
    let site = site().await;
    let (app, admin) = (&site.stack.app, &site.stack.owner);
    let mut later = Vec::new();
    // Of an account, at its project's API. The second one is never verified.
    let mut owner = Session::new(&site).await;
    let (phone, open) = (owner.enroll("phone").await, owner.enroll("open").await);
    later.push(owner.answer(&phone, &phone.no_code()).await.text);
    later.push(text(owner.answer(&phone, &phone.code(0)).await));
    let codes = owner.codes().await;
    let r = owner.post(&format!("{CODES}/verify"), json!({ "code": codes[0] })).await;
    let mut owner = Session::of(&site, "", &r);
    later.extend([text(r), text(owner.refresh().await)]);
    for path in ["/user", CODES] {
        later.push(text(owner.call(Method::GET, path, None).await));
    }
    let person = site.person().await;
    for path in [person.to_string(), format!("{person}/factors")] {
        later.push(text(site.by_key(Method::GET, &path).await));
    }

    // Of the person, on the pages.
    let mut browser = Browser::new(&site);
    browser.open("/account").await.mailed().await.open("/account").await;
    browser.send("/account/step", &[("name", "tablet")]).await;
    let tablet = scanned(&browser);
    browser.send("/account/step/verify", &[("code", &tablet.no_code())]).await;
    later.push(browser.page.text.clone());
    browser.send("/account/step/verify", &[("code", &tablet.code(0))]).await;
    let persons = shown_codes(&browser);
    later.push(browser.open("/account").await.page.text.clone());
    site.forget_steps().await;
    let at_a = format!("code_{}", site.a_id.simple());
    browser.send("/account/export", &[(&at_a, &phone.code(0))]).await;
    assert_eq!(browser.page.body["left_out"], Value::Null, "{}", browser.page.text);
    later.push(browser.page.text.clone());
    let mut second = Browser::new(&site);
    second.open("/account").await.password().await.follow("recovery=1").await;
    later.push(second.page.text.clone());
    second.step(&persons[0]).await.open("/account").await;
    assert_eq!(second.at, "/account", "{}", second.page.text);
    later.push(second.page.text.clone());

    let ws = admin.workspace_id;
    for page in [format!("/v1/projects/{}/users/{person}", site.a_id), format!("/v1/workspaces/{ws}/users/{person}")] {
        for path in [page.clone(), format!("{page}/export")] {
            let r = app.get(&path, &admin.auth).await;
            assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text);
            later.push(r.text);
        }
    }
    relay_workspace(&app.state, ws).await.unwrap();
    later.extend(app.state.mailer.captured().into_iter().map(|mail| format!("{mail:?}")));

    let mut clear = Vec::new();
    for device in [&phone, &open, &tablet] {
        let base32 = totp::encode_secret(&device.secret);
        clear.extend([base32.to_lowercase(), base32]);
        clear.push(data_encoding::HEXLOWER.encode(&device.secret));
        clear.push(data_encoding::BASE64_NOPAD.encode(&device.secret));
        clear.push(data_encoding::BASE64URL_NOPAD.encode(&device.secret));
    }
    for code in codes.iter().chain(&persons) {
        clear.extend([code.clone(), code.replace('-', "")]);
    }
    let clear: Vec<&str> = clear.iter().map(String::as_str).collect();
    assert_eq!(site.tables_holding(&clear).await, Vec::<String>::new());
    let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    for clear in clear {
        assert!(!logged.contains(clear), "{clear} in the log");
        assert!(!later.iter().any(|text| text.contains(clear)), "{clear} in an answer or a mail");
    }
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ the sign-in pages

impl Site {
    /// The id of the person, and of their accounts.
    async fn person(&self) -> Uuid {
        self.stack.text(format!("SELECT id::text FROM auth.users WHERE email = '{EMAIL}'")).await.parse().unwrap()
    }

    /// An authenticator that the person set up for themselves, for the pages of the workspace.
    async fn of_the_person(&self, name: &str) -> Device {
        self.set_up(Owner::Person(self.person().await), name).await
    }

    /// An authenticator that guards `owner`.
    async fn set_up(&self, owner: Owner, name: &str) -> Device {
        let mut conn = conn(&self.stack).await;
        let asking = ask(owner, None);
        let device = enrol(&self.stack, &mut conn, &asking, name).await;
        let (check, _) = typed(&self.stack, &mut conn, &asking, &device, &device.code(0)).await;
        assert!(matches!(check, Check::Right(_)), "{check:?}");
        self.forget_steps().await;
        device
    }

    /// As if nobody had signed in or guessed for a while.
    async fn later(&self) {
        self.sql(
            "DELETE FROM auth_private.sessions; DELETE FROM auth_private.attempts; \
             UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'",
        )
        .await;
        self.forget_steps().await;
    }

    async fn signed_in(&self) -> i64 {
        self.stack.scalar("SELECT count(*) FROM auth_private.sessions WHERE project_id IS NULL").await
    }
}

/// The browser has no cookie, and the page is at an end: its form is gone and it says `text`.
fn shut(browser: &Browser<'_>, status: StatusCode, text: &str) {
    assert_eq!((browser.page.status, browser.sso()), (status, None), "{}", browser.page.text);
    assert!(!browser.asks("/signin/step") && browser.page.text.contains(text), "{}", browser.page.text);
}

const EXPIRED: &str = "This page has expired.";

/// Every way in on the pages comes to the same question once the person has a second step of their own. Before the
/// right code there is no cookie and no session, the page is of no use in another browser, and nothing is done of what
/// waits for the code: no new password is stored and no login connected.
#[tokio::test]
async fn every_way_in_on_the_pages_asks_for_the_persons_second_step() {
    let (site, github) = github_site().await;
    let tablet = site.of_the_person("tablet").await;

    /// Asked for the code, somebody who came in with `method` gets a session with the right one, and the app its own.
    async fn passes(site: &Site, browser: &mut Browser<'_>, tablet: &Device, method: &str) {
        assert!(browser.asks("/signin/step"), "{method}: {}", browser.page.text);
        assert!(browser.page.text.contains("shows for Acme."), "{method}: {}", browser.page.text);
        let (at, mut form) = (browser.at.clone(), browser.fields("/signin/step"));
        let mut other = Browser::at(site, &site.a).await;
        form.insert("csrf".to_owned(), other.fields("/signin/password")["csrf"].clone());
        form.insert("code".to_owned(), tablet.code(0));
        other.post("/signin/step", form).await;
        shut(&other, StatusCode::BAD_REQUEST, EXPIRED);
        other.open(&at).await;
        shut(&other, StatusCode::BAD_REQUEST, EXPIRED);
        browser.step(&tablet.no_code()).await;
        assert_eq!((browser.page.status, browser.sso()), (StatusCode::UNAUTHORIZED, None), "{}", browser.page.text);
        assert_eq!(site.signed_in().await, 0, "{method}");
        browser.step(&tablet.code(0)).await;
        assert!(browser.sso().is_some(), "{method}: {}", browser.page.text);
        assert!(browser.onward().await.is_some(), "{method}: {}", browser.page.text);
        let r = browser.redeem(&site.a, &site.a_secret).await;
        assert_eq!(r.status, StatusCode::OK, "{method}: {}", r.text);
        // Their step counts in every project that they enter from here.
        assert_eq!(level(r.body["access_token"].as_str().unwrap()), format!("aal2 totp {method}"));
        let step = "SELECT step_factor::text FROM auth_private.sessions".to_owned();
        assert_eq!(site.stack.text(step).await, tablet.id.to_string());
        site.later().await;
    }

    let mut browser = Browser::at(&site, &site.a).await;
    passes(&site, browser.password().await, &tablet, "password").await;
    let mut browser = Browser::at(&site, &site.a).await;
    passes(&site, browser.mailed().await, &tablet, "otp").await;
    let mut browser = Browser::at(&site, &site.a).await;
    browser.send("/signin/email", &[("email", EMAIL)]).await.open(&site.mail(EMAIL).1).await;
    passes(&site, browser.send("/signin/link", &[]).await, &tablet, "otp").await;

    let logins = || site.stack.scalar("SELECT count(*) FROM auth.identities WHERE provider = 'github'");
    let mut browser = Browser::at(&site, &site.a).await;
    let github = async |browser: &mut Browser<'_>, id: u64| {
        browser.send("/signin/github", &[]).await;
        let back = github.approve(&browser.onto(), id, EMAIL, true);
        browser.open(&format!("/signin/github/callback?{back}")).await;
    };
    github(&mut browser, 7).await;
    browser.send("/signin/provider/link/code", &[]).await.type_code("/signin/provider/link/verify").await;
    assert_eq!(logins().await, 0, "not before the code");
    passes(&site, &mut browser, &tablet, "otp").await;
    assert_eq!(logins().await, 1);
    let mut browser = Browser::at(&site, &site.a).await;
    github(&mut browser, 8).await;
    browser.send("/signin/provider/link", &[("password", two_projects::PASSWORD)]).await;
    assert_eq!(logins().await, 1, "not before the code");
    passes(&site, &mut browser, &tablet, "password").await;
    assert_eq!(logins().await, 2);
    let mut browser = Browser::at(&site, &site.a).await;
    github(&mut browser, 8).await;
    passes(&site, &mut browser, &tablet, "oauth").await;

    let kept = || site.stack.text("SELECT hash FROM auth_private.passwords".to_owned());
    let (before, mut browser) = (kept().await, Browser::at(&site, &site.a).await);
    browser.follow("view=forgot").await.send("/signin/email", &[("email", EMAIL)]).await;
    browser.type_code("/signin/code").await.send("/signin/password/set", &[("password", NEW_PASSWORD)]).await;
    assert_eq!(kept().await, before, "not before the code");
    passes(&site, &mut browser, &tablet, "password").await;
    assert_ne!(kept().await, before);
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);

    // Whatever comes between the two steps counts.
    let ban = "UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day'";
    let between = [
        (ban, StatusCode::FORBIDDEN, "This account cannot sign in."),
        ("UPDATE auth_private.passwords SET updated_at = now()", StatusCode::BAD_REQUEST, EXPIRED),
        ("UPDATE auth_private.challenges SET expires_at = now()", StatusCode::BAD_REQUEST, EXPIRED),
        ("DELETE FROM auth_private.factors", StatusCode::BAD_REQUEST, EXPIRED),
    ];
    for (event, status, text) in between {
        let mut browser = Browser::at(&site, &site.a).await;
        browser.send("/signin/password", &[("email", EMAIL), ("password", NEW_PASSWORD)]).await;
        assert!(browser.asks("/signin/step"), "{event}: {}", browser.page.text);
        site.sql(event).await;
        shut(browser.step(&tablet.code(0)).await, status, text);
        assert_eq!(site.signed_in().await, 0, "{event}");
        site.sql("UPDATE auth.users SET status = 'active', banned_until = NULL").await;
        site.forget_steps().await;
    }
    // Without a second step there is no question.
    let mut browser = Browser::at(&site, &site.a).await;
    browser.send("/signin/password", &[("email", EMAIL), ("password", NEW_PASSWORD)]).await;
    assert!(browser.sso().is_some() && browser.onward().await.is_some(), "{}", browser.page.text);
    site.stack.teardown().await;
}

/// A project whose account has a second step asks for that one, every time and whatever step of their own somebody
/// passed on the pages. Until then no code for its app leaves them, not with `prompt=none` either.
#[tokio::test]
async fn an_app_gets_no_code_before_the_step_of_its_account() {
    let site = site().await;
    let mut ana = Session::new(&site).await;
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    site.forget_steps().await;
    // Somebody has the mailbox, and set up a second step of their own for the pages.
    let own = site.of_the_person("own").await;
    let mut thief = Browser::at(&site, &site.b).await;
    thief.mailed().await.step(&own.code(0)).await;
    assert!(thief.onward().await.is_some(), "B's account has none: {}", thief.page.text);
    site.forget_steps().await;
    let codes = "SELECT count(*) FROM auth_private.grants";
    let before = site.stack.scalar(codes).await;
    assert_eq!(thief.enter(&site.a).await.onward().await, None, "{}", thief.page.text);
    let text = thief.page.text.clone();
    assert!(thief.asks("/signin/step") && text.contains("shows for Shop."), "{text}");
    assert!(text.contains("If you did not set this up, ask the app&#39;s support."), "{text}");
    thief.step(&own.code(0)).await;
    assert_eq!(thief.page.status, StatusCode::UNAUTHORIZED, "another secret: {}", thief.page.text);
    thief.send("/signin/step", &[("factor", &own.id.to_string()), ("code", &own.code(0))]).await;
    assert!(thief.asks("/signin/step") && thief.page.status == StatusCode::OK, "none of its: {}", thief.page.text);
    thief.asked(&site.a, "&prompt=none").await;
    assert_eq!((thief.answer("error").as_deref(), thief.code()), (Some("interaction_required"), None), "{}", thief.at);
    assert_eq!(site.stack.scalar(codes).await, before);

    // With the code the app has its own, and the tokens carry that step. The next time it is asked for again.
    thief.enter(&site.a).await.step(&phone.code(0)).await;
    let r = thief.redeem(&site.a, &site.a_secret).await;
    assert_eq!(level(r.body["access_token"].as_str().unwrap()), "aal2 totp otp");
    let steps = "SELECT string_agg(DISTINCT step_factor::text, ' ') FROM auth_private.refresh_tokens \
                  WHERE project_id = '{a}'";
    assert_eq!(site.stack.text(steps.replace("{a}", &site.a_id.to_string())).await, phone.id.to_string());
    site.forget_steps().await;
    assert!(thief.enter(&site.a).await.asks("/signin/step"), "{}", thief.page.text);
    assert!(thief.enter(&site.b).await.code().is_some(), "{}", thief.page.text);
    // Somebody else at this browser signs in from the beginning.
    thief.enter(&site.a).await.follow("/signin?flow=").await;
    assert!(thief.asks("/signin/password"), "{}", thief.page.text);

    // A ban of the project is told in place of the question. Without the factor there is none any more, and without
    // the session they sign in.
    let ban = "UPDATE auth.consents SET banned_until = 'infinity' WHERE project_id = '{a}'";
    let factors = "DELETE FROM auth_private.factors WHERE project_id = '{a}'";
    thief.enter(&site.a).await;
    site.sql(&ban.replace("{a}", &site.a_id.to_string())).await;
    thief.step(&phone.code(0)).await;
    assert_eq!(thief.page.status, StatusCode::FORBIDDEN, "{}", thief.page.text);
    site.sql("UPDATE auth.consents SET banned_until = NULL").await;
    thief.enter(&site.a).await;
    let mut late = Browser::at(&site, &site.a).await;
    late.password().await.step(&own.code(0)).await;
    assert!(late.asks("/signin/step") && late.page.text.contains("shows for Shop."), "{}", late.page.text);
    site.sql(&factors.replace("{a}", &site.a_id.to_string())).await;
    assert!(thief.step("000000").await.code().is_some(), "{}", thief.page.text);
    site.sql("DELETE FROM auth_private.sessions").await;
    assert!(late.step("000000").await.asks("/signin/password"), "{}", late.page.text);
    site.stack.teardown().await;
}

/// Once the person has a second step, their password is a wrong one in a project's own form: the same answer after as
/// many hashes, counted in the same way and refused without a hash after five. They hear of it once. A password of the
/// account's own works.
#[tokio::test]
async fn a_password_behind_a_second_step_is_a_wrong_one_at_an_api() {
    let site = site().await;
    let person = site.person().await;
    assert_eq!(Session::new(&site).await.level(), "aal1 password");
    site.of_the_person("tablet").await;
    let tried = async |password: &str| {
        let hashes = || site.stack.app.state.passwords.hashes();
        let counted = "SELECT count(*) FROM auth_private.attempts WHERE kind LIKE 'password%'";
        let (hashed, before) = (hashes(), site.stack.scalar(counted).await);
        let (path, key) = ("/auth/v1/token?grant_type=password", [("apikey", site.a.as_str())]);
        let body = json!({ "email": EMAIL, "password": password });
        let r = site.call(&api_host(&site.a), Method::POST, path, &key, Some(body)).await;
        (refused(&r), r.body, hashes() - hashed, site.stack.scalar(counted).await - before)
    };
    let wrong = tried("not the password").await;
    assert_eq!((wrong.0.as_str(), wrong.2, wrong.3), ("400 invalid_credentials", 2, 2), "{}", wrong.1);
    for _ in 0..4 {
        assert_eq!(tried(two_projects::PASSWORD).await, wrong);
    }
    let sixth = tried(two_projects::PASSWORD).await;
    assert_eq!((&sixth.0, &sixth.1, sixth.2), (&wrong.0, &wrong.1, 0));
    let told = || {
        let mails = site.stack.app.state.mailer.captured().into_iter();
        mails.filter(|mail| mail.subject == "Your Acme password does not work in Shop's own form").count()
    };
    for _ in 0..500 {
        if told() > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(told(), 1);
    // That mail, and the one about too many attempts.
    let claimed = "SELECT count(*) FROM auth_private.attempts WHERE kind = 'lockout_notice'";
    assert_eq!(site.stack.scalar(claimed).await, 2);

    // As the proof of a call it is a wrong one too. On the pages it is right, and the step is asked for.
    site.later().await;
    let ana = Session::by_mail(&site).await;
    let change = json!({ "password": NEW_PASSWORD, "current_password": two_projects::PASSWORD });
    assert_eq!(refused(&ana.call(Method::PUT, "/user", Some(change)).await), "400 current_password_mismatch");
    assert!(Browser::at(&site, &site.a).await.password().await.asks("/signin/step"));
    let (path, key) = (format!("/auth/v1/admin/users/{person}"), [("apikey", site.a_secret.as_str())]);
    let own = Some(json!({ "password": NEW_PASSWORD }));
    let r = site.call(&api_host(&site.a), Method::PUT, &path, &key, own).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(Session::with(&site, NEW_PASSWORD).await.level(), "aal1 password");
    site.stack.teardown().await;
}

/// Codes typed on the pages count as at the API, together with those: five wrong ones in a quarter of an hour, then a
/// right one waits too. A code passes once, whoever types it where. A recovery code goes past the wait, and once.
#[tokio::test]
async fn codes_on_the_pages_are_counted_as_at_the_api() {
    let site = site().await;
    let mut ana = Session::new(&site).await;
    let phone = ana.enroll("phone").await;
    ana.pass(&phone).await;
    let codes = ana.codes().await;
    let mut browser = Browser::at(&site, &site.a).await;
    assert_eq!(browser.password().await.onward().await, None, "{}", browser.page.text);
    // The last step that passed is a little ahead, so that every code of now is an old one.
    site.sql("UPDATE auth_private.factors SET last_step = last_step + 2").await;
    browser.step(&phone.code(0)).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    let counted = "SELECT count(*) FROM auth_private.attempts WHERE kind = 'mfa_user'";
    assert_eq!(site.stack.scalar(counted).await, 0, "a used one is no guess");

    site.forget_steps().await;
    for _ in 0..3 {
        assert_eq!(refused(&ana.answer(&phone, &phone.no_code()).await), "422 mfa_verification_failed");
    }
    for _ in 0..2 {
        assert_eq!(browser.step(&phone.no_code()).await.page.status, StatusCode::UNAUTHORIZED);
    }
    browser.step(&phone.code(0)).await;
    assert_eq!(browser.page.status, StatusCode::TOO_MANY_REQUESTS, "{}", browser.page.text);
    let wait: i64 = browser.page.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=900).contains(&wait), "{wait}");
    assert!(browser.page.text.contains("Too many wrong codes."), "{}", browser.page.text);
    assert_eq!(refused(&ana.answer(&phone, &phone.code(0)).await), "429 over_request_rate_limit");
    let locked = |mails: Vec<String>| mails.iter().filter(|subject| subject.contains("Wrong codes")).count();
    assert_eq!(locked(site.told()), 1);

    browser.follow("recovery=1").await.step("aaaa-aaaa-aaaa-aaaa").await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED);
    assert!(browser.page.text.contains("This recovery code is not right"), "{}", browser.page.text);
    assert!(browser.step(&codes[0]).await.onward().await.is_some(), "{}", browser.page.text);
    let r = browser.redeem(&site.a, &site.a_secret).await;
    assert_eq!(level(r.body["access_token"].as_str().unwrap()), "aal2 mfa/recovery_code password");
    assert!(site.told().last().unwrap().contains("ecovery code"), "{:?}", site.told());
    browser.enter(&site.a).await.follow("recovery=1").await.step(&codes[0]).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);

    // Many at once: five are looked at, and of one right code sent often one passes.
    site.sql("DELETE FROM auth_private.attempts").await;
    browser.enter(&site.a).await;
    let burst = async |code: &str, times: usize| {
        let form = [("code", code)];
        let sent = (0..times).map(|_| browser.once("/signin/step", &form));
        let answers = join_all(sent).await.into_iter().map(|r| r.status.as_u16());
        let answers = sorted(answers);
        let mut counted: Vec<(u16, usize)> = Vec::new();
        for status in answers {
            match counted.last_mut() {
                Some((last, times)) if *last == status => *times += 1,
                _ => counted.push((status, 1)),
            }
        }
        counted
    };
    assert_eq!(burst(&phone.no_code(), 40).await, [(401, 5), (429, 35)]);
    assert_eq!(burst(&phone.code(0), 1).await, [(429, 1)]);
    site.sql("DELETE FROM auth_private.attempts").await;
    assert_eq!(burst(&phone.code(0), 6).await, [(303, 1), (401, 5)]);
    site.stack.teardown().await;
}

/// Whoever has several devices says which one shows the code, and the choice stays after a wrong one. What waits for a
/// code of the person's ends with five wrong ones, and at most ten wait.
#[tokio::test]
async fn the_pages_ask_which_device_shows_the_code() {
    let site = site().await;
    let person = site.person().await;
    let (tablet, phone) = (site.of_the_person("tablet").await, site.of_the_person("").await);
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await;
    let named = |device: &Device, name: &str| (device.id.to_string(), name.to_owned());
    assert_eq!(browser.choices(), [named(&tablet, "tablet"), named(&phone, "Authenticator app 2")]);
    assert_eq!(browser.fields("/signin/step")["factor"], tablet.id.to_string());
    browser.send("/signin/step", &[("factor", &phone.id.to_string()), ("code", &tablet.code(0))]).await;
    assert_eq!((browser.page.status, browser.sso()), (StatusCode::UNAUTHORIZED, None), "{}", browser.page.text);
    assert_eq!(browser.fields("/signin/step")["factor"], phone.id.to_string());
    assert!(!browser.page.text.contains("recovery code</a>"), "there are none: {}", browser.page.text);
    assert!(browser.step(&phone.code(0)).await.sso().is_some(), "{}", browser.page.text);

    // Recovery codes of the person's own, in their language.
    let (mut conn, asking) = (conn(&site.stack).await, ask(Owner::Person(person), None));
    let look = factors::look(&mut conn, &asking).await.unwrap().unwrap();
    let (set, writes) = RecoveryCodes::new(asking.owner, &look, "Recovery codes").unwrap();
    let _ = writes.commit(&mut conn).await.unwrap();
    drop(conn);
    let recovering = async |codes: &[&str]| {
        let mut browser = Browser::new(&site);
        browser.asked(&site.a, "&ui_locales=id").await.password().await;
        assert!(browser.page.text.contains("Pastikan ini Anda"), "{}", browser.page.text);
        browser.follow("recovery=1").await;
        for code in codes {
            browser.step(code).await;
        }
        browser
    };
    let four = ["aaaa-aaaa-aaaa-aaaa"; 4];
    let [first, second, ..] = set.codes.as_slice() else { panic!("ten codes") };
    let browser = recovering(&[&four[..], &[first.as_str()]].concat()).await;
    assert!(browser.sso().is_some(), "{}", browser.page.text);
    let left = "SELECT count(*) FROM auth_private.recovery_codes WHERE used_at IS NULL";
    assert_eq!(site.stack.scalar(left).await, 9);
    let mut browser = recovering(&[&four[..], &four[..1]].concat()).await;
    shut(&browser, StatusCode::BAD_REQUEST, "Halaman ini sudah kedaluwarsa.");
    assert!(browser.follow("/signin?view=signin").await.asks("/signin/password"), "{}", browser.page.text);
    let browser = recovering(&[second.as_str()]).await;
    assert!(browser.sso().is_some(), "{}", browser.page.text);

    // Five wrong codes of a device lock the person, and the page that waits is at its end.
    site.later().await;
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await;
    for _ in 0..5 {
        browser.step(&tablet.no_code()).await;
    }
    shut(&browser, StatusCode::TOO_MANY_REQUESTS, "Too many attempts.");
    browser.enter(&site.a).await.password().await.step(&tablet.code(0)).await;
    assert_eq!((browser.page.status, browser.sso()), (StatusCode::TOO_MANY_REQUESTS, None), "{}", browser.page.text);
    assert!(browser.asks("/signin/step") && browser.page.headers.contains_key("retry-after"));

    // The first of eleven that wait is let go.
    site.later().await;
    browser.enter(&site.a).await.password().await;
    for _ in 0..10 {
        assert!(Browser::at(&site, &site.a).await.password().await.asks("/signin/step"));
    }
    shut(browser.step(&tablet.code(0)).await, StatusCode::BAD_REQUEST, EXPIRED);
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ the account page

impl<'a> Browser<'a> {
    /// A new one on the person's own page, signed in with their password and with `code` where that is asked for.
    async fn home(site: &'a Site, code: Option<&str>) -> Self {
        let mut browser = Self::new(site);
        browser.open("/account").await.password().await;
        if let Some(code) = code {
            browser.step(code).await;
        }
        browser.open("/account").await;
        assert_eq!((browser.page.status, browser.at.as_str()), (StatusCode::OK, "/account"), "{}", browser.page.text);
        browser
    }

    /// Whoever used it is signed out.
    async fn is_out(&mut self) -> bool {
        self.open("/account").await.asks("/signin/password")
    }
}

/// The authenticator whose secret is on the page, this once.
fn scanned(browser: &Browser<'_>) -> Device {
    let html = &browser.page.text;
    let secret = html.split_once("<p class=\"key\">").unwrap_or_else(|| panic!("no secret: {html}")).1;
    let secret = totp::decode_secret(secret.split('<').next().unwrap()).unwrap();
    assert!(html.contains("<svg "), "{html}");
    Device { id: browser.fields("/account/step/verify")["factor"].parse().unwrap(), secret }
}

/// The recovery codes that are on the page, this once.
fn shown_codes(browser: &Browser<'_>) -> Vec<String> {
    let html = &browser.page.text;
    let list = html.split_once("<ul class=\"key\">").unwrap_or_else(|| panic!("no codes: {html}")).1;
    let items = list.split("</ul>").next().unwrap().split("<li>").skip(1);
    items.map(|item| item.split('<').next().unwrap().to_owned()).collect()
}

/// A person sets up a second step of their own, renews the recovery codes and removes it again: what is shown once,
/// what they are told before, and who is signed out by which change.
#[tokio::test]
async fn a_person_manages_their_own_second_step() {
    let site = site().await;
    let (mut other, mut ana) = (Browser::home(&site, None).await, Session::new(&site).await);
    // With the password alone nobody adds the first one: it would lock out whoever has the mailbox.
    let mut browser = Browser::home(&site, None).await;
    assert!(browser.page.text.contains("So nobody who only knows your password"), "{}", browser.page.text);
    assert!(!browser.asks("/account/step"), "{}", browser.page.text);
    let form = browser.fields("/account/reauth/code");
    browser.post("/account/step", form).await;
    assert_eq!(browser.page.status, StatusCode::FORBIDDEN, "{}", browser.page.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.factors").await, 0);
    browser.send("/account/reauth/code", &[]).await.type_code("/account/reauth/verify").await;
    let before = browser.page.text.split("Add an authenticator app</button>").next().unwrap();
    assert!(
        before.contains("Apps that ask for your password in a form of their own will then want a code"),
        "{before}"
    );

    browser.send("/account/step", &[("name", "phone")]).await;
    assert_eq!(browser.page.status, StatusCode::OK, "{}", browser.page.text);
    assert_eq!(browser.page.headers["cache-control"], "no-store");
    let phone = scanned(&browser);
    browser.send("/account/step/verify", &[("code", &phone.no_code())]).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    let once = ["<svg", "class=\"key\""];
    assert!(!once.iter().any(|shown| browser.page.text.contains(shown)), "{}", browser.page.text);
    assert_eq!(other.open("/account").await.at, "/account", "it guards nothing yet");

    browser.send("/account/step/verify", &[("code", &phone.code(0))]).await;
    let codes = shown_codes(&browser);
    assert_eq!((browser.page.status, codes.len()), (StatusCode::OK, 10));
    assert!(other.is_out().await, "{}", other.page.text);
    assert_eq!(refused(&ana.refresh().await), "400 refresh_token_not_found");
    let mail = site.stack.app.state.mailer.captured().pop().unwrap();
    assert_eq!(mail.subject, "An authenticator app was added to your Acme account");
    assert!(mail.text.contains(&format!("https://{HOST}/account")), "{}", mail.text);
    browser.follow("/account").await;
    for shown in ["phone, added", "Recovery codes left: 10"] {
        assert!(browser.page.text.contains(shown), "{shown}: {}", browser.page.text);
    }

    // One more has a name of its own or none. One whose page was lost makes way when they begin again.
    site.forget_steps().await;
    let mut second = Browser::home(&site, Some(&phone.code(0))).await;
    browser.send("/account/step", &[("name", "phone")]).await;
    assert_eq!(browser.page.status, StatusCode::CONFLICT, "{}", browser.page.text);
    assert!(browser.page.text.contains("You already have a device with this name."), "{}", browser.page.text);
    let mut added = Vec::new();
    for _ in 0..2 {
        browser.open("/account").await.send("/account/step", &[]).await;
        let (device, mut form) = (scanned(&browser), browser.fields("/account/step/verify"));
        form.insert("code".to_owned(), device.code(0));
        added.push((device, form));
    }
    let (tablet, form) = added.pop().unwrap();
    browser.post("/account/step/verify", added.pop().unwrap().1).await;
    assert_eq!(browser.page.status, StatusCode::BAD_REQUEST, "{}", browser.page.text);
    browser.post("/account/step/verify", form).await;
    assert_eq!(browser.at, "/account?done=step", "{}", browser.page.text);
    assert!(browser.page.text.contains("Authenticator app 2, added"), "{}", browser.page.text);
    assert!(!second.is_out().await, "a further one signs nobody out");

    browser.send("/account/step/codes", &[]).await;
    let newer = shown_codes(&browser);
    assert_eq!(newer.len(), 10);
    let mut third = Browser::new(&site);
    third.open("/account").await.password().await.follow("recovery=1").await.step(&codes[0]).await;
    assert_eq!((third.page.status, third.sso()), (StatusCode::UNAUTHORIZED, None), "{}", third.page.text);
    assert!(!third.step(&newer[0]).await.is_out().await, "{}", third.page.text);

    // Out goes who passed with the one that goes. With the last device the recovery codes go too.
    browser.open("/account").await.send("/account/step/remove", &[("factor", &phone.id.to_string())]).await;
    assert_eq!(browser.at, "/account?done=step", "{}", browser.page.text);
    assert_eq!((second.is_out().await, third.is_out().await), (true, false));
    browser.send("/account/step/remove", &[("factor", &tablet.id.to_string())]).await;
    assert!(third.is_out().await && browser.asks("/account/step"), "{}", browser.page.text);
    assert!(!browser.page.text.contains("Recovery codes left"), "{}", browser.page.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.factors").await, 0);
    let _ = Browser::home(&site, None).await;
    let told = [
        "An authenticator app was added to your Acme account",
        "An authenticator app was added to your Acme account",
        "New recovery codes for your Acme account",
        "A recovery code was used for your Acme account",
        "An authenticator app was removed from your Acme account",
        "An authenticator app was removed from your Acme account",
    ];
    assert_eq!(site.told(), told);
    site.stack.teardown().await;
}

/// What counts as a recent sign-in on `/account` has the second step in it: both are at most ten minutes old. The page
/// asks for the one that is too old.
#[tokio::test]
async fn changes_on_the_account_page_want_a_recent_second_step() {
    let site = site().await;
    let tablet = site.of_the_person("tablet").await;
    let mut browser = Browser::home(&site, Some(&tablet.code(0))).await;
    let ages = async |at: &str| {
        let sql = "UPDATE auth_private.sessions SET {at} = {at} - interval '11 minutes'";
        site.sql(&sql.replace("{at}", at)).await
    };
    let changes = ["password", "step", "step/remove", "step/codes", "export", "delete"];
    let forms = changes.map(|change| format!("/account/{change}")).map(|path| (browser.fields(&path), path));
    ages("step_at").await;
    for (mut form, path) in forms {
        form.extend([("password", NEW_PASSWORD), ("confirm_email", EMAIL)].map(|(n, v)| (n.to_owned(), v.to_owned())));
        browser.post(&path, form).await;
        assert_eq!(browser.page.status, StatusCode::FORBIDDEN, "{path}: {}", browser.page.text);
        assert!(!browser.asks(&path), "{path}: {}", browser.page.text);
    }
    let guards = "SELECT count(*) FROM auth_private.factors WHERE verified_at IS NOT NULL";
    assert_eq!(site.stack.scalar(guards).await, 1);

    site.forget_steps().await;
    browser.follow("for=account").await;
    assert!(browser.page.text.contains("shows for Acme."), "{}", browser.page.text);
    browser.step(&tablet.no_code()).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    browser.step(&tablet.code(0)).await;
    assert!(browser.at == "/account" && browser.asks("/account/password"), "{}", browser.page.text);
    // Who passed the step sets the wrong codes back with a new password.
    let wrong = "SELECT count(*) FROM auth_private.attempts WHERE kind = 'mfa_user'";
    assert_eq!(site.stack.scalar(wrong).await, 1);
    browser.send("/account/password", &[("password", NEW_PASSWORD)]).await;
    assert_eq!(browser.at, "/account?done=password", "{}", browser.page.text);
    assert_eq!(site.stack.scalar(wrong).await, 0);

    ages("auth_time").await;
    browser.open("/account").await;
    assert!(browser.asks("/account/reauth") && !browser.asks("/account/password"), "{}", browser.page.text);
    browser.send("/account/reauth", &[("password", NEW_PASSWORD)]).await;
    assert!(browser.asks("/account/password"), "{}", browser.page.text);

    // Where there is nothing to ask for, or nobody to ask.
    site.sql("DELETE FROM auth_private.factors").await;
    browser.open("/signin/step?for=account").await;
    assert_eq!(browser.at, "/account", "{}", browser.page.text);
    let mut nobody = Browser::new(&site);
    assert!(nobody.open("/signin/step?for=account").await.asks("/signin/password"), "{}", nobody.page.text);
    site.stack.teardown().await;
}

/// An account with a second step of its own moves to another address, goes and is shown on `/account` only with a code
/// of that one. Without it, or with one wrong of two, nothing changes for any account of the person, and no code is
/// used up. Disconnecting the app first is no way around.
#[tokio::test]
async fn the_account_page_is_no_way_around_the_step_of_an_account() {
    const MOVED: &str = "ana@new.test";
    const VERIFY: &str = "/account/email/verify";
    let site = site().await;
    let person = site.person().await;
    let account = |project: Uuid| Owner::Account { project, id: person };
    let phone = site.set_up(account(site.a_id), "phone").await;
    let mut ana = Session::new(&site).await;
    ana.pass(&phone).await;
    let codes = ana.codes().await;
    let mut beside = Session::new(&site).await;
    site.forget_steps().await;
    let (at_a, at_b) = (format!("code_{}", site.a_id.simple()), format!("code_{}", site.b_id.simple()));
    let addresses = || {
        let all = "SELECT string_agg(DISTINCT e, ' ') FROM (SELECT email AS e FROM auth.users UNION ALL \
                     SELECT email FROM auth.consents) a WHERE e <> 'taken@example.test'";
        site.stack.text(all.to_owned())
    };

    // The page for an address that somebody has is the same one.
    site.stack.user("taken@example.test").await;
    let mut browser = Browser::new(&site);
    browser.open("/account").await.mailed().await.open("/account").await;
    let asked = |browser: &Browser<'_>| browser.page.text.replace(&browser.fields(VERIFY)["code_id"], "");
    browser.send("/account/email", &[("email", "taken@example.test")]).await;
    let taken = asked(&browser);
    browser.open("/account").await.send("/account/email", &[("email", MOVED)]).await;
    assert_eq!(asked(&browser), taken);
    assert!(browser.page.text.contains("Shop has a second step of its own."), "{}", browser.page.text);
    assert!(!browser.fields(VERIFY).contains_key(&at_b), "Blog has none: {}", browser.page.text);

    let mailed = site.mailed_code(MOVED);
    browser.send(VERIFY, &[("code", &mailed)]).await;
    assert_eq!(browser.page.status, StatusCode::BAD_REQUEST, "{}", browser.page.text);
    assert!(browser.page.text.contains("Enter the code for Shop."), "{}", browser.page.text);
    browser.send(VERIFY, &[("code", &mailed), (&at_a, &phone.no_code())]).await;
    assert_eq!(browser.page.status, StatusCode::UNAUTHORIZED, "{}", browser.page.text);
    assert!(browser.page.text.contains("The code for Shop is not right"), "{}", browser.page.text);
    assert_eq!(addresses().await, EMAIL);
    browser.send(VERIFY, &[("code", &mailed), (&at_a, &phone.code(0))]).await;
    assert_eq!(browser.at, "/account?done=email", "{}", browser.page.text);
    assert_eq!(addresses().await, MOVED);
    // A right code is one here too: who got into that project without one is out.
    assert_eq!(refused(&beside.refresh().await), "400 refresh_token_not_found");
    assert_eq!(ana.refresh().await.status, StatusCode::OK);

    let tablet = site.set_up(account(site.b_id), "tablet").await;
    let laptop = site.set_up(account(site.b_id), "laptop").await;
    site.sql("DELETE FROM auth_private.attempts").await;
    let (missing, wrong) = (StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED);
    let tries = [
        (phone.code(0), tablet.no_code(), wrong, "The code for Blog is not right"),
        (phone.no_code(), tablet.code(0), wrong, "The code for Shop is not right"),
        (phone.code(0), laptop.code(0), wrong, "The code for Blog is not right"),
        (phone.code(0), String::new(), missing, "Enter the code for Blog."),
    ];
    for (a, b, status, said) in tries {
        let form = [("confirm_email", MOVED), (at_a.as_str(), a.as_str()), (at_b.as_str(), b.as_str())];
        browser.open("/account").await.send("/account/delete", &form).await;
        assert_eq!(browser.page.status, status, "{said}: {}", browser.page.text);
        assert!(browser.page.text.contains(said), "{said}: {}", browser.page.text);
    }
    let accounts = "SELECT count(*) FROM auth.consents";
    let used = "SELECT count(*) FROM auth_private.factors WHERE last_step > 0";
    assert_eq!((site.stack.scalar(accounts).await, site.stack.scalar(used).await), (2, 0));
    let counted = "SELECT string_agg(n::text, ' ' ORDER BY n) \
                     FROM (SELECT count(*) AS n FROM auth_private.attempts WHERE kind = 'mfa_user' GROUP BY key) a";
    assert_eq!(site.stack.text(counted.to_owned()).await, "1 2", "Shop's one, Blog's two");

    // The file has what a code was given for, and names the others. Nobody can give one for a project that is gone.
    let gone = Uuid::now_v7();
    site.sql(&format!("INSERT INTO auth.consents (user_id, project_id, scopes) VALUES ('{person}', '{gone}', '{{}}')"))
        .await;
    site.sql(&format!(
        "INSERT INTO auth_private.factors (id, user_id, project_id, kind, verified_at) \
         VALUES ('{gone}', '{person}', '{gone}', 'recovery_code', now())"
    ))
    .await;
    let shown = |file: &Value, list: &str| {
        let projects = file[list].as_array().unwrap().iter().map(|item| item["project_id"].as_str().unwrap());
        let named = |id: &str| match Uuid::try_parse(id).unwrap() {
            id if id == site.a_id => "Shop",
            id if id == site.b_id => "Blog",
            _ => "gone",
        };
        sorted(projects.map(named)).join(" ")
    };
    browser.open("/account").await;
    assert!(browser.page.text.contains("Without the code for Shop the file has nothing"), "{}", browser.page.text);
    let file = browser.send("/account/export", &[]).await.page.body.clone();
    assert_eq!((shown(&file, "consents"), shown(&file, "factors")), (String::new(), String::new()));
    assert_eq!(file["left_out"][0]["name"], "Shop");
    assert_eq!((shown(&file, "left_out"), &file["user"]["email"]), ("Blog Shop gone".to_owned(), &json!(MOVED)));
    browser.open("/account").await.send("/account/export", &[(&at_a, &phone.code(0))]).await;
    let file = &browser.page.body;
    assert_eq!((shown(file, "consents"), shown(file, "factors")), ("Shop".to_owned(), "Shop Shop".to_owned()));
    assert_eq!(shown(file, "left_out"), "Blog gone");

    site.forget_steps().await;
    browser.open("/account").await;
    browser.send("/account/consents/withdraw", &[("project_id", &site.a_id.to_string())]).await;
    browser.send("/account/delete", &[("confirm_email", MOVED), (&at_b, &tablet.code(0))]).await;
    assert_eq!(browser.page.status, StatusCode::BAD_REQUEST, "{}", browser.page.text);
    assert!(browser.page.text.contains("Enter the code for Shop."), "{}", browser.page.text);

    // Many at once: five are looked at, those from before included.
    let guess = phone.no_code();
    let form = [(at_a.as_str(), guess.as_str())];
    let answers = join_all((0..12).map(|_| browser.once("/account/export", &form))).await;
    let answers = sorted(answers.iter().map(|r| r.status.as_u16()));
    assert_eq!(answers, [[401_u16; 4].as_slice(), &[429; 8]].concat());
    browser.send("/account/export", &[(&at_a, &phone.code(0))]).await;
    assert_eq!(browser.page.status, StatusCode::TOO_MANY_REQUESTS, "{}", browser.page.text);
    assert!(browser.page.headers.contains_key("retry-after"));
    assert!(browser.page.text.contains("Too many wrong codes for Shop."), "{}", browser.page.text);
    let mails = site.stack.app.state.mailer.captured();
    assert_eq!(mails.iter().filter(|m| m.to == MOVED && m.subject.contains("Wrong codes")).count(), 1);

    let (list, laptop_id) = (format!("factor_{}", site.b_id.simple()), laptop.id.to_string());
    let (code, laptop) = (codes[0].as_str(), laptop.code(0));
    let form: [(&str, &str); 4] = [("confirm_email", MOVED), (&at_a, code), (&list, &laptop_id), (&at_b, &laptop)];
    browser.open("/account").await.send("/account/delete", &form).await;
    assert!(browser.page.text.contains("Your account was deleted."), "{}", browser.page.text);
    assert_eq!(site.stack.text("SELECT string_agg(email, ' ') FROM auth.users".to_owned()).await, "taken@example.test");
    site.stack.teardown().await;
}
