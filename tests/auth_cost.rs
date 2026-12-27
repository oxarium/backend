//! What a sign-in costs the Workspace DB (auth.md "Cost per operation",
//! docs/auth-parity.md rules 3.1 and 3.4): round trips and commits of a
//! password sign-in, a refresh and `getUser` through `/auth/v1`, and of the
//! hosted sign-in's calls at both hosts; what the second step costs, and that
//! it costs nothing without one; no connection waits on a password hash; and
//! parallel guesses cannot pass the failure limit while their hashes run
//! without a connection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/app.rs"]
mod app;
#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/devices.rs"]
mod devices;
#[path = "common/moved.rs"]
mod moved;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use app::{PAGE, Session};
use axum::body::Body;
use browser::Browser;
use common::authenticator::{Passkey, Says};
use common::stack::{HOST, Stack, api_host};
use devices::{PAGES, shown};
use http::{Method, Request, StatusCode};
use oxarium_backend::crypto::sha256;
use oxarium_backend::enduser::connect;
use oxarium_backend::enduser::flow::{new_token, token_hash};
use oxarium_backend::enduser::store::{NewGrant, create_grant};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;
use two_projects::{EMAIL, Site};
use uuid::Uuid;

const PASSWORD: &str = "a long and unusual pass";

/// A workspace with password sign-in on, a project and its key, and a user
/// with a password.
async fn site(extra: &[(&str, &str)]) -> (Stack, String, String) {
    let stack = Stack::start_with(|vars| {
        for (k, v) in extra {
            vars.insert((*k).into(), (*v).into());
        }
    })
    .await;
    let ws = stack.owner.workspace_id;
    let r = stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &stack.owner.auth,
            json!({ "enabled": true, "slug": "kopi", "methods": { "password": true } }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let (project, _) = stack.app.create_project(&stack.owner.auth, ws, "Shop").await;
    let r = stack
        .app
        .patch(
            &format!("/v1/projects/{project}/auth"),
            &stack.owner.auth,
            json!({ "redirect_uris": ["https://app.example.test/auth/callback"] }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let key = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let email = "ana@example.test".to_owned();
    let user = stack.user(&email).await;
    let hash = stack.app.state.passwords.hash(PASSWORD.to_owned()).await.unwrap();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth_private.passwords (user_id, hash) VALUES ($1, $2)")
        .bind(user)
        .bind(hash)
        .execute(&mut admin)
        .await
        .unwrap();
    (stack, key, email)
}

/// One `/auth/v1` call from `peer`, on the API host of the key's project.
async fn call(
    state: &AppState,
    peer: &str,
    method: Method,
    path: &str,
    key: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path).header("host", api_host(key)).header("apikey", key);
    // As supabase-js: errors as `{code, message}`.
    req = req.header("x-supabase-api-version", "2024-01-01");
    if let Some(token) = bearer {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let body = match body {
        Some(json) => {
            req = req.header("content-type", "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let mut req = req.body(body).unwrap();
    req.extensions_mut().insert(PeerAddr(peer.parse::<SocketAddr>().unwrap()));
    let response = oxarium_backend::enduser::runtime::router(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn sign_in(state: &AppState, peer: &str, key: &str, email: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "email": email, "password": password });
    call(state, peer, Method::POST, "/auth/v1/token?grant_type=password", key, None, Some(body)).await
}

async fn refresh(state: &AppState, peer: &str, key: &str, token: &str) -> (StatusCode, Value) {
    let body = json!({ "refresh_token": token });
    call(state, peer, Method::POST, "/auth/v1/token?grant_type=refresh_token", key, None, Some(body)).await
}

async fn get_user(state: &AppState, peer: &str, key: &str, access: &str) -> (StatusCode, Value) {
    call(state, peer, Method::GET, "/auth/v1/user", key, Some(access), None).await
}

/// The smaller of `best` and the cost between two counts: background work of
/// the same app (outbox relay, purges) can only add to a run, so each
/// operation runs three times and its fewest count.
fn fewest(best: (u64, u64), before: (u64, u64), after: (u64, u64)) -> (u64, u64) {
    (best.0.min(after.0 - before.0), best.1.min(after.1 - before.1))
}

const NONE_YET: (u64, u64) = (u64::MAX, u64::MAX);

/// What `call` answers. Its cost is kept when it is the [`fewest`].
async fn counted<T>(site: &Site, best: &mut (u64, u64), call: impl Future<Output = T>) -> T {
    let counts = || site.stack.app.state.wsdb.counts();
    let before = counts();
    let answer = call.await;
    *best = fewest(*best, before, counts());
    answer
}

#[tokio::test]
async fn sign_in_refresh_and_get_user_stay_within_their_round_trips() {
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.7:40000";
    // The first sign-in also records the consent and announces the user.
    let (status, first) = sign_in(&state, peer, &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(first["user"]["email"], email.as_str(), "{first}");
    assert!(first["refresh_token"].as_str().is_some_and(|t| !t.is_empty()), "{first}");
    assert!(first.get("id_token").is_none(), "{first}");

    // Password sign-in: the check, then one write (no authorization code).
    let mut password = NONE_YET;
    for _ in 0..3 {
        let before = state.wsdb.counts();
        let (status, body) = sign_in(&state, peer, &key, &email, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        password = fewest(password, before, state.wsdb.counts());
    }
    assert_eq!(password, (2, 1), "password sign-in (round trips, commits)");

    // Refresh: lock and read, then rotate.
    let mut latest = first["refresh_token"].as_str().unwrap().to_owned();
    let mut refreshed = NONE_YET;
    for _ in 0..3 {
        let before = state.wsdb.counts();
        let (status, body) = refresh(&state, peer, &key, &latest).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        refreshed = fewest(refreshed, before, state.wsdb.counts());
        assert_eq!(body["user"]["email"], email.as_str(), "{body}");
        latest = body["refresh_token"].as_str().unwrap().to_owned();
    }
    assert_eq!(refreshed, (2, 1), "refresh (round trips, commits)");

    // getUser: one read.
    let access = first["access_token"].as_str().unwrap().to_owned();
    let mut user = NONE_YET;
    for _ in 0..3 {
        let before = state.wsdb.counts();
        let (status, body) = get_user(&state, peer, &key, &access).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        user = fewest(user, before, state.wsdb.counts());
    }
    assert_eq!(user, (1, 0), "getUser (round trips, commits)");

    // One consent and one `user.created`, however often the user signed in.
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.consents").await, 1);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.outbox WHERE type = 'user.created'").await, 1);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.grants").await, 0, "no authorization code");
    stack.teardown().await;
}

/// The first refresh of a session that came along from another server, with either kind of its tokens, costs what one
/// of ours does.
#[tokio::test]
async fn a_session_that_came_along_opens_within_the_same_round_trips() {
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let project = "SELECT id FROM projects WHERE ref = $1";
    let project: Uuid = sqlx::query_scalar(project).bind(&key).fetch_one(&stack.app.owner_db).await.unwrap();
    let user = "SELECT id FROM auth.users WHERE email = $1";
    let user: Uuid = sqlx::query_scalar(user).bind(&email).fetch_one(&mut stack.admin().await).await.unwrap();
    stack.join(project, &[user]).await;
    let (macs, signer) = (moved::macs(&stack).await, [7; 32]);
    let openers = moved::openers(&stack, &macs, project);
    let mut cost = [("random", NONE_YET), ("signed", NONE_YET)];
    for n in 0..3 {
        let (random, theirs) = (format!("abcdefgh234{n}"), Uuid::now_v7());
        let kinds = [
            (openers.random(&sha256(random.as_bytes()), None), random),
            (openers.signed(theirs, &signer, 7).unwrap(), moved::signed(theirs, 7, &signer)),
        ];
        for ((_, cost), (opener, token)) in cost.iter_mut().zip(kinds) {
            moved::session(&stack, project, &key, user, &opener, "NULL").await;
            let before = state.wsdb.counts();
            let (status, body) = refresh(&state, "203.0.113.7:40000", &key, &token).await;
            *cost = fewest(*cost, before, state.wsdb.counts());
            assert_eq!(status, StatusCode::OK, "{body}");
        }
    }
    assert_eq!(cost, [("random", (2, 1)), ("signed", (2, 1))], "first refresh (round trips, commits)");
    stack.teardown().await;
}

/// The reset of a second step in the console, with everything that it can end: the account is held and read, then one
/// write.
#[tokio::test]
async fn a_reset_of_the_second_step_stays_within_its_round_trips() {
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let project = "SELECT id FROM projects WHERE ref = $1";
    let project: Uuid = sqlx::query_scalar(project).bind(&key).fetch_one(&stack.app.owner_db).await.unwrap();
    let mut admin = stack.admin().await;
    let mut reset = NONE_YET;
    for _ in 0..3 {
        let (status, first) = sign_in(&state, "203.0.113.7:40000", &key, &email, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let guarded = "INSERT INTO auth_private.factors (id, user_id, project_id, kind, verified_at, key_id, sealed) \
                       SELECT uuidv7(), user_id, project_id, 'totp', now(), 'k', '\\x00' FROM auth.consents; \
                       CREATE TEMP TABLE kept AS SELECT * FROM auth_private.passwords";
        sqlx::raw_sql(guarded).execute(&mut admin).await.unwrap();
        let account = claims_of(first["access_token"].as_str().unwrap())["sub"].as_str().unwrap().to_owned();
        let path = format!("/v1/projects/{project}/users/{account}/second-step/reset");
        let before = state.wsdb.counts();
        stack.app.post(&path, &stack.owner.auth, json!({})).await.assert(StatusCode::OK, "");
        reset = fewest(reset, before, state.wsdb.counts());
        let again = "INSERT INTO auth_private.passwords SELECT * FROM kept; DROP TABLE kept";
        sqlx::raw_sql(again).execute(&mut admin).await.unwrap();
    }
    assert_eq!(reset, (2, 1), "reset of the second step (round trips, commits)");
    stack.teardown().await;
}

/// Asking for a second step and answering with a code, the first one of a device, a wrong one and a right one: the
/// account is held and read, then one write.
#[tokio::test]
async fn a_second_step_stays_within_its_round_trips() {
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.7:40000";
    let mut admin = stack.admin().await;
    let mut cost = [("challenge", NONE_YET), ("first", NONE_YET), ("wrong", NONE_YET), ("right", NONE_YET)];
    for _ in 0..3 {
        let (status, session) = sign_in(&state, peer, &key, &email, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{session}");
        let mut access = session["access_token"].as_str().unwrap().to_owned();
        let new = json!({ "factor_type": "totp", "friendly_name": "phone" });
        let (status, device) =
            call(&state, peer, Method::POST, "/auth/v1/factors", &key, Some(&access), Some(new)).await;
        assert_eq!(status, StatusCode::OK, "{device}");
        let (factor, secret) = (device["id"].as_str().unwrap(), device["totp"]["secret"].as_str().unwrap());
        for (at, seconds, expected) in [(1, 0, 200), (2, -3600, 422), (3, 0, 200)] {
            // The same code passes once, and all this may fall into its 30 seconds.
            sqlx::query("UPDATE auth_private.factors SET last_step = 0").execute(&mut admin).await.unwrap();
            let path = format!("/auth/v1/factors/{factor}/challenge");
            let before = state.wsdb.counts();
            let (status, challenge) =
                call(&state, peer, Method::POST, &path, &key, Some(&access), Some(json!({}))).await;
            cost[0].1 = fewest(cost[0].1, before, state.wsdb.counts());
            assert_eq!(status, StatusCode::OK, "{challenge}");
            let path = format!("/auth/v1/factors/{factor}/verify");
            let answer = json!({ "challenge_id": challenge["id"], "code": shown(secret, seconds) });
            let before = state.wsdb.counts();
            let (status, answered) = call(&state, peer, Method::POST, &path, &key, Some(&access), Some(answer)).await;
            cost[at].1 = fewest(cost[at].1, before, state.wsdb.counts());
            assert_eq!(status, expected, "{answered}");
            if let Some(raised) = answered["access_token"].as_str() {
                access = raised.to_owned();
            }
        }
        sqlx::query("DELETE FROM auth_private.factors").execute(&mut admin).await.unwrap();
    }
    let budget = [("challenge", (1, 1)), ("first", (2, 1)), ("wrong", (2, 1)), ("right", (2, 1))];
    assert_eq!(cost, budget, "a second step (round trips, commits)");
    stack.teardown().await;
}

/// What an app does with the passkeys of an account: to add or remove one the account is held and read, then one write.
/// A new name is one statement, whose commit does not show here (`WITH … SELECT`). Whoever may sign in is asked without
/// the database, and the answer costs what a password does.
#[tokio::test]
async fn passkeys_of_an_account_stay_within_their_round_trips() {
    let site = Site::with_passkeys().await;
    let session = Session::new(&site).await;
    let [mut asking, mut adding, mut listing, mut naming, mut removing] = [NONE_YET; 5];
    let [mut inviting, mut entering] = [NONE_YET; 2];
    for _ in 0..3 {
        let ask = session.post("/passkeys/registration/options", json!({}));
        let asked = counted(&site, &mut asking, ask).await.body;
        let (mut device, made) = Passkey::create(&asked["options"], &Says::at(PAGE));
        let made = json!({ "challenge_id": asked["challenge_id"], "credential": made });
        let add = session.post("/passkeys/registration/verify", made);
        let added = counted(&site, &mut adding, add).await;
        assert_eq!(added.status, StatusCode::OK, "{}", added.text);
        let listed = counted(&site, &mut listing, session.call(Method::GET, "/passkeys", None)).await;
        assert_eq!(listed.body, json!([added.body]));
        let path = format!("/passkeys/{}", added.body["id"].as_str().unwrap());
        let name = session.call(Method::PATCH, &path, Some(json!({ "friendly_name": "phone" })));
        let named = counted(&site, &mut naming, name).await;
        assert_eq!(named.body["friendly_name"], "phone", "{}", named.text);
        let ask = session.post("/passkeys/authentication/options", json!({}));
        let asked = counted(&site, &mut inviting, ask).await.body;
        let signed = device.sign(&asked["options"], &Says::at(PAGE));
        let signed = json!({ "challenge_id": asked["challenge_id"], "credential": signed });
        let enter = session.post("/passkeys/authentication/verify", signed);
        let entered = counted(&site, &mut entering, enter).await;
        assert_eq!(entered.status, StatusCode::OK, "{}", entered.text);
        let removed = counted(&site, &mut removing, session.call(Method::DELETE, &path, None)).await;
        assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.text);
    }
    assert_eq!((asking, listing, naming), ((1, 0), (1, 0), (1, 0)), "(round trips, commits)");
    assert_eq!((adding, removing), ((2, 1), (2, 1)), "(round trips, commits)");
    assert_eq!((inviting, entering), ((0, 0), (2, 1)), "(round trips, commits)");
    site.stack.teardown().await;
}

/// "That was not me": the page behind the link reads nothing in the Workspace DB. The press looks, and then writes all
/// of it at once.
#[tokio::test]
async fn that_was_not_me_stays_within_its_round_trips() {
    let site = Site::with_passkeys().await;
    let of_the_newest_mail = || {
        let mail = site.stack.app.state.mailer.captured().pop().unwrap().text;
        let link = mail.split_whitespace().find(|word| word.contains("/not-me?t="));
        link.unwrap_or_else(|| panic!("no button: {mail}")).strip_prefix("https://").unwrap().to_owned()
    };
    let another_mail = async || {
        let sql = "DELETE FROM auth_private.codes; DELETE FROM auth_private.attempts";
        sqlx::raw_sql(sql).execute(&mut site.stack.admin().await).await.unwrap();
    };
    let [mut asking, mut pressing] = [[NONE_YET; 2]; 2];
    for _ in 0..3 {
        another_mail().await;
        let session = Session::by_mail(&site).await;
        session.new_passkey().await;
        let r = session.call(Method::PUT, "/user", Some(json!({ "password": "violet lantern orbit seven" }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let at_shop = of_the_newest_mail();
        another_mail().await;
        let mut browser = Browser::new(&site);
        browser.open("/account").await.mailed().await.open("/account").await;
        browser.send("/account/password", &[("password", "one more for the sign-in pages")]).await;
        assert_eq!(browser.at, "/account?done=password", "{}", browser.page.text);
        for (n, link) in [of_the_newest_mail(), at_shop].iter().enumerate() {
            let (host, path) = link.split_at(link.find('/').unwrap());
            let r = counted(&site, &mut asking[n], site.call(host, Method::GET, path, &[], None)).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            let (path, form) = path.split_once('?').unwrap();
            let headers = [("content-type", "application/x-www-form-urlencoded"), ("sec-fetch-site", "same-origin")];
            let press = site.call_from("203.0.113.9:40000", host, Method::POST, path, &headers, Some(form.to_owned()));
            let r = counted(&site, &mut pressing[n], press).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        }
    }
    assert_eq!((asking, pressing), ([(0, 0); 2], [(2, 1); 2]), "(round trips, commits) of the page and of the press");
    site.stack.teardown().await;
}

/// How often a statement has looked into the table of the factors. A connection hands in what it counted when it ends,
/// so all the others end first.
async fn looks_at_factors(stack: &Stack) -> i64 {
    let left = "SELECT count(*) FILTER (WHERE NOT pg_terminate_backend(pid, 5000)) FROM pg_stat_activity \
                 WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend'";
    assert_eq!(stack.scalar(left).await, 0, "connections that did not end");
    let looks = "SELECT seq_scan + coalesce(idx_scan, 0) FROM pg_stat_all_tables \
                  WHERE relid = 'auth_private.factors'::regclass";
    stack.scalar(looks).await
}

/// Who has no second step pays nothing for it: neither the sign-in with a password of the account's own nor a refresh
/// nor `getUser` looks into the table of the factors. The password of the workspace's pages opens a project's API only
/// as long as its person has no second step there: the check looks, and as the session opens the same statement looks
/// again, for a step that came while the password was hashed.
#[tokio::test]
async fn without_a_second_step_nobody_looks_for_one() {
    const TIMES: i64 = 100;
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.7:40000";
    let (status, first) = sign_in(&state, peer, &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let mut admin = stack.admin().await;
    let own = "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) \
               SELECT project_id, user_id, hash FROM auth.consents JOIN auth_private.passwords USING (user_id)";
    sqlx::query(own).execute(&mut admin).await.unwrap();
    drop(admin);

    let before = looks_at_factors(&stack).await;
    let mut session = first;
    for _ in 0..TIMES {
        let (status, new) = sign_in(&state, peer, &key, &email, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{new}");
        session = new;
    }
    for _ in 0..TIMES {
        let (status, next) = refresh(&state, peer, &key, session["refresh_token"].as_str().unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{next}");
        session = next;
    }
    for _ in 0..TIMES {
        let (status, user) = get_user(&state, peer, &key, session["access_token"].as_str().unwrap()).await;
        assert_eq!(status, StatusCode::OK, "{user}");
    }
    assert_eq!(looks_at_factors(&stack).await - before, 0, "an account with a password of its own");

    let mut admin = stack.admin().await;
    sqlx::query("DELETE FROM auth_private.project_passwords").execute(&mut admin).await.unwrap();
    drop(admin);
    let before = looks_at_factors(&stack).await;
    for _ in 0..TIMES {
        let (status, new) = sign_in(&state, peer, &key, &email, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{new}");
    }
    assert_eq!(looks_at_factors(&stack).await - before, 2 * TIMES, "the password of the workspace's pages");
    stack.teardown().await;
}

/// The ways over the workspace's pages to the app's code: with a password, with a mailed code, with a passkey, and of
/// somebody who is signed in. A second step adds one request, with its code: the person's own as they sign in, which
/// makes none of the ways dearer, and an account's each time before its app gets a code, which is refused first and so
/// costs two more. A passkey is the person's own already, and costs what a password does.
#[tokio::test]
async fn the_pages_sign_in_within_their_round_trips() {
    let site = two_projects::site().await;
    let state = site.stack.app.state.clone();
    let mut admin = site.stack.admin().await;
    site.allow_passkeys(true).await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let mut browser = Browser::at(&site, &site.a).await;
    browser.password().await.onward().await.expect("the first sign-in");

    // Round trips and commits: a password, a mailed code, the code of the step, the app's next code, a passkey.
    let nobody = ("no second step", None, [(5, 3), (7, 6), NONE_YET, (2, 2), (5, 3)]);
    let persons = ("the person's", Some(None), [(4, 2), (6, 5), (5, 3), (2, 2), (5, 3)]);
    let account = ("the account's", Some(Some(site.a_id)), [(7, 4), (9, 7), (3, 2), (4, 3), (7, 4)]);
    for (whose, project, budget) in [nobody, persons, account] {
        let secret = match project {
            Some(project) => Some(site.authenticator_app(project).await),
            None => None,
        };
        let mut phone = site.passkey(person, None, &says).await;
        let asked = |browser: &Browser<'_>, asked: bool| {
            let page = &browser.page.text;
            assert_eq!((browser.asks("/signin/step"), browser.code().is_some()), (asked, !asked), "{whose}: {page}");
        };
        let mut cost = [NONE_YET; 5];
        for _ in 0..3 {
            // Mails, codes and guesses are limited, and a code of the app passes once.
            let fresh = "DELETE FROM auth_private.codes; DELETE FROM auth_private.attempts; \
                         UPDATE auth_private.factors SET last_step = 0";
            sqlx::raw_sql(fresh).execute(&mut admin).await.unwrap();

            let mut browser = Browser::at(&site, &site.a).await;
            browser.send("/signin/email", &[("email", EMAIL)]).await;
            let code = site.mailed_code(EMAIL);
            let before = state.wsdb.counts();
            browser.send("/signin/code", &[("code", &code)]).await;
            cost[1] = fewest(cost[1], before, state.wsdb.counts());
            asked(&browser, secret.is_some());

            let mut browser = Browser::at(&site, &site.a).await;
            let before = state.wsdb.counts();
            browser.password().await;
            cost[0] = fewest(cost[0], before, state.wsdb.counts());
            asked(&browser, secret.is_some());
            if let Some(secret) = &secret {
                let before = state.wsdb.counts();
                browser.step(&shown(secret, 0)).await;
                cost[2] = fewest(cost[2], before, state.wsdb.counts());
                asked(&browser, false);
            }

            let before = state.wsdb.counts();
            browser.enter(&site.a).await;
            cost[3] = fewest(cost[3], before, state.wsdb.counts());
            let of_account = project == Some(Some(site.a_id));
            asked(&browser, of_account);

            let mut browser = Browser::at(&site, &site.a).await;
            let said = phone.sign(&browser.options("/signin/passkey"), &says).to_string();
            let before = state.wsdb.counts();
            browser.send("/signin/passkey", &[("credential", &said)]).await;
            cost[4] = fewest(cost[4], before, state.wsdb.counts());
            asked(&browser, of_account);
        }
        assert_eq!(cost, budget, "{whose}");
        sqlx::query("DELETE FROM auth_private.factors").execute(&mut admin).await.unwrap();
    }
    site.stack.teardown().await;
}

/// One call of an app that uses the hosted sign-in: a form, or without one a read.
async fn app_call(state: &AppState, address: &str, authorization: &str, asked: &[(&str, &str)]) -> (StatusCode, Value) {
    let method = if asked.is_empty() { Method::GET } else { Method::POST };
    let mut req = Request::builder()
        .method(method)
        .uri(address)
        .header("host", address.split('/').nth(2).unwrap())
        .header("authorization", authorization)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(asked).finish()))
        .unwrap();
    req.extensions_mut().insert(PeerAddr("203.0.113.9:40000".parse::<SocketAddr>().unwrap()));
    let response = oxarium_backend::enduser::runtime::router(state.clone()).oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// An app that moves from the sign-in host's endpoints to those of its own API host costs the database no more there.
#[tokio::test]
async fn the_hosted_sign_ins_calls_cost_the_same_at_both_hosts() {
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let (stack, key, email) = site(&[]).await;
    let (state, ws) = (stack.app.state.clone(), stack.owner.workspace_id);
    let ids = "SELECT p.id, e.id FROM projects p JOIN environments e ON e.project_id = p.id WHERE p.ref = $1";
    let (project, production): (Uuid, Uuid) =
        sqlx::query_as(ids).bind(&key).fetch_one(&stack.app.owner_db).await.unwrap();
    let rotate = format!("/v1/environments/{production}/auth/secret-key/rotate");
    let r = stack.app.post_empty(&rotate, &stack.owner.auth).await;
    r.assert(StatusCode::OK, "");
    let server = format!("{key}:{}", r.body["secret_key"].as_str().unwrap());
    let server = format!("Basic {}", data_encoding::BASE64.encode(server.as_bytes()));
    // The consent and the account; every code below belongs to this session.
    let (status, first) = sign_in(&state, "203.0.113.9:40000", &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let said = claims_of(first["access_token"].as_str().unwrap());
    let id = |name: &str| said[name].as_str().unwrap().parse::<Uuid>().unwrap();

    let mut costs = Vec::new();
    let new = format!("https://{}", api_host(&key));
    for (host, below) in [(format!("https://{HOST}"), ""), (new, "/auth/v1/oauth")] {
        let mut cost = [("code", NONE_YET), ("refresh", NONE_YET), ("userinfo", NONE_YET), ("me", NONE_YET)];
        for _ in 0..3 {
            let code = new_token().unwrap();
            let grant = NewGrant {
                code_hash: &token_hash(&code),
                family_id: Uuid::now_v7(),
                client_id: &key,
                project_id: project,
                redirect_uri: "https://app.example.test/auth/callback",
                code_challenge: CHALLENGE,
                user_id: id("sub"),
                session_id: id("sid"),
                scope: "openid email profile offline_access",
                nonce: None,
                env: "production",
                step: None,
            };
            let mut conn = connect(&state, ws).await.unwrap();
            assert!(create_grant(&mut conn, &grant).await.unwrap());
            drop(conn);
            let mut tokens = Value::Null;
            for (what, spent) in &mut cost {
                let text = |name: &str| tokens[name].as_str().unwrap_or("").to_owned();
                let (refresh, person) = (text("refresh_token"), format!("Bearer {}", text("access_token")));
                let (path, authorization, asked) = match *what {
                    "code" => {
                        let asked = vec![
                            ("grant_type", "authorization_code"),
                            ("code", code.as_str()),
                            ("redirect_uri", grant.redirect_uri),
                            ("code_verifier", VERIFIER),
                        ];
                        (format!("{below}/token"), &server, asked)
                    }
                    "refresh" => {
                        let asked = vec![("grant_type", "refresh_token"), ("refresh_token", refresh.as_str())];
                        (format!("{below}/token"), &server, asked)
                    }
                    "userinfo" => (format!("{below}/userinfo"), &person, Vec::new()),
                    _ => ("/v1/me".to_owned(), &person, Vec::new()),
                };
                let before = state.wsdb.counts();
                let (status, body) = app_call(&state, &format!("{host}{path}"), authorization, &asked).await;
                *spent = fewest(*spent, before, state.wsdb.counts());
                assert_eq!(status, StatusCode::OK, "{what} at {host}: {body}");
                if body["refresh_token"].is_string() {
                    tokens = body;
                }
            }
        }
        costs.push(cost);
    }
    assert_eq!(costs[0], costs[1], "the sign-in host, the API host (round trips, commits)");
    assert_eq!(costs[1], [("code", (2, 2)), ("refresh", (2, 1)), ("userinfo", (1, 0)), ("me", (1, 0))]);
    stack.teardown().await;
}

#[tokio::test]
async fn refresh_and_get_user_answer_while_the_hash_queue_is_full() {
    // One slow hashing slot: its queue (1 + 16) fills with a burst of 40.
    let (stack, key, email) = site(&[("TEST_ARGON2", "8192,10,1")]).await;
    let state = stack.app.state.clone();
    let (status, session) = sign_in(&state, "203.0.113.7:40000", &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{session}");

    let burst: Vec<_> = (0..40)
        .map(|i| {
            let (state, key) = (state.clone(), key.clone());
            // Unknown users from many addresses: no failure limit is reached.
            let peer = format!("198.51.100.{}:40000", i + 1);
            tokio::spawn(async move {
                let (status, _) = sign_in(&state, &peer, &key, &format!("u{i}@example.test"), "wrong guess").await;
                (status, Instant::now())
            })
        })
        .collect();
    // Wait until the slot and its queue are taken (1 + 16 checks in flight).
    for _ in 0..400 {
        if state.enduser.limits.guesses_in_flight() >= 17 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(state.enduser.limits.guesses_in_flight() >= 17, "the hash queue is full");

    // The hashes hold no connection: refresh and getUser answer at once.
    let asked = Instant::now();
    let token = session["refresh_token"].as_str().unwrap();
    let (status, body) = refresh(&state, "203.0.113.7:40000", &key, token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let access = body["access_token"].as_str().unwrap().to_owned();
    let (status, body) = get_user(&state, "203.0.113.7:40000", &key, &access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let answered = Instant::now();

    let mut overloaded = 0;
    let mut last = answered;
    for task in burst {
        let (status, done) = task.await.unwrap();
        match status {
            StatusCode::SERVICE_UNAVAILABLE => overloaded += 1,
            StatusCode::BAD_REQUEST => last = last.max(done),
            other => panic!("unexpected {other}"),
        }
    }
    assert!(overloaded > 0, "the queue was full: some of the burst were turned away");
    assert!(last > answered, "refresh and getUser answered before the burst's hashes were done");
    assert!(answered - asked < Duration::from_secs(2), "answered in {:?}", answered - asked);
    stack.teardown().await;
}

#[tokio::test]
async fn parallel_guesses_cannot_pass_the_failure_limit() {
    // Two slow slots: all 30 read the failure counts (none yet) before the
    // first hash ends, then wait their turn. The right password is the 13th:
    // by the time it is hashed, at least 5 wrong ones were counted.
    let (stack, key, email) = site(&[("TEST_ARGON2", "8192,10,2")]).await;
    let state = stack.app.state.clone();
    let hashed_before = state.passwords.hashes();
    let mut tasks = Vec::new();
    for i in 0..30 {
        let (state, key, email) = (state.clone(), key.clone(), email.clone());
        let password = if i == 12 { PASSWORD.to_owned() } else { format!("wrong guess {i}") };
        tasks.push(tokio::spawn(async move { sign_in(&state, "203.0.113.9:40000", &key, &email, &password).await }));
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    // Wrong guesses all get the wrong-password answer. The right one does
    // too unless it was among the first five hashed: a guess refused in
    // flight is not counted, so fewer than five failures may stand when it
    // comes. Either way no more than five passwords were tried.
    let mut signed_in = 0;
    for (i, (status, body)) in answers.iter().enumerate() {
        if i == 12 && *status == StatusCode::OK {
            signed_in += 1;
            continue;
        }
        assert_eq!((*status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")), "{body}");
    }
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.sessions").await, signed_in);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.refresh_tokens").await, signed_in);
    // At most the limit of wrong guesses was hashed, each counted, each
    // twice: at a project's API a failure also tries the waiting sign-up's
    // password, or a dummy (auth.md "Sign-up"). Every other hash is the
    // sign-in, once (once it signed in, it is no failure, so one more wrong
    // guess may still fit under the limit). The rest were refused before
    // hashing, without counting.
    let hashed = i64::try_from(state.passwords.hashes() - hashed_before).unwrap();
    let counted = stack.scalar("SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user'").await;
    let seen = format!("hashed {hashed}, counted {counted}, signed in {signed_in}");
    assert!((1..=5).contains(&counted), "{seen}");
    assert_eq!(hashed, 2 * counted + signed_in, "two hashes per counted failure, one for the sign-in: {seen}");
    // Sent at once, they still tell the owner once.
    let notices = stack.scalar("SELECT count(*) FROM auth_private.attempts WHERE kind = 'lockout_notice'").await;
    if counted == 5 {
        assert_eq!(notices, 1, "one 'was this you?' for five guesses at once");
    } else {
        assert!(notices <= 1, "at most one a day");
    }
    stack.teardown().await;
}

#[tokio::test]
async fn a_guess_beyond_the_limit_is_refused_while_earlier_ones_hash() {
    // One slot, held by the test: five wrong guesses wait in its queue.
    let (stack, key, email) = site(&[("TEST_ARGON2", "64,1,1")]).await;
    let state = stack.app.state.clone();
    let hashed = state.passwords.hashes();
    let slot = state.passwords.hold_slot().await.unwrap();
    let wrong: Vec<_> = (0..5)
        .map(|i| {
            let (state, key, email) = (state.clone(), key.clone(), email.clone());
            tokio::spawn(async move {
                let (status, body) = sign_in(&state, "203.0.113.9:40000", &key, &email, &format!("wrong {i}")).await;
                (status, body["code"].as_str().map(str::to_owned))
            })
        })
        .collect();
    let lined_up = async {
        // Counted, and past their read of the failures: waiting for the slot.
        while state.enduser.limits.guesses_in_flight() < 5 || state.passwords.queued() < 5 {
            assert!(!wrong.iter().any(|t| t.is_finished()), "a guess ended before it was counted");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), lined_up).await.expect("five guesses in flight within 30 s");

    // The right password, sixth: refused at once, without a hash.
    let (status, body) = sign_in(&state, "203.0.113.9:40000", &key, &email, PASSWORD).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")));
    assert_eq!(state.passwords.hashes() - hashed, 0, "nothing was hashed while the slot was held");

    drop(slot);
    for task in wrong {
        let (status, code) = task.await.unwrap();
        assert_eq!((status, code.as_deref()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")));
    }
    // Two each: at the API a failure also tries a waiting sign-up's password.
    assert_eq!(state.passwords.hashes() - hashed, 10, "only the five wrong guesses were hashed");
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.sessions").await, 0);
    stack.teardown().await;
}

/// Runs `sql` with `$1` = `a` and `$2` = `b` in the Workspace DB.
async fn ws_exec(stack: &Stack, sql: &str, a: &str, b: &str) {
    let mut admin = stack.admin().await;
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned())).bind(a).bind(b).execute(&mut admin).await.unwrap();
}

#[tokio::test]
async fn a_ban_holds_in_its_project_only_and_ends_when_it_ends() {
    let (stack, key_a, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.11:40000";
    let ws = stack.owner.workspace_id;
    let (status, first_a) = sign_in(&state, peer, &key_a, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first_a}");
    let user = first_a["user"]["id"].as_str().unwrap().to_owned();
    let (project_b, _) = stack.app.create_project(&stack.owner.auth, ws, "Cafe").await;
    let r = stack
        .app
        .patch(
            &format!("/v1/projects/{project_b}/auth"),
            &stack.owner.auth,
            json!({ "redirect_uris": ["https://cafe.example.test/auth/callback"] }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let key_b = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let (status, first_b) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first_b}");

    // Project A bans the account until it is lifted.
    let ban_a = "UPDATE auth.consents SET banned_until = 'infinity' \
                  WHERE user_id = $1::uuid AND project_id <> $2::uuid";
    ws_exec(&stack, ban_a, &user, &project_b.to_string()).await;
    let (status, body) = sign_in(&state, peer, &key_a, &email, PASSWORD).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("user_banned")), "{body}");
    // A's access token from before the ban is refused at once; B's is not.
    let (status, body) = get_user(&state, peer, &key_a, first_a["access_token"].as_str().unwrap()).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::FORBIDDEN, Some("user_banned")), "{body}");
    let (status, body) = get_user(&state, peer, &key_b, first_b["access_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "B's getUser: {body}");
    // A's refresh says why, to the holder of a valid refresh token.
    let (status, body) = refresh(&state, peer, &key_a, first_a["refresh_token"].as_str().unwrap()).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("user_banned")), "{body}");
    let a_tokens = format!(
        "SELECT count(*) FROM auth_private.refresh_tokens WHERE user_id = '{user}' AND project_id <> '{project_b}'"
    );
    assert_eq!(stack.scalar(&a_tokens).await, 0, "A's tokens ended, none was opened for the banned sign-in");

    // Project B is not concerned.
    let (status, body) = refresh(&state, peer, &key_b, first_b["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "B's refresh: {body}");
    let (status, body) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "B's sign-in: {body}");

    // A ban over: A signs in again; nothing lifted it.
    let ended = "UPDATE auth.consents SET banned_until = now() - interval '1 minute' \
                  WHERE user_id = $1::uuid AND project_id <> $2::uuid";
    ws_exec(&stack, ended, &user, &project_b.to_string()).await;
    let (status, body) = sign_in(&state, peer, &key_a, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "A after its ban: {body}");

    // The person's ban: everywhere while it lasts, and over when it ends.
    let person = "UPDATE auth.users SET status = 'banned', banned_until = NULL WHERE id = $1::uuid AND $2 = $2";
    ws_exec(&stack, person, &user, "").await;
    let (status, body) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("user_banned")), "{body}");
    let over = "UPDATE auth.users SET banned_until = now() - interval '1 minute' WHERE id = $1::uuid AND $2 = $2";
    ws_exec(&stack, over, &user, "").await;
    let (status, body) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "B after the person's ban: {body}");
    assert_eq!(body["user"]["id"].as_str(), Some(user.as_str()));
    stack.teardown().await;
}

/// The claims of a JWT, unverified.
fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&data_encoding::BASE64URL_NOPAD.decode(payload.as_bytes()).unwrap()).unwrap()
}

#[tokio::test]
async fn a_token_and_get_user_name_only_the_accounts_own_ways_in() {
    let (stack, key, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.12:40000";
    let (status, first) = sign_in(&state, peer, &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let user = first["user"]["id"].as_str().unwrap().to_owned();
    // Google on the workspace's own pages: the person's, no project's.
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth.identities (user_id, provider, subject) VALUES ($1::uuid, 'google', 'g-1')")
        .bind(&user)
        .execute(&mut admin)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE auth.consents SET user_metadata = '{\"plan\": \"pro\"}', app_metadata = '{\"tier\": 2}', \
                phone = '628123456789' WHERE user_id = $1::uuid",
    )
    .bind(&user)
    .execute(&mut admin)
    .await
    .unwrap();

    let (status, body) = sign_in(&state, peer, &key, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let claims = claims_of(body["access_token"].as_str().unwrap());
    let (_, got) = get_user(&state, peer, &key, body["access_token"].as_str().unwrap()).await;
    for (name, said) in [("token", &claims), ("session's user", &body["user"]), ("getUser", &got)] {
        assert_eq!(said["app_metadata"], json!({ "provider": "email", "providers": ["email"], "tier": 2 }), "{name}");
        assert_eq!(said["user_metadata"]["plan"], "pro", "{name}");
        assert_eq!(said["phone"], "628123456789", "{name}");
        assert_eq!(said["is_anonymous"], false, "{name}");
    }
    assert_eq!(claims["role"], "authenticated");
    assert_eq!(claims["aal"], "aal1");
    assert_eq!(claims["amr"][0]["method"], "password", "{claims}");
    assert!(claims["amr"][0]["timestamp"].is_i64(), "{claims}");
    assert_eq!(claims["session_id"], claims["sid"]);
    stack.teardown().await;
}

#[tokio::test]
async fn a_project_sees_its_accounts_id_and_times_only() {
    let (stack, key_a, email) = site(&[]).await;
    let state = stack.app.state.clone();
    let peer = "203.0.113.13:40000";
    let ws = stack.owner.workspace_id;
    let (status, a) = sign_in(&state, peer, &key_a, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{a}");
    let person = a["user"]["id"].as_str().unwrap().to_owned();
    let (project_b, _) = stack.app.create_project(&stack.owner.auth, ws, "Cafe").await;
    let r = stack
        .app
        .patch(
            &format!("/v1/projects/{project_b}/auth"),
            &stack.owner.auth,
            json!({ "redirect_uris": ["https://cafe.example.test/auth/callback"] }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let key_b = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let (status, b) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{b}");

    // The person's times and project A's are years back; B's account has its own id.
    let subject = uuid::Uuid::now_v7().to_string();
    let mut admin = stack.admin().await;
    for sql in [
        "UPDATE auth.users SET created_at = '2019-01-01', last_seen_at = '2019-01-02', updated_at = '2019-01-03' \
          WHERE id = $1::uuid AND $2 = $2",
        "UPDATE auth.consents SET granted_at = '2020-01-01', last_seen_at = '2020-01-02', updated_at = '2020-01-03' \
          WHERE user_id = $1::uuid AND project_id <> $2::uuid",
        "UPDATE auth.consents SET subject = $2::uuid WHERE user_id = $1::uuid AND project_id = $3::uuid",
    ] {
        let q = sqlx::query(sqlx::AssertSqlSafe(sql.to_owned())).bind(&person);
        let q = if sql.contains("$3") {
            q.bind(&subject).bind(project_b.to_string())
        } else if sql.contains("<> $2") {
            q.bind(project_b.to_string())
        } else {
            q.bind("")
        };
        q.execute(&mut admin).await.unwrap();
    }

    let (status, b) = sign_in(&state, peer, &key_b, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let access = b["access_token"].as_str().unwrap();
    assert_eq!(claims_of(access)["sub"], subject.as_str(), "B's token names B's account");
    let (status, got) = get_user(&state, peer, &key_b, access).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    for (name, user) in [("session's user", &b["user"]), ("getUser", &got)] {
        assert_eq!(user["id"], subject.as_str(), "{name}");
        let text = user.to_string();
        assert!(!text.contains("2019-") && !text.contains("2020-"), "{name} shows another's time: {text}");
    }
    let (status, refreshed) = refresh(&state, peer, &key_b, b["refresh_token"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::OK, "{refreshed}");
    assert_eq!(claims_of(refreshed["access_token"].as_str().unwrap())["sub"], subject.as_str());
    // A still knows the person's id as its account's, with A's own times.
    let (status, a) = sign_in(&state, peer, &key_a, &email, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{a}");
    assert_eq!(a["user"]["id"], person.as_str());
    assert!(a["user"]["created_at"].as_str().unwrap().starts_with("2020-01-01"), "{a}");
    // Logout with B's token finds the person through B's account.
    let (status, body) =
        call(&state, peer, Method::POST, "/auth/v1/logout?scope=local", &key_b, Some(access), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = get_user(&state, peer, &key_b, access).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "the session ended");
    stack.teardown().await;
}
