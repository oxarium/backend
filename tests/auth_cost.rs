//! What a sign-in costs the Workspace DB (auth.md "Cost per operation",
//! docs/auth-parity.md rules 3.1 and 3.4): round trips and commits of a
//! password sign-in, a refresh and `getUser` through `/auth/v1`; no
//! connection waits on a password hash; and parallel guesses cannot pass
//! the failure limit while their hashes run without a connection.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use axum::body::Body;
use common::stack::{HOST, Stack};
use http::{Method, Request, StatusCode};
use oxarium_backend::http::extract::PeerAddr;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use tower::ServiceExt;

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

/// One `/auth/v1` call from `peer`.
async fn call(
    state: &AppState,
    peer: &str,
    method: Method,
    path: &str,
    key: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path).header("host", HOST).header("apikey", key);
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
    let mut tasks = Vec::new();
    for i in 0..30 {
        let (state, key, email) = (state.clone(), key.clone(), email.clone());
        let password = if i == 12 { PASSWORD.to_owned() } else { format!("wrong guess {i}") };
        tasks.push(tokio::spawn(async move { sign_in(&state, "203.0.113.9:40000", &key, &email, &password).await }));
        tokio::task::yield_now().await;
    }
    let mut answers = Vec::new();
    for task in tasks {
        answers.push(task.await.unwrap());
    }
    // Every answer, the right password's too, is the wrong-password answer.
    for (status, body) in &answers {
        assert_eq!((*status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")), "{body}");
    }
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.sessions").await, 0, "no session opened");
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.refresh_tokens").await, 0);
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.consents").await, 0);
    // The guesses were counted (one that read the counts late was refused
    // by the first check, without hashing or counting).
    assert!(stack.scalar("SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user'").await >= 5);
    stack.teardown().await;
}

#[tokio::test]
async fn a_guess_beyond_the_limit_is_refused_while_earlier_ones_hash() {
    // One slow slot: five wrong guesses wait in the hash queue.
    let (stack, key, email) = site(&[("TEST_ARGON2", "8192,10,1")]).await;
    let state = stack.app.state.clone();
    let hashed = state.passwords.hashes();
    let wrong: Vec<_> = (0..5)
        .map(|i| {
            let (state, key, email) = (state.clone(), key.clone(), email.clone());
            tokio::spawn(async move {
                let (status, body) = sign_in(&state, "203.0.113.9:40000", &key, &email, &format!("wrong {i}")).await;
                (status, body["code"].as_str().map(str::to_owned), Instant::now())
            })
        })
        .collect();
    // All five are counted (and wait for the one hash slot) before the sixth.
    for _ in 0..800 {
        if state.enduser.limits.guesses_in_flight() == 5 || wrong.iter().any(|t| t.is_finished()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let in_flight = state.enduser.limits.guesses_in_flight();
    if in_flight != 5 {
        let mut ended = Vec::new();
        for task in wrong {
            if task.is_finished() {
                let (status, code, _) = task.await.unwrap();
                ended.push((status, code));
            }
        }
        panic!("{in_flight} guesses in flight, hashed {}, ended early: {ended:?}", state.passwords.hashes() - hashed);
    }

    // The right password, sixth: refused at once, without a hash.
    let (status, body) = sign_in(&state, "203.0.113.9:40000", &key, &email, PASSWORD).await;
    let refused = Instant::now();
    assert_eq!((status, body["code"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")));
    let mut last = refused;
    for task in wrong {
        let (status, code, done) = task.await.unwrap();
        assert_eq!((status, code.as_deref()), (StatusCode::BAD_REQUEST, Some("invalid_credentials")));
        last = last.max(done);
    }
    assert!(last > refused, "the right password was refused before the wrong ones finished hashing");
    assert_eq!(state.passwords.hashes() - hashed, 5, "only the five wrong guesses were hashed");
    assert_eq!(stack.scalar("SELECT count(*) FROM auth_private.sessions").await, 0);
    stack.teardown().await;
}
