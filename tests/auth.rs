//! Setup, login, rate limiting, MFA, sessions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use http::StatusCode;
use serde_json::json;

#[tokio::test]
async fn setup_runs_once_and_requires_the_token() {
    let app = TestApp::spawn().await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert_eq!(meta.body["setup_required"], true);
    assert_eq!(
        meta.body["features"],
        json!([
            "projects",
            "environments",
            "variables",
            "members",
            "tokens",
            "approvals",
            "audit",
            "mfa",
            "fleet",
            "alerts",
            "instance_backups",
            "instance_release"
        ])
    );

    let body = |token: &str| json!({ "setup_token": token, "email": "a@example.com", "name": "A", "password": PASSWORD, "workspace_name": "W" });
    app.post("/v1/auth/setup", &Auth::None, body("wrong-token"))
        .await
        .assert(StatusCode::FORBIDDEN, "setup_token_invalid");
    app.post("/v1/auth/setup", &Auth::None, json!({ "email": "a@example.com" }))
        .await
        .assert(StatusCode::FORBIDDEN, "setup_token_invalid");
    // Field validation happens after the token check.
    let r = app
        .post(
            "/v1/auth/setup",
            &Auth::None,
            json!({ "setup_token": SETUP_TOKEN, "email": "not-an-email", "name": "", "password": "short", "workspace_name": "W" }),
        )
        .await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let fields: Vec<&str> = r.body["errors"].as_array().unwrap().iter().map(|e| e["field"].as_str().unwrap()).collect();
    assert!(fields.contains(&"email") && fields.contains(&"name") && fields.contains(&"password"), "{fields:?}");

    let r = app.post("/v1/auth/setup", &Auth::None, body(SETUP_TOKEN)).await;
    r.assert(StatusCode::CREATED, "");
    assert_eq!(r.body["workspace"]["role"], "owner");
    assert!(r.session_cookie().is_some());

    app.post("/v1/auth/setup", &Auth::None, body(SETUP_TOKEN)).await.assert(StatusCode::CONFLICT, "already_set_up");
    assert_eq!(app.get("/v1/meta", &Auth::None).await.body["setup_required"], false);
}

#[tokio::test]
async fn concurrent_setup_creates_exactly_one_owner() {
    let app = TestApp::spawn().await;
    let mut tasks = Vec::new();
    for i in 0..8 {
        let probe = app.clone();
        tasks.push(tokio::spawn(async move {
            probe
                .post(
                    "/v1/auth/setup",
                    &Auth::None,
                    json!({ "setup_token": SETUP_TOKEN, "email": format!("u{i}@example.com"), "name": "U", "password": PASSWORD, "workspace_name": "W" }),
                )
                .await
                .status
        }));
    }
    let mut created = 0;
    for task in tasks {
        let status = task.await.unwrap();
        if status == StatusCode::CREATED {
            created += 1;
        } else {
            assert_eq!(status, StatusCode::CONFLICT);
        }
    }
    assert_eq!(created, 1);
    let accounts: i64 = sqlx::query_scalar("SELECT count(*) FROM accounts").fetch_one(&app.db).await.unwrap();
    assert_eq!(accounts, 1);
}

#[tokio::test]
async fn session_cookie_attributes() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let r = app.login(OWNER_EMAIL, PASSWORD).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "ok");
    let cookie = r.set_cookie_header().unwrap();
    assert!(cookie.starts_with("sid="), "{cookie}");
    for attr in ["HttpOnly", "SameSite=Lax", "Path=/"] {
        assert!(cookie.contains(attr), "{cookie} lacks {attr}");
    }
    assert!(!cookie.contains("Secure"));

    let logout = app.post_empty("/v1/auth/logout", &owner.auth).await;
    logout.assert(StatusCode::NO_CONTENT, "");
    assert!(logout.set_cookie_header().unwrap().contains("Max-Age=0"));
    app.get("/v1/me", &owner.auth).await.assert(StatusCode::UNAUTHORIZED, "session_expired");
    app.get("/v1/me", &Auth::None).await.assert(StatusCode::UNAUTHORIZED, "unauthenticated");

    // Production mode: __Host- prefix and Secure.
    let secure = TestApp::spawn_with(|env| {
        env.insert("COOKIE_SECURE".into(), "true".into());
    })
    .await;
    let r = secure
        .post(
            "/v1/auth/setup",
            &Auth::None,
            json!({ "setup_token": SETUP_TOKEN, "email": OWNER_EMAIL, "name": "O", "password": PASSWORD, "workspace_name": "W" }),
        )
        .await;
    let cookie = r.set_cookie_header().unwrap();
    assert!(cookie.starts_with("__Host-sid=") && cookie.contains("Secure"), "{cookie}");
    assert!(r.headers.contains_key("strict-transport-security"));
}

#[tokio::test]
async fn login_errors_are_generic() {
    let app = TestApp::spawn().await;
    app.setup_owner().await;
    let unknown = app.login("nobody@example.com", PASSWORD).await;
    let wrong = app.login(OWNER_EMAIL, "wrong password!").await;
    unknown.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    wrong.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    assert_eq!(unknown.body["detail"], wrong.body["detail"]);
    // Email matching is case-insensitive.
    app.login("OWNER@Example.com", PASSWORD).await.assert(StatusCode::OK, "");
}

#[tokio::test]
async fn login_is_rate_limited_per_email_and_per_ip() {
    let app = TestApp::spawn().await;
    app.setup_owner().await;

    // Per email: attempts from many addresses still hit the per-account limit.
    let mut limited = None;
    for i in 0..10u8 {
        let peer = format!("10.0.0.{}:1000", i + 1).parse().unwrap();
        let req = build(
            http::Method::POST,
            "/v1/auth/login",
            &Auth::None,
            Some(json!({ "email": OWNER_EMAIL, "password": "wrong password!" })),
        );
        let r = app.send_from(peer, req).await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            limited = Some((i, r));
            break;
        }
        r.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    }
    let (attempt, r) = limited.expect("per-email limit never triggered");
    assert_eq!(attempt, 5, "five attempts allowed before limiting");
    r.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(retry >= 1);
    // Even the right password is refused while limited.
    app.login(OWNER_EMAIL, PASSWORD).await.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");

    // Per IP: many different emails from one address.
    let peer = "192.0.2.7:5000".parse().unwrap();
    let mut statuses = Vec::new();
    for i in 0..30 {
        let req = build(
            http::Method::POST,
            "/v1/auth/login",
            &Auth::None,
            Some(json!({ "email": format!("user{i}@example.com"), "password": "whatever-123" })),
        );
        statuses.push(app.send_from(peer, req).await.status);
    }
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS), "{statuses:?}");
    assert_eq!(statuses[0], StatusCode::UNAUTHORIZED);
}

async fn enable_mfa(app: &TestApp, auth: &Auth) -> (String, Vec<String>) {
    let start = app.post_empty("/v1/me/mfa/totp", auth).await;
    start.assert(StatusCode::OK, "");
    let secret = start.body["secret"].as_str().unwrap().to_owned();
    assert!(start.body["otpauth_uri"].as_str().unwrap().starts_with("otpauth://totp/"));

    app.post("/v1/me/mfa/totp/enable", auth, json!({ "code": "000000" }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "mfa_invalid");
    let enabled = app.post("/v1/me/mfa/totp/enable", auth, json!({ "code": totp_now(&secret) })).await;
    enabled.assert(StatusCode::OK, "");
    let codes: Vec<String> =
        enabled.body["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect();
    assert_eq!(codes.len(), 10);
    (secret, codes)
}

#[tokio::test]
async fn mfa_login_replay_and_recovery_codes() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (secret, codes) = enable_mfa(&app, &owner.auth).await;
    assert_eq!(app.get("/v1/me", &owner.auth).await.body["account"]["mfa_enabled"], true);
    app.post_empty("/v1/me/mfa/totp", &owner.auth).await.assert(StatusCode::CONFLICT, "conflict");

    // Password alone yields a ticket, not a session.
    let first = app.login(OWNER_EMAIL, PASSWORD).await;
    first.assert(StatusCode::OK, "");
    assert_eq!(first.body["status"], "mfa_required");
    assert!(first.session_cookie().is_none());
    assert!(first.body.get("account").is_none());
    let ticket = first.body["mfa_ticket"].as_str().unwrap().to_owned();

    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket, "code": "123456" }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "mfa_invalid");
    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": "bogus", "code": "123456" }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "session_expired");

    // The code used to enable MFA was claimed already (replay protection), so
    // wait for a fresh time step if needed.
    let code = fresh_code(&app, &owner, &secret).await;
    let ok = app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket, "code": code })).await;
    ok.assert(StatusCode::OK, "");
    assert_eq!(ok.body["status"], "ok");
    let session = ok.session_cookie().unwrap();
    app.get("/v1/me", &Auth::Cookie(session)).await.assert(StatusCode::OK, "");

    // Ticket is single use.
    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket, "code": code }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "session_expired");

    // Replay: the same TOTP code on a new ticket is rejected.
    let ticket2 = app.login(OWNER_EMAIL, PASSWORD).await.body["mfa_ticket"].as_str().unwrap().to_owned();
    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket2, "code": code }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "mfa_invalid");

    // Recovery codes work once each (case/format-insensitive).
    let recovery = codes[0].to_uppercase().replace('-', " ");
    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket2, "code": recovery }))
        .await
        .assert(StatusCode::OK, "");
    let ticket3 = app.login(OWNER_EMAIL, PASSWORD).await.body["mfa_ticket"].as_str().unwrap().to_owned();
    app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket3, "code": codes[0] }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "mfa_invalid");
    let remaining: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes WHERE used_at IS NULL")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(remaining, 9);

    // Recovery codes and TOTP secrets are not stored in clear.
    let stored: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT code_hash FROM recovery_codes").fetch_all(&app.db).await.unwrap();
    assert!(stored.iter().all(|h| h.len() == 32 && !codes.iter().any(|c| h == c.as_bytes())));

    // Too many wrong codes burn the ticket.
    let ticket4 = app.login(OWNER_EMAIL, PASSWORD).await.body["mfa_ticket"].as_str().unwrap().to_owned();
    for _ in 0..5 {
        let r = app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket4, "code": "999999" })).await;
        assert!(r.status == StatusCode::UNAUTHORIZED || r.status == StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    }
    let r = app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket4, "code": codes[1] })).await;
    assert!(matches!(r.code(), "session_expired" | "rate_limited"), "{}", r.text);
}

/// Returns a TOTP code for a time step newer than any already used.
async fn fresh_code(app: &TestApp, owner: &User, secret: &str) -> String {
    let used: Option<i64> = sqlx::query_scalar("SELECT totp_last_step FROM accounts WHERE id = $1")
        .bind(owner.account_id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    loop {
        let step = i64::try_from(oxarium_backend::totp::now_unix() / 30).unwrap();
        if used.is_none_or(|u| step > u) {
            return totp_now(secret);
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

#[tokio::test]
async fn disabling_mfa_requires_password_and_code() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (secret, codes) = enable_mfa(&app, &owner.auth).await;
    app.post("/v1/me/mfa/totp/disable", &owner.auth, json!({ "password": "nope nope nope", "code": codes[0] }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    app.post("/v1/me/mfa/totp/disable", &owner.auth, json!({ "password": PASSWORD, "code": "000000" }))
        .await
        .assert(StatusCode::UNAUTHORIZED, "mfa_invalid");
    let code = fresh_code(&app, &owner, &secret).await;
    app.post("/v1/me/mfa/totp/disable", &owner.auth, json!({ "password": PASSWORD, "code": code }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(app.login(OWNER_EMAIL, PASSWORD).await.body["status"], "ok");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_codes").fetch_one(&app.db).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn password_change_revokes_other_sessions() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let other = Auth::Cookie(app.login(OWNER_EMAIL, PASSWORD).await.session_cookie().unwrap());
    // Warm the auth cache for the other session: revocation must still be immediate.
    app.get("/v1/me", &other).await.assert(StatusCode::OK, "");

    app.post(
        "/v1/me/password",
        &owner.auth,
        json!({ "current_password": "wrong one!!", "new_password": "a brand new password" }),
    )
    .await
    .assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    app.post("/v1/me/password", &owner.auth, json!({ "current_password": PASSWORD, "new_password": "short" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.post(
        "/v1/me/password",
        &owner.auth,
        json!({ "current_password": PASSWORD, "new_password": "a brand new password" }),
    )
    .await
    .assert(StatusCode::NO_CONTENT, "");

    app.get("/v1/me", &other).await.assert(StatusCode::UNAUTHORIZED, "session_expired");
    app.get("/v1/me", &owner.auth).await.assert(StatusCode::OK, "");
    app.login(OWNER_EMAIL, PASSWORD).await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    app.login(OWNER_EMAIL, "a brand new password").await.assert(StatusCode::OK, "");
}

#[tokio::test]
async fn sessions_can_be_listed_and_revoked() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let second = Auth::Cookie(app.login(OWNER_EMAIL, PASSWORD).await.session_cookie().unwrap());
    let list = app.get("/v1/me/sessions", &owner.auth).await;
    list.assert(StatusCode::OK, "");
    let sessions = list.body["data"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    let other_id = sessions.iter().find(|s| s["current"] == false).unwrap()["id"].as_str().unwrap().to_owned();
    app.get("/v1/me", &second).await.assert(StatusCode::OK, "");
    app.delete(&format!("/v1/me/sessions/{other_id}"), &owner.auth).await.assert(StatusCode::NO_CONTENT, "");
    app.get("/v1/me", &second).await.assert(StatusCode::UNAUTHORIZED, "session_expired");
    app.delete(&format!("/v1/me/sessions/{other_id}"), &owner.auth).await.assert(StatusCode::NOT_FOUND, "not_found");
    let audited: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE action = 'account.session_revoked'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(audited, 1);
    // Login rotates: a presented session is replaced by a new one.
    let r = app
        .call(
            http::Method::POST,
            "/v1/auth/login",
            &owner.auth,
            Some(json!({ "email": OWNER_EMAIL, "password": PASSWORD })),
        )
        .await;
    r.assert(StatusCode::OK, "");
    app.get("/v1/me", &owner.auth).await.assert(StatusCode::UNAUTHORIZED, "session_expired");
}

#[tokio::test]
async fn invitation_flows() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let ws = owner.workspace_id;
    let created = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "Dev@Example.com", "role": "developer" }),
        )
        .await;
    created.assert(StatusCode::CREATED, "");
    assert!(created.body["accept_url"].as_str().unwrap().starts_with("http://localhost:5180/invite/"));
    assert_eq!(created.body["email"], "dev@example.com");
    let token = invitation_token(&created);

    // Duplicate open invitation / existing member.
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &owner.auth,
        json!({ "email": "dev@example.com", "role": "viewer" }),
    )
    .await
    .assert(StatusCode::CONFLICT, "conflict");
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &owner.auth,
        json!({ "email": OWNER_EMAIL, "role": "viewer" }),
    )
    .await
    .assert(StatusCode::CONFLICT, "email_taken");

    let preview = app.get(&format!("/v1/invitations/{token}"), &Auth::None).await;
    preview.assert(StatusCode::OK, "");
    assert_eq!(preview.body["workspace_name"], "Acme");
    assert_eq!(preview.body["account_exists"], false);
    app.get("/v1/invitations/not-a-real-token", &Auth::None).await.assert(StatusCode::NOT_FOUND, "not_found");

    app.post(&format!("/v1/invitations/{token}/accept"), &Auth::None, json!({ "name": "Dev" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let accepted = app
        .post(&format!("/v1/invitations/{token}/accept"), &Auth::None, json!({ "name": "Dev", "password": PASSWORD }))
        .await;
    accepted.assert(StatusCode::OK, "");
    assert_eq!(accepted.body["role"], "developer");
    assert!(accepted.session_cookie().is_some());
    app.post(&format!("/v1/invitations/{token}/accept"), &Auth::None, json!({ "name": "Dev", "password": PASSWORD }))
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Existing account, not signed in -> sign_in_required; signed in -> joins.
    let second_ws = app.post("/v1/workspaces", &owner.auth, json!({ "name": "Second" })).await;
    second_ws.assert(StatusCode::CREATED, "");
    let ws2 = second_ws.id_at("/id");
    let inv = app
        .post(
            &format!("/v1/workspaces/{ws2}/invitations"),
            &owner.auth,
            json!({ "email": "dev@example.com", "role": "viewer" }),
        )
        .await;
    let token2 = invitation_token(&inv);
    assert_eq!(app.get(&format!("/v1/invitations/{token2}"), &Auth::None).await.body["account_exists"], true);
    app.post(&format!("/v1/invitations/{token2}/accept"), &Auth::None, json!({ "name": "X", "password": PASSWORD }))
        .await
        .assert(StatusCode::CONFLICT, "sign_in_required");
    // Signed in as somebody else: still sign_in_required.
    app.post(&format!("/v1/invitations/{token2}/accept"), &owner.auth, json!({}))
        .await
        .assert(StatusCode::CONFLICT, "sign_in_required");
    let dev = Auth::Cookie(app.login("dev@example.com", PASSWORD).await.session_cookie().unwrap());
    let joined = app.post_empty(&format!("/v1/invitations/{token2}/accept"), &dev).await;
    joined.assert(StatusCode::OK, "");
    assert_eq!(joined.body["id"], ws2.to_string());
    assert!(joined.session_cookie().is_none());

    // Revocation.
    let inv3 = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "late@example.com", "role": "viewer" }),
        )
        .await;
    let inv3_id = inv3.id_at("/id");
    let listed = app.get(&format!("/v1/workspaces/{ws}/invitations"), &owner.auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1);
    app.delete(&format!("/v1/workspaces/{ws}/invitations/{inv3_id}"), &owner.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/invitations/{}", invitation_token(&inv3)), &Auth::None)
        .await
        .assert(StatusCode::NOT_FOUND, "");

    // Expired invitations are dead.
    let inv4 = app
        .post(
            &format!("/v1/workspaces/{ws}/invitations"),
            &owner.auth,
            json!({ "email": "old@example.com", "role": "viewer" }),
        )
        .await;
    sqlx::query("UPDATE invitations SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(inv4.id_at("/id"))
        .execute(&app.db)
        .await
        .unwrap();
    app.get(&format!("/v1/invitations/{}", invitation_token(&inv4)), &Auth::None)
        .await
        .assert(StatusCode::NOT_FOUND, "");
    // ...and do not block a new invitation for the same email.
    app.post(
        &format!("/v1/workspaces/{ws}/invitations"),
        &owner.auth,
        json!({ "email": "old@example.com", "role": "viewer" }),
    )
    .await
    .assert(StatusCode::CREATED, "");
}
