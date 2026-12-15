//! Console accounts in the cloud edition (auth.md): email links, GitHub and
//! Google sign-in against local stand-ins, linking, MFA, limits, and the
//! self-hosted edition where none of it exists.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/google.rs"]
mod google_stub;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use common::{Auth, OWNER_EMAIL, PASSWORD, Resp, TestApp, totp_now};
use data_encoding::BASE64URL_NOPAD;
use http::header::{AUTHORIZATION, COOKIE, LOCATION, RETRY_AFTER, SET_COOKIE};
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const GH_ID: &str = "gh-client-id";
const GH_SECRET: &str = "gh-client-secret-value";
const G_ID: &str = "console.apps.googleusercontent.com";
const G_SECRET: &str = "google-console-secret";

// ------------------------------------------------------------ GitHub stub

/// code → (user, emails, challenge, redirect URI).
type Grants = HashMap<String, (Value, Value, String, String)>;

#[derive(Default)]
struct GhInner {
    grants: Mutex<Grants>,
    /// access token → (user, emails).
    tokens: Mutex<HashMap<String, (Value, Value)>>,
}

#[derive(Clone)]
struct GitHub {
    base: String,
    inner: Arc<GhInner>,
}

impl GitHub {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let inner = Arc::new(GhInner::default());
        let app = Router::new()
            .route("/login/oauth/access_token", post(gh_token))
            .route("/user", get(gh_user))
            .route("/user/emails", get(gh_emails))
            .with_state(inner.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, inner }
    }

    fn host(&self) -> &str {
        self.base.trim_start_matches("http://")
    }

    /// The user approves at GitHub: the callback query for the authorize URL.
    fn approve(&self, authorize_url: &str, id: i64, login: &str, email: &str, verified: bool) -> String {
        let url = url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], GH_ID);
        assert_eq!(q["scope"], "read:user user:email");
        assert_eq!(q["code_challenge_method"], "S256");
        let code = format!("ghc-{}", uuid::Uuid::now_v7().simple());
        let user = json!({ "id": id, "login": login, "name": null });
        let emails = json!([
            { "email": "secondary@example.test", "primary": false, "verified": true },
            { "email": email, "primary": true, "verified": verified },
        ]);
        self.inner
            .grants
            .lock()
            .unwrap()
            .insert(code.clone(), (user, emails, q["code_challenge"].clone(), q["redirect_uri"].clone()));
        format!("state={}&code={code}", q["state"])
    }
}

async fn gh_token(State(g): State<Arc<GhInner>>, body: Bytes) -> Json<Value> {
    let f: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let Some((user, emails, challenge, redirect)) = g.grants.lock().unwrap().remove(&f["code"]) else {
        return Json(json!({ "error": "bad_verification_code" }));
    };
    let s256 = BASE64URL_NOPAD.encode(&Sha256::digest(f["code_verifier"].as_bytes()));
    if f["client_id"] != GH_ID || f["client_secret"] != GH_SECRET || f["redirect_uri"] != redirect || s256 != challenge
    {
        return Json(json!({ "error": "bad_verification_code" }));
    }
    let token = format!("gho_{}", uuid::Uuid::now_v7().simple());
    g.tokens.lock().unwrap().insert(token.clone(), (user, emails));
    Json(json!({ "access_token": token, "token_type": "bearer", "scope": "read:user,user:email" }))
}

fn gh_bearer(g: &GhInner, headers: &http::HeaderMap) -> Option<(Value, Value)> {
    let token = headers.get(AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
    g.tokens.lock().unwrap().get(token).cloned()
}

async fn gh_user(State(g): State<Arc<GhInner>>, headers: http::HeaderMap) -> (StatusCode, Json<Value>) {
    match gh_bearer(&g, &headers) {
        Some((user, _)) => (StatusCode::OK, Json(user)),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))),
    }
}

async fn gh_emails(State(g): State<Arc<GhInner>>, headers: http::HeaderMap) -> (StatusCode, Json<Value>) {
    match gh_bearer(&g, &headers) {
        Some((_, emails)) => (StatusCode::OK, Json(emails)),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))),
    }
}

// ------------------------------------------------------------ harness

struct Cloud {
    app: TestApp,
    github: GitHub,
    google: google_stub::Google,
}

async fn cloud() -> Cloud {
    cloud_signups("open").await
}

async fn cloud_signups(signups: &'static str) -> Cloud {
    let github = GitHub::start().await;
    let google = google_stub::Google::start(G_ID, G_SECRET).await;
    let (gh_base, g_issuer) = (github.base.clone(), google.issuer().to_owned());
    let allow = format!("{},{}", github.host(), google.host());
    let app = TestApp::spawn_with(move |env| {
        for (k, v) in [
            ("OXARIUM_EDITION", "cloud"),
            ("CONSOLE_SIGNUPS", signups),
            ("GITHUB_OAUTH_CLIENT_ID", GH_ID),
            ("GITHUB_OAUTH_CLIENT_SECRET", GH_SECRET),
            ("GOOGLE_OAUTH_CLIENT_ID", G_ID),
            ("GOOGLE_OAUTH_CLIENT_SECRET", G_SECRET),
            ("GITHUB_URL", &gh_base),
            ("GITHUB_API_URL", &gh_base),
            ("AUTH_GOOGLE_ISSUER", &g_issuer),
            ("OUTBOUND_ALLOW_HOSTS", &allow),
            ("MAIL_CAPTURE", "on"),
            ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
            ("MAIL_FROM", "Oxarium <login@example.test>"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
    })
    .await;
    Cloud { app, github, google }
}

fn header(r: &Resp, name: http::HeaderName) -> String {
    r.headers.get(name).map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default()
}

/// The value of cookie `name` set by `r` (`None` when absent).
fn set_cookie(r: &Resp, name: &str) -> Option<String> {
    r.headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

async fn get_with_cookie(app: &TestApp, path: &str, cookie: Option<&str>) -> Resp {
    let mut req = Request::builder().method(Method::GET).uri(path);
    if let Some(cookie) = cookie {
        req = req.header(COOKIE, cookie);
    }
    app.send(req.body(Body::empty()).unwrap()).await
}

/// `start`: (authorize URL, raw state from the flow cookie).
async fn start(app: &TestApp, provider: &str, return_to: &str) -> (String, String) {
    let r =
        get_with_cookie(app, &format!("/v1/auth/oauth/{provider}/start?return_to={}", urlencoding(return_to)), None)
            .await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.text);
    let state = set_cookie(&r, "oxa_oauth").expect("flow cookie");
    (header(&r, LOCATION), state)
}

fn urlencoding(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

async fn callback(app: &TestApp, provider: &str, query: &str, flow: Option<&str>) -> Resp {
    let cookie = flow.map(|s| format!("oxa_oauth={s}"));
    get_with_cookie(app, &format!("/v1/auth/oauth/{provider}/callback?{query}"), cookie.as_deref()).await
}

async fn request_link(app: &TestApp, email: &str, return_to: Option<&str>) -> Resp {
    let mut body = json!({ "email": email });
    if let Some(r) = return_to {
        body["return_to"] = json!(r);
    }
    app.post("/v1/auth/email-link", &Auth::None, body).await
}

/// The token of the last link mailed to `to`.
fn mailed_token(app: &TestApp, to: &str) -> String {
    let mail = app.state.mailer.captured().into_iter().rev().find(|m| m.to == to).expect("a mail");
    let at = mail.text.find("/login/email#token=").expect("link in mail");
    assert!(mail.text.starts_with("Open this link"), "{}", mail.text);
    assert!(mail.text[..at].ends_with("http://localhost:5180"), "{}", mail.text);
    mail.text[at + "/login/email#token=".len()..].split_whitespace().next().unwrap().to_owned()
}

async fn verify(app: &TestApp, token: &str) -> Resp {
    app.post("/v1/auth/email-link/verify", &Auth::None, json!({ "token": token })).await
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&app.owner_db).await.unwrap()
}

async fn enable_mfa(app: &TestApp, auth: &Auth) -> Vec<String> {
    let start = app.post_empty("/v1/me/mfa/totp", auth).await;
    start.assert(StatusCode::OK, "");
    let secret = start.body["secret"].as_str().unwrap().to_owned();
    let enabled = app.post("/v1/me/mfa/totp/enable", auth, json!({ "code": totp_now(&secret) })).await;
    enabled.assert(StatusCode::OK, "");
    enabled.body["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_owned()).collect()
}

// ------------------------------------------------------------ tests

#[tokio::test]
async fn email_link_signs_up_once_per_token_and_hides_existence() {
    let c = cloud().await;
    let app = &c.app;

    let meta = app.get("/v1/meta", &Auth::None).await;
    assert_eq!(meta.body["edition"], "cloud");
    assert_eq!(meta.body["sign_in_methods"], json!(["password", "github", "google", "email_link"]));

    let r = request_link(app, "New.Person@Example.test", Some("/workspaces/new?x=1")).await;
    assert_eq!(r.status, StatusCode::ACCEPTED, "{}", r.text);
    let token = mailed_token(app, "new.person@example.test");
    // Only the hash is stored.
    assert_eq!(
        count(app, &format!("SELECT count(*) FROM console_email_links WHERE token_hash = sha256('{token}'::bytea)"))
            .await,
        1
    );

    let ok = verify(app, &token).await;
    ok.assert(StatusCode::OK, "");
    assert_eq!(ok.body["status"], "ok");
    assert_eq!(ok.body["created"], true);
    assert_eq!(ok.body["return_to"], "/workspaces/new?x=1");
    assert_eq!(ok.body["account"]["email"], "new.person@example.test");
    assert_eq!(ok.body["account"]["name"], "new.person");
    let session = Auth::Cookie(ok.session_cookie().expect("session cookie"));
    let me = app.get("/v1/me", &session).await;
    me.assert(StatusCode::OK, "");
    assert_eq!(me.body["account"]["email"], "new.person@example.test");
    assert_eq!(app.get("/v1/workspaces", &session).await.body["data"], json!([]), "no workspace yet");
    assert_eq!(
        count(
            app,
            "SELECT count(*) FROM audit_events WHERE action = 'account.created' AND metadata->>'method' = 'email_link'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            app,
            "SELECT count(*) FROM audit_events WHERE action = 'account.login' AND metadata->>'method' = 'email_link'"
        )
        .await,
        1
    );

    // Single use; a passwordless account fails password login like a wrong password.
    verify(app, &token).await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    app.login("new.person@example.test", "!no-password").await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    app.login("new.person@example.test", PASSWORD).await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");

    // A second link signs in the same account; `//evil.com` becomes `/`.
    request_link(app, "new.person@example.test", Some("//evil.com")).await.assert(StatusCode::ACCEPTED, "");
    let again = verify(app, &mailed_token(app, "new.person@example.test")).await;
    again.assert(StatusCode::OK, "");
    assert_eq!((again.body["created"].clone(), again.body["return_to"].clone()), (json!(false), json!("/")));
    assert_eq!(count(app, "SELECT count(*) FROM accounts WHERE email = 'new.person@example.test'").await, 1);

    // Known and unknown addresses get the same answer.
    app.setup_owner().await;
    let known = request_link(app, OWNER_EMAIL, None).await;
    let unknown = request_link(app, "nobody@example.test", None).await;
    assert_eq!((known.status, known.text.clone()), (unknown.status, unknown.text.clone()));
    assert_eq!(known.status, StatusCode::ACCEPTED);
    request_link(app, "not-an-email", None).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Expired and unknown tokens are refused alike.
    request_link(app, "late@example.test", None).await.assert(StatusCode::ACCEPTED, "");
    let late = mailed_token(app, "late@example.test");
    sqlx::query(
        "UPDATE console_email_links SET expires_at = now() - interval '1 second' WHERE email = 'late@example.test'",
    )
    .execute(&app.owner_db)
    .await
    .unwrap();
    verify(app, &late).await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    verify(app, &"A".repeat(43)).await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    verify(app, "short").await.assert(StatusCode::UNAUTHORIZED, "invalid_credentials");
    assert_eq!(count(app, "SELECT count(*) FROM accounts WHERE email = 'late@example.test'").await, 0);
    assert!(app.state.mailer.captured().iter().all(|m| !m.text.contains(GH_SECRET)));
}

#[tokio::test]
async fn self_hosted_has_no_cloud_sign_in() {
    let app = TestApp::spawn_with(|env| {
        env.insert("GITHUB_OAUTH_CLIENT_ID".into(), GH_ID.into());
        env.insert("GITHUB_OAUTH_CLIENT_SECRET".into(), GH_SECRET.into());
    })
    .await;
    let meta = app.get("/v1/meta", &Auth::None).await;
    assert_eq!(meta.body["edition"], "self_host");
    assert_eq!(meta.body["sign_in_methods"], json!(["password"]));
    get_with_cookie(&app, "/v1/auth/oauth/github/start", None).await.assert(StatusCode::NOT_FOUND, "not_found");
    get_with_cookie(&app, "/v1/auth/oauth/github/callback?state=x&code=y", None)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    request_link(&app, "a@example.test", None).await.assert(StatusCode::NOT_FOUND, "not_found");
    verify(&app, &"A".repeat(43)).await.assert(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn github_links_verified_emails_and_checks_the_flow() {
    let c = cloud().await;
    let app = &c.app;
    let owner = app.setup_owner().await;
    // An unconfigured or unknown provider is not there.
    get_with_cookie(app, "/v1/auth/oauth/gitlab/start", None).await.assert(StatusCode::NOT_FOUND, "not_found");

    // A missing cookie, or a state of another flow: oauth_failed.
    let (url, flow) = start(app, "github", "/projects").await;
    assert!(url.starts_with(&format!("{}/login/oauth/authorize?", c.github.base)), "{url}");
    let back = c.github.approve(&url, 42, "olivia", OWNER_EMAIL, true);
    let r = callback(app, "github", &back, None).await;
    assert_eq!((r.status, header(&r, LOCATION)), (StatusCode::SEE_OTHER, "/login#error=oauth_failed".to_owned()));
    let (_, other_flow) = start(app, "github", "/").await;
    let r = callback(app, "github", &back, Some(&other_flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=oauth_failed");
    assert!(r.session_cookie().is_none());

    // The right cookie: the verified primary email links the password account.
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!((r.status, header(&r, LOCATION)), (StatusCode::SEE_OTHER, "/projects".to_owned()), "{}", r.text);
    assert_eq!(set_cookie(&r, "oxa_oauth").as_deref(), Some(""), "the flow cookie is cleared");
    let session = Auth::Cookie(r.session_cookie().expect("session"));
    assert_eq!(app.get("/v1/me", &session).await.body["account"]["id"], json!(owner.account_id));
    assert_eq!(
        count(app, "SELECT count(*) FROM account_identities WHERE provider = 'github' AND subject = '42'").await,
        1
    );
    assert_eq!(count(app, "SELECT count(*) FROM audit_events WHERE action = 'account.identity_linked'").await, 1);
    assert_eq!(
        count(
            app,
            "SELECT count(*) FROM audit_events WHERE action = 'account.login' AND metadata->>'method' = 'github'"
        )
        .await,
        1
    );
    // The password still works.
    app.login(OWNER_EMAIL, PASSWORD).await.assert(StatusCode::OK, "");

    // The state is used once.
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=oauth_failed");

    // A known identity signs in whatever its email is now.
    let (url, flow) = start(app, "github", "/").await;
    let back = c.github.approve(&url, 42, "olivia", "changed@example.test", false);
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/");
    assert!(r.session_cookie().is_some());

    // No verified email: nothing is created.
    let (url, flow) = start(app, "github", "/").await;
    let back = c.github.approve(&url, 77, "mallory", "victim@example.test", false);
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=email_unverified");
    assert_eq!(count(app, "SELECT count(*) FROM accounts WHERE email = 'victim@example.test'").await, 0);

    // The user said no.
    let (_, flow) = start(app, "github", "/").await;
    let r = callback(app, "github", &format!("state={flow}&error=access_denied"), Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=oauth_denied");

    // A new verified address signs up; the name is the GitHub login.
    let (url, flow) = start(app, "github", "https://evil.example/x").await;
    let back = c.github.approve(&url, 99, "newdev", "NewDev@Example.test", true);
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/", "absolute return_to becomes /");
    let session = Auth::Cookie(r.session_cookie().expect("session"));
    let me = app.get("/v1/me", &session).await;
    assert_eq!(
        (me.body["account"]["email"].clone(), me.body["account"]["name"].clone()),
        (json!("newdev@example.test"), json!("newdev"))
    );
    assert_eq!(
        count(
            app,
            "SELECT count(*) FROM audit_events WHERE action = 'account.created' AND metadata->>'method' = 'github'"
        )
        .await,
        1
    );
    // A second GitHub identity never replaces the first.
    let (url, flow) = start(app, "github", "/").await;
    let back = c.github.approve(&url, 100, "olivia2", OWNER_EMAIL, true);
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=oauth_failed");
}

#[tokio::test]
async fn google_signs_up_with_a_verified_id_token() {
    let c = cloud().await;
    let app = &c.app;
    let (url, flow) = start(app, "google", "/billing").await;
    assert!(url.starts_with(&format!("{}/authorize?", c.google.issuer())), "{url}");
    assert!(url.contains("nonce="));
    let back = c.google.approve(&url, "g-1", "gina@example.test", true);
    let r = callback(app, "google", &back, Some(&flow)).await;
    assert_eq!((r.status, header(&r, LOCATION)), (StatusCode::SEE_OTHER, "/billing".to_owned()), "{}", r.text);
    let session = Auth::Cookie(r.session_cookie().expect("session"));
    let me = app.get("/v1/me", &session).await;
    assert_eq!(
        (me.body["account"]["email"].clone(), me.body["account"]["name"].clone()),
        (json!("gina@example.test"), json!("Google User"))
    );

    let (url, flow) = start(app, "google", "/").await;
    let back = c.google.approve(&url, "g-2", "gus@example.test", false);
    let r = callback(app, "google", &back, Some(&flow)).await;
    assert_eq!(header(&r, LOCATION), "/login#error=email_unverified");
}

#[tokio::test]
async fn two_step_accounts_get_a_ticket_not_a_session() {
    let c = cloud().await;
    let app = &c.app;
    let owner = app.setup_owner().await;
    let codes = enable_mfa(app, &owner.auth).await;

    request_link(app, OWNER_EMAIL, None).await.assert(StatusCode::ACCEPTED, "");
    let r = verify(app, &mailed_token(app, OWNER_EMAIL)).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "mfa_required");
    assert!(r.session_cookie().is_none());
    let ticket = r.body["mfa_ticket"].as_str().unwrap().to_owned();
    let done = app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket, "code": codes[0] })).await;
    done.assert(StatusCode::OK, "");
    assert!(done.session_cookie().is_some());

    let (url, flow) = start(app, "github", "/").await;
    let back = c.github.approve(&url, 5, "olivia", OWNER_EMAIL, true);
    let r = callback(app, "github", &back, Some(&flow)).await;
    let location = header(&r, LOCATION);
    assert!(location.starts_with("/login/mfa#mfa_ticket="), "{location}");
    assert!(r.session_cookie().is_none());
    let ticket = location.trim_start_matches("/login/mfa#mfa_ticket=");
    let done = app.post("/v1/auth/login/mfa", &Auth::None, json!({ "mfa_ticket": ticket, "code": codes[1] })).await;
    done.assert(StatusCode::OK, "");
}

#[tokio::test]
async fn sign_in_endpoints_are_rate_limited() {
    let c = cloud().await;
    let app = &c.app;
    // Verify: 20 a minute per client address.
    let mut last = None;
    for _ in 0..21 {
        last = Some(verify(app, &"B".repeat(43)).await);
    }
    let last = last.unwrap();
    last.assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(!header(&last, RETRY_AFTER).is_empty());
    // Links: 5 an hour per address (another client address).
    let peer: std::net::SocketAddr = "127.0.0.2:40000".parse().unwrap();
    let mut statuses = Vec::new();
    for _ in 0..6 {
        let req =
            common::build(Method::POST, "/v1/auth/email-link", &Auth::None, Some(json!({ "email": "x@example.test" })));
        statuses.push(app.send_from(peer, req).await.status);
    }
    assert_eq!(statuses[..5], [StatusCode::ACCEPTED; 5]);
    assert_eq!(statuses[5], StatusCode::TOO_MANY_REQUESTS);
    // OAuth start shares the per-address minute limit with verify.
    get_with_cookie(app, "/v1/auth/oauth/github/start", None)
        .await
        .assert(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
}

/// `CONSOLE_SIGNUPS=invite_only` (the default): only invited addresses may create an account;
/// strangers get the same answers and no mail; existing accounts sign in as usual.
#[tokio::test]
async fn invite_only_signs_up_only_invited_addresses() {
    assert_eq!(TestApp::spawn().await.get("/v1/meta", &Auth::None).await.body["signups"], "invite_only", "the default");
    let c = cloud_signups("invite_only").await;
    let app = &c.app;
    let owner = app.setup_owner().await;
    assert_eq!(app.get("/v1/meta", &Auth::None).await.body["signups"], "invite_only");

    // A stranger: the same 202, but nothing mailed or stored.
    request_link(app, "stranger@example.com", None).await.assert(StatusCode::ACCEPTED, "");
    assert!(app.state.mailer.captured().iter().all(|m| m.to != "stranger@example.com"));
    assert_eq!(count(app, "SELECT count(*) FROM console_email_links").await, 0);
    // GitHub with a verified but uninvited email: signups_closed, no account.
    let (url, flow) = start(app, "github", "/").await;
    let back = c.github.approve(&url, 7, "stranger", "stranger@example.com", true);
    let r = callback(app, "github", &back, Some(&flow)).await;
    assert_eq!((r.status, header(&r, LOCATION)), (StatusCode::SEE_OTHER, "/login#error=signups_closed".to_owned()));
    assert!(r.session_cookie().is_none());
    assert_eq!(count(app, "SELECT count(*) FROM accounts WHERE email = 'stranger@example.com'").await, 0);

    // Invited: the link comes and its first use creates the account.
    let invite = json!({ "email": "guest@example.com", "role": "developer" });
    let r = app.post(&format!("/v1/workspaces/{}/invitations", owner.workspace_id), &owner.auth, invite).await;
    assert!(r.status.is_success(), "{}", r.text);
    request_link(app, "guest@example.com", None).await.assert(StatusCode::ACCEPTED, "");
    let r = verify(app, &mailed_token(app, "guest@example.com")).await;
    assert_eq!((r.status, &r.body["created"]), (StatusCode::OK, &json!(true)), "{}", r.text);

    // An existing account signs in whatever the mode.
    request_link(app, OWNER_EMAIL, None).await.assert(StatusCode::ACCEPTED, "");
    let r = verify(app, &mailed_token(app, OWNER_EMAIL)).await;
    assert_eq!((r.status, &r.body["created"]), (StatusCode::OK, &json!(false)), "{}", r.text);
}
