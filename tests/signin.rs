//! The hosted sign-in (auth.md) against a real Workspace DB (reached as
//! `platform` through the fake DB router). On the sign-in host
//! `/oauth/authorize` with PKCE, the pages (password, email codes, magic
//! links, sign-up, reset), consent, sessions and logout; at the project's
//! address the discovery, the tokens with refresh rotation, `userinfo`, the
//! revocation and the server API; the brute-force limits and the outbox relay.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/google.rs"]
mod google_stub;

use std::collections::HashMap;
use std::net::SocketAddr;

use axum::body::Body;
use common::github as github_stub;
use common::stack::{HOST, Stack, api_host};
use data_encoding::BASE64;
use http::{HeaderMap, Method, Request, StatusCode};
use oxarium_backend::enduser::keys::KeyKind;
use oxarium_backend::enduser::project_key_set;
use oxarium_backend::http::bodies::BYTES_MAX;
use oxarium_backend::http::extract::PeerAddr;
use serde_json::{Value, json};
use tower::ServiceExt;

const CALLBACK: &str = "https://app.example.test/auth/callback";
const LOGOUT_URI: &str = "https://app.example.test/";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const PASSWORD: &str = "a long and unusual pass";

struct Site {
    stack: Stack,
    client_id: String,
    project: uuid::Uuid,
    environment: uuid::Uuid,
}

#[derive(Debug)]
struct Page {
    status: StatusCode,
    headers: HeaderMap,
    text: String,
}

impl Page {
    fn location(&self) -> String {
        self.headers.get("location").map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default()
    }

    /// Where a provider's start sends the browser: a page of ours (`200`, no `Location`) whose refresh
    /// and plain link name the same address, so that no redirect follows the form post.
    fn onward(&self) -> String {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text);
        assert!(self.headers.get("location").is_none(), "no redirect after the form post");
        let between = |start: &str, end: &str| {
            let from = self.text.find(start).unwrap_or_else(|| panic!("no {start} in {}", self.text)) + start.len();
            self.text[from..from + self.text[from..].find(end).unwrap()].replace("&amp;", "&")
        };
        let refresh = between("<meta http-equiv=\"refresh\" content=\"0;url=", "\"");
        let link = between("<p class=\"link\"><a href=\"", "\"");
        assert_eq!(refresh, link, "the refresh and the link go to the same address");
        refresh
    }

    /// The value of a hidden or prefilled input.
    fn field(&self, name: &str) -> String {
        let marker = format!("name=\"{name}\" value=\"");
        let start =
            self.text.find(&marker).unwrap_or_else(|| panic!("no field {name} in {}", self.text)) + marker.len();
        let end = self.text[start..].find('"').unwrap();
        self.text[start..start + end].replace("&amp;", "&")
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    /// Query parameters of the redirect.
    fn redirect_query(&self) -> HashMap<String, String> {
        let url = url::Url::parse(&self.location()).unwrap();
        url.query_pairs().into_owned().collect()
    }
}

/// A browser: its cookies on the sign-in host and its address.
#[derive(Clone)]
struct Browser {
    cookies: HashMap<String, String>,
    addr: SocketAddr,
}

impl Browser {
    fn new(addr: &str) -> Self {
        Self { cookies: HashMap::new(), addr: addr.parse().unwrap() }
    }

    fn sso(&self) -> Option<&String> {
        self.cookies.get("__Host-oxa_sso")
    }
}

impl Site {
    async fn open() -> Self {
        Self::open_with(&[]).await
    }

    /// With extra environment variables.
    async fn open_with(extra: &[(&str, &str)]) -> Self {
        let stack = Stack::start_with(|vars| {
            vars.insert("MAIL_CAPTURE".into(), "on".into());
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
                json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } }),
            )
            .await;
        r.assert(StatusCode::OK, "");
        // The stack's Workspace DB holds the sign-in schema: the pages serve.
        assert_eq!((r.body["state"].as_str(), r.body["state_reason"].as_str()), (Some("ready"), None), "{}", r.text);
        let (project, environment) = stack.app.create_project(&stack.owner.auth, ws, "ReIntrview").await;
        let r = stack
            .app
            .patch(
                &format!("/v1/projects/{project}/auth"),
                &stack.owner.auth,
                json!({ "redirect_uris": [CALLBACK], "post_logout_redirect_uris": [LOGOUT_URI] }),
            )
            .await;
        r.assert(StatusCode::OK, "");
        let client_id = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
        stack.hook(environment, "https://hooks.example.test/oxarium").await;
        Self { stack, client_id, project, environment }
    }

    /// The project's issuer.
    fn issuer(&self) -> String {
        format!("https://{}/auth/v1", api_host(&self.client_id))
    }

    /// Where a path is served: what apps call at the project's address, the pages on the sign-in host.
    fn host_of(&self, path: &str) -> String {
        let called = ["/auth/v1/", "/v1/", "/preview/"].iter().any(|below| path.starts_with(below));
        if called { api_host(&self.client_id) } else { HOST.to_owned() }
    }

    /// Sends a request to where its path is served, or to the host that it names itself.
    async fn send(&self, browser: Option<&mut Browser>, mut req: http::request::Builder, body: Body) -> Page {
        if !req.headers_ref().unwrap().contains_key("host") {
            let host = self.host_of(req.uri_ref().unwrap().path());
            req = req.header("host", host);
        }
        if let Some(b) = &browser {
            let cookie: Vec<String> = b.cookies.iter().map(|(k, v)| format!("{k}={v}")).collect();
            if !cookie.is_empty() {
                req = req.header("cookie", cookie.join("; "));
            }
        }
        let mut req = req.body(body).unwrap();
        if let Some(b) = &browser {
            req.extensions_mut().insert(PeerAddr(b.addr));
        }
        let router = oxarium_backend::enduser::runtime::router(self.stack.app.state.clone());
        let response = router.oneshot(req).await.unwrap();
        let status = response.status();
        let mut headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let status = common::follow_app_refresh(status, &mut headers, &String::from_utf8_lossy(&bytes));
        if let Some(b) = browser {
            for value in headers.get_all("set-cookie") {
                let pair = value.to_str().unwrap().split(';').next().unwrap();
                let (k, v) = pair.split_once('=').unwrap();
                if v.is_empty() {
                    b.cookies.remove(k);
                } else {
                    b.cookies.insert(k.to_owned(), v.to_owned());
                }
            }
        }
        Page { status, headers, text: String::from_utf8_lossy(&bytes).into_owned() }
    }

    async fn get(&self, browser: &mut Browser, path: &str) -> Page {
        self.send(Some(browser), Request::builder().uri(path), Body::empty()).await
    }

    async fn post_form(
        &self,
        browser: Option<&mut Browser>,
        path: &str,
        form: &[(&str, &str)],
        basic: Option<&str>,
    ) -> Page {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(secret) = basic {
            req = req.header(
                "authorization",
                format!("Basic {}", BASE64.encode(format!("{}:{secret}", self.client_id).as_bytes())),
            );
        }
        self.send(browser, req, Body::from(body)).await
    }

    fn authorize_path(&self, extra: &str) -> String {
        Self::authorize_path_for(&self.client_id, extra)
    }

    fn authorize_path_for(client_id: &str, extra: &str) -> String {
        format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}\
             &scope=openid%20email%20profile%20offline_access\
             &state=st-1&nonce=n-1&code_challenge={CHALLENGE}&code_challenge_method=S256{extra}",
            client_id,
            url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>()
        )
    }

    /// The last captured mail to `to`: (code, link token).
    fn mail_to(&self, to: &str) -> Option<(String, String)> {
        let to = to.to_lowercase();
        let mail = self.stack.app.state.mailer.captured().into_iter().rev().find(|m| m.to == to)?;
        let code = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()))?;
        let token = mail.text.split("token=").nth(1)?.split_whitespace().next()?;
        Some((code.to_owned(), token.to_owned()))
    }

    /// The 6-digit code of the last captured mail to `to` (no link needed).
    fn code_to(&self, to: &str) -> Option<String> {
        let mail = self.stack.app.state.mailer.captured().into_iter().rev().find(|m| m.to == to)?;
        let code = mail.text.lines().map(str::trim).find(|l| l.len() == 6 && l.bytes().all(|b| b.is_ascii_digit()))?;
        Some(code.to_owned())
    }

    /// Signs in with the password in a new browser (an extra session).
    async fn password_session(&self, addr: &str, email: &str, password: &str) -> Browser {
        let mut b = Browser::new(addr);
        let page = self.start(&mut b).await;
        let r = self
            .post_form(
                Some(&mut b),
                "/signin/password",
                &[
                    ("csrf", &page.field("csrf")),
                    ("flow", &page.field("flow")),
                    ("email", email),
                    ("password", password),
                ],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        assert!(b.sso().is_some());
        b
    }

    /// Confirms on the account page with a code mailed to the person's own address.
    async fn confirmed_by_mail(&self, b: &mut Browser, csrf: &str, email: &str) {
        let r = self.post_form(Some(b), "/account/reauth/code", &[("csrf", csrf)], None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let code = self.code_to(email).expect("a code to the current address");
        let form = [("csrf", csrf), ("code_id", &r.field("code_id")), ("code", &code)];
        let r = self.post_form(Some(b), "/account/reauth/verify", &form, None).await;
        assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/account".to_owned()), "{}", r.text);
    }

    /// Lets the minute between two mails to one address pass.
    async fn a_minute_later(&self) {
        sqlx::query("UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'")
            .execute(&mut self.stack.admin().await)
            .await
            .unwrap();
    }

    fn mails(&self) -> usize {
        self.stack.app.state.mailer.captured().len()
    }

    /// `/oauth/authorize` without an SSO session: the sign-in page's form.
    async fn start(&self, browser: &mut Browser) -> Page {
        let r = self.get(browser, &self.authorize_path("")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        assert!(r.location().starts_with("/signin?flow="), "{}", r.location());
        let page = self.get(browser, &r.location()).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        page
    }

    /// Sign-up with a code, then a password; returns the response after the password.
    async fn sign_up(&self, browser: &mut Browser, email: &str) -> Page {
        let page = self.start(browser).await;
        let (csrf, flow) = (page.field("csrf"), page.field("flow"));
        let sent = self
            .post_form(
                Some(browser),
                "/signin/email",
                &[("csrf", &csrf), ("flow", &flow), ("intent", "signup"), ("email", email)],
                None,
            )
            .await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
        let (code, _) = self.mail_to(email).expect("a code was mailed");
        let verified = self
            .post_form(
                Some(browser),
                "/signin/code",
                &[("csrf", &csrf), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)],
                None,
            )
            .await;
        assert_eq!(verified.status, StatusCode::OK, "{}", verified.text);
        self.post_form(
            Some(browser),
            "/signin/password/set",
            &[("csrf", &csrf), ("flow", &flow), ("ticket", &verified.field("ticket")), ("password", PASSWORD)],
            None,
        )
        .await
    }

    /// Allows the consent page the response points at; returns the redirect to the app.
    async fn consent(&self, browser: &mut Browser, at: &Page) -> Page {
        assert_eq!(at.status, StatusCode::SEE_OTHER, "{}", at.text);
        assert!(at.location().starts_with("/consent?flow="), "{}", at.location());
        let page = self.get(browser, &at.location()).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        let r = self
            .post_form(
                Some(browser),
                "/consent",
                &[("csrf", &page.field("csrf")), ("flow", &page.field("flow")), ("decision", "allow")],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
        r
    }

    async fn exchange(&self, code: &str, verifier: &str) -> Page {
        self.exchange_for(&self.client_id, code, verifier).await
    }

    /// Redeems a code at the address of the project that it was made for.
    async fn exchange_for(&self, client_id: &str, code: &str, verifier: &str) -> Page {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", CALLBACK),
            ("code_verifier", verifier),
            ("client_id", client_id),
        ];
        let req = Request::builder()
            .method(Method::POST)
            .uri("/auth/v1/oauth/token")
            .header("host", api_host(client_id))
            .header("content-type", "application/x-www-form-urlencoded");
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        self.send(None, req, Body::from(body)).await
    }

    async fn refresh(&self, token: &str) -> Page {
        self.post_form(
            None,
            "/auth/v1/oauth/token",
            &[("grant_type", "refresh_token"), ("refresh_token", token), ("client_id", &self.client_id)],
            None,
        )
        .await
    }

    async fn sessions(&self) -> i64 {
        self.stack.scalar("SELECT count(*) FROM auth_private.sessions").await
    }

    /// Opens `times` sessions more of everybody, the last a minute ago, the one before a minute earlier.
    async fn signed_in_before(&self, times: i32) {
        let mut admin = self.stack.admin().await;
        // With as long a name of the browser as is kept.
        sqlx::query(
            "INSERT INTO auth_private.sessions (id, user_id, token_hash, amr, user_agent, created_at, expires_at) \
             SELECT gen_random_uuid(), u.id, sha256(convert_to(u.id::text || n, 'UTF8')), '{password}', \
                    repeat('x', 295) || lpad(n::text, 5, '0'), now() - n * interval '1 minute', \
                    now() + interval '1 day' \
               FROM auth.users u, generate_series(1, $1) n",
        )
        .bind(times)
        .execute(&mut admin)
        .await
        .unwrap();
    }

    /// Signs `email` up in a new browser and consents to the project; the
    /// browser and its tokens.
    async fn signed_up(&self, addr: &str, email: &str) -> (Browser, Value) {
        let mut b = Browser::new(addr);
        let after = self.sign_up(&mut b, email).await;
        let back = self.consent(&mut b, &after).await;
        let tokens = self.exchange(&back.redirect_query()["code"], VERIFIER).await;
        assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text);
        (b, tokens.json())
    }

    /// A new secret key of the project's production environment.
    async fn secret_key(&self) -> String {
        let r = self
            .stack
            .app
            .post_empty(
                &format!("/v1/environments/{}/auth/secret-key/rotate", self.environment),
                &self.stack.owner.auth,
            )
            .await;
        r.assert(StatusCode::OK, "");
        r.body["secret_key"].as_str().unwrap().to_owned()
    }

    /// A JSON call at the project's address with a bearer token.
    async fn api(&self, method: Method, path: &str, bearer: &str, body: Option<Value>) -> Page {
        let mut req = Request::builder().method(method).uri(path).header("authorization", format!("Bearer {bearer}"));
        let body = match body {
            Some(json) => {
                req = req.header("content-type", "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        self.send(None, req, body).await
    }

    /// An attribute definition, as the definitions API would store it; a
    /// shared one names the project as its writer.
    async fn define(&self, name: &str, kind: &str, project: Option<uuid::Uuid>, writable_by: &str, validation: Value) {
        let mut admin = self.stack.admin().await;
        sqlx::query(
            "INSERT INTO auth.attributes (id, name, type, scope, project_id, writable_by, validation, writers) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(name)
        .bind(kind)
        .bind(if project.is_some() { "project" } else { "workspace" })
        .bind(project)
        .bind(writable_by)
        .bind(validation)
        .bind(if project.is_some() { Vec::new() } else { vec![self.project] })
        .execute(&mut admin)
        .await
        .unwrap();
    }

    /// Moves the auth outbox to the webhook queue; the types queued so far.
    async fn events(&self) -> Vec<String> {
        // The relay that a change starts may hold its rows right now; this one passes over them.
        for _ in 0..100 {
            oxarium_backend::enduser::relay::relay_workspace(&self.stack.app.state, self.stack.owner.workspace_id)
                .await
                .unwrap();
            if self.stack.scalar("SELECT count(*) FROM auth_private.outbox").await == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        sqlx::query_scalar("SELECT type FROM webhook_events ORDER BY created_at, id")
            .fetch_all(&self.stack.app.db)
            .await
            .unwrap()
    }

    /// Claims of a token, checked against the project's keys.
    async fn claims(&self, token: &str) -> Value {
        let keys = project_key_set(&self.stack.app.state, self.project, KeyKind::Production).await.unwrap();
        keys.verify(token).expect("signed by the project's key")
    }
}

#[tokio::test]
async fn discovery_lists_what_the_runtime_serves() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.1:5000");
    let r = site.get(&mut b, "/auth/v1/.well-known/openid-configuration").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let doc = r.json();
    let (issuer, pages) = (site.issuer(), format!("https://{HOST}"));
    assert_eq!(doc["issuer"], issuer);
    for (key, address) in [
        ("authorization_endpoint", format!("{pages}/oauth/authorize")),
        ("token_endpoint", format!("{issuer}/oauth/token")),
        ("userinfo_endpoint", format!("{issuer}/oauth/userinfo")),
        ("jwks_uri", format!("{issuer}/.well-known/jwks.json")),
        ("revocation_endpoint", format!("{issuer}/oauth/revoke")),
        ("end_session_endpoint", format!("{pages}/logout")),
    ] {
        assert_eq!(doc[key], address, "{key}");
    }
    assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(doc["response_types_supported"], json!(["code"]));
    assert_eq!(doc["id_token_signing_alg_values_supported"], json!(["ES256"]));
    assert_eq!(r.headers["cache-control"], "public, max-age=600");
    assert_eq!(r.headers["access-control-allow-origin"], "*");

    // Pages: the contract's CSP, no framing, the stylesheet and accent served.
    let page = site.start(&mut b).await;
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("style-src 'self'"), "{csp}");
    assert_eq!(page.headers["x-frame-options"], "DENY");
    assert!(page.text.contains("<h1>Sign in to ReIntrview</h1>"), "branded for the project: {}", page.text);
    let css = site.get(&mut b, "/assets/signin.css").await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.headers["content-type"].to_str().unwrap().starts_with("text/css"));
    assert_eq!(site.get(&mut b, "/assets/accent/4f46e5.css").await.status, StatusCode::OK);
    assert_eq!(site.get(&mut b, "/assets/accent/zz.css").await.status, StatusCode::NOT_FOUND);
    site.stack.teardown().await;
}

#[tokio::test]
async fn authorize_never_redirects_to_an_unregistered_uri() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.2:5000");
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    for uri in [
        "https://app.example.test/auth/callback/extra",
        "https://app.example.test/auth/callbac",
        "https://app.example.test/auth/callback?x=1",
        "https://evil.example/auth/callback",
        "https://app.example.test.evil.example/auth/callback",
        "http://app.example.test/auth/callback",
    ] {
        let path = format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=openid&code_challenge={CHALLENGE}\
             &code_challenge_method=S256",
            site.client_id,
            enc(uri)
        );
        let r = site.get(&mut b, &path).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{uri}: {}", r.text);
        assert!(r.headers.get("location").is_none(), "{uri}");
    }
    // Unknown client, no redirect_uri: a page, never a redirect.
    let evil = "&redirect_uri=https%3A%2F%2Fevil.example%2F";
    let r = site.get(&mut b, &format!("/oauth/authorize?response_type=code&client_id=zzzzzzzzzz{evil}")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("location").is_none());
    let r = site.get(&mut b, &format!("/oauth/authorize?response_type=code&client_id={}", site.client_id)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // A repeated parameter is refused.
    let r = site.get(&mut b, &format!("{}&state=again", site.authorize_path(""))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Registered URI: protocol errors go back to the app, with the state.
    let base = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=s1",
        site.client_id,
        enc(CALLBACK)
    );
    let pkce = format!("&code_challenge={CHALLENGE}&code_challenge_method=S256");
    for (extra, error) in [
        ("&scope=openid".to_owned(), "invalid_request"),
        (format!("&scope=openid&code_challenge={CHALLENGE}&code_challenge_method=plain"), "invalid_request"),
        ("&scope=openid&code_challenge=short&code_challenge_method=S256".to_owned(), "invalid_request"),
        (format!("&scope=email{pkce}"), "invalid_scope"),
        (format!("&scope=openid{pkce}&prompt=none"), "login_required"),
        (format!("&scope=openid{pkce}&prompt=none%20login"), "invalid_request"),
    ] {
        let r = site.get(&mut b, &format!("{base}{extra}")).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{extra}: {}", r.text);
        assert!(r.location().starts_with(CALLBACK), "{}", r.location());
        let q = r.redirect_query();
        assert_eq!(q["error"], error, "{extra}");
        assert_eq!(q["state"], "s1");
        assert_eq!(q["iss"], site.issuer());
    }
    let r = site.get(&mut b, &format!("{}&response_type=token", base.replace("response_type=code&", ""))).await;
    assert_eq!(r.redirect_query()["error"], "unsupported_response_type");
    site.stack.teardown().await;
}

#[tokio::test]
async fn sign_up_consent_tokens_refresh_userinfo_and_logout() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.3:5000");
    let after_password = site.sign_up(&mut b, "Ana@Example.test").await;
    assert!(b.sso().is_some(), "an SSO session cookie");
    let set =
        after_password.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).collect::<Vec<_>>();
    let sso = set.iter().find(|c| c.starts_with("__Host-oxa_sso=")).unwrap();
    for attribute in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(sso.contains(attribute), "{sso}");
    }
    let back = site.consent(&mut b, &after_password).await;
    assert!(back.location().starts_with(CALLBACK));
    let q = back.redirect_query();
    assert_eq!(q["state"], "st-1");
    assert_eq!(q["iss"], site.issuer());
    let code = q["code"].clone();

    // The first consent announced the user to the project's webhooks.
    let mut created = 0i64;
    for _ in 0..50 {
        oxarium_backend::enduser::relay::relay_workspace(&site.stack.app.state, site.stack.owner.workspace_id)
            .await
            .unwrap();
        created = sqlx::query_scalar("SELECT count(*) FROM webhook_events WHERE type = 'user.created'")
            .fetch_one(&site.stack.app.db)
            .await
            .unwrap();
        if created > 0 && site.stack.scalar("SELECT count(*) FROM auth_private.outbox").await == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(created, 1);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.outbox").await, 0, "moved and deleted");
    let body: String = sqlx::query_scalar("SELECT body FROM webhook_events WHERE type = 'user.created'")
        .fetch_one(&site.stack.app.db)
        .await
        .unwrap();
    let event: Value = serde_json::from_str(&body).unwrap();
    let data = &event["data"];
    assert_eq!(data["user"]["email"], "ana@example.test");
    assert_eq!(data["user"]["email_verified"], true);

    // Wrong verifier: the code is used up all the same.
    let r = site.exchange(&code, &"x".repeat(43)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert_eq!(r.json()["error"], "invalid_grant");
    let r = site.exchange(&code, VERIFIER).await;
    assert_eq!(r.json()["error"], "invalid_grant", "single use");

    // A new code through the SSO session (no page), then the exchange.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.location().starts_with(CALLBACK), "SSO: straight back: {}", r.location());
    let code = r.redirect_query()["code"].clone();
    let r = site.exchange(&code, VERIFIER).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["cache-control"], "no-store");
    let tokens = r.json();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["expires_in"], 600);
    let id = site.claims(tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["iss"], site.issuer());
    assert_eq!(id["aud"], site.client_id);
    assert_eq!(id["nonce"], "n-1");
    assert_eq!(id["email"], "ana@example.test");
    assert_eq!(id["email_verified"], true);
    assert_eq!(id["amr"], json!(["pwd"]));
    let access = site.claims(tokens["access_token"].as_str().unwrap()).await;
    assert_eq!((&access["env"], &access["aud"]), (&json!("production"), &json!("authenticated")));
    assert_eq!((&access["sub"], &access["client_id"]), (&id["sub"], &json!(site.client_id)));
    assert!(access["sid"].is_string());
    assert_eq!(r.json()["error"], Value::Null);
    let r = site.exchange(&code, VERIFIER).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // Reusing the code revoked the tokens issued from it (RFC 6749 4.1.2).
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(site.refresh(&refresh).await.json()["error"], "invalid_grant");

    // Again, and keep these tokens.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    let tokens = site.exchange(&r.redirect_query()["code"], VERIFIER).await.json();
    let access_token = tokens["access_token"].as_str().unwrap().to_owned();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_owned();

    // `userinfo` with the access token; an ID token is not an access token.
    let info = site
        .send(
            None,
            Request::builder().uri("/auth/v1/oauth/userinfo").header("authorization", format!("Bearer {access_token}")),
            Body::empty(),
        )
        .await;
    assert_eq!(info.status, StatusCode::OK, "{}", info.text);
    assert_eq!(info.json()["email"], "ana@example.test");
    let id_token = tokens["id_token"].as_str().unwrap();
    let info = site
        .send(
            None,
            Request::builder().uri("/auth/v1/oauth/userinfo").header("authorization", format!("Bearer {id_token}")),
            Body::empty(),
        )
        .await;
    assert_eq!(info.status, StatusCode::UNAUTHORIZED);

    // Rotation: a new pair; the old token again within 30 s: the same pair.
    let first = site.refresh(&refresh).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text);
    let first = first.json();
    assert_ne!(first["refresh_token"], json!(refresh));
    assert!(first["id_token"].is_string());
    assert!(site.claims(first["id_token"].as_str().unwrap()).await.get("nonce").is_none(), "no nonce on refresh");
    let again = site.refresh(&refresh).await.json();
    assert_eq!(again, first, "the same answer within the grace period");
    // The new token rotates on.
    let second = site.refresh(first["refresh_token"].as_str().unwrap()).await.json();
    assert!(second["refresh_token"].is_string(), "{second}");
    // Thirty seconds later the old one is theft: family and session end.
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.refresh_tokens SET rotated_at = now() - interval '31 seconds' WHERE rotated_at IS NOT NULL")
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(site.refresh(&refresh).await.json()["error"], "invalid_grant");
    assert_eq!(site.refresh(second["refresh_token"].as_str().unwrap()).await.json()["error"], "invalid_grant");
    assert_eq!(site.sessions().await, 0, "the SSO session is revoked");
    let info = site
        .send(
            None,
            Request::builder().uri("/auth/v1/oauth/userinfo").header("authorization", format!("Bearer {access_token}")),
            Body::empty(),
        )
        .await;
    assert_eq!(info.status, StatusCode::UNAUTHORIZED, "userinfo checks the session");

    // Signed out by the revocation: `/oauth/authorize` shows the sign-in page; the
    // password works, and consent is remembered.
    let page = site.start(&mut b).await;
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/password",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("email", "ana@example.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.location().starts_with(CALLBACK), "consented before: {}", r.location());
    let tokens = site.exchange(&r.redirect_query()["code"], VERIFIER).await.json();

    // The revocation ends the family.
    let refresh = tokens["refresh_token"].as_str().unwrap();
    let given_up = [("token", refresh), ("client_id", &site.client_id)];
    let r = site.post_form(None, "/auth/v1/oauth/revoke", &given_up, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.refresh(refresh).await.json()["error"], "invalid_grant");

    // RP-initiated logout with an id_token_hint: no question, back to the app.
    let path = format!(
        "/logout?client_id={}&post_logout_redirect_uri={}&state=bye&id_token_hint={}",
        site.client_id,
        url::form_urlencoded::byte_serialize(LOGOUT_URI.as_bytes()).collect::<String>(),
        tokens["id_token"].as_str().unwrap()
    );
    let r = site.get(&mut b, &path).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(r.location(), format!("{LOGOUT_URI}?state=bye"));
    assert!(b.sso().is_none(), "cookie cleared");
    assert_eq!(site.sessions().await, 0);
    // An unregistered logout URI is refused.
    let r = site
        .get(
            &mut b,
            &format!("/logout?client_id={}&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F", site.client_id),
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.headers.get("location").is_none());
    site.stack.teardown().await;
}

#[tokio::test]
async fn logout_without_a_hint_asks_first() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.4:5000");
    let r = site.sign_up(&mut b, "budi@example.test").await;
    site.consent(&mut b, &r).await;
    assert_eq!(site.sessions().await, 1);
    let page = site.get(&mut b, "/logout").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert_eq!(site.sessions().await, 1, "a link alone signs no one out");
    // Without the CSRF token: refused.
    let r = site.post_form(Some(&mut b), "/logout", &[("csrf", "nope")], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = site.post_form(Some(&mut b), "/logout", &[("csrf", &page.field("csrf"))], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.sessions().await, 0);
    assert!(b.sso().is_none());
    site.stack.teardown().await;
}

#[tokio::test]
async fn email_codes_and_magic_links_work_in_the_asking_browser_only() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.5:5000");
    let page = site.start(&mut b).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let sent = site
        .post_form(
            Some(&mut b),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "signin"), ("email", "citra@example.test")],
            None,
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
    let (_, link) = site.mail_to("citra@example.test").expect("mailed");
    // Another browser (its own pre-session) cannot use the link.
    let mut other = Browser::new("198.51.100.6:5000");
    let confirm = site.get(&mut other, &format!("/signin/link?token={link}")).await;
    assert_eq!(confirm.status, StatusCode::OK, "{}", confirm.text);
    let r = site
        .post_form(Some(&mut other), "/signin/link", &[("csrf", &confirm.field("csrf")), ("token", &link)], None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    // Following the link (a mail scanner) burns nothing; confirming does.
    let confirm = site.get(&mut b, &format!("/signin/link?token={link}")).await;
    let r =
        site.post_form(Some(&mut b), "/signin/link", &[("csrf", &confirm.field("csrf")), ("token", &link)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.location().starts_with("/consent?flow="), "new user, signed up by code: {}", r.location());
    let back = site.consent(&mut b, &r).await;
    let tokens = site.exchange(&back.redirect_query()["code"], VERIFIER).await.json();
    assert_eq!(site.claims(tokens["id_token"].as_str().unwrap()).await["amr"], json!(["otp"]));

    // A second request within 60 s is silently not sent; the page is the same.
    let mut c = Browser::new("198.51.100.7:5000");
    let page = site.start(&mut c).await;
    let before = site.mails();
    let r = site
        .post_form(
            Some(&mut c),
            "/signin/email",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("intent", "signin"),
                ("email", "citra@example.test"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(site.mails(), before, "one email per address per 60 s");

    // Five wrong codes burn the code: the right one fails afterwards.
    let page = site.start(&mut c).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let sent = site
        .post_form(
            Some(&mut c),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "signin"), ("email", "dewi@example.test")],
            None,
        )
        .await;
    let (code, _) = site.mail_to("dewi@example.test").unwrap();
    let code_id = sent.field("code_id");
    let wrong = if code == "000000" { "111111" } else { "000000" };
    for _ in 0..5 {
        let r = site
            .post_form(
                Some(&mut c),
                "/signin/code",
                &[("csrf", &csrf), ("flow", &flow), ("code_id", &code_id), ("code", wrong)],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let r = site
        .post_form(
            Some(&mut c),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &code_id), ("code", &code)],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "burned after 5 attempts");

    // Invite-only: an unknown address gets no mail and the same answer.
    let ws = site.stack.owner.workspace_id;
    site.stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({ "enabled": true, "slug": "kopi", "signup": "invite_only", "methods": { "email_code": true, "password": true } }),
        )
        .await
        .assert(StatusCode::OK, "");
    site.stack.app.state.enduser.forget_workspace(ws);
    let mut d = Browser::new("198.51.100.8:5000");
    let page = site.start(&mut d).await;
    let before = site.mails();
    let r = site
        .post_form(
            Some(&mut d),
            "/signin/email",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("intent", "signin"),
                ("email", "stranger@example.test"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text.contains(&page.field("csrf")), "same code page");
    assert_eq!(site.mails(), before, "no mail for an unknown address");
    site.stack.teardown().await;
}

#[tokio::test]
async fn password_reset_signs_out_everywhere_else() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.9:5000");
    let r = site.sign_up(&mut b, "eko@example.test").await;
    site.consent(&mut b, &r).await;
    let mut other = Browser::new("198.51.100.10:5000");
    let page = site.start(&mut other).await;
    let flow = page.field("flow");
    let csrf = page.field("csrf");
    let forgot = site.get(&mut other, &format!("/signin?view=forgot&flow={flow}")).await;
    assert_eq!(forgot.status, StatusCode::OK);
    let mut admin = site.stack.admin().await;
    // The sign-up code was under a minute ago: make room for the next one.
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let sent = site
        .post_form(
            Some(&mut other),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "reset"), ("email", "eko@example.test")],
            None,
        )
        .await;
    let (code, _) = site.mail_to("eko@example.test").unwrap();
    let verified = site
        .post_form(
            Some(&mut other),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    let ticket = verified.field("ticket");
    // A weak password is refused, the ticket stays usable.
    let r = site
        .post_form(
            Some(&mut other),
            "/signin/password/set",
            &[("csrf", &csrf), ("flow", &flow), ("ticket", &ticket), ("password", "1234567890")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = site
        .post_form(
            Some(&mut other),
            "/signin/password/set",
            &[("csrf", &csrf), ("flow", &flow), ("ticket", &ticket), ("password", "another unusual pass")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(site.sessions().await, 1, "only the new session is left");
    // The first browser is signed out: `/oauth/authorize` shows the sign-in page.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert!(r.location().starts_with("/signin?flow="), "{}", r.location());
    // The ticket is bound to the browser that verified the code.
    let page = site.start(&mut b).await;
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/password/set",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &flow),
                ("ticket", &ticket),
                ("password", "a third unusual pass"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    site.stack.teardown().await;
}

#[tokio::test]
async fn a_restore_of_the_workspace_db_revokes_its_sessions() {
    let site = Site::open().await;
    let (mut b, _) = site.signed_up("198.51.100.11:5000", "rani@example.test").await;
    let state = &site.stack.app.state;
    let ws = site.stack.owner.workspace_id;
    // What the controller marks when a restore of the Workspace DB finishes.
    let restored = async || {
        sqlx::query("UPDATE databases SET revoke_sessions = true WHERE workspace_id = $1 AND kind = 'workspace'")
            .bind(ws)
            .execute(&state.db)
            .await
            .unwrap();
        state.enduser.forget_workspace(ws);
    };
    // Every table that refers to a session, a code or a token: what is not known here would keep the sessions.
    const OPEN: [&str; 3] = ["auth_private.sessions", "auth_private.grants", "auth_private.refresh_tokens"];
    let refer = "SELECT string_agg(DISTINCT conrelid::regclass::text, ' ' ORDER BY conrelid::regclass::text) \
                   FROM pg_constraint WHERE contype = 'f' AND confrelid IN ('auth_private.sessions'::regclass, \
                                        'auth_private.grants'::regclass, 'auth_private.refresh_tokens'::regclass)";
    assert_eq!(site.stack.text(refer.to_owned()).await, format!("{} {}", OPEN[1], OPEN[2]));
    // One of each, and more sessions than one statement answers.
    for table in OPEN {
        assert!(site.stack.scalar(&format!("SELECT count(*) FROM {table}")).await > 0, "{table}");
    }
    site.signed_in_before(10_500).await;
    restored().await;
    // Until the sessions are gone, sign-in waits instead of serving them.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text);
    assert_eq!(oxarium_backend::enduser::revoke_restored_sessions(state).await.unwrap(), 1);
    for table in OPEN {
        assert_eq!(site.stack.scalar(&format!("SELECT count(*) FROM {table}")).await, 0, "{table}");
    }
    // The browser is signed out and may sign in again, and the pass has nothing left to do.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert!(r.location().starts_with("/signin?flow="), "{} {}", r.status, r.location());
    site.password_session("198.51.100.12:5000", "rani@example.test", PASSWORD).await;
    assert_eq!(site.sessions().await, 1);
    assert_eq!(oxarium_backend::enduser::revoke_restored_sessions(state).await.unwrap(), 0);

    // It may go back to before one of the tables, or before all of them.
    let mut admin = site.stack.admin().await;
    for older in [
        "DROP TABLE auth_private.grants CASCADE; ALTER TABLE auth_private.sessions DROP COLUMN project_id CASCADE",
        "DROP TABLE auth_private.refresh_tokens CASCADE; DROP TABLE auth_private.sessions CASCADE",
    ] {
        assert_eq!(site.sessions().await, i64::from(older.contains("grants")));
        sqlx::raw_sql(older).execute(&mut admin).await.unwrap();
        restored().await;
        assert_eq!(oxarium_backend::enduser::revoke_restored_sessions(state).await.unwrap(), 1, "{older}");
    }
    site.stack.teardown().await;
}

/// Back to a moment before an update: what the update added to the Workspace DB is added again, and
/// people sign in as before. While it is missing sign-in waits, also where the database was in use a
/// moment ago.
#[tokio::test]
async fn sign_in_works_after_a_restore_to_before_an_update() {
    use oxarium_backend::enduser::schema::{ADMIN, WRITERS};
    let site = Site::open().await;
    let state = &site.stack.app.state;
    let (mut b, _) = site.signed_up("198.51.100.21:5000", "rani@example.test").await;
    assert_eq!(site.sessions().await, 1);
    let columns = "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'auth' \
                      AND table_name = 'consents' AND column_name IN ('invited_at', 'deleted_at', 'made_by')";
    assert_eq!(site.stack.scalar(columns).await, 3);
    let backup = site.stack.backup().await;
    let before_the_update = format!(
        "ALTER TABLE auth.consents DROP COLUMN invited_at, DROP COLUMN deleted_at, DROP COLUMN made_by; \
         DELETE FROM _platform.system_migrations WHERE name IN ('{ADMIN}', '{WRITERS}')"
    );
    site.stack.restore_in_place(&backup, &before_the_update).await;
    assert_eq!(site.stack.scalar(columns).await, 0, "the database of before the update");
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text);

    site.stack.run_system_migrations().await;
    assert_eq!(site.stack.scalar(columns).await, 3);
    assert_eq!(oxarium_backend::enduser::revoke_restored_sessions(state).await.unwrap(), 1);
    assert_eq!(site.sessions().await, 0);
    // The password of that moment, and somebody new.
    site.password_session("198.51.100.22:5000", "rani@example.test", PASSWORD).await;
    let (_, tokens) = site.signed_up("198.51.100.23:5000", "budi@example.test").await;
    assert!(tokens["access_token"].is_string(), "{tokens}");
    site.stack.teardown().await;
}

#[tokio::test]
async fn brute_force_against_passwords_is_stopped() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.11:5000");
    let r = site.sign_up(&mut b, "fajar@example.test").await;
    site.consent(&mut b, &r).await;

    let attempt = |addr: &'static str, email: &'static str, password: &'static str| {
        let site = &site;
        async move {
            let mut browser = Browser::new(addr);
            let page = site.start(&mut browser).await;
            site.post_form(
                Some(&mut browser),
                "/signin/password",
                &[
                    ("csrf", &page.field("csrf")),
                    ("flow", &page.field("flow")),
                    ("email", email),
                    ("password", password),
                ],
                None,
            )
            .await
        }
    };
    // Unknown user and wrong password: the same answer.
    let unknown = attempt("203.0.113.1:1", "nobody@example.test", "whatever-password").await;
    let wrong = attempt("203.0.113.2:1", "fajar@example.test", "whatever-password").await;
    assert_eq!(unknown.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let message = |p: &Page| p.text.split("role=\"alert\">").nth(1).unwrap().split('<').next().unwrap().to_owned();
    assert_eq!(message(&unknown), message(&wrong));
    // Five failures for the user (from different addresses): even the right
    // password fails for 15 minutes.
    for addr in ["203.0.113.3:1", "203.0.113.4:1", "203.0.113.5:1", "203.0.113.6:1"] {
        assert_eq!(attempt(addr, "fajar@example.test", "wrong-password-x").await.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(attempt("203.0.113.7:1", "fajar@example.test", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
    // The failure that locked fajar out mailed one "was this you?".
    let asked = |site: &Site| {
        site.stack
            .app
            .state
            .mailer
            .captured()
            .iter()
            .filter(|m| m.to == "fajar@example.test" && m.subject.starts_with("Was this you?"))
            .count()
    };
    assert_eq!(asked(&site), 1);
    // Twenty failures from one address across users: 429 (one sign-in
    // page, many posts: page loads have their own limit).
    let mut one = Browser::new("203.0.113.50:1");
    let page = site.start(&mut one).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    for i in 0..21 {
        let email = format!("user{i}@example.test");
        let r = site
            .post_form(
                Some(&mut one),
                "/signin/password",
                &[("csrf", &csrf), ("flow", &flow), ("email", &email), ("password", "wrong-password-y")],
                None,
            )
            .await;
        let expected = if i < 20 { StatusCode::UNAUTHORIZED } else { StatusCode::TOO_MANY_REQUESTS };
        assert_eq!(r.status, expected, "attempt {i}");
    }
    // After the window (simulated), the right password works again.
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.attempts SET at = now() - interval '16 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let r = attempt("203.0.113.8:1", "fajar@example.test", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    // Locked out again the same day: no second email.
    for addr in ["203.0.113.9:1", "203.0.113.10:1", "203.0.113.11:1", "203.0.113.12:1", "203.0.113.13:1"] {
        assert_eq!(attempt(addr, "fajar@example.test", "wrong-password-z").await.status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(attempt("203.0.113.14:1", "fajar@example.test", PASSWORD).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(asked(&site), 1, "one a day");
    // Page loads per address: 600 a minute (10 more each second the loop takes).
    let mut flood = Browser::new("203.0.113.99:1");
    let mut limited = false;
    for _ in 0..2_000 {
        if site.get(&mut flood, &site.authorize_path("")).await.status == StatusCode::TOO_MANY_REQUESTS {
            limited = true;
            break;
        }
    }
    assert!(limited, "page loads are limited per address");
    // Fifty trips of one limit in an hour: one auth.limit_tripped event.
    for _ in 0..200 {
        site.get(&mut flood, &site.authorize_path("")).await;
    }
    let mut events = Vec::new();
    for _ in 0..50 {
        events = sqlx::query_scalar::<_, serde_json::Value>(
            "SELECT metadata FROM audit_events WHERE action = 'auth.limit_tripped' AND workspace_id = $1",
        )
        .bind(site.stack.owner.workspace_id)
        .fetch_all(&site.stack.app.state.db)
        .await
        .unwrap();
        if !events.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let pages: Vec<_> = events.iter().filter(|m| m["limit"] == "pages").collect();
    assert_eq!(pages.len(), 1, "{events:?}");
    assert_eq!(pages[0]["count"], 50);
    site.stack.teardown().await;
}

#[tokio::test]
async fn token_endpoint_checks_clients_and_csrf_protects_forms() {
    let site = Site::open().await;
    let mut b = Browser::new("198.51.100.12:5000");
    let r = site.sign_up(&mut b, "gita@example.test").await;
    let back = site.consent(&mut b, &r).await;
    let code = back.redirect_query()["code"].clone();
    // A wrong secret key: invalid_client, Basic challenge.
    let r = site
        .post_form(
            None,
            "/auth/v1/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", CALLBACK),
                ("code_verifier", VERIFIER),
            ],
            Some("oxs_wrongwrongwrongwrongwrongwrongwrongwrongwr"),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert_eq!(r.json()["error"], "invalid_client");
    // The code still works for the right client, with the right redirect URI only.
    let r = site
        .post_form(
            None,
            "/auth/v1/oauth/token",
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", "https://app.example.test/other"),
                ("code_verifier", VERIFIER),
                ("client_id", &site.client_id),
            ],
            None,
        )
        .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let asked = [("grant_type", "password"), ("client_id", &site.client_id)];
    let r = site.post_form(None, "/auth/v1/oauth/token", &asked, None).await;
    assert_eq!(r.json()["error"], "unsupported_grant_type");
    let asked = [("grant_type", "authorization_code"), ("client_id", "zzzzzzzzzz")];
    let r = site.post_form(None, "/auth/v1/oauth/token", &asked, None).await;
    assert_eq!(r.json()["error"], "invalid_client");

    // Form posts without the pre-session's CSRF token are refused.
    let mut b = Browser::new("198.51.100.15:5000");
    let page = site.start(&mut b).await;
    let flow = page.field("flow");
    for csrf in ["", "forged", &page.field("csrf")[1..]] {
        let r = site
            .post_form(
                Some(&mut b),
                "/signin/password",
                &[("csrf", csrf), ("flow", &flow), ("email", "gita@example.test"), ("password", PASSWORD)],
                None,
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{csrf}");
    }
    let mut stranger = Browser::new("198.51.100.13:5000");
    let r = site
        .post_form(
            Some(&mut stranger),
            "/signin/password",
            &[("csrf", &page.field("csrf")), ("flow", &flow), ("email", "gita@example.test"), ("password", PASSWORD)],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "another browser's token");
    // A tampered flow is refused.
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/password",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &format!("x{flow}")),
                ("email", "gita@example.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Deny on the consent page: access_denied back to the app.
    let mut h = Browser::new("198.51.100.14:5000");
    let r = site.sign_up(&mut h, "hana@example.test").await;
    let consent = site.get(&mut h, &r.location()).await;
    let denied = site
        .post_form(
            Some(&mut h),
            "/consent",
            &[("csrf", &consent.field("csrf")), ("flow", &consent.field("flow")), ("decision", "deny")],
            None,
        )
        .await;
    assert_eq!(denied.status, StatusCode::SEE_OTHER);
    assert_eq!(denied.redirect_query()["error"], "access_denied");
    assert_eq!(denied.redirect_query()["state"], "st-1");
    // prompt=none with a session but no consent: consent_required.
    let r = site.get(&mut h, &site.authorize_path("&prompt=none")).await;
    assert_eq!(r.redirect_query()["error"], "consent_required");
    site.stack.teardown().await;
}

#[tokio::test]
async fn runtime_api_serves_me_and_the_server_api() {
    let site = Site::open().await;
    site.define("theme", "enum", None, "user", json!({ "options": ["light", "dark"] })).await;
    site.define("plan", "string", None, "backend", json!({ "max_length": 10, "pattern": "[a-z]+" })).await;
    site.define("score", "number", Some(site.project), "backend", json!({ "min": 0 })).await;
    let (_, tokens) = site.signed_up("198.51.100.40:5000", "ira@example.test").await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let me = site.api(Method::GET, "/v1/me", &access, None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text);
    let user = me.json();
    let id = user["id"].as_str().unwrap().to_owned();
    for key in ["id", "email", "email_verified", "name", "picture", "status", "attributes", "created_at"] {
        assert!(user.get(key).is_some(), "{key}: {user}");
    }
    assert_eq!(user["email"], "ira@example.test");
    assert_eq!(user["attributes"], json!({}));
    assert_eq!(me.headers["cache-control"], "no-store");

    // The user writes what is writable by users, and nothing else.
    let r =
        site.api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": "dark" } }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["attributes"], json!({ "theme": "dark" }));
    let r =
        site.api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "plan": "pro" } }))).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.json()["errors"][0]["field"], "plan");
    let r =
        site.api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": "blue" } }))).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    assert_eq!(r.json()["errors"][0]["field"], "theme");
    let events = site.events().await;
    assert_eq!(events.iter().filter(|t| *t == "user.updated").count(), 1, "{events:?}");
    // Writing the same value again changes nothing and announces nothing.
    let r =
        site.api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": "dark" } }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.events().await.iter().filter(|t| *t == "user.updated").count(), 1);
    // A bad or missing token: 401 as a problem document.
    let r = site.api(Method::GET, "/v1/me", "not-a-token", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.json()["code"], "unauthenticated", "{}", r.text);

    // The server API, with the secret key.
    let key = site.secret_key().await;
    let r = site.api(Method::GET, &format!("/v1/users/{id}"), &key, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json(), site.api(Method::GET, "/v1/me", &access, None).await.json(), "one user object");
    let r = site
        .api(
            Method::PATCH,
            &format!("/v1/users/{id}/attributes"),
            &key,
            Some(json!({ "attributes": { "plan": "pro", "score": 7 } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.json()["attributes"], json!({ "theme": "dark", "plan": "pro", "score": 7 }));
    for bad in
        [json!({ "plan": "PRO" }), json!({ "score": -1 }), json!({ "nope": 1 }), json!({ "plan": "x".repeat(11) })]
    {
        let r = site
            .api(Method::PATCH, &format!("/v1/users/{id}/attributes"), &key, Some(json!({ "attributes": bad })))
            .await;
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}: {}", r.text);
    }
    let r = site
        .api(
            Method::PATCH,
            &format!("/v1/users/{id}/attributes"),
            &key,
            Some(json!({ "attributes": { "plan": null } })),
        )
        .await;
    assert_eq!(r.json()["attributes"], json!({ "theme": "dark", "score": 7 }), "cleared");

    // Lists: only consenting users, filters, cursor.
    let (_, _) = site.signed_up("198.51.100.41:5000", "joko@example.test").await;
    let stranger = site.stack.user("kiki@example.test").await;
    let r = site.api(Method::GET, "/v1/users?limit=1", &key, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let page = r.json();
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    assert_eq!(page["data"][0]["email"], "joko@example.test", "newest first");
    let cursor = page["next_cursor"].as_str().unwrap();
    let next = site.api(Method::GET, &format!("/v1/users?limit=1&cursor={cursor}"), &key, None).await.json();
    assert_eq!(next["data"][0]["email"], "ira@example.test");
    assert_eq!(next["next_cursor"], Value::Null);
    let r = site.api(Method::GET, "/v1/users?email=IRA@example.test", &key, None).await.json();
    assert_eq!(r["data"].as_array().unwrap().len(), 1);
    let r = site.api(Method::GET, "/v1/users?attribute=score&value=7", &key, None).await.json();
    assert_eq!(
        r["data"].as_array().unwrap().iter().map(|u| u["email"].clone()).collect::<Vec<_>>(),
        [json!("ira@example.test")]
    );
    assert_eq!(
        site.api(Method::GET, "/v1/users?attribute=score", &key, None).await.status,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(site.api(Method::GET, "/v1/users?limit=101", &key, None).await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(site.api(Method::GET, "/v1/users?email=kiki@example.test", &key, None).await.json()["data"], json!([]));
    assert_eq!(site.api(Method::GET, &format!("/v1/users/{stranger}"), &key, None).await.status, StatusCode::NOT_FOUND);
    let r = site
        .api(
            Method::PATCH,
            &format!("/v1/users/{stranger}/attributes"),
            &key,
            Some(json!({ "attributes": { "plan": "x" } })),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.text);

    // Sessions: the `sid` of the access token.
    let sid = site.claims(&access).await["sid"].as_str().unwrap().to_owned();
    let r = site.api(Method::POST, "/v1/sessions/verify", &key, Some(json!({ "session_id": sid }))).await;
    assert_eq!(r.json(), json!({ "active": true, "user_id": id }), "{}", r.text);
    let r =
        site.api(Method::POST, "/v1/sessions/verify", &key, Some(json!({ "session_id": uuid::Uuid::now_v7() }))).await;
    assert_eq!(r.json(), json!({ "active": false, "user_id": null }));

    // A wrong key is 401; a key of another workspace's project is no key here.
    let r = site.api(Method::GET, "/v1/users", "oxs_wrongwrongwrongwrongwrongwrongwrongwrongwr", None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(site.api(Method::GET, "/v1/users", &access, None).await.status, StatusCode::UNAUTHORIZED);

    // The session ends: /v1/me answers 401 at once, verify says inactive.
    let mut admin = site.stack.admin().await;
    sqlx::query("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
    assert_eq!(site.api(Method::GET, "/v1/me", &access, None).await.status, StatusCode::UNAUTHORIZED);
    let r = site
        .api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": "light" } })))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = site.api(Method::POST, "/v1/sessions/verify", &key, Some(json!({ "session_id": sid }))).await;
    assert_eq!(r.json()["active"], false);
    site.stack.teardown().await;
}

#[tokio::test]
async fn admins_list_ban_revoke_export_and_erase_users() {
    let site = Site::open().await;
    let app = &site.stack.app;
    let owner = &site.stack.owner.auth;
    let ws = site.stack.owner.workspace_id;
    site.define("plan", "enum", None, "backend", json!({ "options": ["free", "pro"] })).await;
    site.define("score", "number", Some(site.project), "backend", json!({})).await;
    let (_, lia) = site.signed_up("198.51.100.50:5000", "lia@example.test").await;
    let (_, _) = site.signed_up("198.51.100.51:5000", "made@example.test").await;
    let loner = site.stack.user("nina@example.test").await;
    let lia_id = site.claims(lia["access_token"].as_str().unwrap()).await["sub"].as_str().unwrap().to_owned();

    // Lists: the workspace's users, a project's users, search, status, cursor.
    let r = app.get(&format!("/v1/workspaces/{ws}/users?limit=2"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["data"].as_array().unwrap().len(), 2);
    assert_eq!(r.body["data"][0]["email"], "nina@example.test", "newest first");
    assert_eq!(r.body["data"][0]["joined_at"], Value::Null);
    let cursor = r.body["next_cursor"].as_str().unwrap();
    let r = app.get(&format!("/v1/workspaces/{ws}/users?limit=2&cursor={cursor}"), owner).await;
    assert_eq!(r.body["data"][0]["email"], "lia@example.test");
    assert_eq!(r.body["next_cursor"], Value::Null);
    let lia_row = &r.body["data"][0];
    assert_eq!(lia_row["methods"], json!(["email_code", "password"]), "{lia_row}");
    assert_eq!(lia_row["projects"], 1);
    let r = app.get(&format!("/v1/projects/{}/users", site.project), owner).await;
    r.assert(StatusCode::OK, "");
    let emails: Vec<&Value> = r.body["data"].as_array().unwrap().iter().map(|u| &u["email"]).collect();
    assert_eq!(emails, [&json!("made@example.test"), &json!("lia@example.test")], "only who consented");
    assert!(r.body["data"][0]["joined_at"].is_string());
    let r = app.get(&format!("/v1/workspaces/{ws}/users?search=LI"), owner).await;
    assert_eq!(r.body["data"].as_array().unwrap().len(), 1, "{}", r.text);
    let r = app.get(&format!("/v1/workspaces/{ws}/users?search=%25"), owner).await;
    assert_eq!(r.body["data"], json!([]), "LIKE characters are literal");
    app.get(&format!("/v1/workspaces/{ws}/users?status=gone"), owner)
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Admin attribute write, then the detail.
    let r = app
        .patch(
            &format!("/v1/workspaces/{ws}/users/{lia_id}/attributes?project_id={}", site.project),
            owner,
            json!({ "plan": "pro", "score": 3 }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["attributes"], json!({ "plan": "pro", "score": 3 }));
    let r = app.patch(&format!("/v1/workspaces/{ws}/users/{lia_id}/attributes"), owner, json!({ "score": 3 })).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let r = app.get(&format!("/v1/workspaces/{ws}/users/{lia_id}"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["used_projects"][0]["name"], "ReIntrview");
    assert_eq!(r.body["attributes"], json!({ "plan": "pro" }), "the shared ones");
    assert_eq!(r.body["sessions"], 1);
    let r = app.get(&format!("/v1/projects/{}/users/{lia_id}", site.project), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["attributes"], json!({ "plan": "pro", "score": 3 }), "with the project's own");
    app.get(&format!("/v1/workspaces/{ws}/users/{}", uuid::Uuid::now_v7()), owner)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Ban: sessions and refresh tokens end at once, the project is told.
    let r = app.post(&format!("/v1/workspaces/{ws}/users/{lia_id}/ban"), owner, json!({ "reason": "spam" })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!((&r.body["status"], &r.body["banned_reason"]), (&json!("banned"), &json!("spam")));
    assert_eq!(site.refresh(lia["refresh_token"].as_str().unwrap()).await.json()["error"], "invalid_grant");
    assert_eq!(
        site.api(Method::GET, "/v1/me", lia["access_token"].as_str().unwrap(), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = app.post(&format!("/v1/workspaces/{ws}/users/{lia_id}/unban"), owner, json!({})).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["status"], "active");
    let events = site.events().await;
    for t in ["user.banned", "user.unbanned", "user.updated"] {
        assert!(events.iter().any(|e| e == t), "{t}: {events:?}");
    }
    app.post(&format!("/v1/workspaces/{ws}/users/{lia_id}/ban"), owner, json!({ "reason": "" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // Permissions: developers read, tokens need auth:* and never erase.
    let dev = app.add_member(owner, ws, "dev@example.test", "developer").await;
    app.get(&format!("/v1/workspaces/{ws}/users"), &dev.auth).await.assert(StatusCode::OK, "");
    app.post(&format!("/v1/workspaces/{ws}/users/{lia_id}/ban"), &dev.auth, json!({ "reason": "x" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    let (_, reader) = app.create_token(owner, ws, &["projects:read"], None).await;
    app.get(&format!("/v1/workspaces/{ws}/users"), &reader).await.assert(StatusCode::FORBIDDEN, "forbidden");
    let (_, writer) = app.create_token(owner, ws, &["auth:read", "auth:write"], None).await;
    app.get(&format!("/v1/workspaces/{ws}/users"), &writer).await.assert(StatusCode::OK, "");
    app.post(&format!("/v1/workspaces/{ws}/users/{lia_id}/ban"), &writer, json!({ "reason": "x" }))
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.post_empty(&format!("/v1/workspaces/{ws}/users/{lia_id}/sessions/revoke"), &writer)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    app.get(&format!("/v1/workspaces/{ws}/users/{lia_id}/export"), &writer)
        .await
        .assert(StatusCode::FORBIDDEN, "forbidden");
    app.delete_json(
        &format!("/v1/workspaces/{ws}/users/{lia_id}"),
        &writer,
        json!({ "confirm_email": "lia@example.test" }),
    )
    .await
    .assert(StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(site.sessions().await, 1, "only made's session is left");

    // Export, then erase with the email typed back.
    let r = app.get(&format!("/v1/workspaces/{ws}/users/{lia_id}/export"), owner).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["user"]["email"], "lia@example.test");
    assert_eq!(r.body["consents"].as_array().unwrap().len(), 1);
    assert!(!r.text.contains("argon2"), "no hash in an export");
    app.delete_json(
        &format!("/v1/workspaces/{ws}/users/{lia_id}"),
        owner,
        json!({ "confirm_email": "made@example.test" }),
    )
    .await
    .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    app.delete_json(
        &format!("/v1/workspaces/{ws}/users/{lia_id}"),
        owner,
        json!({ "confirm_email": "LIA@example.test" }),
    )
    .await
    .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users WHERE email = 'lia@example.test'").await, 0);
    let events = site.events().await;
    assert_eq!(events.iter().filter(|e| *e == "user.deleted").count(), 1, "{events:?}");
    let body: String = sqlx::query_scalar("SELECT body FROM webhook_events WHERE type = 'user.deleted'")
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(!body.contains("lia@example.test"), "the id only: {body}");
    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, metadata::text FROM audit_events WHERE workspace_id = $1 AND action LIKE 'user.%' ORDER BY id",
    )
    .bind(ws)
    .fetch_all(&app.db)
    .await
    .unwrap();
    let actions: Vec<&str> = audit.iter().map(|(a, _)| a.as_str()).collect();
    assert_eq!(
        actions,
        [
            "user.attributes_updated",
            "user.banned",
            "user.unbanned",
            "user.sessions_revoked",
            "user.exported",
            "user.deleted"
        ]
    );
    assert!(audit.iter().all(|(_, m)| !m.contains("@example.test")), "no email in the audit log");
    let _ = loner;
    site.stack.teardown().await;
}

/// A password does not move the person to another address: the form wants a code mailed to the current one as the
/// session's newest confirmation, and a sign-in with such a code is one.
#[tokio::test]
async fn the_address_changes_only_after_a_code_to_the_current_one() {
    let site = Site::open().await;
    site.signed_up("198.51.100.70:5000", "mira@example.test").await;
    let mut b = site.password_session("198.51.100.71:5000", "mira@example.test", PASSWORD).await;
    let page = site.get(&mut b, "/account").await;
    let csrf = page.field("csrf");
    let refused = async |b: &mut Browser| {
        let mails = site.mails();
        let form = [("csrf", csrf.as_str()), ("email", "other@example.test")];
        let r = site.post_form(Some(b), "/account/email", &form, None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
        assert_eq!(site.mails(), mails, "no code to the new address");
        let page = site.get(b, "/account").await;
        assert!(!page.text.contains("action=\"/account/email\""), "{}", page.text);
        assert!(page.text.contains("action=\"/account/reauth/code\""), "the way to it: {}", page.text);
        assert!(page.text.contains("action=\"/account/password\""), "the rest is open: {}", page.text);
    };
    refused(&mut b).await;
    let password = async |b: &mut Browser| {
        let r = site.post_form(Some(b), "/account/reauth", &[("csrf", &csrf), ("password", PASSWORD)], None).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    };
    password(&mut b).await;
    refused(&mut b).await;

    // A second code within the minute is not mailed, and the page says so.
    site.a_minute_later().await;
    let r = site.post_form(Some(&mut b), "/account/reauth/code", &[("csrf", &csrf)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("mira@example.test"), "where the code went: {}", r.text);
    let mails = site.mails();
    let r = site.post_form(Some(&mut b), "/account/reauth/code", &[("csrf", &csrf)], None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.text);
    assert_eq!(site.mails(), mails);
    refused(&mut b).await;

    // Confirmed by mail the form is there, until the password confirms anew.
    site.a_minute_later().await;
    site.confirmed_by_mail(&mut b, &csrf, "mira@example.test").await;
    assert!(site.get(&mut b, "/account").await.text.contains("action=\"/account/email\""));
    password(&mut b).await;
    refused(&mut b).await;
    site.a_minute_later().await;
    site.confirmed_by_mail(&mut b, &csrf, "mira@example.test").await;
    let form = [("csrf", csrf.as_str()), ("email", "mira.new@example.test")];
    let r = site.post_form(Some(&mut b), "/account/email", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let code = site.code_to("mira.new@example.test").expect("a code to the new address");
    let form = [("csrf", csrf.as_str()), ("code_id", &r.field("code_id")), ("code", &code)];
    let r = site.post_form(Some(&mut b), "/account/email/verify", &form, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);

    // Signed in with a mailed code: nothing to confirm again, for ten minutes.
    site.a_minute_later().await;
    let mut c = Browser::new("198.51.100.72:5000");
    let page = site.start(&mut c).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let form = [("csrf", csrf.as_str()), ("flow", &flow), ("intent", "signin"), ("email", "mira.new@example.test")];
    let sent = site.post_form(Some(&mut c), "/signin/email", &form, None).await;
    let code = site.code_to("mira.new@example.test").expect("a sign-in code");
    let form = [("csrf", csrf.as_str()), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)];
    let r = site.post_form(Some(&mut c), "/signin/code", &form, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(site.get(&mut c, "/account").await.text.contains("action=\"/account/email\""));
    sqlx::query("UPDATE auth_private.sessions SET auth_time = now() - interval '11 minutes'")
        .execute(&mut site.stack.admin().await)
        .await
        .unwrap();
    assert!(!site.get(&mut c, "/account").await.text.contains("action=\"/account/email\""));
    site.stack.teardown().await;
}

#[tokio::test]
async fn the_account_page_changes_email_password_sessions_and_deletes() {
    let site = Site::open().await;
    let ws = site.stack.owner.workspace_id;
    let (mut b, tokens) = site.signed_up("198.51.100.60:5000", "lia@example.test").await;
    site.signed_up("198.51.100.61:5000", "made@example.test").await;

    // Without a session: to the sign-in page.
    let r = site.get(&mut Browser::new("198.51.100.62:5000"), "/account").await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/signin".to_owned()));
    let page = site.get(&mut b, "/account").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains("lia@example.test") && page.text.contains("This browser"), "{}", page.text);
    assert!(page.text.contains("ReIntrview"), "the connected project");
    let csrf = page.field("csrf");

    // Every form needs the CSRF token.
    let r = site.post_form(Some(&mut b), "/account/profile", &[("name", "Lia")], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = site.post_form(Some(&mut b), "/account/profile", &[("csrf", &csrf), ("name", "Lia")], None).await;
    assert_eq!((r.status, r.location()), (StatusCode::SEE_OTHER, "/account?done=profile".to_owned()));
    let r = site
        .post_form(Some(&mut b), "/account/profile", &[("csrf", &csrf), ("picture_url", "javascript:alert(1)")], None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Email change: a code to the current address, then one to the new; a
    // taken address looks the same and gets nothing.
    site.a_minute_later().await;
    site.confirmed_by_mail(&mut b, &csrf, "lia@example.test").await;
    let mails = site.mails();
    let r =
        site.post_form(Some(&mut b), "/account/email", &[("csrf", &csrf), ("email", "made@example.test")], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(site.mails(), mails, "no mail for an address in use");
    let taken_page = r.text.replace(&r.field("code_id"), "");
    let r = site
        .post_form(Some(&mut b), "/account/email", &[("csrf", &csrf), ("email", "Lia.New@example.test")], None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.text.replace(&r.field("code_id"), ""), taken_page, "the same page either way");
    let code = site.code_to("lia.new@example.test").expect("a code to the new address");
    let r = site
        .post_form(
            Some(&mut b),
            "/account/email/verify",
            &[("csrf", &csrf), ("code_id", &r.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let notice = site.stack.app.state.mailer.captured().into_iter().rev().find(|m| m.to == "lia@example.test").unwrap();
    assert!(notice.subject.contains("changed") && notice.text.contains("lia.new@example.test"), "{}", notice.text);
    let me = site.api(Method::GET, "/v1/me", tokens["access_token"].as_str().unwrap(), None).await;
    assert_eq!((&me.json()["email"], &me.json()["name"]), (&json!("lia.new@example.test"), &json!("Lia")));

    // A new password ends every other session.
    site.password_session("198.51.100.63:5000", "lia.new@example.test", PASSWORD).await;
    assert_eq!(site.sessions().await, 3);
    let r = site.post_form(Some(&mut b), "/account/password", &[("csrf", &csrf), ("password", "short")], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let new_password = "another long passphrase";
    let r =
        site.post_form(Some(&mut b), "/account/password", &[("csrf", &csrf), ("password", new_password)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(site.sessions().await, 2, "made's and this browser's");
    let set = "SELECT count(*) FROM auth_private.account_events e JOIN auth.users u ON u.id = e.user_id \
               WHERE u.email = 'lia.new@example.test' AND e.kind = 'password_set' AND e.data = '{\"by\": \"user\"}'";
    assert_eq!(site.stack.scalar(set).await, 1, "one event for the account in the project");

    // Sessions: one, then all the others.
    site.password_session("198.51.100.64:5000", "lia.new@example.test", new_password).await;
    site.password_session("198.51.100.65:5000", "lia.new@example.test", new_password).await;
    let page = site.get(&mut b, "/account").await;
    let one = page.field("session_id");
    let r =
        site.post_form(Some(&mut b), "/account/sessions/revoke", &[("csrf", &csrf), ("session_id", &one)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(site.sessions().await, 3);
    let r = site
        .post_form(Some(&mut b), "/account/sessions/revoke", &[("csrf", &csrf), ("session_id", "others")], None)
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(site.sessions().await, 2);
    assert!(b.sso().is_some() && site.get(&mut b, "/account").await.status == StatusCode::OK);

    // An old sign-in must be confirmed again before export or delete.
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.sessions SET auth_time = now() - interval '11 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let page = site.get(&mut b, "/account").await;
    assert!(page.text.contains("action=\"/account/reauth\""), "{}", page.text);
    assert!(!page.text.contains("action=\"/account/delete\""));
    let r = site.post_form(Some(&mut b), "/account/export", &[("csrf", &csrf)], None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = site.post_form(Some(&mut b), "/account/reauth", &[("csrf", &csrf), ("password", PASSWORD)], None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "the old password");
    let r = site.post_form(Some(&mut b), "/account/reauth", &[("csrf", &csrf), ("password", new_password)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let r = site.post_form(Some(&mut b), "/account/export", &[("csrf", &csrf)], None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.headers["content-disposition"].to_str().unwrap().starts_with("attachment"));
    assert_eq!(r.json()["user"]["email"], "lia.new@example.test");

    // Withdrawing consent ends the project's tokens and tells it.
    let id = site.project.to_string();
    let r =
        site.post_form(Some(&mut b), "/account/consents/withdraw", &[("csrf", &csrf), ("project_id", &id)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(site.refresh(tokens["refresh_token"].as_str().unwrap()).await.json()["error"], "invalid_grant");
    assert!(site.events().await.iter().any(|e| e == "user.disconnected"));
    assert!(!site.get(&mut b, "/account").await.text.contains("ReIntrview"));

    // Delete: the email typed back.
    let r = site
        .post_form(Some(&mut b), "/account/delete", &[("csrf", &csrf), ("confirm_email", "made@example.test")], None)
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = site
        .post_form(Some(&mut b), "/account/delete", &[("csrf", &csrf), ("confirm_email", "LIA.NEW@example.test")], None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(b.sso().is_none(), "the cookie is cleared");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users").await, 1);
    let (actor, name, meta): (String, String, String) = sqlx::query_as(
        "SELECT actor_type, actor_name, metadata::text FROM audit_events WHERE workspace_id = $1 AND action = 'user.deleted'",
    )
    .bind(ws)
    .fetch_one(&site.stack.app.db)
    .await
    .unwrap();
    assert_eq!((actor.as_str(), name.as_str()), ("system", "end user"));
    assert!(meta.contains("\"actor\": \"user\"") && !meta.contains("@"), "{meta}");
    site.stack.teardown().await;
}

#[tokio::test]
async fn an_export_lists_the_newest_sessions_and_counts_until_it_is_taken() {
    let site = Site::open().await;
    let (mut b, _) = site.signed_up("198.51.100.70:5000", "ria@example.test").await;
    let own = usize::try_from(site.sessions().await).unwrap();
    site.signed_in_before(1_500).await;

    let csrf = site.get(&mut b, "/account").await.field("csrf");
    let export = site.post_form(Some(&mut b), "/account/export", &[("csrf", &csrf)], None).await;
    assert_eq!(export.status, StatusCode::OK, "{}", export.text);
    let sessions = export.json()["sessions"].as_array().unwrap().clone();
    assert_eq!(sessions.len(), 1_000);
    // The newest of them, the oldest first.
    let ends = |at: usize| sessions[at]["user_agent"].as_str().unwrap_or("").trim_start_matches('x').to_owned();
    assert_eq!((ends(0), ends(999 - own)), (format!("{:05}", 1_000 - own), "00001".to_owned()));

    // Exports that nobody takes: one address has a quarter of the room at the most, then there is a page that says so.
    let held = || site.stack.app.state.enduser.bodies.arriving().1;
    assert_eq!(held(), 0);
    let cookies: Vec<String> = b.cookies.iter().map(|(name, value)| format!("{name}={value}")).collect();
    let form = url::form_urlencoded::Serializer::new(String::new()).append_pair("csrf", &csrf).finish();
    let mut unread = Vec::new();
    let refused = loop {
        let mut request = Request::post("/account/export")
            .header("host", HOST)
            .header("cookie", cookies.join("; "))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.clone()))
            .unwrap();
        request.extensions_mut().insert(PeerAddr(b.addr));
        let router = oxarium_backend::enduser::runtime::router(site.stack.app.state.clone());
        let answer = router.oneshot(request).await.unwrap();
        if answer.status() != StatusCode::OK {
            break answer;
        }
        unread.push(answer);
        assert!(held() > unread.len() * (export.text.len() - 1_000) && held() <= BYTES_MAX / 4);
    };
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers().contains_key("retry-after") && unread.len() > 10, "{} unread", unread.len());
    drop(unread);
    assert_eq!(held(), 0);
    let again = site.post_form(Some(&mut b), "/account/export", &[("csrf", &csrf)], None).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    site.stack.teardown().await;
}

/// More sessions than one statement answers: leaving a project, signing out everywhere else and a ban go as ever.
#[tokio::test]
async fn very_many_sessions_of_one_person_end_at_once() {
    let site = Site::open().await;
    let (mut b, tokens) = site.signed_up("198.51.100.71:5000", "tari@example.test").await;
    site.signed_in_before(10_500).await;
    let mut admin = site.stack.admin().await;
    // Each of them has a token of the project, as the browser's own.
    let given = sqlx::query(
        "INSERT INTO auth_private.refresh_tokens \
                (id, family_id, token_hash, user_id, session_id, client_id, project_id, scope, env, expires_at) \
         SELECT gen_random_uuid(), gen_random_uuid(), sha256(convert_to(s.id::text, 'UTF8')), s.user_id, s.id, \
                t.client_id, t.project_id, t.scope, t.env, t.expires_at \
           FROM auth_private.sessions s, auth_private.refresh_tokens t WHERE s.id <> t.session_id",
    )
    .execute(&mut admin)
    .await
    .unwrap();
    assert_eq!(given.rows_affected(), 10_500);

    let csrf = site.get(&mut b, "/account").await.field("csrf");
    let id = site.project.to_string();
    let r =
        site.post_form(Some(&mut b), "/account/consents/withdraw", &[("csrf", &csrf), ("project_id", &id)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.refresh_tokens").await, 0);
    assert_eq!(site.refresh(tokens["refresh_token"].as_str().unwrap()).await.json()["error"], "invalid_grant");

    assert_eq!(site.sessions().await, 10_501);
    let r = site
        .post_form(Some(&mut b), "/account/sessions/revoke", &[("csrf", &csrf), ("session_id", "others")], None)
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(site.sessions().await, 1);

    site.signed_in_before(10_500).await;
    let (app, ws) = (&site.stack.app, site.stack.owner.workspace_id);
    let person = site.stack.text("SELECT id::text FROM auth.users".to_owned()).await;
    let ban = format!("/v1/workspaces/{ws}/users/{person}/ban");
    app.post(&ban, &site.stack.owner.auth, json!({ "reason": "spam" })).await.assert(StatusCode::OK, "");
    assert_eq!(site.sessions().await, 0);
    let written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action = 'user.banned'")
            .bind(ws)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(written, 1);
    site.stack.teardown().await;
}

#[tokio::test]
async fn new_browsers_and_password_changes_are_mailed() {
    let site = Site::open().await;
    let ws = site.stack.owner.workspace_id;
    let notices = |to: &str, subject: &str| {
        site.stack.app.state.mailer.captured().into_iter().filter(|m| m.to == to && m.subject.contains(subject)).count()
    };
    let (mut b, _) = site.signed_up("198.51.100.70:5000", "eko@example.test").await;
    assert!(b.cookies.contains_key("__Host-oxa_dev"), "the device cookie is set");

    // Off by default: a new browser is recorded, nobody is mailed.
    site.password_session("198.51.100.71:5000", "eko@example.test", PASSWORD).await;
    assert_eq!(notices("eko@example.test", "New sign-in"), 0);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.devices").await, 2);

    let r = site
        .stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true }, "notify_new_device": true }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["notify_new_device"], true);
    // A change by a client that does not know the setting leaves it on.
    let r = site
        .stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({ "enabled": true, "slug": "kopi", "methods": { "email_code": true, "password": true } }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["notify_new_device"], true);

    // The first sign-in of a user never mails; a new browser does, once.
    let (_, _) = site.signed_up("198.51.100.72:5000", "nina@example.test").await;
    assert_eq!(notices("nina@example.test", "New sign-in"), 0);
    let mut other = site.password_session("198.51.100.73:5000", "eko@example.test", PASSWORD).await;
    assert_eq!(notices("eko@example.test", "New sign-in"), 1);
    let mail =
        site.stack.app.state.mailer.captured().into_iter().rev().find(|m| m.subject.contains("New sign-in")).unwrap();
    assert!(
        mail.text.contains("198.51.100.0/24") && mail.text.contains("https://kopi.auth.example.test/account"),
        "{}",
        mail.text
    );
    assert!(!mail.text.contains("198.51.100.73"), "the address is shortened");
    // The same browser again: known.
    let device = other.cookies["__Host-oxa_dev"].clone();
    let mut again = Browser::new("198.51.100.74:5000");
    again.cookies.insert("__Host-oxa_dev".into(), device);
    let page = site.start(&mut again).await;
    let r = site
        .post_form(
            Some(&mut again),
            "/signin/password",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("email", "eko@example.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(notices("eko@example.test", "New sign-in"), 1);
    other.cookies.clear();

    // Changing the password on the account page mails the user.
    let page = site.get(&mut b, "/account").await;
    let r = site
        .post_form(
            Some(&mut b),
            "/account/password",
            &[("csrf", &page.field("csrf")), ("password", "a different long pass")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(notices("eko@example.test", "password"), 1);
    site.stack.teardown().await;
}
#[tokio::test]
async fn google_sign_in_creates_links_with_proof_and_checks_the_state() {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let site =
        Site::open_with(&[("AUTH_GOOGLE_ISSUER", google.issuer()), ("OUTBOUND_ALLOW_HOSTS", google.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let settings = |signup: &str| {
        json!({
            "enabled": true, "slug": "kopi", "signup": signup,
            "methods": { "google": true, "email_code": true, "password": true },
            "google": { "client_id": "cid.apps.googleusercontent.com", "client_secret": "google-secret-value" },
        })
    };
    let r = site.stack.app.put(&format!("/v1/workspaces/{ws}/auth"), &site.stack.owner.auth, settings("open")).await;
    r.assert(StatusCode::OK, "");
    // To Google and back in browser `b`, as `sub` with `email`.
    async fn go(
        site: &Site,
        google: &google_stub::Google,
        b: &mut Browser,
        sub: &str,
        email: &str,
        verified: bool,
    ) -> Page {
        let page = site.start(b).await;
        assert!(page.text.contains("Continue with Google"), "{}", page.text);
        // The page's forms go on to the app only: the provider comes after a refresh.
        let csp = page.headers["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("form-action 'self';"), "{csp}");
        let r = site
            .post_form(Some(b), "/signin/google", &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))], None)
            .await;
        assert!(r.onward().starts_with(&format!("{}/authorize?", google.issuer())), "{}", r.onward());
        assert!(b.cookies.contains_key("__Host-oxa_g"));
        let back = google.approve(&r.onward(), sub, email, verified);
        site.get(b, &format!("/signin/google/callback?{back}")).await
    }

    // Google is proof only where it is authoritative (gmail.com, or its `hd` domain): elsewhere, verified or not, a
    // code comes first, and nobody is made and nobody signed in before it.
    for (sub, verified, ip) in [("g-90", true, "198.51.100.70:5000"), ("g-91", false, "198.51.100.71:5000")] {
        let mut u = Browser::new(ip);
        let r = go(&site, &google, &mut u, sub, "outside@example.test", verified).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert!(r.text.contains("Connect your Google account") && u.sso().is_none(), "{}", r.text);
    }
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users WHERE email = 'outside@example.test'").await, 0);

    // An unknown Gmail address signs up (sign-up is open): Google is proof for it.
    let mut b = Browser::new("198.51.100.80:5000");
    let r = go(&site, &google, &mut b, "g-100", "Gina@Gmail.com", true).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.location().starts_with("/consent?flow="), "{}", r.location());
    assert!(b.sso().is_some() && !b.cookies.contains_key("__Host-oxa_g"), "signed in, state cookie gone");
    assert_eq!(
        site.stack.scalar("SELECT count(*) FROM auth.users u JOIN auth.identities i ON i.user_id = u.id \
                           WHERE u.email = 'gina@gmail.com' AND u.email_verified AND i.provider = 'google' AND i.subject = 'g-100'")
            .await,
        1
    );

    // The state must match, once: a forged state and a replay both fail.
    let mut other = Browser::new("198.51.100.81:5000");
    let page = site.start(&mut other).await;
    let r = site
        .post_form(
            Some(&mut other),
            "/signin/google",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))],
            None,
        )
        .await;
    let back = google.approve(&r.onward(), "g-101", "x@example.test", true);
    let forged = back.replacen("state=", "state=x", 1);
    let r = site.get(&mut other, &format!("/signin/google/callback?{forged}")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = site.get(&mut other, &format!("/signin/google/callback?{back}")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "the state cookie was cleared");
    assert!(other.sso().is_none());

    // An existing account links only after proof: its password...
    let (_, _) = site.signed_up("198.51.100.82:5000", "lia@example.test").await;
    let mut l = Browser::new("198.51.100.83:5000");
    let r = go(&site, &google, &mut l, "g-200", "lia@example.test", true).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("Connect your Google account") && l.sso().is_none(), "{}", r.text);
    let form = |p: &Page, password: &str| {
        vec![
            ("csrf".to_owned(), p.field("csrf")),
            ("flow".to_owned(), p.field("flow")),
            ("link".to_owned(), p.field("link")),
            ("password".to_owned(), password.to_owned()),
        ]
    };
    let wrong = form(&r, "not the password");
    let pairs: Vec<(&str, &str)> = wrong.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let bad = site.post_form(Some(&mut l), "/signin/provider/link", &pairs, None).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    let right = form(&r, PASSWORD);
    let pairs: Vec<(&str, &str)> = right.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let ok = site.post_form(Some(&mut l), "/signin/provider/link", &pairs, None).await;
    assert_eq!(ok.status, StatusCode::SEE_OTHER, "{}", ok.text);
    assert!(l.sso().is_some());
    // ...then later Google sign-ins go straight through.
    let mut l2 = Browser::new("198.51.100.84:5000");
    let r = go(&site, &google, &mut l2, "g-200", "lia@example.test", true).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(l2.sso().is_some());

    // ...or an email code to it.
    let (_, _) = site.signed_up("198.51.100.85:5000", "made@example.test").await;
    let mut m = Browser::new("198.51.100.86:5000");
    let r = go(&site, &google, &mut m, "g-300", "made@example.test", true).await;
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let sent = site
        .post_form(
            Some(&mut m),
            "/signin/provider/link/code",
            &[("csrf", &r.field("csrf")), ("flow", &r.field("flow")), ("link", &r.field("link"))],
            None,
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
    let code = site.code_to("made@example.test").unwrap();
    // A code is not a sign-in on the code page.
    let verified = site
        .post_form(
            Some(&mut m),
            "/signin/provider/link/verify",
            &[
                ("csrf", &sent.field("csrf")),
                ("flow", &sent.field("flow")),
                ("link", &sent.field("link")),
                ("code_id", &sent.field("code_id")),
                ("code", &code),
            ],
            None,
        )
        .await;
    assert_eq!(verified.status, StatusCode::SEE_OTHER, "{}", verified.text);
    assert!(m.sso().is_some());
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.identities WHERE provider = 'google'").await, 3);

    // A project's ban: Google proved who it is, so the page says so, and no code is issued.
    let ban = format!("UPDATE auth.consents SET banned_until = 'infinity' WHERE project_id = '{}'", site.project);
    sqlx::query(sqlx::AssertSqlSafe(ban)).execute(&mut admin).await.unwrap();
    let grants = site.stack.scalar("SELECT count(*) FROM auth_private.grants").await;
    let mut l3 = Browser::new("198.51.100.89:5000");
    let r = go(&site, &google, &mut l3, "g-200", "lia@example.test", true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert!(r.text.contains("This account cannot sign in."), "{}", r.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.grants").await, grants, "no code");
    sqlx::query("UPDATE auth.consents SET banned_until = NULL").execute(&mut admin).await.unwrap();

    // An unverified Google email links only with a code; with sign-up closed nobody new gets in.
    let mut v = Browser::new("198.51.100.87:5000");
    let r = go(&site, &google, &mut v, "g-400", "made@example.test", false).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("Connect your Google account") && v.sso().is_none(), "{}", r.text);
    let r =
        site.stack.app.put(&format!("/v1/workspaces/{ws}/auth"), &site.stack.owner.auth, settings("invite_only")).await;
    r.assert(StatusCode::OK, "");
    // Outside Google's domains, a closed sign-up is not told before the code (rule 6); at gmail.com it is.
    let r = go(&site, &google, &mut Browser::new("198.51.100.88:5000"), "g-500", "nobody@example.test", true).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("Connect your Google account"), "{}", r.text);
    let r = go(&site, &google, &mut Browser::new("198.51.100.98:5000"), "g-501", "nobody@gmail.com", true).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(!r.text.contains("google-secret-value"));
    site.stack.teardown().await;
}

#[tokio::test]
async fn forms_that_end_at_an_https_app_name_only_self_in_form_action() {
    let site = Site::open().await;
    let csp = |p: &Page| p.headers["content-security-policy"].to_str().unwrap().to_owned();
    // The app's end is a refresh page now: no page names the app (an https one) in `form-action`.
    let allows_app = "form-action 'self';";
    let mut b = Browser::new("198.51.100.90:5000");
    let page = site.start(&mut b).await;
    assert!(csp(&page).contains(allows_app), "sign-in page: {}", csp(&page));
    let bare = site.get(&mut Browser::new("198.51.100.91:5000"), "/signin").await;
    assert!(csp(&bare).contains("form-action 'self';"), "no provider, no app: {}", csp(&bare));

    let after = site.sign_up(&mut b, "csp@example.test").await;
    let consent = site.get(&mut b, &after.location()).await;
    assert_eq!(consent.status, StatusCode::OK);
    assert!(csp(&consent).contains(allows_app), "consent page: {}", csp(&consent));

    // The magic-link page continues the flow stored with the code.
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let mut other = Browser::new("198.51.100.92:5000");
    let page = site.start(&mut other).await;
    let sent = site
        .post_form(
            Some(&mut other),
            "/signin/email",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("intent", "signin"),
                ("email", "csp@example.test"),
            ],
            None,
        )
        .await;
    assert!(csp(&sent).contains(allows_app), "code page: {}", csp(&sent));
    let (_, token) = site.mail_to("csp@example.test").unwrap();
    let link = site.get(&mut other, &format!("/signin/link?token={token}")).await;
    assert!(csp(&link).contains(allows_app), "link page: {}", csp(&link));

    // The logout confirmation names the registered logout URI's origin only.
    let logout = |uri: &str| {
        format!(
            "/logout?client_id={}&post_logout_redirect_uri={}",
            site.client_id,
            url::form_urlencoded::byte_serialize(uri.as_bytes()).collect::<String>()
        )
    };
    let r = site.get(&mut b, &logout(LOGOUT_URI)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(csp(&r).contains(allows_app), "logout page: {}", csp(&r));
    let r = site.get(&mut b, &logout("https://evil.example.test/")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(!csp(&r).contains("evil.example.test"), "{}", csp(&r));
    site.stack.teardown().await;
}

/// Five wrong guesses wait behind a hashing slot the test holds, then the
/// right password comes: it is refused at once, without a hash; once the
/// slot is free, only the five are hashed.
async fn guess_beyond_the_limit(site: &Site, b: &Browser, path: &str, base: &[(String, String)]) {
    let state = &site.stack.app.state;
    let mut admin = site.stack.admin().await;
    sqlx::query("DELETE FROM auth_private.attempts").execute(&mut admin).await.unwrap();
    let hashed = state.passwords.hashes();
    let slot = state.passwords.hold_slot().await.unwrap();
    let post = |password: String| {
        let mut browser = b.clone();
        let mut pairs = base.to_vec();
        pairs.push(("password".to_owned(), password));
        async move {
            let pairs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            site.post_form(Some(&mut browser), path, &pairs, None).await.status
        }
    };
    let wrong = futures_util::future::join_all((0..5).map(|i| post(format!("wrong guess number {i}"))));
    let right = async {
        let lined_up = async {
            // Counted, and past their read of the failures: waiting for the slot.
            while state.enduser.limits.guesses_in_flight() < 5 || state.passwords.queued() < 5 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        let within = tokio::time::timeout(std::time::Duration::from_secs(30), lined_up).await;
        assert!(within.is_ok(), "{path}: five guesses in flight within 30 s");
        let status = post(PASSWORD.to_owned()).await;
        assert_eq!(state.passwords.hashes() - hashed, 0, "{path}: nothing was hashed while the slot was held");
        drop(slot);
        status
    };
    let (wrong, right) = tokio::join!(wrong, right);
    assert_eq!(right, StatusCode::UNAUTHORIZED, "{path}: the right password beyond the limit");
    assert!(wrong.iter().all(|s| *s == StatusCode::UNAUTHORIZED), "{path}: {wrong:?}");
    assert_eq!(state.passwords.hashes() - hashed, 5, "{path}: only the five wrong guesses were hashed");
}

/// Somebody replaces the password while the form is checked: it answers like a wrong one, and nothing is written. A new
/// hash of the same password is no new one.
async fn replaced_during_the_check(site: &Site, b: &Browser, path: &str, base: &[(String, String)]) {
    let stack = &site.stack;
    let written = "SELECT concat((SELECT string_agg(id::text || auth_time, ' ' ORDER BY id) \
                                    FROM auth_private.sessions), ' ', (SELECT count(*) FROM auth.identities))";
    let mut admin = stack.admin().await;
    for (meanwhile, expected) in [
        ("UPDATE auth_private.passwords SET updated_at = now()", StatusCode::UNAUTHORIZED),
        ("UPDATE auth_private.passwords SET hash = hash", StatusCode::SEE_OTHER),
    ] {
        sqlx::query("DELETE FROM auth_private.attempts").execute(&mut admin).await.unwrap();
        let before = stack.text(written.to_owned()).await;
        let mut form: Vec<(&str, &str)> = base.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        form.push(("password", PASSWORD));
        let mut b = b.clone();
        let r = stack.meanwhile(meanwhile, site.post_form(Some(&mut b), path, &form, None)).await;
        assert_eq!(r.status, expected, "{path}, {meanwhile}: {}", r.text);
        let same = stack.text(written.to_owned()).await == before;
        let failed = stack.scalar("SELECT count(*) FROM auth_private.attempts WHERE kind = 'password_user'").await;
        assert_eq!((same, failed == 1), (expected != StatusCode::SEE_OTHER, same), "{path}, {meanwhile}");
    }
}

/// Every form of the pages that takes a password.
#[tokio::test]
async fn every_password_check_counts_the_guesses_in_flight() {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let site = Site::open_with(&[
        ("AUTH_GOOGLE_ISSUER", google.issuer()),
        ("OUTBOUND_ALLOW_HOSTS", google.host()),
        ("TEST_ARGON2", "64,1,1"),
    ])
    .await;
    let ws = site.stack.owner.workspace_id;
    let settings = json!({
        "enabled": true, "slug": "kopi", "signup": "open",
        "methods": { "google": true, "email_code": true, "password": true },
        "google": { "client_id": "cid.apps.googleusercontent.com", "client_secret": "google-secret-value" },
    });
    let r = site.stack.app.put(&format!("/v1/workspaces/{ws}/auth"), &site.stack.owner.auth, settings).await;
    r.assert(StatusCode::OK, "");
    let field = |page: &Page, name: &str| (name.to_owned(), page.field(name));

    // The sign-in page.
    let (_, _) = site.signed_up("198.51.100.90:5000", "rani@example.test").await;
    let mut b = Browser::new("198.51.100.91:5000");
    let page = site.start(&mut b).await;
    let base = [field(&page, "csrf"), field(&page, "flow"), ("email".to_owned(), "rani@example.test".to_owned())];
    guess_beyond_the_limit(&site, &b, "/signin/password", &base).await;
    replaced_during_the_check(&site, &b, "/signin/password", &base).await;

    // Re-authentication on the account page (a stolen SSO cookie).
    let (mut b, _) = site.signed_up("198.51.100.92:5000", "sari@example.test").await;
    let page = site.get(&mut b, "/account").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    guess_beyond_the_limit(&site, &b, "/account/reauth", &[field(&page, "csrf")]).await;
    let base = [field(&page, "csrf")];
    replaced_during_the_check(&site, &b, "/account/reauth", &base).await;
    // A session that ends while its own new password is hashed does not set it.
    let hashes = || site.stack.text("SELECT string_agg(hash, ' ' ORDER BY hash) FROM auth_private.passwords".into());
    let (before, form) = (hashes().await, [("csrf", base[0].1.as_str()), ("password", "copper meadow drum nine")]);
    let post = site.post_form(Some(&mut b), "/account/password", &form, None);
    let r = site.stack.meanwhile("DELETE FROM auth_private.sessions", post).await;
    assert_eq!((r.status, r.location().as_str()), (StatusCode::SEE_OTHER, "/signin"), "{}", r.text);
    assert!(b.sso().is_none() && hashes().await == before);

    // Linking Google to an account with its password.
    let (_, _) = site.signed_up("198.51.100.93:5000", "tari@example.test").await;
    let mut l = Browser::new("198.51.100.94:5000");
    let page = site.start(&mut l).await;
    let start = [("csrf", page.field("csrf")), ("flow", page.field("flow"))];
    let start: Vec<(&str, &str)> = start.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = site.post_form(Some(&mut l), "/signin/google", &start, None).await;
    let back = google.approve(&r.onward(), "g-300", "tari@example.test", true);
    let page = site.get(&mut l, &format!("/signin/google/callback?{back}")).await;
    assert!(page.text.contains("Connect your Google account"), "{}", page.text);
    let base = [field(&page, "csrf"), field(&page, "flow"), field(&page, "link")];
    guess_beyond_the_limit(&site, &l, "/signin/provider/link", &base).await;
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.identities WHERE subject = 'g-300'").await, 0);
    replaced_during_the_check(&site, &l, "/signin/provider/link", &base).await;
    site.stack.teardown().await;
}

#[tokio::test]
async fn a_project_ban_is_told_after_every_way_in() {
    let site = Site::open().await;
    let email = "budi@example.test";
    let (mut b, tokens) = site.signed_up("198.51.100.90:5000", email).await;
    let mut admin = site.stack.admin().await;
    let ban = format!("UPDATE auth.consents SET banned_until = 'infinity' WHERE project_id = '{}'", site.project);
    sqlx::query(sqlx::AssertSqlSafe(ban)).execute(&mut admin).await.unwrap();
    let grants = || site.stack.scalar("SELECT count(*) FROM auth_private.grants");
    let before = grants().await;
    let told = |r: &Page| {
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
        assert!(r.text.contains("This account cannot sign in."), "{}", r.text);
    };

    // An existing session: told, or access_denied to the app without a page.
    let page = site.get(&mut b, &site.authorize_path("")).await;
    told(&page);
    // One way out: the sign-in form of the same flow, for someone else.
    let href = page.text.split("href=\"").find(|h| h.starts_with("/signin?flow=")).expect("a link to the form");
    let href = href.split('"').next().unwrap().replace("&amp;", "&");
    assert!(page.text.contains("Use another account"), "{}", page.text);
    let form = site.get(&mut b, &href).await;
    assert_eq!(form.status, StatusCode::OK, "{}", form.text);
    assert!(!form.field("csrf").is_empty());
    let r = site.get(&mut b, &site.authorize_path("&prompt=none")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(r.redirect_query().get("error").map(String::as_str), Some("access_denied"), "{}", r.location());

    // An email code.
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();
    let mut c = Browser::new("198.51.100.91:5000");
    let page = site.start(&mut c).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let sent = site
        .post_form(
            Some(&mut c),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "signin"), ("email", email)],
            None,
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
    let code = site.code_to(email).expect("a code was mailed");
    let r = site
        .post_form(
            Some(&mut c),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    told(&r);
    assert!(c.sso().is_some(), "signed in as a person; only this project refuses");

    // The consent page, and the refresh token.
    told(&site.get(&mut c, &format!("/consent?flow={flow}")).await);
    let r = site.refresh(tokens["refresh_token"].as_str().unwrap()).await;
    assert_ne!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(grants().await, before, "no code was issued");
    site.stack.teardown().await;
}

/// docs/auth-parity.md rule 8: the key and the users' tokens of a project write a shared attribute only when its
/// `writers` name the project: else `422 not_writable` and nothing is written.
#[tokio::test]
async fn a_shared_attribute_is_written_only_by_the_projects_it_names() {
    let opened = Site::open().await;
    let site = &opened;
    site.define("theme", "enum", None, "user", json!({ "options": ["light", "dark"] })).await;
    site.define("plan", "string", None, "backend", json!({})).await;
    let (_, tokens) = site.signed_up("198.51.100.43:5000", "oni@example.test").await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let id = site.api(Method::GET, "/v1/me", &access, None).await.json()["id"].as_str().unwrap().to_owned();
    let key = site.secret_key().await;
    let rows = || site.stack.scalar("SELECT count(*) FROM auth.user_attributes");
    let me = |value: &'static str| {
        site.api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": value } })))
    };
    let by_key = |value: &'static str| {
        let path = format!("/v1/users/{id}/attributes");
        let body = json!({ "attributes": { "plan": value } });
        let key = key.clone();
        async move { site.api(Method::PATCH, &path, &key, Some(body)).await }
    };
    // Named: both write.
    assert_eq!(me("dark").await.status, StatusCode::OK);
    assert_eq!(by_key("pro").await.status, StatusCode::OK);
    assert_eq!(rows().await, 2);
    // Not named any more: both are refused, and nothing changes.
    let mut admin = site.stack.admin().await;
    sqlx::query("UPDATE auth.attributes SET writers = '{}' WHERE scope = 'workspace'")
        .execute(&mut admin)
        .await
        .unwrap();
    for r in [me("light").await, by_key("free").await] {
        assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
        assert_eq!(r.json()["errors"][0]["code"], "not_writable", "{}", r.text);
    }
    let kept = site.stack.scalar("SELECT count(*) FROM auth.user_attributes WHERE value IN ('\"dark\"', '\"pro\"')");
    assert_eq!((rows().await, kept.await), (2, 2));
    // Another project named: still refused.
    sqlx::query("UPDATE auth.attributes SET writers = ARRAY[gen_random_uuid()] WHERE scope = 'workspace'")
        .execute(&mut admin)
        .await
        .unwrap();
    assert_eq!(by_key("free").await.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(me("light").await.status, StatusCode::UNPROCESSABLE_ENTITY);
    drop(admin);
    opened.stack.teardown().await;
}

/// A preview changes nothing that production reads (auth.md "The project's API host"): a visitor's
/// token of a preview reads `GET /v1/me` there but writes no attribute, `403 not_in_preview`.
#[tokio::test]
async fn a_preview_token_writes_no_attribute() {
    let site = Site::open().await;
    site.define("theme", "enum", None, "user", json!({ "options": ["light", "dark"] })).await;
    let (_, tokens) = site.signed_up("198.51.100.42:5000", "nia@example.test").await;
    let access = tokens["access_token"].as_str().unwrap();
    // The same person signed in at a preview: its key, its issuer and its mark on the account.
    let app = &site.stack.app;
    app.create_environment(&site.stack.owner.auth, site.project, "pr-7").await;
    sqlx::query("UPDATE auth.consents SET preview_seen_at = now()")
        .execute(&mut site.stack.admin().await)
        .await
        .unwrap();
    let mut claims = site.claims(access).await;
    assert_eq!(claims["env"], "production");
    claims["env"] = json!("preview");
    claims["iss"] = json!(format!("https://{}/preview/pr-7/auth/v1", api_host(&site.client_id)));
    let keys = project_key_set(&app.state, site.project, KeyKind::Preview).await.unwrap();
    let preview = keys.signer.sign(&claims).unwrap();
    let rows = || site.stack.scalar("SELECT count(*) FROM auth.user_attributes");
    let before = rows().await;
    let me = site.api(Method::GET, "/preview/pr-7/v1/me", &preview, None).await;
    assert_eq!(me.status, StatusCode::OK, "{}", me.text);
    let write = json!({ "attributes": { "theme": "dark" } });
    let r = site.api(Method::PATCH, "/preview/pr-7/v1/me/attributes", &preview, Some(write.clone())).await;
    assert_eq!((r.status, &r.json()["code"]), (StatusCode::FORBIDDEN, &json!("not_in_preview")), "{}", r.text);
    assert_eq!(rows().await, before);
    // The same visitor's production token writes.
    let r = site.api(Method::PATCH, "/v1/me/attributes", access, Some(write)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.stack.teardown().await;
}

/// docs/auth-parity.md "Withdrawing is not deleting": the account stays, marked; its ban stays with it, and entering
/// again is the same account with the same id, also one whose id came from an import (`consents.subject`).
#[tokio::test]
async fn withdrawing_keeps_the_account_its_ban_and_its_id() {
    let site = Site::open().await;
    let (mut b, _) = site.signed_up("198.51.100.80:5000", "wren@example.test").await;
    let mut admin = site.stack.admin().await;
    let imported = uuid::Uuid::now_v7();
    sqlx::query(
        "UPDATE auth.consents SET subject = $1, user_metadata = '{\"plan\": \"gold\"}', banned_until = 'infinity' \
          WHERE project_id = $2",
    )
    .bind(imported)
    .bind(site.project)
    .execute(&mut admin)
    .await
    .unwrap();
    let csrf = site.get(&mut b, "/account").await.field("csrf");
    let id = site.project.to_string();
    let r =
        site.post_form(Some(&mut b), "/account/consents/withdraw", &[("csrf", &csrf), ("project_id", &id)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let marked = "SELECT count(*) FROM auth.consents WHERE withdrawn_at IS NOT NULL";
    assert_eq!(site.stack.scalar(marked).await, 1, "the account stays, marked");
    assert!(site.events().await.iter().any(|e| e == "user.disconnected"));

    // Entering again: the project's ban is still there.
    let r = site.get(&mut b, &site.authorize_path("")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "banned as before: {}", r.text);

    // Lifted, then entering again asks for the consent and gives back the same account.
    sqlx::query("UPDATE auth.consents SET banned_until = NULL").execute(&mut admin).await.unwrap();
    let at = site.get(&mut b, &site.authorize_path("")).await;
    let back = site.consent(&mut b, &at).await;
    let tokens = site.exchange(&back.redirect_query()["code"], VERIFIER).await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text);
    let claims = site.claims(tokens.json()["access_token"].as_str().unwrap()).await;
    assert_eq!(claims["sub"], imported.to_string(), "the imported id");
    // The project is told again, under the account's id, never the person's.
    assert_eq!(site.events().await.iter().filter(|e| *e == "user.created").count(), 2);
    let told: String = sqlx::query_scalar(
        "SELECT body FROM webhook_events WHERE type = 'user.created' ORDER BY created_at DESC, id DESC",
    )
    .fetch_one(&site.stack.app.db)
    .await
    .unwrap();
    let told: Value = serde_json::from_str(&told).unwrap();
    assert_eq!(told["data"]["user"]["id"], imported.to_string(), "{told}");
    assert_eq!(told["data"]["user"]["email"], "wren@example.test", "{told}");
    assert_eq!(site.stack.scalar(marked).await, 0, "the mark is gone");
    let kept: String = sqlx::query_scalar("SELECT user_metadata ->> 'plan' FROM auth.consents WHERE project_id = $1")
        .bind(site.project)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(kept, "gold", "its metadata");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.consents").await, 1, "one account");
    site.stack.teardown().await;
}

/// Withdrawing ends what the project's tokens may do at once, also those of a sign-in at the pages, whose session is
/// the person's and stays: `/v1/me`, `userinfo` and `/v1/sessions/verify` refuse. Another project's token goes on.
#[tokio::test]
async fn withdrawing_refuses_the_projects_tokens_at_once() {
    let site = Site::open().await;
    let ws = site.stack.owner.workspace_id;
    let (mut b, tokens) = site.signed_up("198.51.100.81:5000", "ines@example.test").await;
    let access = tokens["access_token"].as_str().unwrap().to_owned();
    let sid = site.claims(&access).await["sid"].as_str().unwrap().to_owned();

    // Project B, through the same sign-in at the pages.
    let (other, _) = site.stack.app.create_project(&site.stack.owner.auth, ws, "Other").await;
    let r = site
        .stack
        .app
        .patch(&format!("/v1/projects/{other}/auth"), &site.stack.owner.auth, json!({ "redirect_uris": [CALLBACK] }))
        .await;
    r.assert(StatusCode::OK, "");
    let other_client = r.body["oidc"]["client_id"].as_str().unwrap().to_owned();
    let at = site.get(&mut b, &Site::authorize_path_for(&other_client, "")).await;
    let back = site.consent(&mut b, &at).await;
    let other_tokens = site.exchange_for(&other_client, &back.redirect_query()["code"], VERIFIER).await;
    assert_eq!(other_tokens.status, StatusCode::OK, "{}", other_tokens.text);
    let other_access = other_tokens.json()["access_token"].as_str().unwrap().to_owned();

    let key = site.secret_key().await;
    let userinfo = |client: &str, token: &str| {
        let req = Request::builder()
            .uri("/auth/v1/oauth/userinfo")
            .header("host", api_host(client))
            .header("authorization", format!("Bearer {token}"));
        site.send(None, req, Body::empty())
    };
    assert_eq!(site.api(Method::GET, "/v1/me", &access, None).await.status, StatusCode::OK);
    assert_eq!(userinfo(&site.client_id, &access).await.status, StatusCode::OK);

    let csrf = site.get(&mut b, "/account").await.field("csrf");
    let id = site.project.to_string();
    let r =
        site.post_form(Some(&mut b), "/account/consents/withdraw", &[("csrf", &csrf), ("project_id", &id)], None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);

    assert_eq!(site.api(Method::GET, "/v1/me", &access, None).await.status, StatusCode::UNAUTHORIZED);
    let r = site
        .api(Method::PATCH, "/v1/me/attributes", &access, Some(json!({ "attributes": { "theme": "light" } })))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    assert_eq!(userinfo(&site.client_id, &access).await.status, StatusCode::UNAUTHORIZED);
    let r = site.api(Method::POST, "/v1/sessions/verify", &key, Some(json!({ "session_id": sid }))).await;
    assert_eq!(r.json()["active"], false, "{}", r.text);
    // The project still lists the account, without the person's address.
    let listed = site.api(Method::GET, "/v1/users", &key, None).await;
    assert_eq!(listed.json()["data"][0]["email"], Value::Null, "{}", listed.text);

    // Project B: its token goes on, and the person's own session stays.
    assert_eq!(userinfo(&other_client, &other_access).await.status, StatusCode::OK);
    assert!(b.sso().is_some() && site.get(&mut b, "/account").await.status == StatusCode::OK);
    site.stack.teardown().await;
}

/// docs/auth-parity.md "A ban outlives what its user deletes", at the pages: an erasure keeps a lasting ban; signing
/// up again with a code, or with Google, gets it back. A ban that ended meanwhile gives nothing back.
#[tokio::test]
async fn an_erasure_does_not_lift_a_ban() {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let site =
        Site::open_with(&[("AUTH_GOOGLE_ISSUER", google.issuer()), ("OUTBOUND_ALLOW_HOSTS", google.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let settings = json!({
        "enabled": true, "slug": "kopi", "signup": "open",
        "methods": { "google": true, "email_code": true, "password": true },
        "google": { "client_id": "cid.apps.googleusercontent.com", "client_secret": "google-secret-value" },
    });
    let r = site.stack.app.put(&format!("/v1/workspaces/{ws}/auth"), &site.stack.owner.auth, settings).await;
    r.assert(StatusCode::OK, "");
    let mut admin = site.stack.admin().await;
    let banned_then_gone = |email: &'static str, until: &'static str| {
        let site = &site;
        async move {
            site.signed_up("198.51.100.90:5000", email).await;
            let mut admin = site.stack.admin().await;
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "UPDATE auth.users SET status = 'banned', banned_until = {until} WHERE email = '{email}'"
            )))
            .execute(&mut admin)
            .await
            .unwrap();
            // A banned person cannot open their account page: the workspace's erasure, the same `users::erase`.
            let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM auth.users WHERE email = $1")
                .bind(email)
                .fetch_one(&mut admin)
                .await
                .unwrap();
            let r = site
                .stack
                .app
                .delete_json(
                    &format!("/v1/workspaces/{}/users/{id}", site.stack.owner.workspace_id),
                    &site.stack.owner.auth,
                    json!({ "confirm_email": email }),
                )
                .await;
            assert!(r.status.is_success(), "{}", r.text);
        }
    };
    let status =
        |email: &'static str| site.stack.text(format!("SELECT status FROM auth.users WHERE email = '{email}'"));

    // A code at the pages.
    banned_then_gone("kim@example.test", "now() + interval '1 day'").await;
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.kept_bans").await, 1);
    let mut b = Browser::new("198.51.100.91:5000");
    let r = site.sign_up(&mut b, "kim@example.test").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(status("kim@example.test").await, "banned");
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth_private.kept_bans").await, 0);

    // Google at the pages.
    banned_then_gone("gil@gmail.com", "NULL").await;
    let mut g = Browser::new("198.51.100.92:5000");
    let page = site.start(&mut g).await;
    let r = site
        .post_form(
            Some(&mut g),
            "/signin/google",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))],
            None,
        )
        .await;
    let back = google.approve(&r.onward(), "g-900", "gil@gmail.com", true);
    let r = site.get(&mut g, &format!("/signin/google/callback?{back}")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert_eq!(status("gil@gmail.com").await, "banned");
    let until: Option<String> =
        sqlx::query_scalar("SELECT banned_until::text FROM auth.users WHERE email = 'gil@gmail.com'")
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(until, None, "a ban without end stays one");

    // A ban that ended meanwhile gives nothing back.
    banned_then_gone("old@example.test", "now() + interval '1 day'").await;
    sqlx::query("UPDATE auth_private.kept_bans SET banned_until = now() - interval '1 second'")
        .execute(&mut admin)
        .await
        .unwrap();
    let mut o = Browser::new("198.51.100.93:5000");
    let r = site.sign_up(&mut o, "old@example.test").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(status("old@example.test").await, "active");
    site.stack.teardown().await;
}

/// docs/auth-parity.md rule 5: a session on the workspace's pages means a proven address. A person whose address nobody
/// proved (an import's `confirmed: false`) gets the code page after the right password, and no cookie; the code proves
/// it, and entering the project then takes over the account that waits there. A waiting account's ban stops the entry
/// with the banned page.
#[tokio::test]
async fn an_unproven_address_needs_a_code_before_it_takes_an_account_over() {
    let site = Site::open().await;
    let mut admin = site.stack.admin().await;
    let held = |email: &'static str, banned: bool| {
        let site = &site;
        async move {
            let mut admin = site.stack.admin().await;
            let holder = uuid::Uuid::now_v7();
            sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)")
                .bind(holder)
                .execute(&mut admin)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by, banned_until) \
                 VALUES ($1, $2, $3, 'outside', CASE WHEN $4 THEN 'infinity'::timestamptz END)",
            )
            .bind(holder)
            .bind(site.project)
            .bind(email)
            .bind(banned)
            .execute(&mut admin)
            .await
            .unwrap();
            holder
        }
    };

    // A person with a password, whose address is then unproven (as an import makes it).
    let mut first = Browser::new("198.51.100.120:5000");
    site.sign_up(&mut first, "imp@example.test").await;
    sqlx::query("UPDATE auth.users SET email_verified = false WHERE email = 'imp@example.test'")
        .execute(&mut admin)
        .await
        .unwrap();
    let holder = held("imp@example.test", false).await;
    sqlx::query("UPDATE auth_private.codes SET created_at = now() - interval '2 minutes'")
        .execute(&mut admin)
        .await
        .unwrap();

    let mut b = Browser::new("198.51.100.121:5000");
    let page = site.start(&mut b).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/password",
            &[("csrf", &csrf), ("flow", &flow), ("email", "imp@example.test"), ("password", PASSWORD)],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "the code page: {}", r.text);
    assert!(b.sso().is_none(), "no session before the code");
    let code = site.code_to("imp@example.test").expect("a code was mailed");
    let entered = site
        .post_form(
            Some(&mut b),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &r.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    assert!(b.sso().is_some(), "{}", entered.text);
    site.consent(&mut b, &entered).await;
    let (user_id, subject): (uuid::Uuid, Option<uuid::Uuid>) = sqlx::query_as(
        "SELECT user_id, subject FROM auth.consents WHERE project_id = $1 AND email = 'imp@example.test'",
    )
    .bind(site.project)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_ne!(user_id, holder, "the waiting account joined the person");
    assert_eq!(subject, Some(holder), "with its id");

    // A waiting account with a running ban: entering shows the banned page.
    let mut c = Browser::new("198.51.100.122:5000");
    let after = site.sign_up(&mut c, "barred@example.test").await;
    held("barred@example.test", true).await;
    assert_eq!(after.status, StatusCode::SEE_OTHER, "{}", after.text);
    let page = site.get(&mut c, &after.location()).await;
    let r = site
        .post_form(
            Some(&mut c),
            "/consent",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow")), ("decision", "allow")],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text);
    assert!(r.text.contains("This account cannot sign in."), "{}", r.text);
    site.stack.teardown().await;
}

/// An unproven person (an import's): a password, an identity of another provider, and a session in `browser`.
async fn unproven_person(site: &Site, ip: &str, email: &str) -> Browser {
    let mut b = Browser::new(ip);
    let after = site.sign_up(&mut b, email).await;
    assert_eq!(after.status, StatusCode::SEE_OTHER, "{}", after.text);
    let mut admin = site.stack.admin().await;
    for sql in [
        "UPDATE auth.users SET email_verified = false WHERE email = $1",
        "INSERT INTO auth.identities (user_id, provider, subject) SELECT id, 'github', 'gh-' || id FROM auth.users \
          WHERE email = $1",
        "UPDATE auth_private.codes SET created_at = now() - interval '2 minutes' WHERE email = $1",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(email).execute(&mut admin).await.unwrap();
    }
    b
}

/// What a stranger may have set on `email`'s person: passwords, identities other than the address's and the password's
/// (counted with the password), sessions.
async fn set_before(site: &Site, email: &str) -> (i64, i64, i64) {
    let count = |table: &str, extra: &str| {
        format!("SELECT count(*) FROM {table} x JOIN auth.users u ON u.id = x.user_id WHERE u.email = '{email}'{extra}")
    };
    (
        site.stack.scalar(&count("auth_private.passwords", "")).await,
        site.stack.scalar(&count("auth.identities", " AND x.provider NOT IN ('email', 'google', 'password')")).await,
        site.stack.scalar(&count("auth_private.sessions", "")).await,
    )
}

/// docs/auth-parity.md rule 3: the first proof of an address ends what was set before it. A code sign-in and a reset
/// on the pages each end the person's password, other identities and sessions; the browser of before is signed out.
#[tokio::test]
async fn the_first_proof_of_an_address_ends_what_was_set_before_it() {
    let site = Site::open().await;

    // A mailed code at the sign-in page.
    let mut old = unproven_person(&site, "198.51.100.130:5000", "first@example.test").await;
    assert_eq!(set_before(&site, "first@example.test").await, (1, 1, 1));
    let mut b = Browser::new("198.51.100.131:5000");
    let page = site.start(&mut b).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let sent = site
        .post_form(
            Some(&mut b),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "signin"), ("email", "first@example.test")],
            None,
        )
        .await;
    let code = site.code_to("first@example.test").expect("a code");
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(set_before(&site, "first@example.test").await, (0, 0, 1), "only the new session");
    let r = site.get(&mut old, &site.authorize_path("")).await;
    assert!(r.location().starts_with("/signin?flow="), "the old browser is signed out: {}", r.location());

    // A reset: the code ends what was there, then the new password is set.
    unproven_person(&site, "198.51.100.132:5000", "reset@example.test").await;
    let mut c = Browser::new("198.51.100.133:5000");
    let page = site.start(&mut c).await;
    let (csrf, flow) = (page.field("csrf"), page.field("flow"));
    let sent = site
        .post_form(
            Some(&mut c),
            "/signin/email",
            &[("csrf", &csrf), ("flow", &flow), ("intent", "reset"), ("email", "reset@example.test")],
            None,
        )
        .await;
    let code = site.code_to("reset@example.test").expect("a code");
    let verified = site
        .post_form(
            Some(&mut c),
            "/signin/code",
            &[("csrf", &csrf), ("flow", &flow), ("code_id", &sent.field("code_id")), ("code", &code)],
            None,
        )
        .await;
    let r = site
        .post_form(
            Some(&mut c),
            "/signin/password/set",
            &[
                ("csrf", &csrf),
                ("flow", &flow),
                ("ticket", &verified.field("ticket")),
                ("password", "another unusual pass"),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(set_before(&site, "reset@example.test").await, (1, 0, 1), "the new password and session only");
    site.stack.teardown().await;
}

/// Google's link page for an address Google does not call verified is the same for an unknown address, a known one
/// with a password, and with sign-up closed (rule 6); its code, the first proof, ends what was set before.
#[tokio::test]
async fn google_without_proof_tells_nothing_and_its_code_ends_what_was_set() {
    let google = google_stub::Google::start("cid.apps.googleusercontent.com", "google-secret-value").await;
    let site =
        Site::open_with(&[("AUTH_GOOGLE_ISSUER", google.issuer()), ("OUTBOUND_ALLOW_HOSTS", google.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let settings = |signup: &str| {
        json!({
            "enabled": true, "slug": "kopi", "signup": signup,
            "methods": { "google": true, "email_code": true, "password": true },
            "google": { "client_id": "cid.apps.googleusercontent.com", "client_secret": "google-secret-value" },
        })
    };
    let put = |signup: &'static str| {
        let site = &site;
        async move {
            let r = site
                .stack
                .app
                .put(&format!("/v1/workspaces/{ws}/auth"), &site.stack.owner.auth, settings(signup))
                .await;
            r.assert(StatusCode::OK, "");
        }
    };
    put("open").await;
    async fn back(site: &Site, google: &google_stub::Google, b: &mut Browser, sub: &str, email: &str) -> Page {
        let page = site.start(b).await;
        let r = site
            .post_form(Some(b), "/signin/google", &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))], None)
            .await;
        let back = google.approve(&r.onward(), sub, email, false);
        site.get(b, &format!("/signin/google/callback?{back}")).await
    }
    // The page without what differs per request (hidden values, the address shown).
    fn shape(p: &Page, email: &str) -> String {
        let mut text = p.text.replace(email, "EMAIL");
        for start in ["value=\"", "flow="] {
            let mut out = String::new();
            let mut rest = text.as_str();
            while let Some(i) = rest.find(start) {
                out.push_str(&rest[..i + start.len()]);
                rest = &rest[i + start.len()..];
                rest = rest.find(['"', '&']).map_or("", |j| &rest[j..]);
            }
            out.push_str(rest);
            text = out;
        }
        text
    }

    let old = unproven_person(&site, "198.51.100.140:5000", "known@example.test").await;
    drop(old);
    let known = back(&site, &google, &mut Browser::new("198.51.100.141:5000"), "g-k", "known@example.test").await;
    let unknown = back(&site, &google, &mut Browser::new("198.51.100.142:5000"), "g-u", "unknown@example.test").await;
    put("invite_only").await;
    let closed = back(&site, &google, &mut Browser::new("198.51.100.143:5000"), "g-c", "closed@example.test").await;
    put("open").await;
    for p in [&known, &unknown, &closed] {
        assert_eq!(p.status, StatusCode::OK, "{}", p.text);
        assert!(!p.text.contains("name=\"password\""), "only the code: {}", p.text);
    }
    assert_eq!(shape(&known, "known@example.test"), shape(&unknown, "unknown@example.test"));
    assert_eq!(shape(&unknown, "unknown@example.test"), shape(&closed, "closed@example.test"));

    // The code: the first proof; Google is linked, the rest of before ends.
    let mut k = Browser::new("198.51.100.144:5000");
    let page = back(&site, &google, &mut k, "g-k", "known@example.test").await;
    let sent = site
        .post_form(
            Some(&mut k),
            "/signin/provider/link/code",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow")), ("link", &page.field("link"))],
            None,
        )
        .await;
    let code = site.code_to("known@example.test").expect("a code");
    let r = site
        .post_form(
            Some(&mut k),
            "/signin/provider/link/verify",
            &[
                ("csrf", &sent.field("csrf")),
                ("flow", &sent.field("flow")),
                ("link", &sent.field("link")),
                ("code_id", &sent.field("code_id")),
                ("code", &code),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert_eq!(set_before(&site, "known@example.test").await, (0, 0, 1), "only the new session");
    assert_eq!(
        site.stack.scalar("SELECT count(*) FROM auth.identities WHERE provider = 'google' AND subject = 'g-k'").await,
        1
    );
    site.stack.teardown().await;
}

/// A provider other than Google, end to end: its button and form-action, its state bound to it,
/// a code before the first sign-in (GitHub is no proof of an address), then the identity alone.
#[tokio::test]
async fn github_signs_in_after_a_code_proves_the_address() {
    let github = github_stub::GitHub::start().await;
    let site =
        Site::open_with(&[("AUTH_PROVIDER_ORIGIN", &github.base), ("OUTBOUND_ALLOW_HOSTS", github.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let r = site
        .stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({
                "enabled": true, "slug": "kopi", "signup": "open",
                "methods": { "email_code": true, "password": true },
                "providers": [
                    { "key": "github", "enabled": true, "client_id": "gh-client", "client_secret": "gh-secret" },
                ],
            }),
        )
        .await;
    r.assert(StatusCode::OK, "");

    async fn go(site: &Site, github: &github_stub::GitHub, b: &mut Browser, id: u64, email: &str) -> Page {
        let page = site.start(b).await;
        assert!(page.text.contains("Continue with GitHub"), "{}", page.text);
        let csp = page.headers["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("form-action 'self';"), "no provider, no app: {csp}");
        let r = site
            .post_form(Some(b), "/signin/github", &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))], None)
            .await;
        let authorize = format!("{}/github.com/login/oauth/authorize?", github.base);
        assert!(r.onward().starts_with(&authorize), "{}", r.onward());
        let back = github.approve(&r.onward(), id, email, true);
        site.get(b, &format!("/signin/github/callback?{back}")).await
    }

    // The state is GitHub's: the same answer at another provider's callback is no answer.
    let mut x = Browser::new("198.51.100.60:5000");
    let page = site.start(&mut x).await;
    let r = site
        .post_form(
            Some(&mut x),
            "/signin/github",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))],
            None,
        )
        .await;
    let back = github.approve(&r.onward(), 7, "x@example.test", true);
    let other = site.get(&mut x, &format!("/signin/google/callback?{back}")).await;
    assert_eq!(other.status, StatusCode::BAD_REQUEST, "{}", other.text);

    // First time: GitHub's word on the address is not proof; a code is, and then the person is made.
    let mut b = Browser::new("198.51.100.61:5000");
    let r = go(&site, &github, &mut b, 4242, "octo@example.test").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.text.contains("Connect your GitHub account") && b.sso().is_none(), "{}", r.text);
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.users WHERE email = 'octo@example.test'").await, 0);
    let sent = site
        .post_form(
            Some(&mut b),
            "/signin/provider/link/code",
            &[("csrf", &r.field("csrf")), ("flow", &r.field("flow")), ("link", &r.field("link"))],
            None,
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
    let code = site.code_to("octo@example.test").expect("a code");
    let verified = site
        .post_form(
            Some(&mut b),
            "/signin/provider/link/verify",
            &[
                ("csrf", &sent.field("csrf")),
                ("flow", &sent.field("flow")),
                ("link", &sent.field("link")),
                ("code_id", &sent.field("code_id")),
                ("code", &code),
            ],
            None,
        )
        .await;
    assert_eq!(verified.status, StatusCode::SEE_OTHER, "{}", verified.text);
    assert!(b.sso().is_some(), "signed in after the code");
    assert_eq!(
        site.stack
            .scalar(
                "SELECT count(*) FROM auth.identities i JOIN auth.users u ON u.id = i.user_id \
                  WHERE u.email = 'octo@example.test' AND u.email_verified AND i.provider = 'github' \
                    AND i.subject = '4242' AND i.issuer IS NULL AND i.project_id IS NULL"
            )
            .await,
        1
    );

    // Then the identity alone signs in, and keeps its address and last sign-in current.
    let mut again = Browser::new("198.51.100.62:5000");
    let r = go(&site, &github, &mut again, 4242, "octo@example.test").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(again.sso().is_some(), "{}", r.text);
    assert_eq!(
        site.stack
            .scalar(
                "SELECT count(*) FROM auth.identities WHERE provider = 'github' AND subject = '4242' \
                   AND email = 'octo@example.test' AND last_sign_in_at > now() - interval '1 minute'"
            )
            .await,
        1
    );
    // The app learns which provider it was.
    let back = site.consent(&mut again, &r).await;
    let tokens = site.exchange(&back.redirect_query()["code"], VERIFIER).await.json();
    let claims = site.claims(tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(claims["app_metadata"], json!({ "provider": "github", "providers": ["github"] }));
    assert_eq!(claims["amr"][0]["method"], "oauth");
}

/// Apple, end to end against a stub under `AUTH_PROVIDER_ORIGIN`: the client secret is an ES256
/// JWT signed with the workspace's key; the answer comes as a cross-site form post without the
/// pre-session cookie, which only turns into the same GET; the name comes from the first answer.
#[tokio::test]
async fn apple_answers_with_a_form_post_and_its_secret_is_a_signed_jwt() {
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let public = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec();
    let encoded = BASE64.encode(pkcs8.as_ref());
    let lines: Vec<&str> = encoded.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", lines.join("\n"));

    // The stub accepts only a client secret signed with the workspace's key, for its team and client.
    let audience = std::sync::Arc::new(std::sync::OnceLock::<String>::new());
    let expected = audience.clone();
    let check = Box::new(move |jwt: &str| {
        let parts: Vec<&str> = jwt.split('.').collect();
        let [header, claims, signature] = parts.as_slice() else { return false };
        let decode = |s: &str| data_encoding::BASE64URL_NOPAD.decode(s.as_bytes()).unwrap_or_default();
        let key = ring::signature::UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &public);
        let signed = format!("{header}.{claims}");
        let claims: Value = serde_json::from_slice(&decode(claims)).unwrap_or_default();
        let header: Value = serde_json::from_slice(&decode(header)).unwrap_or_default();
        key.verify(signed.as_bytes(), &decode(signature)).is_ok()
            && header["kid"] == "KEY1234567"
            && claims["iss"] == "TEAM123456"
            && claims["sub"] == "com.example.kopi"
            && expected.get().is_some_and(|aud| claims["aud"] == aud.as_str())
    });
    let apple = google_stub::Google::start_at("/appleid.apple.com", "com.example.kopi", check).await;
    audience.set(apple.issuer().to_owned()).unwrap();
    let site =
        Site::open_with(&[("AUTH_PROVIDER_ORIGIN", &apple.origin()), ("OUTBOUND_ALLOW_HOSTS", apple.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let apple_entry = json!({
        "key": "apple", "enabled": true, "client_id": "com.example.kopi",
        "apple": { "team_id": "TEAM123456", "key_id": "KEY1234567", "private_key": pem },
    });
    let r = site
        .stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({
                "enabled": true, "slug": "kopi", "signup": "open",
                "methods": { "email_code": true, "password": true }, "providers": [apple_entry],
            }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    assert!(!r.text.contains("BEGIN PRIVATE KEY"), "the key is never returned");

    let mut b = Browser::new("198.51.100.64:5000");
    let page = site.start(&mut b).await;
    assert!(page.text.contains("Continue with Apple"), "{}", page.text);
    let r = site
        .post_form(Some(&mut b), "/signin/apple", &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))], None)
        .await;
    let target = url::Url::parse(&r.onward()).unwrap();
    let q: HashMap<String, String> = target.query_pairs().into_owned().collect();
    assert_eq!(q.get("response_mode").map(String::as_str), Some("form_post"), "{}", r.onward());
    let claims = json!({ "sub": "001234.apple", "email": "ana@privaterelay.example", "email_verified": "true" });
    let back = apple.approve_with(&r.onward(), claims);
    let fields: HashMap<String, String> = url::form_urlencoded::parse(back.as_bytes()).into_owned().collect();
    let user = r#"{"name":{"firstName":"Ana","lastName":"Apple"},"email":"ana@privaterelay.example"}"#;

    // A path that names no provider is no callback; its text never reaches an address.
    for bad in ["/signin/Apple%0d%0aX/callback", "/signin/custom-/callback", "/signin/nobody/callback"] {
        let r = site.post_form(None, bad, &[("code", "c"), ("state", "s")], None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{bad}: {}", r.text);
        assert!(r.headers.get("location").is_none(), "{bad}");
    }
    // Cross-site: no cookie of ours comes with the post, which decides nothing and only moves on.
    let posted = site
        .post_form(
            None,
            "/signin/apple/callback",
            &[("code", &fields["code"]), ("state", &fields["state"]), ("user", user)],
            None,
        )
        .await;
    assert_eq!(posted.status, StatusCode::SEE_OTHER, "{}", posted.text);
    let moved = posted.location();
    assert!(moved.contains("/signin/apple/callback?") && moved.contains("state="), "{moved}");
    assert!(b.sso().is_none());
    let path = url::Url::parse(&moved).map_or(moved.clone(), |u| format!("{}?{}", u.path(), u.query().unwrap_or("")));
    let done = site.get(&mut b, &path).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text);
    assert!(done.location().starts_with("/consent?flow="), "Apple is proof of its address: {}", done.location());
    assert_eq!(
        site.stack
            .scalar(
                "SELECT count(*) FROM auth.users u JOIN auth.identities i ON i.user_id = u.id \
                  WHERE u.email = 'ana@privaterelay.example' AND u.email_verified AND u.name = 'Ana Apple' \
                    AND i.provider = 'apple' AND i.subject = '001234.apple'"
            )
            .await,
        1
    );

    // Apple's second issuer is the same Apple and the same identity; a look-alike is not.
    for (n, iss, ok) in [(65, "https://account.apple.com", true), (66, "https://account.apple.com.evil", false)] {
        let mut b = Browser::new(&format!("198.51.100.{n}:5000"));
        let page = site.start(&mut b).await;
        let r = site
            .post_form(
                Some(&mut b),
                "/signin/apple",
                &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))],
                None,
            )
            .await;
        let claims =
            json!({ "iss": iss, "sub": "001234.apple", "email": "ana@privaterelay.example", "email_verified": true });
        let back = apple.approve_with(&r.onward(), claims);
        let done = site.get(&mut b, &format!("/signin/apple/callback?{back}")).await;
        if ok {
            assert_eq!(done.status, StatusCode::SEE_OTHER, "{iss}: {}", done.text);
            assert!(done.location().starts_with("/consent?flow="), "{iss}: {}", done.location());
            assert!(b.sso().is_some(), "{iss}: signed in");
        } else {
            assert!(b.sso().is_none(), "{iss}: not signed in");
            assert!(done.headers.get("location").is_none_or(|l| !l.to_str().unwrap().starts_with("/consent")), "{iss}");
        }
    }
    assert_eq!(site.stack.scalar("SELECT count(*) FROM auth.identities WHERE provider = 'apple'").await, 1);
}

/// Microsoft's tenant is part of its issuer, and the ID token's address is not proof (no
/// `xms_edov` here): a code comes first.
#[tokio::test]
async fn microsoft_signs_in_at_its_tenant_issuer() {
    let tenant = "0b7a7a1e-6f0c-4c39-9d0a-6a0d3c1f2e11";
    let prefix = format!("/login.microsoftonline.com/{tenant}/v2.0");
    let check = Box::new(|secret: &str| secret == "ms-secret");
    let ms = google_stub::Google::start_at(&prefix, "ms-client", check).await;
    let site = Site::open_with(&[("AUTH_PROVIDER_ORIGIN", &ms.origin()), ("OUTBOUND_ALLOW_HOSTS", ms.host())]).await;
    let ws = site.stack.owner.workspace_id;
    let entry = json!({
        "key": "microsoft", "enabled": true, "client_id": "ms-client", "client_secret": "ms-secret",
        "microsoft": { "tenant": tenant },
    });
    let r = site
        .stack
        .app
        .put(
            &format!("/v1/workspaces/{ws}/auth"),
            &site.stack.owner.auth,
            json!({
                "enabled": true, "slug": "kopi", "signup": "open",
                "methods": { "email_code": true, "password": true }, "providers": [entry],
            }),
        )
        .await;
    r.assert(StatusCode::OK, "");
    let mut b = Browser::new("198.51.100.65:5000");
    let page = site.start(&mut b).await;
    assert!(page.text.contains("Continue with Microsoft"), "{}", page.text);
    let r = site
        .post_form(
            Some(&mut b),
            "/signin/microsoft",
            &[("csrf", &page.field("csrf")), ("flow", &page.field("flow"))],
            None,
        )
        .await;
    let claims = json!({ "sub": "ms-sub-1", "email": "ana@contoso.example", "name": "Ana" });
    let back = ms.approve_with(&r.onward(), claims);
    let done = site.get(&mut b, &format!("/signin/microsoft/callback?{back}")).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text);
    assert!(done.text.contains("Connect your Microsoft account") && b.sso().is_none(), "{}", done.text);
}

/// The app's end (auth.md "Pages"): after a form, an https redirect URI gets a page of ours that
/// refreshes to it (no logo, nothing of the app in `form-action`); an app's own scheme gets the
/// `303` that Android needs, and the pages of its flow name the scheme in `form-action`.
#[tokio::test]
async fn the_apps_end_is_a_refresh_for_https_and_a_redirect_for_its_own_scheme() {
    const NATIVE: &str = "com.example.app:/cb";
    let site = Site::open().await;
    let r = site
        .stack
        .app
        .patch(
            &format!("/v1/projects/{}/auth", site.project),
            &site.stack.owner.auth,
            json!({ "redirect_uris": [CALLBACK, NATIVE], "branding": { "logo_url": "https://cdn.example/logo.png" } }),
        )
        .await;
    r.assert(StatusCode::OK, "");

    let mut b = Browser::new("198.51.100.120:5000");
    let after = site.sign_up(&mut b, "nat@example.test").await;
    let back = site.consent(&mut b, &after).await;
    assert_eq!(back.headers.get("x-test-refreshed").map(|v| v.to_str().unwrap()), Some("1"), "a refresh page");
    assert!(back.location().starts_with(CALLBACK), "{}", back.location());
    assert!(back.text.contains("<p class=\"link\"><a href=\"https://app.example.test/auth/callback?"), "{}", back.text);
    assert!(!back.text.contains("class=\"logo\""), "a refresh page loads no picture: {}", back.text);
    let csp = back.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self';"), "{csp}");

    // The same person, now at the app's own scheme: the form's page names it, its end is a `303`.
    let mut n = Browser::new("198.51.100.121:5000");
    let native = Site::authorize_path_for(&site.client_id, "").replace(
        &url::form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>(),
        "com.example.app%3A%2Fcb",
    );
    let r = site.get(&mut n, &native).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    let page = site.get(&mut n, &r.location()).await;
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self' com.example.app:;"), "{csp}");
    let r = site
        .post_form(
            Some(&mut n),
            "/signin/password",
            &[
                ("csrf", &page.field("csrf")),
                ("flow", &page.field("flow")),
                ("email", "nat@example.test"),
                ("password", PASSWORD),
            ],
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text);
    assert!(r.location().starts_with("com.example.app:/cb?code="), "{}", r.location());
    assert!(r.headers.get("x-test-refreshed").is_none(), "a real redirect, no page");
}
