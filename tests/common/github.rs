//! A stand-in for GitHub under `AUTH_PROVIDER_ORIGIN` (the presets' URLs move under it): the token
//! endpoint checks the client, the redirect URI and the PKCE verifier; the user and the address
//! list answer only to the access token it gave.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::routing::{get, post};
use data_encoding::BASE64URL_NOPAD;
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// What a code was given for: the PKCE challenge, the redirect URI, and the person.
struct Grant {
    challenge: String,
    redirect: String,
    person: (u64, String, bool),
}

#[derive(Default)]
pub struct Inner {
    codes: Mutex<HashMap<String, Grant>>,
    /// access token → (user id, address, verified).
    tokens: Mutex<HashMap<String, (u64, String, bool)>>,
}

pub struct GitHub {
    pub base: String,
    inner: Arc<Inner>,
}

impl GitHub {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let inner = Arc::new(Inner::default());
        let app = axum::Router::new()
            .route("/github.com/login/oauth/access_token", post(token))
            .route("/api.github.com/user", get(user))
            .route("/api.github.com/user/emails", get(emails))
            .with_state(inner.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { base, inner }
    }

    pub fn host(&self) -> &str {
        self.base.trim_start_matches("http://")
    }

    /// The person approves at GitHub: the callback query for the authorization URL.
    pub fn approve(&self, authorize_url: &str, id: u64, email: &str, verified: bool) -> String {
        let url = url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!((q["client_id"].as_str(), q["code_challenge_method"].as_str()), ("gh-client", "S256"));
        let code = format!("ghcode-{}", uuid::Uuid::now_v7());
        let grant = Grant {
            challenge: q["code_challenge"].clone(),
            redirect: q["redirect_uri"].clone(),
            person: (id, email.to_owned(), verified),
        };
        self.inner.codes.lock().unwrap().insert(code.clone(), grant);
        format!("state={}&code={code}", q["state"])
    }
}

async fn token(State(g): State<Arc<Inner>>, body: Bytes) -> (StatusCode, Json<Value>) {
    let f: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let bad = || (StatusCode::BAD_REQUEST, Json(json!({ "error": "bad_verification_code" })));
    let Some(Grant { challenge, redirect, person }) =
        g.codes.lock().unwrap().remove(f.get("code").map_or("", String::as_str))
    else {
        return bad();
    };
    let s256 = BASE64URL_NOPAD.encode(&Sha256::digest(f.get("code_verifier").map_or("", String::as_str)));
    let field = |name: &str| f.get(name).map_or("", String::as_str);
    if field("client_id") != "gh-client"
        || field("client_secret") != "gh-secret"
        || field("redirect_uri") != redirect
        || s256 != challenge
    {
        return bad();
    }
    let access = format!("gho_{}", uuid::Uuid::now_v7().simple());
    g.tokens.lock().unwrap().insert(access.clone(), person);
    (StatusCode::OK, Json(json!({ "access_token": access, "token_type": "bearer", "scope": "read:user" })))
}

fn holder(g: &Inner, headers: &HeaderMap) -> Option<(u64, String, bool)> {
    let bearer = headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    g.tokens.lock().unwrap().get(bearer).cloned()
}

async fn user(State(g): State<Arc<Inner>>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    match holder(&g, &headers) {
        Some((id, _, _)) => (StatusCode::OK, Json(json!({ "id": id, "login": "octo", "name": "Octo Cat" }))),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))),
    }
}

async fn emails(State(g): State<Arc<Inner>>, headers: HeaderMap) -> (StatusCode, Json<Value>) {
    match holder(&g, &headers) {
        Some((_, email, verified)) => (
            StatusCode::OK,
            Json(json!([
                { "email": "other@example.test", "primary": false, "verified": true },
                { "email": email, "primary": true, "verified": verified },
            ])),
        ),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "message": "Bad credentials" }))),
    }
}
