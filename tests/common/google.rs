//! `oxarium-google` (auth.md "Test kit"): a small OIDC provider standing in
//! for Google on 127.0.0.1 (`AUTH_GOOGLE_ISSUER`): discovery, JWKS and a
//! token endpoint that checks the client secret, the redirect URI and the
//! PKCE verifier, and signs RS256 ID tokens. Tests play the browser at
//! Google with [`Google::approve`].

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// A throwaway 2048-bit test key (PKCS#1 DER); it signs nothing real.
const KEY: &str = "MIIEoQIBAAKCAQEAsfq3cI0fIA/QW+OOO8ptMqpAugdRAJsiOXdjMoIb2SIb+GHJXkfG0fzcYGAzW3kyR+TIdBDYb0/QCKfgpVUJjxuhfS40PpuzUjOS69UA4pPBdZkWuubE4pTl8tJA5hXOXFqposTo2Wo2RGyWx85nFPPY1tp6OCnJBNYmmO+rcZfliYKFgNx/GC9YFHu2ouCmYmq/Bf/zIS6AUZa6OnM2LKkaJeFvHTkEyiq3NW/TjB5Utd9T/rORLhtNlv8k9iRzLo7CTTRUcdA617p1hKH+YmBc0MmKi4Piad2BmdWrDwd+c1jNebTL2qR0ANkwn25G4CjXW3vsDvzvhVV9idFJnwIDAQABAoH/V7a4W+qGQcbevmqSLpAU67inLbIYDwm6/uytIWH+Ai+imUbtdwmTcuoBB35h0TMUagTWxbIyTf7dCBG0enGZGcOu/YKdPOh/TS5zD3G/0z/+mCEFPWzTRi0b0WV4QUIonFtnlFB3HAS8ZKcfqFk7dEK5Gyo8EccwyrFqqZ90tFt/ZOfSvGPTMG17ieWIjq2MHmY2rIKE2/6u1CVZy8DjPnW91+Lm6eKoNLKFTuI0p/mr1muXcU4EsLGxh2xPCI/EfrJE27gQNIcuSccPqGilsUrssjZYtWr78eOtY00lnsucCzh/FXYT6h5hMEfleVIPc5VtuzCQ0lcRIX4vu0lFAoGBAOkEwLfWC9jjGOiDcaf5vj6ctEDZwPXNXPUYiEu9UsKwbNUjvMetxW17aBUjWoL9W9irYJCo1GXKGBWIwqBosGNTy7BMBOviwzTtxQ5B93zj1lChJE0Syl2WX3MvQENi4I4TUzP9SccKAtgpLzLoN/8F7QOMOhiL2uBBvKS5XbBbAoGBAMOIVdJz76NXaEOsABqXHs+qxFw07GvWqjrBsGR2JteXQrlm/6IXnmVpGGiRxSN/2dSvVwB8S8250REM/EFX8kR+2d59qKKKeB5MHUaWmE01nWyW2ZItHOPLS2uHXznW4SV0/sEcdjBajAt+ZdhWZDQGPhmC7VsZIvZMRKxlTg8NAoGAJh9S8ECim4876f5nP9YKG/BDRUDa4twAU1D6K3oD6jo28//uyLRTUoAYHS01h6yvtBkFqWUVqrmPiyZewSOfiACTmHo3a+gji6tCy/xa4yHbVEGo0Ls8RGdvokaeuueYWWYr/Jt50IiAwqCqSifX0W9EwYnVj2KCIqJenIx/GXUCgYAdDDvzr9WB5pJOu1aonJqvLydMq3AT9SgE4pFZ21OZ45a+BFcltWyKlDpUDpPC2lN6DTJXmB+KyHgOmGdBLdeH5XBoZTKQMxH1LkmLGwQ1NCnW3/IijSElliX2K34yEYIRFnhiJ+BG/qyfaH+oy+zG7cZ7879fMTTIcjwhgEtAYQKBgQCvAvzGNz3rqBQp3Biczu3iYNS0CZnP6WyBwm+tZhMZ7bUs6ssT8cgk6B1ne7BoqjWuQFCVDMmXtOJRC4hXjY0LYiM+Z+sXgRqCAdV6y4ttyZ14rb8wyq4AvYTRdCrV2XB9pViW0cNG01Sgv+yN7MjMape1+wk9s63Id/KMhaOfkg==";

/// Whether the token endpoint's `client_secret` authenticates the client.
type SecretCheck = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// What a code was given for: the claims to sign, the PKCE challenge, the redirect URI.
struct Grant {
    claims: Value,
    challenge: String,
    redirect: String,
}

struct Inner {
    base: String,
    host: String,
    key: RsaKeyPair,
    codes: Mutex<HashMap<String, Grant>>,
    pub client_id: String,
    secret: SecretCheck,
}

#[derive(Clone)]
pub struct Google(Arc<Inner>);

impl Google {
    pub async fn start(client_id: &str, secret: &str) -> Self {
        let secret = secret.to_owned();
        Self::start_at("", client_id, Box::new(move |given| given == secret)).await
    }

    /// An issuer under `prefix` (`/appleid.apple.com`: a preset moved under
    /// `AUTH_PROVIDER_ORIGIN`), authenticating the client with `secret`.
    pub async fn start_at(prefix: &str, client_id: &str, secret: SecretCheck) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap().to_string();
        let key = RsaKeyPair::from_der(&BASE64.decode(KEY.as_bytes()).unwrap()).unwrap();
        let inner = Arc::new(Inner {
            base: format!("http://{host}{prefix}"),
            host,
            key,
            codes: Mutex::default(),
            client_id: client_id.to_owned(),
            secret,
        });
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(inner.clone());
        let app = if prefix.is_empty() { routes } else { Router::new().nest(prefix, routes) };
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self(inner)
    }

    /// The issuer URL; `host:port` for `OUTBOUND_ALLOW_HOSTS`.
    pub fn issuer(&self) -> &str {
        &self.0.base
    }

    pub fn host(&self) -> &str {
        &self.0.host
    }

    /// `http://host:port`, for `AUTH_PROVIDER_ORIGIN`.
    pub fn origin(&self) -> String {
        format!("http://{}", self.0.host)
    }

    /// The user approves at Google: the callback query (`state`, `code`)
    /// for an authorization URL our runtime sent the browser to.
    pub fn approve(&self, authorize_url: &str, sub: &str, email: &str, verified: bool) -> String {
        let claims = json!({ "sub": sub, "email": email, "email_verified": verified, "name": "Google User" });
        self.approve_with(authorize_url, claims)
    }

    /// [`Self::approve`] with the ID token's own claims (`aud` and `nonce`
    /// are added, and `iss` unless the claims name one).
    pub fn approve_with(&self, authorize_url: &str, mut claims: Value) -> String {
        let url = url::Url::parse(authorize_url).unwrap();
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["client_id"], self.0.client_id);
        assert_eq!((q["code_challenge_method"].as_str(), q["response_type"].as_str()), ("S256", "code"));
        if claims.get("iss").is_none() {
            claims["iss"] = json!(self.0.base);
        }
        claims["aud"] = json!(self.0.client_id);
        claims["nonce"] = json!(q["nonce"]);
        let code = format!("code-{}", uuid::Uuid::now_v7());
        let grant = Grant { claims, challenge: q["code_challenge"].clone(), redirect: q["redirect_uri"].clone() };
        self.0.codes.lock().unwrap().insert(code.clone(), grant);
        format!("state={}&code={code}", q["state"])
    }

    /// An ID token signed with the stub's key (for tampering tests).
    pub fn sign(&self, claims: &Value) -> String {
        sign(&self.0, claims)
    }
}

fn sign(inner: &Inner, claims: &Value) -> String {
    let b64 = |v: &Value| BASE64URL_NOPAD.encode(&serde_json::to_vec(v).unwrap());
    let input = format!("{}.{}", b64(&json!({ "alg": "RS256", "kid": "k1", "typ": "JWT" })), b64(claims));
    let mut sig = vec![0; inner.key.public().modulus_len()];
    inner.key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), input.as_bytes(), &mut sig).unwrap();
    format!("{input}.{}", BASE64URL_NOPAD.encode(&sig))
}

async fn discovery(State(g): State<Arc<Inner>>) -> Json<Value> {
    let b = &g.base;
    Json(json!({
        "issuer": b, "authorization_endpoint": format!("{b}/authorize"),
        "token_endpoint": format!("{b}/token"), "jwks_uri": format!("{b}/jwks"),
    }))
}

async fn jwks(State(g): State<Arc<Inner>>) -> Json<Value> {
    let public = RsaPublicKeyComponents::<Vec<u8>>::from(g.key.public());
    let trim = |b: &[u8]| BASE64URL_NOPAD.encode(&b[b.iter().take_while(|x| **x == 0).count()..]);
    let (modulus, exponent) = (trim(&public.n), trim(&public.e));
    Json(json!({ "keys": [{ "kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig", "n": modulus, "e": exponent }] }))
}

async fn token(State(g): State<Arc<Inner>>, body: Bytes) -> (StatusCode, Json<Value>) {
    let f: HashMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
    let bad = || (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" })));
    let Some(Grant { mut claims, challenge, redirect }) =
        g.codes.lock().unwrap().remove(f.get("code").map_or("", String::as_str))
    else {
        return bad();
    };
    let verifier = f.get("code_verifier").cloned().unwrap_or_default();
    let s256 = BASE64URL_NOPAD.encode(&Sha256::digest(verifier.as_bytes()));
    let field = |name: &str| f.get(name).map_or("", String::as_str);
    if field("client_id") != g.client_id
        || !(g.secret)(field("client_secret"))
        || field("redirect_uri") != redirect
        || s256 != challenge
    {
        return bad();
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 3600);
    (StatusCode::OK, Json(json!({ "id_token": sign(&g, &claims), "token_type": "Bearer" })))
}
