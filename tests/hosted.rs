//! The hosted sign-in with a project's own issuer, as an app and a browser see it: from the discovery document on the
//! project's API host over the pages of the sign-in host to its tokens and the sign-out; and what one address says
//! to what belongs to another.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::cell::Cell;
use std::collections::HashMap;
use std::time::{Duration, Instant};

use common::stack::{APPS_DOMAIN, HOST};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use http::{Method, StatusCode};
use oxarium_backend::analytics::identity::{Checked, user_of};
use oxarium_backend::analytics::targets_of_runtimes;
use oxarium_backend::enduser::flow::{SSO_COOKIE, token_hash};
use oxarium_backend::enduser::keys::KeyKind;
use oxarium_backend::enduser::limits::IN_FLIGHT_OWNER;
use oxarium_backend::enduser::project_key_set;
use oxarium_backend::repo::data_api::{self, DataApiRow};
use oxarium_backend::service::data_revocations;
use serde_json::{Value, json};
use sqlx::Connection;
use two_projects::{Answer, CALLBACK, EMAIL, LOCAL, PASSWORD, Site, claims_of, issuer, site};
use uuid::Uuid;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SCOPE: &str = "openid email profile offline_access";
const SIGNED_OUT: &str = "https://app.example.test/";
/// The label of Blog's address: that of the server it was moved from, not its ref.
const LABEL: &str = "abcdefghijklmnopqrst";

/// An app that signs people in on the hosted pages: one environment of a project.
#[derive(Clone)]
struct App {
    /// `https://<API host>/auth/v1`, a preview's with `/preview/<name>` before that path.
    issuer: String,
    client: String,
    secret: String,
    redirect: String,
    signed_out: String,
    env: &'static str,
    /// The preview's name, as its discovery document has it where the pages begin; production's has none (`""`).
    preview: &'static str,
}

/// Shop with two previews, and Blog. A person has an account in both.
struct Hosted {
    site: Site,
    shop: App,
    pr_7: App,
    pr_8: App,
    blog: App,
}

async fn hosted() -> Hosted {
    let site = site().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    // Before anything has read Blog's address.
    sqlx::query("UPDATE projects SET api_label = $2 WHERE id = $1")
        .bind(site.b_id)
        .bind(LABEL)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let pr_8 = app.create_environment(&owner.auth, site.a_id, "pr-8").await;
    let r = app.post_empty(&format!("/v1/environments/{pr_8}/auth/secret-key/rotate"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let pr_8_secret = r.body["secret_key"].as_str().unwrap().to_owned();
    // A web service with an address in every environment of Shop.
    let service = Uuid::now_v7();
    sqlx::query("INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'web', 'web')")
        .bind(service)
        .bind(site.a_id)
        .bind(owner.workspace_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, public) \
         SELECT gen_random_uuid(), $1, e.id, e.project_id, 250, 268435456, true FROM environments e \
          WHERE e.project_id = $2",
    )
    .bind(service)
    .bind(site.a_id)
    .execute(&app.owner_db)
    .await
    .unwrap();
    for project in [site.a_id, site.b_id] {
        let body = json!({ "post_logout_redirect_uris": [SIGNED_OUT] });
        app.patch(&format!("/v1/projects/{project}/auth"), &owner.auth, body).await.assert(StatusCode::OK, "");
    }
    let production = |label: &str, client: &str, secret: &str| App {
        issuer: issuer(label, ""),
        client: client.to_owned(),
        secret: secret.to_owned(),
        redirect: CALLBACK.to_owned(),
        signed_out: SIGNED_OUT.to_owned(),
        env: "production",
        preview: "",
    };
    let preview = |name: &'static str, secret: &str| {
        let own = format!("https://web-{name}-{}.{APPS_DOMAIN}", site.a);
        App {
            issuer: issuer(&site.a, &format!("/preview/{name}")),
            client: site.a.clone(),
            secret: secret.to_owned(),
            redirect: format!("{own}/auth/callback"),
            signed_out: format!("{own}/"),
            env: "preview",
            preview: name,
        }
    };
    let shop = production(&site.a, &site.a, &site.a_secret);
    let blog = production(LABEL, &site.b, &site.b_secret);
    let (pr_7, pr_8) = (preview("pr-7", &site.preview_secret), preview("pr-8", &pr_8_secret));
    Hosted { site, shop, pr_7, pr_8, blog }
}

impl App {
    /// An address below the issuer.
    fn at(&self, path: &str) -> String {
        format!("{}{path}", self.issuer)
    }

    /// An address of the project's server API, in this environment.
    fn server_api(&self, path: &str) -> String {
        format!("{}{path}", self.issuer.strip_suffix("/auth/v1").unwrap())
    }

    /// The path that starts a sign-in on the sign-in host. `with` replaces parameters, or takes them out (`""`).
    fn start(&self, with: &[(&str, &str)]) -> String {
        let mut asked = vec![
            ("response_type", "code"),
            ("client_id", self.client.as_str()),
            ("redirect_uri", self.redirect.as_str()),
            ("scope", SCOPE),
            ("state", "st-1"),
            ("nonce", "n-1"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "S256"),
            ("preview", self.preview),
        ];
        asked.retain(|(name, _)| !with.iter().any(|(other, _)| other == name));
        asked.extend(with);
        asked.retain(|(_, value)| !value.is_empty());
        format!("/oauth/authorize?{}", form(&asked))
    }

    /// The app's server at its token endpoint.
    async fn token(&self, site: &Site, peer: &str, asked: &[(&str, &str)]) -> Answer {
        let key = Some((self.client.as_str(), self.secret.as_str()));
        post(site, peer, &self.at("/oauth/token"), key, &[], asked).await
    }

    fn redeeming<'a>(&'a self, code: &'a str) -> [(&'a str, &'a str); 4] {
        [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect.as_str()),
            ("code_verifier", VERIFIER),
        ]
    }
}

fn refreshing(token: &str) -> [(&str, &str); 2] {
    [("grant_type", "refresh_token"), ("refresh_token", token)]
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

/// An absolute address as the test's calls take it: the host, and the path with its query.
fn split(address: &str) -> (String, String) {
    let url = url::Url::parse(address).unwrap();
    assert_eq!(url.scheme(), "https", "{address}");
    let query = url.query().map(|q| format!("?{q}")).unwrap_or_default();
    (url.host_str().unwrap().to_owned(), format!("{}{query}", url.path()))
}

/// The parameters an address carries.
fn carried(address: &str) -> HashMap<String, String> {
    url::Url::parse(address).unwrap().query_pairs().into_owned().collect()
}

/// A form to an address, with a client's id and secret key as HTTP Basic.
async fn post(
    site: &Site,
    peer: &str,
    address: &str,
    basic: Option<(&str, &str)>,
    more: &[(&str, &str)],
    asked: &[(&str, &str)],
) -> Answer {
    let (host, path) = split(address);
    let basic = basic.map(|(id, secret)| format!("Basic {}", BASE64.encode(format!("{id}:{secret}").as_bytes())));
    let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
    headers.extend(basic.iter().map(|b| ("authorization", b.as_str())));
    headers.extend_from_slice(more);
    site.call_from(peer, &host, Method::POST, &path, &headers, Some(form(asked))).await
}

async fn get(site: &Site, peer: &str, address: &str, headers: &[(&str, &str)]) -> Answer {
    let (host, path) = split(address);
    site.call_from(peer, &host, Method::GET, &path, headers, None).await
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or_else(|| panic!("no {name} in {value}"))
}

/// The claims of a token that a key of `jwks` has signed, looked up as a library does it.
fn verified(jwks: &Value, token: &str) -> Value {
    let parts: Vec<&str> = token.split('.').collect();
    let decoded = |text: &str| BASE64URL_NOPAD.decode(text.as_bytes()).unwrap();
    let head: Value = serde_json::from_slice(&decoded(parts[0])).unwrap();
    assert_eq!(head["alg"], "ES256");
    let key = jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == head["kid"]).expect("its key is listed");
    let mut point = vec![4];
    point.extend(decoded(text(key, "x")));
    point.extend(decoded(text(key, "y")));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &decoded(parts[2]))
        .expect("signed with that key");
    claims_of(token)
}

/// The value of a page's field.
fn field(page: &Answer, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = page.text.find(&marker).unwrap_or_else(|| panic!("no {name} in {}", page.text)) + marker.len();
    let end = start + page.text[start..].find('"').unwrap();
    page.text[start..end].replace("&amp;", "&")
}

/// Where an answer sends the browser: a redirect, or a page that refreshes.
fn onward(answer: &Answer) -> Option<String> {
    if let Some(location) = answer.headers.get("location") {
        return Some(location.to_str().unwrap().to_owned());
    }
    let marker = "<meta http-equiv=\"refresh\" content=\"0;url=";
    let start = answer.text.find(marker)? + marker.len();
    let end = start + answer.text[start..].find('"')?;
    Some(answer.text[start..end].replace("&#39;", "'").replace("&quot;", "\"").replace("&amp;", "&"))
}

/// A person's browser: its cookies of the sign-in host, and its address.
struct Browser<'a> {
    site: &'a Site,
    peer: String,
    cookies: HashMap<String, String>,
}

impl<'a> Browser<'a> {
    fn new(site: &'a Site, peer: &str) -> Self {
        Self { site, peer: peer.to_owned(), cookies: HashMap::new() }
    }

    async fn send(&mut self, method: Method, path: &str, body: Option<String>) -> Answer {
        let cookies = self.cookies.iter().map(|(name, value)| format!("{name}={value}")).collect::<Vec<_>>().join("; ");
        let mut headers = Vec::new();
        if body.is_some() {
            headers.push(("content-type", "application/x-www-form-urlencoded"));
        }
        if !cookies.is_empty() {
            headers.push(("cookie", cookies.as_str()));
        }
        let answer = self.site.call_from(&self.peer, HOST, method, path, &headers, body).await;
        for cookie in answer.headers.get_all("set-cookie") {
            let (name, value) = cookie.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
            if value.is_empty() {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        answer
    }

    async fn open(&mut self, path: &str) -> Answer {
        self.send(Method::GET, path, None).await
    }

    /// Sends the form of `page`, with what the person filled in.
    async fn submit(&mut self, page: &Answer, path: &str, filled: &[(&str, &str)]) -> Answer {
        let (csrf, flow) = (field(page, "csrf"), field(page, "flow"));
        let mut asked = vec![("csrf", csrf.as_str()), ("flow", flow.as_str())];
        asked.extend_from_slice(filled);
        self.send(Method::POST, path, Some(form(&asked))).await
    }

    /// Goes through the pages from `path` on: signs in where one asks, allows the project where one asks. What the
    /// app then finds in the address it is called back at.
    async fn through(&mut self, app: &App, path: &str) -> HashMap<String, String> {
        let mut answer = self.open(path).await;
        for _ in 0..4 {
            let to = onward(&answer).unwrap_or_else(|| panic!("{} {}", answer.status, answer.text));
            if to.starts_with(&app.redirect) {
                return carried(&to);
            }
            let page = self.open(&to).await;
            assert_eq!(page.status, StatusCode::OK, "{to}: {}", page.text);
            answer = if to.starts_with("/signin?") {
                self.submit(&page, "/signin/password", &[("email", EMAIL), ("password", PASSWORD)]).await
            } else {
                self.submit(&page, "/consent", &[("decision", "allow")]).await
            };
        }
        panic!("the pages never end: {} {}", answer.status, answer.text);
    }

    async fn sign_in(&mut self, app: &App) -> HashMap<String, String> {
        self.through(app, &app.start(&[])).await
    }

    /// Signs in and redeems the code: the app's tokens.
    async fn tokens(&mut self, app: &App) -> Value {
        let back = self.sign_in(app).await;
        let code = back.get("code").unwrap_or_else(|| panic!("no code: {back:?}"));
        let r = app.token(self.site, &self.peer, &app.redeeming(code)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// Whether the single sign-on still lasts: the app asks without letting anybody see a page.
    async fn is_signed_in(&mut self, app: &App) -> bool {
        let r = self.open(&app.start(&[("prompt", "none")])).await;
        let back = carried(&onward(&r).unwrap());
        assert_eq!(back["iss"], app.issuer, "{back:?}");
        assert_eq!(back["state"], "st-1");
        match back.get("error").map(String::as_str) {
            None => back.contains_key("code"),
            Some(error) => {
                assert_eq!(error, "login_required");
                assert!(!back.contains_key("code"));
                false
            }
        }
    }
}

/// An app knows its issuer, its client id and its secret key, and finds the rest: in production, in a preview, and in
/// a project whose address has another label than its ref.
#[tokio::test]
async fn the_issuer_is_all_an_app_has_to_know() {
    let hosted = hosted().await;
    let site = &hosted.site;
    for (i, app) in [&hosted.shop, &hosted.pr_7, &hosted.blog].into_iter().enumerate() {
        let (peer, about) = (format!("198.51.100.{}:40000", 50 + i), &app.issuer);
        let r =
            get(site, &peer, &app.at("/.well-known/openid-configuration"), &[("origin", "https://x.example")]).await;
        assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
        assert_eq!(r.headers["access-control-allow-origin"], "*");
        let document = r.body;
        assert_eq!(document["issuer"], app.issuer.as_str());
        // The calls are below the issuer, the pages on the sign-in host.
        let named = if app.preview.is_empty() { String::new() } else { format!("?preview={}", app.preview) };
        for (name, address) in [
            ("token_endpoint", app.at("/oauth/token")),
            ("userinfo_endpoint", app.at("/oauth/userinfo")),
            ("revocation_endpoint", app.at("/oauth/revoke")),
            ("jwks_uri", app.at("/.well-known/jwks.json")),
            ("authorization_endpoint", format!("https://{HOST}/oauth/authorize{named}")),
            ("end_session_endpoint", format!("https://{HOST}/logout")),
        ] {
            assert_eq!(document[name], address, "{about}");
        }
        let r = get(site, &peer, text(&document, "jwks_uri"), &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
        let jwks = r.body;

        // The sign-in: the way back names the issuer, and the code brings the tokens.
        let mut browser = Browser::new(site, &peer);
        assert!(!browser.is_signed_in(app).await);
        let back = browser.sign_in(app).await;
        assert_eq!((back["iss"].as_str(), back["state"].as_str()), (app.issuer.as_str(), "st-1"));
        let r = app.token(site, &peer, &app.redeeming(&back["code"])).await;
        assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
        assert_eq!(r.headers["cache-control"], "no-store");
        assert_eq!((text(&r.body, "token_type"), text(&r.body, "scope")), ("Bearer", SCOPE));
        let (access_token, id_token) = (text(&r.body, "access_token"), text(&r.body, "id_token"));
        let (access, id) = (verified(&jwks, access_token), verified(&jwks, id_token));
        for claims in [&access, &id] {
            assert_eq!(claims["iss"], app.issuer.as_str());
            assert_eq!(claims["email"], EMAIL, "{about}");
            assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 600);
        }
        assert_eq!((&id["aud"], &id["nonce"]), (&json!(app.client), &json!("n-1")));
        assert!(id["auth_time"].is_i64());
        assert_eq!((&access["aud"], &access["client_id"]), (&json!("authenticated"), &json!(app.client)));
        assert_eq!(access["env"], app.env, "{about}");
        assert_eq!((&access["sub"], &access["sid"]), (&id["sub"], &id["sid"]));

        // The access token says who it is at the hosted sign-in, at supabase-js's calls and at the server API. The ID
        // token opens nothing.
        let (asks, wrong) = (bearer(access_token), bearer(id_token));
        for (address, name) in
            [(app.at("/oauth/userinfo"), "sub"), (app.at("/user"), "id"), (app.server_api("/v1/me"), "id")]
        {
            let headers = [("apikey", app.client.as_str()), ("authorization", asks.as_str())];
            let r = get(site, &peer, &address, &headers).await;
            assert_eq!(r.status, StatusCode::OK, "{address}: {}", r.text);
            assert_eq!((&r.body[name], &r.body["email"]), (&access["sub"], &json!(EMAIL)), "{address}");
            let headers = [("apikey", app.client.as_str()), ("authorization", wrong.as_str())];
            let r = get(site, &peer, &address, &headers).await;
            assert!(matches!(r.status.as_u16(), 401 | 403), "an ID token at {address}: {} {}", r.status, r.text);
        }

        // A refresh: the same person and session, and no nonce.
        let refreshed = app.token(site, &peer, &refreshing(text(&r.body, "refresh_token"))).await;
        assert_eq!(refreshed.status, StatusCode::OK, "{about}: {}", refreshed.text);
        let next = verified(&jwks, text(&refreshed.body, "id_token"));
        assert_eq!((&next["iss"], &next["sub"], &next["sid"]), (&id["iss"], &id["sub"], &id["sid"]));
        assert!(next.get("nonce").is_none(), "{next}");
        let refresh_token = text(&refreshed.body, "refresh_token").to_owned();

        // Signed in already: no page. A second browser's token ends alone when it is given up.
        assert!(browser.is_signed_in(app).await);
        let other = Browser::new(site, &peer).tokens(app).await;
        let key = Some((app.client.as_str(), app.secret.as_str()));
        let given_up = text(&other, "refresh_token");
        let r = post(site, &peer, text(&document, "revocation_endpoint"), key, &[], &[("token", given_up)]).await;
        assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
        let r = app.token(site, &peer, &refreshing(given_up)).await;
        assert_eq!((r.status, &r.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_grant")), "{}", r.text);
        assert!(browser.is_signed_in(app).await);

        // The sign-out. A preview holds its visitors' ID tokens, so one of those does not speak for the person: they
        // are asked.
        let (_, path) = split(text(&document, "end_session_endpoint"));
        let hint = text(&refreshed.body, "id_token");
        let asked = [("id_token_hint", hint), ("post_logout_redirect_uri", app.signed_out.as_str()), ("state", "bye")];
        let mut r = browser.open(&format!("{path}?{}", form(&asked))).await;
        if app.env == "preview" {
            assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
            assert_eq!(onward(&r), None, "{about}: a question");
            assert!(browser.is_signed_in(app).await, "{about}: nothing ended before the answer");
            let page = r;
            let kept: Vec<(&str, String)> = ["csrf", "client_id", "post_logout_redirect_uri", "state"]
                .into_iter()
                .map(|name| (name, field(&page, name)))
                .collect();
            let kept: Vec<(&str, &str)> = kept.iter().map(|(name, value)| (*name, value.as_str())).collect();
            r = browser.send(Method::POST, &path, Some(form(&kept))).await;
        }
        assert_eq!(onward(&r), Some(format!("{}?state=bye", app.signed_out)), "{about}: {}", r.text);
        assert!(!browser.is_signed_in(app).await, "{about}");
        let r = app.token(site, &peer, &refreshing(&refresh_token)).await;
        assert_eq!((r.status, &r.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_grant")), "{}", r.text);
        let headers = [("authorization", asks.as_str())];
        let r = get(site, &peer, text(&document, "userinfo_endpoint"), &headers).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{about}: {}", r.text);
    }
    hosted.site.stack.teardown().await;
}

/// Every way back to the app names the issuer of the environment that its address belongs to. An address that is
/// not the app's gets nobody: a page says so.
#[tokio::test]
async fn every_way_back_names_the_issuer() {
    let hosted = hosted().await;
    let site = &hosted.site;
    for (i, app) in [&hosted.shop, &hosted.pr_7, &hosted.blog].into_iter().enumerate() {
        let mut browser = Browser::new(site, &format!("198.51.100.{}:40000", 60 + i));
        for (with, error) in [
            (("response_type", "token"), "unsupported_response_type"),
            (("scope", "email"), "invalid_scope"),
            (("code_challenge_method", "plain"), "invalid_request"),
            (("code_challenge", ""), "invalid_request"),
        ] {
            let r = browser.open(&app.start(&[with])).await;
            let to = onward(&r).unwrap_or_else(|| panic!("{with:?}: {} {}", r.status, r.text));
            assert!(to.starts_with(&app.redirect), "{to}");
            let back = carried(&to);
            assert_eq!((back["error"].as_str(), back["iss"].as_str()), (error, app.issuer.as_str()), "{with:?}");
            assert_eq!(back["state"], "st-1");
        }
        // The person says no.
        browser.sign_in(app).await;
        let r = browser.open(&app.start(&[("prompt", "consent")])).await;
        let page = browser.open(&onward(&r).unwrap()).await;
        let r = browser.submit(&page, "/consent", &[("decision", "deny")]).await;
        let back = carried(&onward(&r).unwrap());
        assert_eq!((back["error"].as_str(), back["iss"].as_str()), ("access_denied", app.issuer.as_str()));
    }
    let mut browser = Browser::new(site, "198.51.100.63:40000");
    let (shop, pr_7, blog) = (&hosted.shop, &hosted.pr_7, &hosted.blog);
    for (what, path) in [
        ("another project's address", blog.start(&[("redirect_uri", &pr_7.redirect)])),
        ("an address nobody registered", shop.start(&[("redirect_uri", "https://evil.example.test/auth/callback")])),
        ("a client nobody has", shop.start(&[("client_id", "zzzzzzzzzz")])),
        ("no address", shop.start(&[("redirect_uri", "")])),
    ] {
        let r = browser.open(&path).await;
        assert_eq!((r.status, onward(&r)), (StatusCode::BAD_REQUEST, None), "{what}: {}", r.text);
    }
    hosted.site.stack.teardown().await;
}

/// A developer's machine with a preview's variables has an address that no hostname decides about. The preview's
/// discovery document names the preview where the pages begin: with that name its own hostnames and a registered
/// loopback address are good, and nobody else's. Without it loopback is production's.
#[tokio::test]
async fn a_developers_machine_signs_in_at_the_preview_it_names() {
    let hosted = hosted().await;
    let (site, shop, pr_7, pr_8) = (&hosted.site, &hosted.shop, &hosted.pr_7, &hosted.pr_8);
    let (app, owner, peer) = (&site.stack.app, &site.stack.owner, "198.51.100.80:40000");
    // Every environment of Shop has a domain of its own as well.
    sqlx::query(
        "INSERT INTO domains (id, workspace_id, project_id, environment_id, service_id, hostname, status, \
                              verification_token) \
         SELECT gen_random_uuid(), e.workspace_id, e.project_id, e.id, s.id, e.name || '.shop.example.test', \
                'active', 'x' \
           FROM environments e JOIN services s ON s.project_id = e.project_id WHERE e.project_id = $1",
    )
    .bind(site.a_id)
    .execute(&app.owner_db)
    .await
    .unwrap();
    app.state.enduser.forget_workspace(owner.workspace_id);
    let domain = |environment: &str| format!("https://{environment}.shop.example.test/auth/callback");

    let mut browser = Browser::new(site, peer);
    let local = App { redirect: LOCAL.to_owned(), ..pr_7.clone() };
    let back = browser.sign_in(&local).await;
    assert_eq!(back["iss"], pr_7.issuer);
    let asked = local.redeeming(&back["code"]);
    for other in [shop, pr_8] {
        let r = other.token(site, peer, &asked).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"), "at {}", other.issuer);
    }
    let r = local.token(site, peer, &asked).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let (access, refresh) = (text(&r.body, "access_token"), text(&r.body, "refresh_token"));
    let claims = claims_of(access);
    assert_eq!((&claims["iss"], &claims["env"]), (&json!(pr_7.issuer), &json!("preview")));
    let r = shop.token(site, peer, &refreshing(refresh)).await;
    assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"), "{}", r.text);
    let refreshed = local.token(site, peer, &refreshing(refresh)).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text);
    // What it does stays with the previews, as from the preview's own hostname.
    let marked = format!(
        "SELECT count(*) FROM auth.consents WHERE project_id = '{}' AND preview_seen_at IS NOT NULL",
        site.a_id
    );
    assert_eq!(site.stack.scalar(&marked).await, 1);
    let hint = form(&[("id_token_hint", text(&refreshed.body, "id_token"))]);
    let r = browser.open(&format!("/logout?{hint}")).await;
    assert!(r.text.contains("action=\"/logout\""), "a question: {}", r.text);
    let (host, path) = split(&pr_7.at("/logout?scope=global"));
    let asks = bearer(access);
    let headers = [("apikey", pr_7.client.as_str()), ("authorization", asks.as_str())];
    let r = site.call_from(peer, &host, Method::POST, &path, &headers, None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    assert!(browser.is_signed_in(shop).await);

    // Whose sign-in an address begins, without a page.
    let mut begun = async |app: &App, name: &str, address: &str| {
        browser.open(&app.start(&[("preview", name), ("redirect_uri", address), ("prompt", "none")])).await
    };
    for (name, address, expected) in [
        ("", LOCAL, &shop.issuer),
        ("pr-8", LOCAL, &pr_8.issuer),
        ("pr-7", pr_7.redirect.as_str(), &pr_7.issuer),
        ("pr-7", domain("pr-7").as_str(), &pr_7.issuer),
    ] {
        let r = begun(pr_7, name, address).await;
        let to = onward(&r).unwrap_or_else(|| panic!("{name} {address}: {} {}", r.status, r.text));
        assert!(to.starts_with(address), "{to}");
        assert_eq!(carried(&to)["iss"], *expected, "{name} {address}");
    }
    // The page of a client nobody has, letter by letter: it tells nothing of the previews there are.
    let unknown = begun(&App { client: "zzzzzzzzzz".to_owned(), ..shop.clone() }, "", CALLBACK).await;
    assert_eq!((unknown.status, onward(&unknown)), (StatusCode::BAD_REQUEST, None));
    let productions = format!("https://web-{}.{APPS_DOMAIN}/auth/callback", site.a);
    for (what, app, name, address) in [
        ("production's hostname", pr_7, "pr-7", productions.as_str()),
        ("production's domain", pr_7, "pr-7", domain("production").as_str()),
        ("an address elsewhere, registered by hand", pr_7, "pr-7", CALLBACK),
        ("another preview's hostname", pr_7, "pr-7", pr_8.redirect.as_str()),
        ("another preview's domain", pr_7, "pr-7", domain("pr-8").as_str()),
        ("a loopback address nobody registered", pr_7, "pr-7", "http://localhost:4000/auth/callback"),
        ("a preview nobody has", pr_7, "pr-9", LOCAL),
        ("no name of one", pr_7, "pr 7/../", LOCAL),
        ("production by its name", pr_7, "production", LOCAL),
        ("another project's preview", &hosted.blog, "pr-7", LOCAL),
    ] {
        let r = begun(app, name, address).await;
        assert_eq!((r.status, onward(&r), &r.text), (unknown.status, None, &unknown.text), "{what}");
    }
    // A preview that is gone.
    let gone: Uuid = sqlx::query_scalar("SELECT id FROM environments WHERE project_id = $1 AND name = 'pr-8'")
        .bind(site.a_id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    let r = app.delete(&format!("/v1/environments/{gone}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    app.state.enduser.forget_workspace(owner.workspace_id);
    app.state.enduser.api_previews.remove(&(site.a_id, "pr-8".to_owned()));
    let r = begun(pr_7, "pr-8", LOCAL).await;
    assert_eq!((r.status, onward(&r), &r.text), (unknown.status, None, &unknown.text), "a preview that is gone");
    hosted.site.stack.teardown().await;
}

/// A scope says what the tokens tell: without `email` neither names the address, and without `offline_access` there is
/// nothing to refresh.
#[tokio::test]
async fn a_scope_says_what_the_tokens_tell() {
    let hosted = hosted().await;
    let (site, app, peer) = (&hosted.site, &hosted.shop, "198.51.100.70:40000");
    let mut browser = Browser::new(site, peer);
    let back = browser.through(app, &app.start(&[("scope", "openid")])).await;
    let r = app.token(site, peer, &app.redeeming(&back["code"])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert!(r.body.get("refresh_token").is_none(), "{}", r.text);
    let (access, id) = (claims_of(text(&r.body, "access_token")), claims_of(text(&r.body, "id_token")));
    assert_eq!((&access["email"], &access["phone"]), (&json!(""), &json!("")));
    assert!(id.get("email").is_none() && id.get("name").is_none(), "{id}");
    let asks = bearer(text(&r.body, "access_token"));
    let r = get(site, peer, &app.at("/oauth/userinfo"), &[("authorization", asks.as_str())]).await;
    assert_eq!((r.status, &r.body), (StatusCode::OK, &json!({ "sub": access["sub"] })), "{}", r.text);
    hosted.site.stack.teardown().await;
}

/// What an address has issued, and its secret key, are nothing at any other: production's at a preview, a preview's at
/// production and at the next preview, another project's anywhere. Trying it there uses nothing up and ends nothing.
#[tokio::test]
async fn what_belongs_to_an_address_exists_only_there() {
    let hosted = hosted().await;
    let site = &hosted.site;
    let apps = [&hosted.shop, &hosted.pr_7, &hosted.pr_8, &hosted.blog];
    let tried = apps.iter().enumerate().map(|(i, home)| async move {
        // Unknown codes and wrong keys count against an address: each its own.
        let peer = format!("198.51.100.{}:40000", 10 + i);
        let mut browser = Browser::new(site, &peer);
        let tokens = browser.tokens(home).await;
        let (access, refresh) = (bearer(text(&tokens, "access_token")), text(&tokens, "refresh_token"));
        let back = browser.sign_in(home).await;
        let code = back["code"].as_str();
        let home_key = (home.client.as_str(), home.secret.as_str());
        for there in apps.iter().filter(|there| there.issuer != home.issuer) {
            let about = format!("{} at {}", home.issuer, there.issuer);
            let address = there.at("/oauth/token");
            let its_key = (there.client.as_str(), there.secret.as_str());
            for asked in [&home.redeeming(code)[..], &refreshing(refresh)[..]] {
                let r = post(site, &peer, &address, Some(its_key), &[], asked).await;
                assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"), "{about}: {asked:?}");
            }
            let r = post(site, &peer, &address, Some(home_key), &[], &refreshing(refresh)).await;
            assert_eq!((r.status.as_u16(), text(&r.body, "error")), (401, "invalid_client"), "{about}: its key");
            // Nothing to take back there either.
            let r = post(site, &peer, &there.at("/oauth/revoke"), Some(its_key), &[], &[("token", refresh)]).await;
            assert_eq!(r.status, StatusCode::OK, "{about}: {}", r.text);
            let headers = [("apikey", there.client.as_str()), ("authorization", access.as_str())];
            let r = get(site, &peer, &there.at("/oauth/userinfo"), &headers).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{about}: {}", r.text);
            let r = get(site, &peer, &there.at("/user"), &headers).await;
            assert_eq!((r.status.as_u16(), text(&r.body, "code")), (403, "bad_jwt"), "{about}");
            let r = get(site, &peer, &there.server_api("/v1/me"), &headers).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{about}: {}", r.text);
        }
        for asked in [&home.redeeming(code)[..], &refreshing(refresh)[..]] {
            let r = home.token(site, &peer, asked).await;
            assert_eq!(r.status, StatusCode::OK, "{} at home: {asked:?}: {}", home.issuer, r.text);
        }
    });
    futures_util::future::join_all(tried).await;
    hosted.site.stack.teardown().await;
}

/// The server API of an environment's address takes that environment's secret key alone.
#[tokio::test]
async fn the_server_api_takes_the_key_of_its_address() {
    let hosted = hosted().await;
    let site = &hosted.site;
    let apps = [&hosted.shop, &hosted.pr_7, &hosted.pr_8, &hosted.blog];
    for (i, home) in apps.iter().enumerate() {
        let peer = format!("198.51.100.{}:40000", 20 + i);
        let key = bearer(&home.secret);
        for there in apps {
            let own = there.issuer == home.issuer;
            let about = format!("{} at {}", home.issuer, there.issuer);
            for path in ["/v1/users", "/v1/payments"] {
                let r = get(site, &peer, &there.server_api(path), &[("authorization", key.as_str())]).await;
                let expected = if own { StatusCode::OK } else { StatusCode::UNAUTHORIZED };
                assert_eq!(r.status, expected, "{about}: {path}: {}", r.text);
            }
            let (host, path) = split(&there.server_api("/v1/events"));
            let event = json!({ "name": "order_paid" }).to_string();
            let headers = [("authorization", key.as_str())];
            let r = site.call_from(&peer, &host, Method::POST, &path, &headers, Some(event)).await;
            let expected = if own { StatusCode::ACCEPTED } else { StatusCode::UNAUTHORIZED };
            assert_eq!(r.status, expected, "{about}: {path}: {}", r.text);
        }
    }
    hosted.site.stack.teardown().await;
}

/// A secret key that a page sends is refused wherever it stands, and nothing it came with is used up. A page needs
/// none: it redeems with the verifier alone.
#[tokio::test]
async fn a_secret_key_from_a_browser_opens_nothing() {
    let hosted = hosted().await;
    let (site, app, peer) = (&hosted.site, &hosted.shop, "198.51.100.71:40000");
    let mut browser = Browser::new(site, peer);
    let tokens = browser.tokens(app).await;
    let (refresh, asks) = (text(&tokens, "refresh_token"), bearer(text(&tokens, "access_token")));
    let address = app.at("/oauth/token");
    let (its_key, key) = (Some((app.client.as_str(), app.secret.as_str())), bearer(&app.secret));
    // Whatever is called with it, the workspace's admins hear of it, once a day.
    let told = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_events WHERE action = 'auth.key_in_browser'")
            .fetch_one(&site.stack.app.db)
            .await
            .unwrap()
    };
    let headers = [("authorization", key.as_str()), ("origin", "https://shop.example")];
    let r = get(site, peer, &app.server_api("/v1/me"), &headers).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.text);
    for _ in 0..50 {
        if told().await > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(told().await, 1);
    for page in [("origin", "https://shop.example"), ("sec-fetch-site", "cross-site")] {
        // In a header, next to what would do without it.
        for address in [app.at("/oauth/userinfo"), app.at("/user"), app.server_api("/v1/me")] {
            for (apikey, authorization) in [(&app.secret, &asks), (&app.client, &key)] {
                let headers = [("apikey", apikey.as_str()), ("authorization", authorization.as_str()), page];
                let r = get(site, peer, &address, &headers).await;
                assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{page:?} at {address}: {}", r.text);
            }
        }
        let public = [("client_id", app.client.as_str()), ("token", refresh), ("refresh_token", refresh)];
        for path in ["/oauth/token", "/oauth/revoke"] {
            let mut asked = vec![("grant_type", "refresh_token")];
            asked.extend(public);
            let r = post(site, peer, &app.at(path), None, &[("apikey", app.secret.as_str()), page], &asked).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{page:?} at {path}: {}", r.text);
        }
        let asked = refreshing(refresh);
        let basic = post(site, peer, &address, its_key, &[page], &asked).await;
        let mut asked = asked.to_vec();
        asked.extend([("client_id", app.client.as_str()), ("client_secret", app.secret.as_str())]);
        let in_the_form = post(site, peer, &address, None, &[page], &asked).await;
        for r in [basic, in_the_form] {
            assert_eq!((r.status.as_u16(), text(&r.body, "error")), (401, "invalid_client"), "{page:?}: {}", r.text);
        }
        let body = json!({ "refresh_token": refresh }).to_string();
        let (host, path) = split(&app.at("/token?grant_type=refresh_token"));
        let headers = [("apikey", app.secret.as_str()), page];
        let r = site.call_from(peer, &host, Method::POST, &path, &headers, Some(body)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{page:?} as apikey: {}", r.text);
        let r = get(site, peer, &app.server_api("/v1/users"), &[("authorization", key.as_str()), page]).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{page:?} as bearer: {}", r.text);
    }
    let r = app.token(site, peer, &refreshing(refresh)).await;
    assert_eq!(r.status, StatusCode::OK, "from the app's server: {}", r.text);
    assert_eq!(told().await, 1);

    let back = browser.sign_in(app).await;
    let mut asked = app.redeeming(&back["code"]).to_vec();
    asked.push(("client_id", app.client.as_str()));
    let r = post(site, peer, &address, None, &[("origin", "https://shop.example")], &asked).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(r.headers["access-control-allow-origin"], "*");
    hosted.site.stack.teardown().await;
}

/// The hostname decides which environment an address belongs to, whatever the path: a sign-in library's own callback
/// on a preview's hostname, registered by hand, gets that preview's codes. Production's codes and mails do not go
/// there.
#[tokio::test]
async fn an_address_registered_by_hand_belongs_to_its_hostname() {
    let hosted = hosted().await;
    let (site, peer) = (&hosted.site, "198.51.100.77:40000");
    let on = |host: &str| format!("https://{host}/api/auth/callback/oxarium");
    let (previews, productions) =
        (format!("web-pr-7-{}.{APPS_DOMAIN}", site.a), format!("web-{}.{APPS_DOMAIN}", site.a));
    let with_port = on(&format!("{previews}:443"));
    // The preview's comes first: production's mails without `redirect_to` go to the first address of its own.
    let body = json!({ "redirect_uris": [on(&previews), with_port, on(&productions), CALLBACK] });
    let path = format!("/v1/projects/{}/auth", site.a_id);
    site.stack.app.patch(&path, &site.stack.owner.auth, body).await.assert(StatusCode::OK, "");
    let pr_7 = App { redirect: on(&previews), ..hosted.pr_7 };
    let shop = App { redirect: on(&productions), ..hosted.shop };

    let mut browser = Browser::new(site, peer);
    for (app, other) in [(&pr_7, &shop), (&shop, &pr_7)] {
        let back = browser.sign_in(app).await;
        assert_eq!(back["iss"], app.issuer);
        let asked = app.redeeming(&back["code"]);
        let r = other.token(site, peer, &asked).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"), "at {}", other.issuer);
        let r = app.token(site, peer, &asked).await;
        assert_eq!(r.status, StatusCode::OK, "{}: {}", app.issuer, r.text);
        assert_eq!(claims_of(text(&r.body, "access_token"))["env"], app.env);
    }
    let r = browser.open(&pr_7.start(&[("redirect_uri", &with_port), ("prompt", "none")])).await;
    assert_eq!(carried(&onward(&r).unwrap())["iss"], pr_7.issuer, "the same hostname");

    let asks_for_mail = |app: &App, email: &str, to: Option<&str>| {
        let to = to.map(|to| form(&[("redirect_to", to)])).unwrap_or_default();
        let (host, path) = split(&app.at(&format!("/otp?{to}")));
        let body = json!({ "email": email }).to_string();
        async move {
            let headers = [("apikey", site.a.as_str())];
            site.call_from(peer, &host, Method::POST, &path, &headers, Some(body)).await
        }
    };
    for (app, other) in [(&pr_7, &shop), (&shop, &pr_7)] {
        let r = asks_for_mail(app, EMAIL, Some(&other.redirect)).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "code")), (400, "validation_failed"), "{}", app.issuer);
    }
    for (app, email, to) in [(&pr_7, EMAIL, Some(pr_7.redirect.as_str())), (&shop, "eka@example.test", None)] {
        let r = asks_for_mail(app, email, to).await;
        assert_eq!(r.status, StatusCode::OK, "{}: {}", app.issuer, r.text);
        let token = field(&get(site, peer, &site.mail(email).1, &[]).await, "token");
        let (press, from_the_page) = (app.at("/verify/link"), [("sec-fetch-site", "same-origin")]);
        let r = post(site, peer, &press, None, &from_the_page, &[("token", &token)]).await;
        let to = onward(&r).unwrap_or_else(|| panic!("{} {}", r.status, r.text));
        assert!(to.starts_with(&app.redirect), "{to}");
    }
    hosted.site.stack.teardown().await;
}

/// A code that is used twice ends what came of it, but only where it is known: another address may try it, new or used,
/// and nothing happens to it.
#[tokio::test]
async fn another_address_uses_no_code_up() {
    let hosted = hosted().await;
    let (site, shop, peer) = (&hosted.site, &hosted.shop, "198.51.100.78:40000");
    let back = Browser::new(site, peer).sign_in(shop).await;
    let asked = shop.redeeming(&back["code"]);
    let elsewhere = async |code: &str| {
        for other in [&hosted.blog, &hosted.pr_7] {
            let r = other.token(site, peer, &asked).await;
            let said = (r.status.as_u16(), text(&r.body, "error"));
            assert_eq!(said, (400, "invalid_grant"), "{code} at {}: {}", other.issuer, r.text);
        }
    };
    elsewhere("a new code").await;
    let r = shop.token(site, peer, &asked).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let refresh = text(&r.body, "refresh_token").to_owned();
    elsewhere("a used one").await;
    let r = shop.token(site, peer, &refreshing(&refresh)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let refresh = text(&r.body, "refresh_token").to_owned();
    // Its own address's second try is what ends them.
    for asked in [&asked[..], &refreshing(&refresh)[..]] {
        let r = shop.token(site, peer, asked).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"), "{asked:?}: {}", r.text);
    }
    hosted.site.stack.teardown().await;
}

/// Before 0.2.0 the sign-in host had all that apps call as well. Now it has the pages: with a good key, code or token
/// there is nothing at the old addresses either, and nothing is used up there. A page tells the people whose app still
/// sends them to the old one.
#[tokio::test]
async fn what_apps_call_is_not_at_the_sign_in_host() {
    let hosted = hosted().await;
    let (site, shop, peer) = (&hosted.site, &hosted.shop, "198.51.100.75:40000");
    let mut browser = Browser::new(site, peer);
    let tokens = browser.tokens(shop).await;
    let (refresh, person) = (text(&tokens, "refresh_token"), bearer(text(&tokens, "access_token")));
    let back = browser.sign_in(shop).await;
    let (code, server) = (shop.redeeming(&back["code"]), bearer(&shop.secret));
    let basic = Some((shop.client.as_str(), shop.secret.as_str()));
    let here = |path: &str| format!("https://{HOST}{path}");
    let keys = format!("/.well-known/oxarium-webhook-keys/{}", shop.client);
    for (path, authorization) in [
        ("/.well-known/openid-configuration", ""),
        ("/.well-known/jwks.json", ""),
        (keys.as_str(), ""),
        (&format!("{keys}/preview"), ""),
        ("/userinfo", &person),
        ("/v1/me", &person),
        ("/v1/users", &server),
        ("/v1/payments", &server),
        ("/auth/v1/user", &person),
        ("/auth/v1/oauth/userinfo", &person),
        ("/preview/pr-7/v1/users", &server),
    ] {
        let headers = [("apikey", shop.client.as_str()), ("authorization", authorization)];
        let headers = if authorization.is_empty() { &headers[..1] } else { &headers[..] };
        let r = get(site, peer, &here(path), headers).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "code")), (404, "not_found"), "{path}: {}", r.text);
    }
    for (path, asked) in [
        ("/token", &code[..]),
        ("/token", &refreshing(refresh)[..]),
        ("/oauth/token", &code[..]),
        ("/auth/v1/oauth/token", &code[..]),
        ("/revoke", &[("token", refresh)]),
        ("/userinfo", &[]),
    ] {
        let r = post(site, peer, &here(path), basic, &[], asked).await;
        assert_eq!((r.status.as_u16(), text(&r.body, "code")), (404, "not_found"), "{path}: {}", r.text);
    }
    let event = json!({ "name": "order_paid" }).to_string();
    let headers = [("authorization", server.as_str())];
    let r = site.call_from(peer, HOST, Method::POST, "/v1/events", &headers, Some(event)).await;
    assert_eq!((r.status.as_u16(), text(&r.body, "code")), (404, "not_found"), "{}", r.text);
    for asked in [&code[..], &refreshing(refresh)[..]] {
        let r = shop.token(site, peer, asked).await;
        assert_eq!(r.status, StatusCode::OK, "{asked:?} at its own address: {}", r.text);
    }

    // Signed in or not: a page, and no way on.
    let old = shop.start(&[]).replacen("/oauth/authorize", "/authorize", 1);
    let (r, stranger) = (browser.open(&old).await, Browser::new(site, peer).open("/authorize").await);
    for r in [r, stranger] {
        assert_eq!((r.status, onward(&r)), (StatusCode::GONE, None), "{}", r.text);
        assert!(r.text.contains("This app still signs people in the old way, and whoever makes it"), "{}", r.text);
        assert!(r.headers["content-type"].to_str().unwrap().starts_with("text/html"));
    }
    let r = get(site, peer, &here(&old), &[("accept-language", "id")]).await;
    assert_eq!(r.status, StatusCode::GONE, "{}", r.text);
    assert!(r.text.contains("Aplikasi ini masih memakai cara masuk yang lama, dan pembuatnya"), "{}", r.text);
    hosted.site.stack.teardown().await;
}

/// An address that guessed too often is told so at once, wherever it authenticates. An answer that waits holds a place
/// among the project's requests in flight, and those are for the people who sign in.
#[tokio::test]
async fn a_blocked_address_is_told_at_once() {
    let hosted = hosted().await;
    let (site, app, peer) = (&hosted.site, &hosted.shop, "198.51.100.79:40000");
    let limits = &site.stack.app.state.enduser.limits;
    let address = "198.51.100.79".parse().unwrap();
    while !limits.token_blocked(address) {
        limits.token_failed(address);
    }
    for path in ["/oauth/token", "/oauth/revoke"] {
        let mut quickest = Duration::MAX;
        for _ in 0..10 {
            let started = Instant::now();
            let r = post(site, peer, &app.at(path), None, &[], &[("client_id", app.client.as_str())]).await;
            assert_eq!((r.status.as_u16(), text(&r.body, "error")), (429, "slow_down"), "{path}: {}", r.text);
            quickest = quickest.min(started.elapsed());
        }
        // Every other refusal takes that long at least, however fast the machine.
        assert!(quickest < Duration::from_millis(250), "{path}: {quickest:?}");
    }
    hosted.site.stack.teardown().await;
}

/// Any other refusal waits, so that its time tells nothing. Its place in flight is the next one's by then: nobody fills
/// them with failures that cost nothing.
#[tokio::test]
async fn a_refusal_that_waits_holds_no_place() {
    let hosted = hosted().await;
    let (site, app, peer) = (&hosted.site, &hosted.shop, "198.51.100.81:40000");
    let settings = async || get(site, peer, &app.at("/settings"), &[("apikey", site.a.as_str())]).await.status;
    assert_eq!(settings().await, StatusCode::OK);
    // One place is left for the project.
    let limits = &site.stack.app.state.enduser.limits;
    let held = (1..IN_FLIGHT_OWNER).map(|_| limits.fly(site.a_id).unwrap()).collect::<Vec<_>>();
    for path in ["/oauth/token", "/oauth/revoke"] {
        let waits = Cell::new(true);
        let refused = async {
            let r = post(site, peer, &app.at(path), None, &[], &[("client_id", site.b.as_str())]).await;
            waits.set(false);
            r
        };
        let others = async {
            let mut through = 0;
            while waits.get() {
                through += usize::from(settings().await == StatusCode::OK && waits.get());
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            through
        };
        let (r, through) = tokio::join!(refused, others);
        assert_eq!((r.status.as_u16(), text(&r.body, "error")), (401, "invalid_client"), "{path}: {}", r.text);
        assert!(through > 0, "{path}: its place is taken until it is answered");
    }
    drop(held);
    hosted.site.stack.teardown().await;
}

/// Before 0.2.0 an app could sign people in at the sign-in host. The refresh tokens that it has from there were stored
/// by their plain hash, a preview's too. In production they go on at the project's address, so nobody signs in again.
/// A preview's are known nowhere now, and trying them ends nothing: production's address does not take one for its own.
#[tokio::test]
async fn nobody_signs_in_again_when_an_app_moves() {
    let hosted = hosted().await;
    let (site, shop, pr_7, peer) = (&hosted.site, &hosted.shop, &hosted.pr_7, "198.51.100.72:40000");
    let mut admin = site.stack.admin().await;
    for app in [shop, pr_7] {
        let tokens = Browser::new(site, peer).tokens(app).await;
        let (was, refresh) = (claims_of(text(&tokens, "access_token")), text(&tokens, "refresh_token"));
        let stored =
            sqlx::query("UPDATE auth_private.refresh_tokens SET token_hash = decode($1, 'hex') WHERE env = $2")
                .bind(token_hash(refresh))
                .bind(app.env)
                .execute(&mut admin)
                .await
                .unwrap();
        assert_eq!(stored.rows_affected(), 1);
        for there in [pr_7, shop] {
            let r = there.token(site, peer, &refreshing(refresh)).await;
            if (app.env, there.env) != ("production", "production") {
                let said = (r.status.as_u16(), text(&r.body, "error"));
                assert_eq!(said, (400, "invalid_grant"), "{} at {}: {}", app.env, there.issuer, r.text);
                continue;
            }
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            let now = claims_of(text(&r.body, "access_token"));
            assert_eq!((&now["iss"], &now["sub"], &now["sid"]), (&json!(shop.issuer), &was["sub"], &was["sid"]));
        }
    }
    let left = "SELECT count(*) FROM auth_private.refresh_tokens WHERE env = 'preview' AND rotated_at IS NULL";
    assert_eq!(site.stack.scalar(left).await, 1, "a preview's is as it was");
    admin.close().await.ok();
    hosted.site.stack.teardown().await;
}

/// insights.md "Identified users": a visitor's access token names the person of an event, with the id that the app
/// knows, in the environment that issued it. An ID token names nobody, and neither does a token of another
/// environment or of another project.
#[tokio::test]
async fn analytics_knows_a_person_by_the_apps_access_token() {
    let hosted = hosted().await;
    let (site, app) = (&hosted.site, &hosted.site.stack.app);
    sqlx::query("INSERT INTO analytics_settings (project_id, enabled) VALUES ($1, true)")
        .bind(site.a_id)
        .execute(&app.owner_db)
        .await
        .unwrap();
    let mut browser = Browser::new(site, "198.51.100.90:40000");
    let shop = browser.tokens(&hosted.shop).await;
    let pr_7 = browser.tokens(&hosted.pr_7).await;
    let blog = browser.tokens(&hosted.blog).await;
    for (environment, own, other) in [("production", &shop, &pr_7), ("pr-7", &pr_7, &shop)] {
        let runtime: Uuid = sqlx::query_scalar(
            "SELECT r.id FROM service_runtimes r JOIN environments e ON e.id = r.environment_id \
              WHERE e.project_id = $1 AND e.name = $2",
        )
        .bind(site.a_id)
        .bind(environment)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
        let target = targets_of_runtimes(&app.state, &[runtime]).await.unwrap().remove(0).expect("analytics is on");
        let mut checked = Checked::default();
        let access = text(own, "access_token");
        let person = text(&claims_of(access), "sub").to_owned();
        assert_eq!(user_of(&app.state, &mut checked, &target, access).await, Some(person), "{environment}");
        for (what, token) in [
            ("an ID token", text(own, "id_token")),
            ("another environment's", text(other, "access_token")),
            ("another project's", text(&blog, "access_token")),
        ] {
            assert_eq!(user_of(&app.state, &mut checked, &target, token).await, None, "{environment}: {what}");
        }
    }
    hosted.site.stack.teardown().await;
}

/// What a preview's code does with its visitors' tokens ends nothing that they hold elsewhere: neither the single
/// sign-on of the pages nor production's tokens, which hang on the same session. The Data API hears that much.
#[tokio::test]
async fn a_preview_signs_nobody_out_of_production() {
    let hosted = hosted().await;
    let (site, shop, pr_7, peer) = (&hosted.site, &hosted.shop, &hosted.pr_7, "198.51.100.74:40000");
    let app = &site.stack.app;
    let row = DataApiRow { enabled: true, server_bypasses_rls: Some(false), ..DataApiRow::defaults(site.a_id) };
    data_api::put(&mut app.owner_db.acquire().await.unwrap(), &row).await.unwrap();
    data_revocations::refresh(&app.state).await;
    // The entries since the last time, for one session.
    let told = || async {
        sqlx::query_as::<_, (Uuid, Vec<Uuid>, Option<String>)>(
            "WITH gone AS (DELETE FROM data_revocations RETURNING *) \
             SELECT project_id, session_ids, env FROM gone ORDER BY seq",
        )
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
    };
    // An old refresh token is theft half a minute after its rotation.
    let later = || async {
        let mut admin = site.stack.admin().await;
        sqlx::query("UPDATE auth_private.refresh_tokens SET rotated_at = rotated_at - interval '31 seconds'")
            .execute(&mut admin)
            .await
            .unwrap();
        admin.close().await.ok();
    };

    let mut browser = Browser::new(site, peer);
    let tokens = browser.tokens(shop).await;
    let session = text(&claims_of(text(&tokens, "access_token")), "sid").to_owned();
    let session_id = Uuid::parse_str(&session).unwrap();
    let mut productions = text(&tokens, "refresh_token").to_owned();
    for way in ["local", "others", "global", "an old refresh token"] {
        let tokens = browser.tokens(pr_7).await;
        let (access, mut refresh) = (text(&tokens, "access_token"), text(&tokens, "refresh_token").to_owned());
        assert_eq!(claims_of(access)["sid"], session.as_str(), "{way}: the same single sign-on");
        if way == "an old refresh token" {
            let r = pr_7.token(site, peer, &refreshing(&refresh)).await;
            assert_eq!(r.status, StatusCode::OK, "{}", r.text);
            let old = std::mem::replace(&mut refresh, text(&r.body, "refresh_token").to_owned());
            later().await;
            let r = pr_7.token(site, peer, &refreshing(&old)).await;
            assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"));
        } else {
            let (host, path) = split(&pr_7.at(&format!("/logout?scope={way}")));
            let asks = bearer(access);
            let headers = [("apikey", pr_7.client.as_str()), ("authorization", asks.as_str())];
            let r = site.call_from(peer, &host, Method::POST, &path, &headers, None).await;
            assert_eq!(r.status, StatusCode::NO_CONTENT, "{way}: {}", r.text);
        }
        // Nobody else is signed in at the preview, so `others` finds nothing.
        let (left, entries) = match way {
            "others" => (StatusCode::OK, vec![]),
            _ => (StatusCode::BAD_REQUEST, vec![(site.a_id, vec![session_id], Some("preview".to_owned()))]),
        };
        let r = pr_7.token(site, peer, &refreshing(&refresh)).await;
        assert_eq!(r.status, left, "{way}: the preview's own: {}", r.text);
        assert_eq!(told().await, entries, "{way}");
        assert!(browser.is_signed_in(shop).await, "{way}: the single sign-on");
        let r = shop.token(site, peer, &refreshing(&productions)).await;
        assert_eq!(r.status, StatusCode::OK, "{way}: production's: {}", r.text);
        productions = text(&r.body, "refresh_token").to_owned();
    }

    // Production's old one ends the session, and with it what hangs on it.
    let previews = browser.tokens(pr_7).await;
    let r = shop.token(site, peer, &refreshing(&productions)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    later().await;
    let r = shop.token(site, peer, &refreshing(&productions)).await;
    assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"));
    assert!(!browser.is_signed_in(shop).await);
    let r = pr_7.token(site, peer, &refreshing(text(&previews, "refresh_token"))).await;
    assert_eq!((r.status.as_u16(), text(&r.body, "error")), (400, "invalid_grant"));
    let entry = |env: Option<&str>| (site.a_id, vec![session_id], env.map(str::to_owned));
    assert_eq!(told().await, [entry(Some("production")), entry(None)]);
    hosted.site.stack.teardown().await;
}

/// Without a question a sign-out needs the ID token that production has of this browser's own sign-in, signed with the
/// key of the project it names. Any other is no hint at all, or names the app only: anybody can make a link.
#[tokio::test]
async fn only_its_own_id_token_signs_a_browser_out_without_a_question() {
    let hosted = hosted().await;
    let (site, app, peer) = (&hosted.site, &hosted.shop, "198.51.100.73:40000");
    let state = &site.stack.app.state;
    let owner = &site.stack.owner;
    let r = site.stack.app.post("/v1/workspaces", &owner.auth, json!({ "name": "Elsewhere" })).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    let (elsewhere, _) = site.stack.app.create_project(&owner.auth, r.id_at("/id"), "Theirs").await;
    let their_ref: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(elsewhere)
        .fetch_one(&site.stack.app.owner_db)
        .await
        .unwrap();

    let mut browser = Browser::new(site, peer);
    let tokens = browser.tokens(app).await;
    let own = text(&tokens, "id_token");
    let said = claims_of(own);
    let other = Browser::new(site, "198.51.100.76:40000").tokens(app).await;
    assert_ne!(claims_of(text(&other, "id_token"))["sid"], said["sid"]);
    let given = |tokens: &Value, name: &str| Ok(text(tokens, name).to_owned());
    let with = |iss: &str, aud: &str| {
        let mut claims = said.clone();
        (claims["iss"], claims["aud"]) = (json!(iss), json!(aud));
        claims
    };
    let key = |project: Uuid, kind: KeyKind| async move { project_key_set(state, project, kind).await.unwrap() };
    let production = key(site.a_id, KeyKind::Production).await;
    let preview = key(site.a_id, KeyKind::Preview).await;
    let blogs = key(site.b_id, KeyKind::Production).await;
    let theirs = key(elsewhere, KeyKind::Production).await;
    let mut somebody = said.clone();
    (somebody["sub"], somebody["sid"]) = (json!(Uuid::now_v7()), json!(Uuid::now_v7()));
    for (what, hint) in [
        ("production's of another browser", given(&other, "id_token")),
        ("production's of somebody else", production.signer.sign(&somebody)),
        ("one with the sign-in host as its issuer", production.signer.sign(&with(&format!("https://{HOST}"), &site.a))),
        ("a preview's", preview.signer.sign(&with(&hosted.pr_7.issuer, &app.client))),
        ("production's words with a preview's key", preview.signer.sign(&said)),
        ("a preview's words with production's key", production.signer.sign(&with(&hosted.pr_7.issuer, &app.client))),
        ("production's words with another project's key", blogs.signer.sign(&said)),
        ("another project's words with this one's key", production.signer.sign(&with(&hosted.blog.issuer, &site.b))),
        ("another workspace's", theirs.signer.sign(&with(&issuer(&their_ref, ""), &their_ref))),
        ("an access token", given(&tokens, "access_token")),
        ("no token", Ok("not.a.token".to_owned())),
    ] {
        let r = browser.open(&format!("/logout?{}", form(&[("id_token_hint", hint.unwrap().as_str())]))).await;
        assert_eq!((r.status, onward(&r)), (StatusCode::OK, None), "{what}: {}", r.text);
        assert!(r.text.contains("action=\"/logout\""), "{what}: a question: {}", r.text);
        assert!(browser.is_signed_in(app).await, "{what}: nothing ended");
    }
    // Its own, said to be another app's: neither.
    let asked = [("id_token_hint", own), ("client_id", site.b.as_str())];
    let r = browser.open(&format!("/logout?{}", form(&asked))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.text);
    assert!(browser.is_signed_in(app).await);
    // The question keeps what the app asked for.
    let asked = [
        ("id_token_hint", text(&other, "id_token")),
        ("post_logout_redirect_uri", app.signed_out.as_str()),
        ("state", "bye"),
    ];
    let page = browser.open(&format!("/logout?{}", form(&asked))).await;
    for (name, value) in [("client_id", app.client.as_str()), asked[1], asked[2]] {
        assert_eq!(field(&page, name), value);
    }
    // Its own, also after its ten minutes. Where that sign-in has ended meanwhile nobody is left to ask.
    for what in ["its own", "one that has expired", "one whose sign-in has ended"] {
        let tokens = browser.tokens(app).await;
        let mut hint = text(&tokens, "id_token").to_owned();
        if what == "one that has expired" {
            let mut said = claims_of(&hint);
            said["exp"] = json!(1);
            hint = production.signer.sign(&said).unwrap();
        }
        if what == "one whose sign-in has ended" {
            let mut admin = site.stack.admin().await;
            sqlx::query("DELETE FROM auth_private.sessions").execute(&mut admin).await.unwrap();
            admin.close().await.ok();
        }
        let r = browser.open(&format!("/logout?{}", form(&[("id_token_hint", hint.as_str())]))).await;
        assert_eq!(r.status, StatusCode::OK, "{what}: {}", r.text);
        assert!(!r.text.contains("action=\"/logout\""), "{what}: no question: {}", r.text);
        assert!(!browser.cookies.contains_key(SSO_COOKIE), "{what}");
        assert!(!browser.is_signed_in(app).await, "{what}");
    }
    hosted.site.stack.teardown().await;
}
