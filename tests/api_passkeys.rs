//! Passkeys of a project's own accounts (auth.md "Phase B: passkeys"), with a device in software: which name they may
//! be bound to, who gives them another one, how an app adds them, lists them and takes them away, and who signs in
//! with one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/app.rs"]
mod app;
mod common;
#[path = "common/devices.rs"]
mod devices;
#[path = "common/two_projects.rs"]
mod two_projects;

use app::{NAME, OF_PR_7, PAGE, REDIRECTS, SHOP, Session, WAITING, WWW, id_of, refused};
use common::authenticator::{BACKUP_ELIGIBLE, PRESENT, Passkey, Says, VERIFIED, decode, encode};
use common::sign_in_host::{node, serve};
use common::stack::{APPS_DOMAIN, HOST, api_host};
use common::{Auth, Resp};
use data_encoding::HEXLOWER;
use devices::PAGES;
use futures_util::future::join_all;
use http::{Method, StatusCode};
use oxarium_backend::enduser::factors::MAX_PASSKEYS;
use oxarium_backend::enduser::flow::{Macs, runtime_key};
use oxarium_backend::enduser::passkeys::{Purpose, Question, Site as Bound};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use time::{Duration, OffsetDateTime};
use two_projects::{Answer, EMAIL, PASSWORD, Site, claims_of, site};
use uuid::Uuid;

/// The two halves of `registerPasskey`.
const ASK: &str = "/passkeys/registration/options";
const ADD: &str = "/passkeys/registration/verify";

/// The two halves of `signInWithPasskey`.
const ASK_ANYBODY: &str = "/passkeys/authentication/options";
const SIGN_IN: &str = "/passkeys/authentication/verify";

/// What the app hears of an answer that a page of another origin has asked for.
const ORIGIN: &str = "Credential verification failed: the page that asked is on none of the hostnames that may";

impl Site {
    async fn sql(&self, text: &str) {
        let mut admin = self.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(text.to_owned())).execute(&mut admin).await.unwrap();
    }

    /// Changes what Shop's settings say of passkeys.
    async fn set(&self, auth: &Auth, passkeys: Value) -> Resp {
        let body = json!({ "api_auth": { "passkeys": passkeys } });
        self.stack.app.patch(&format!("/v1/projects/{}/auth", self.a_id), auth, body).await
    }

    /// What they say.
    async fn settings(&self) -> Value {
        let r = self.stack.app.get(&format!("/v1/projects/{}/auth", self.a_id), &self.stack.owner.auth).await;
        r.assert(StatusCode::OK, "");
        r.body["api_auth"]["passkeys"].clone()
    }

    /// The owner signed in so many minutes ago.
    async fn signed_in_ago(&self, minutes: i32) {
        let update = "UPDATE sessions SET confirmed_at = now() - make_interval(mins => $2) WHERE account_id = $1";
        let update = sqlx::query(update).bind(self.stack.owner.account_id).bind(minutes);
        update.execute(&self.stack.app.owner_db).await.unwrap();
        self.stack.app.state.sessions.remove_where(|_| true);
    }

    /// Changes the control database where nobody tells the runtime.
    async fn silently(&self, text: &str) {
        let change = sqlx::query(sqlx::AssertSqlSafe(text.to_owned()));
        assert_eq!(change.execute(&self.stack.app.owner_db).await.unwrap().rows_affected(), 1, "{text}");
    }

    /// A question as the server asks it, so many seconds ago: whether its answer adds a passkey of `project` that is
    /// bound to `name`, and which session it is for.
    async fn question(
        &self,
        (project, name): (Option<Uuid>, &str),
        purpose: Purpose,
        session: Option<&str>,
        seconds: i64,
    ) -> Value {
        let macs = Macs::new(runtime_key(&self.stack.app.state).await.unwrap(), self.stack.owner.workspace_id);
        let whom = session.map(|id| Uuid::parse_str(id).unwrap().into_bytes());
        let site = Bound { project, name: name.to_owned(), origins: Vec::new() };
        let whom = whom.as_ref().map_or(&[][..], |id| &id[..]);
        let question = Question { site: &site, purpose, whom };
        let asked = question.ask(&macs, OffsetDateTime::now_utc() - Duration::seconds(seconds)).unwrap();
        json!({ "challenge_id": asked.id, "options": { "challenge": asked.text(), "rp": { "id": NAME },
                                                             "user": { "id": encode(b"whoever") } } })
    }

    /// Passkeys, and questions that were answered.
    async fn kept(&self) -> (i64, i64) {
        let passkeys = "SELECT count(*) FROM auth_private.factors WHERE kind = 'passkey'";
        let used = "SELECT count(*) FROM auth_private.challenges WHERE kind = 'webauthn'";
        (self.stack.scalar(passkeys).await, self.stack.scalar(used).await)
    }

    /// Sessions that there are.
    async fn sessions(&self) -> i64 {
        self.stack.scalar("SELECT count(*) FROM auth_private.sessions").await
    }

    /// A page of Shop's app, where nobody has signed in, calls its API.
    async fn page(&self, path: &str, body: Option<Value>) -> Answer {
        let (path, key) = (format!("/auth/v1{path}"), [("apikey", self.a.as_str())]);
        self.call(&api_host(&self.a), Method::POST, &path, &key, body).await
    }

    /// What the app gets for the browser of somebody who signs in.
    async fn asked(&self) -> Value {
        let r = self.page(ASK_ANYBODY, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// Hands in what a device has signed for it.
    async fn answer(&self, asked: &Value, signed: &Value) -> Answer {
        self.page(SIGN_IN, Some(said(asked, signed))).await
    }

    /// Both.
    async fn use_passkey(&self, device: &mut Passkey, says: &Says) -> Answer {
        let asked = self.asked().await;
        self.answer(&asked, &device.sign(&asked["options"], says)).await
    }

    /// The session that it opens.
    async fn entered(&self, device: &mut Passkey, says: &Says) -> Session<'_> {
        Session::of(self, "", &self.use_passkey(device, says).await)
    }

    /// Origins whose pages may not ask for the passkeys of Shop's accounts.
    fn elsewhere(&self) -> Vec<String> {
        let origins = [
            "http://app.shop.test",
            "https://app.shop.test:8443",
            "https://app.shop.test.",
            "https://shop.test",
            "https://evil.shop.test",
            "https://waiting.shop.test",
            "https://old.shop.test",
            "https://pr-7.shop.test",
            PAGES,
            "null",
        ];
        let api = format!("https://{}", api_host(&self.a));
        origins.into_iter().map(str::to_owned).chain([api]).collect()
    }

    /// What the owners of accounts have heard of their passkeys by mail.
    fn told(&self) -> Vec<String> {
        let mails = self.stack.app.state.mailer.captured();
        mails.into_iter().map(|mail| mail.subject).filter(|subject| subject.contains("passkey")).collect()
    }

    /// What the audit log says of the newest change of a project's settings.
    async fn audited(&self) -> Value {
        let newest =
            "SELECT metadata FROM audit_events WHERE action = 'auth.settings_updated' ORDER BY id DESC LIMIT 1";
        sqlx::query_scalar(newest).fetch_one(&self.stack.app.owner_db).await.unwrap()
    }
}

impl Session<'_> {
    /// What the app gets for the browser of somebody who adds a passkey.
    async fn asked(&self) -> Value {
        let r = self.post(ASK, json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// Hands in what a device has said to it.
    async fn add(&self, asked: &Value, credential: &Value) -> Answer {
        self.post(ADD, said(asked, credential)).await
    }

    /// Both: a new device, and the passkey that the account has of it.
    async fn new_passkey(&self) -> (Passkey, Uuid) {
        let asked = self.asked().await;
        let (device, made) = Passkey::create(&asked["options"], &Says::at(PAGE));
        let r = self.add(&asked, &made).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        (device, id_of(&r))
    }

    /// The account's passkeys, as its app lists them.
    async fn listed(&self) -> Vec<Value> {
        let r = self.call(Method::GET, "/passkeys", None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body.as_array().unwrap().clone()
    }
}

/// What a page sends back of what it was `asked`.
fn said(asked: &Value, credential: &Value) -> Value {
    json!({ "challenge_id": asked["challenge_id"], "credential": credential })
}

/// What an answer says of itself that does not fit, and what the app hears of it. It is for `other` than was asked.
fn unfit(says: &Says, other: &str) -> [(Says, &'static str); 5] {
    let client = |client: Value| says.clone().client(client);
    [
        (client(json!({ "crossOrigin": true })), "the page that asked stands in a frame of another origin"),
        (client(json!({ "topOrigin": PAGE })), "the page that asked stands in a frame of another origin"),
        (client(json!({ "type": other })), "the answer is for something else (adding a passkey, or signing in)"),
        (says.clone().name(SHOP), "the passkey is bound to another name"),
        (says.clone().flags(VERIFIED), "nobody was at the device"),
    ]
}

fn keys(object: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = object.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    keys
}

fn unbound(r: &Resp, code: &str, what: &str) {
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{what}: {}", r.text);
    let field = json!([{ "field": "api_auth.passkeys.rp_id", "code": code }]);
    assert_eq!(r.body["errors"], field, "{what}: {}", r.text);
}

/// The name is one of production's hostnames, or one above a domain of the project's. What the apps of other projects
/// are below too is none: each of them could ask for such a passkey.
#[tokio::test]
async fn the_name_is_of_the_projects_production() {
    let site = site().await;
    let (owner, ws) = (&site.stack.owner.auth, site.stack.owner.workspace_id);
    let developer = site.stack.app.add_member(owner, ws, "dev@example.com", "developer").await;
    assert_eq!(site.settings().await, json!({ "enabled": false, "rp_id": null, "rp_ids": [] }));
    let default = site.on_the_web().await;
    let hosts = json!([default, SHOP, WWW]);
    assert_eq!(site.settings().await, json!({ "enabled": false, "rp_id": null, "rp_ids": hosts }));

    unbound(&site.set(owner, json!({ "enabled": true })).await, "required", "on without a name");
    let of_preview = "SELECT r.label FROM service_runtimes r JOIN environments e ON e.id = r.environment_id \
                       WHERE r.project_id = $1 AND e.kind = 'preview'";
    let of_preview = sqlx::query_scalar::<_, String>(of_preview).bind(site.a_id).fetch_one(&site.stack.app.owner_db);
    let elsewhere = format!("{}.{APPS_DOMAIN}", of_preview.await.unwrap());
    for (name, code) in [
        ("", "invalid_format"),
        ("test", "invalid_format"),
        ("https://app.shop.test", "invalid_format"),
        ("app.shop.test:443", "invalid_format"),
        ("*.shop.test", "invalid_format"),
        (".shop.test", "invalid_format"),
        ("kaffee-m\u{fc}ller.test", "invalid_format"),
        ("203.0.113.5", "needs_domain"),
        ("web.203-0-113-5.nip.io", "needs_domain"),
        (APPS_DOMAIN, "reserved"),
        ("auth.example.test", "reserved"),
        ("example.test", "reserved"),
        ("shop.example.test", "not_a_hostname"),
        ("hop.test", "not_a_hostname"),
        ("a.app.shop.test", "not_a_hostname"),
        (WAITING, "not_a_hostname"),
        (REDIRECTS, "not_a_hostname"),
        (OF_PR_7, "not_a_hostname"),
        (elsewhere.as_str(), "not_a_hostname"),
    ] {
        unbound(&site.set(owner, json!({ "enabled": true, "rp_id": name })).await, code, name);
    }
    assert_eq!(site.settings().await, json!({ "enabled": false, "rp_id": null, "rp_ids": hosts }));

    // The first name needs nothing more, nor does another one while nobody has a passkey.
    site.signed_in_ago(11).await;
    let r = site.set(owner, json!({ "enabled": true, "rp_id": " Shop.Test " })).await;
    r.assert(StatusCode::OK, "");
    let settings = json!({ "enabled": true, "rp_id": "shop.test", "rp_ids": hosts });
    assert_eq!(r.body["api_auth"]["passkeys"], settings, "above two domains, in small letters");
    assert_eq!(site.settings().await, settings);
    assert_eq!(site.audited().await["api_auth"]["passkeys"], json!({ "enabled": true, "rp_id": "shop.test" }));
    for name in [WWW, default.as_str()] {
        let r = site.set(owner, json!({ "rp_id": name })).await;
        r.assert(StatusCode::OK, "");
        let settings = json!({ "enabled": true, "rp_id": name, "rp_ids": hosts, "stopped": 0 });
        assert_eq!(r.body["api_auth"]["passkeys"], settings, "{name}");
    }

    // Whoever sends the settings back as they are changes nothing, also when the hostname is gone.
    let gone = "DELETE FROM service_runtimes WHERE project_id = $1";
    sqlx::query(gone).bind(site.a_id).execute(&site.stack.app.owner_db).await.unwrap();
    let r = site.set(owner, json!({ "enabled": false, "rp_id": default })).await;
    r.assert(StatusCode::OK, "");
    let settings = json!({ "enabled": false, "rp_id": default, "rp_ids": [SHOP, WWW] });
    assert_eq!(r.body["api_auth"]["passkeys"], settings);

    // It is an admin's setting, like the others of the API.
    site.set(&developer.auth, json!({ "enabled": true })).await.assert(StatusCode::FORBIDDEN, "forbidden");
    site.stack.teardown().await;
}

/// Passkeys of the name before open nothing under another one. So while there are some, it takes a recent sign-in, and
/// for a token somebody's approval; both say how many.
#[tokio::test]
async fn another_name_stops_the_passkeys_that_there_are() {
    let site = site().await;
    let (app, owner, ws) = (&site.stack.app, &site.stack.owner.auth, site.stack.owner.workspace_id);
    let (_, token) = app.create_token(owner, ws, &["auth:read", "auth:write"], None).await;
    site.on_the_web().await;
    site.set(owner, json!({ "enabled": true, "rp_id": SHOP })).await.assert(StatusCode::OK, "");
    let says = Says::at("https://app.shop.test");
    let ana = site.person().await;
    for project in [Some(site.a_id), Some(site.a_id), Some(site.b_id), None] {
        site.passkey(ana, project, &says).await;
    }
    site.sql(&format!("UPDATE auth_private.factors SET rp_id = '{SHOP}'")).await;

    site.signed_in_ago(11).await;
    let before = site.settings().await;
    let r = site.set(owner, json!({ "rp_id": WWW })).await;
    r.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");
    unbound(&site.set(owner, json!({ "rp_id": "elsewhere.test" })).await, "not_a_hostname", "no need to ask");
    assert_eq!(site.settings().await, before);
    // Neither the switch nor the same name stops one.
    for on in [false, true] {
        site.set(owner, json!({ "enabled": on, "rp_id": SHOP })).await.assert(StatusCode::OK, "");
    }

    site.signed_in_ago(1).await;
    let r = site.set(owner, json!({ "rp_id": WWW })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["api_auth"]["passkeys"]["stopped"], 2, "Shop's: {}", r.text);
    assert_eq!(
        site.audited().await["api_auth"]["passkeys"],
        json!({ "enabled": true, "rp_id": WWW, "stopped": 2 }),
        "written down"
    );
    // The one before comes back. Nobody has a passkey of the present one.
    site.signed_in_ago(11).await;
    let r = site.set(owner, json!({ "rp_id": SHOP })).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["api_auth"]["passkeys"]["stopped"], 0, "{}", r.text);

    // A token asks, for this and nothing else, and somebody who signed in lately approves.
    unbound(&site.set(&token, json!({ "rp_id": WWW, "enabled": true })).await, "not_alone", "with the switch");
    let r = site.set(&token, json!({ "rp_id": WWW })).await;
    assert_eq!((r.status, &r.body["action"]), (StatusCode::ACCEPTED, &json!("auth.passkeys")), "{}", r.text);
    let detail = "2 passkeys stop working: Shop binds its passkeys to www.shop.test instead of app.shop.test";
    assert_eq!(r.body["resource"]["detail"], detail);
    assert_eq!(site.settings().await, before, "nothing yet");
    let approve = format!("/v1/approvals/{}/approve", r.id_at("/id"));
    let late = site.set(&token, json!({ "rp_id": "shop.test" })).await;
    let late = format!("/v1/approvals/{}/approve", late.id_at("/id"));
    app.post_empty(&approve, owner).await.assert(StatusCode::FORBIDDEN, "recent_sign_in_required");
    site.signed_in_ago(1).await;
    let r = app.post_empty(&approve, owner).await;
    assert_eq!((r.status, &r.body["status"]), (StatusCode::OK, &json!("approved")), "{}", r.text);
    assert_eq!(site.settings().await["rp_id"], WWW);
    let audited = site.audited().await;
    assert_eq!(audited["api_auth"]["passkeys"]["stopped"], 2, "{audited}");
    assert!(approve.contains(audited["approval_id"].as_str().unwrap()), "{audited}");
    assert_eq!(audited["requested_by"]["type"], "token", "{audited}");

    // What was asked for in place of the other name is not done in place of this one.
    app.post_empty(&late, owner).await.assert(StatusCode::CONFLICT, "conflict");
    assert_eq!(site.settings().await["rp_id"], WWW);
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ the account's own

/// `registerPasskey`, `passkey.list`, `passkey.update` and `passkey.delete` as supabase-js makes them: what the device
/// is told, what the app gets and what the owner hears. A passkey guards nothing: the session stays what it was.
#[tokio::test]
async fn an_app_adds_names_and_removes_passkeys() {
    let site = site().await;
    let owner = &site.stack.owner.auth;
    let mut session = Session::new(&site).await;
    let served = async || {
        let key = [("apikey", site.a.as_str())];
        site.call(&api_host(&site.a), Method::GET, "/auth/v1/settings", &key, None).await.body["passkeys_enabled"]
            .clone()
    };
    assert_eq!(served().await, false);
    assert_eq!(refused(&session.post(ASK, json!({})).await), "404 passkey_disabled");
    site.on_the_web().await;
    site.set(owner, json!({ "enabled": true, "rp_id": NAME })).await.assert(StatusCode::OK, "");
    assert_eq!(served().await, true);
    assert_eq!(session.listed().await, Vec::<Value>::new());

    let r = session.post(ASK, json!({})).await;
    assert_eq!((r.status, r.headers["cache-control"].to_str().unwrap()), (StatusCode::OK, "no-store"), "{}", r.text);
    let asked = r.body;
    assert_eq!(keys(&asked), ["challenge_id", "expires_at", "options"]);
    let left = asked["expires_at"].as_i64().unwrap() - OffsetDateTime::now_utc().unix_timestamp();
    assert!((290..=300).contains(&left), "{asked}");
    let options = &asked["options"];
    assert_eq!(options["rp"], json!({ "id": NAME, "name": "Shop" }));
    let account = claims_of(&session.access)["sub"].as_str().unwrap().to_owned();
    assert_eq!(decode(&options["user"]["id"]), account.into_bytes());
    assert_eq!((&options["user"]["name"], &options["user"]["displayName"]), (&json!(EMAIL), &json!(EMAIL)));
    assert_eq!((options.get("excludeCredentials"), &options["attestation"]), (None, &json!("none")));
    assert_eq!(options["authenticatorSelection"]["userVerification"], "preferred");
    assert_eq!(site.kept().await, (0, 0), "asking writes nothing");

    let (phone, made) = Passkey::create(options, &Says::at(PAGE));
    let r = session.add(&asked, &made).await;
    assert_eq!((r.status, keys(&r.body)), (StatusCode::OK, vec!["created_at", "friendly_name", "id"]), "{}", r.text);
    let first = r.body;
    assert_eq!(first["friendly_name"], "Passkey");
    assert_eq!(session.listed().await, std::slice::from_ref(&first), "as it was shown, and without a last use");

    // The second comes from another page, and its device says which one it is.
    let r = session.call(Method::PUT, "/user", Some(json!({ "data": { "name": "Ana B." } }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let asked = session.asked().await;
    assert_eq!(asked["options"]["user"]["displayName"], "Ana B.");
    let known = json!([{ "type": "public-key", "id": encode(&phone.id), "transports": ["internal", "hybrid"] }]);
    assert_eq!(asked["options"]["excludeCredentials"], known);
    let google = Uuid::from_u128(0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4);
    let says = Says { aaguid: google, ..Says::at("https://www.shop.test") };
    let r = session.add(&asked, &Passkey::create(&asked["options"], &says).1).await;
    assert_eq!((r.status, &r.body["friendly_name"]), (StatusCode::OK, &json!("Google Password Manager")), "{}", r.text);
    let second = r.body;
    assert_eq!(session.listed().await, [first.clone(), second.clone()]);

    // 120 characters of any script.
    let path = format!("/passkeys/{}", second["id"].as_str().unwrap());
    let longest = "\u{1F600}".repeat(120);
    for name in [longest.as_str(), " Blue <key> "] {
        let r = session.call(Method::PATCH, &path, Some(json!({ "friendly_name": name }))).await;
        let mut named = second.clone();
        named["friendly_name"] = json!(name);
        assert_eq!((r.status, &r.body), (StatusCode::OK, &named), "{}", r.text);
    }
    let long = format!("{longest}!");
    for body in [
        json!({}),
        json!({ "friendly_name": "" }),
        json!({ "friendly_name": long }),
        json!({ "friendly_name": "a\nb" }),
    ] {
        let r = session.call(Method::PATCH, &path, Some(body.clone())).await;
        assert_eq!(refused(&r), "400 validation_failed", "{body}");
    }
    let r = session.call(Method::PATCH, &path, Some(json!({ "friendly_name": 7 }))).await;
    assert_eq!(refused(&r), "400 bad_json");
    assert_eq!(session.listed().await[1]["friendly_name"], " Blue <key> ");

    let r = session.call(Method::DELETE, &format!("/passkeys/{}", first["id"].as_str().unwrap()), None).await;
    assert_eq!((r.status, r.text.as_str()), (StatusCode::NO_CONTENT, ""));
    let left: Vec<Value> = session.listed().await.into_iter().map(|passkey| passkey["id"].clone()).collect();
    assert_eq!(left, [second["id"].clone()]);
    assert_eq!(session.user().await.get("factors"), None, "none is a factor");
    assert_eq!(session.refresh().await.status, StatusCode::OK);
    assert_eq!(session.level(), "aal1 password");
    let added = "A passkey was added to your Shop account";
    assert_eq!(site.told(), [added, added, "A passkey was removed from your Shop account"]);
    let events = "SELECT string_agg(concat_ws(' ', kind, data ->> 'way', data ->> 'by'), ', ' ORDER BY at) \
                    FROM auth_private.account_events WHERE kind LIKE 'way%'";
    let told = "way_added passkey user, way_added passkey user, way_removed passkey user";
    assert_eq!(site.stack.text(events.to_owned()).await, told);
    site.stack.teardown().await;
}

/// An answer adds one passkey, once, for the session that was asked and from a page of the project's app. Nothing is
/// written of any other, and the app is told what does not fit.
#[tokio::test]
async fn a_passkey_is_added_once_and_from_the_projects_own_pages() {
    let site = Site::with_passkeys().await;
    let (session, other) = (Session::new(&site).await, Session::new(&site).await);
    let (asked, theirs) = (session.asked().await, other.asked().await);
    let (says, id) = (Says::at(PAGE), session.id());
    let shop = (Some(site.a_id), NAME);
    let question = async |place, purpose, seconds| site.question(place, purpose, Some(&id), seconds).await;
    let made = |asked: &Value, says: &Says| Passkey::create(&asked["options"], says).1;
    let mixed = json!({ "challenge_id": theirs["challenge_id"], "options": asked["options"] });
    let nobodys = Says { client: json!({ "challenge": encode(&[7; 40]) }), ..says.clone() };
    let unknown = "400 webauthn_challenge_not_found";
    for (what, asked, refusal) in [
        ("another session was asked", theirs.clone(), unknown),
        ("two questions", mixed, unknown),
        ("asked to sign in", question(shop, Purpose::SignIn, 0).await, unknown),
        ("another project's", question((Some(site.b_id), NAME), Purpose::Add, 0).await, unknown),
        ("the pages'", question((None, NAME), Purpose::Add, 0).await, unknown),
        ("of another name", question((Some(site.a_id), WWW), Purpose::Add, 0).await, unknown),
        ("five minutes later", question(shop, Purpose::Add, 300).await, "400 webauthn_challenge_expired"),
    ] {
        let r = session.add(&asked, &made(&asked, &says)).await;
        assert_eq!(refused(&r), refusal, "{what}: {}", r.text);
    }
    assert_eq!(refused(&session.add(&asked, &made(&asked, &nobodys)).await), unknown, "nobody asked");

    for origin in site.elsewhere() {
        let r = session.add(&asked, &made(&asked, &Says::at(&origin))).await;
        assert_eq!(refused(&r), "400 webauthn_verification_failed", "{origin}");
        assert_eq!(r.body["message"], ORIGIN, "{origin}");
    }
    for (says, why) in unfit(&says, "webauthn.get") {
        let r = session.add(&asked, &made(&asked, &says)).await;
        assert_eq!(refused(&r), "400 webauthn_verification_failed", "{why}");
        assert_eq!(r.body["message"], format!("Credential verification failed: {why}"));
    }
    let (id, credential) = (&asked["challenge_id"], made(&asked, &says));
    for (body, refusal, msg) in [
        (json!({ "credential": credential }), "400 validation_failed", "challenge_id is required"),
        (json!({ "challenge_id": id }), "400 validation_failed", "credential is required"),
        (
            json!({ "challenge_id": "mine", "credential": credential }),
            "400 validation_failed",
            "challenge_id must be a valid UUID",
        ),
        (json!([]), "400 bad_json", "Could not parse request body as JSON: "),
        (
            json!({ "challenge_id": id, "credential": {} }),
            "400 webauthn_verification_failed",
            "Invalid credential response: ",
        ),
    ] {
        for half in [ADD, SIGN_IN] {
            let r = session.post(half, body.clone()).await;
            assert_eq!(refused(&r), refusal, "{half}: {msg}");
            assert!(r.body["message"].as_str().unwrap().starts_with(msg), "{half}: {msg}: {}", r.text);
        }
    }
    assert_eq!(site.kept().await, (0, 0));

    // The same answer more than once, also at the same moment, is one passkey.
    let slow = question(shop, Purpose::Add, 290).await;
    let answer = made(&slow, &says);
    let answers = join_all((0..4).map(|_| session.add(&slow, &answer))).await;
    let count = |said: &str| answers.iter().map(refused).filter(|answer| answer.starts_with(said)).count();
    assert_eq!((count("200 "), count(unknown), site.kept().await), (1, 3, (1, 1)));
    assert_eq!(refused(&session.add(&slow, &made(&slow, &says)).await), unknown, "another device, late");
    assert_eq!((site.kept().await, site.told().len()), ((1, 1), 1));
    site.stack.teardown().await;
}

/// A hostname that the project has given away, passkeys that somebody has switched off or bound to another name: no
/// page adds a passkey or signs anybody in from that moment on, whatever the runtime remembers.
#[tokio::test]
async fn what_is_taken_away_counts_for_nothing_at_once() {
    let site = site().await;
    let (owner, default) = (&site.stack.owner.auth, site.on_the_web().await);
    let session = Session::new(&site).await;
    let away = "400 webauthn_verification_failed";
    let production = format!(
        "WHERE environment_id IN (SELECT id FROM environments WHERE project_id = '{}' AND kind = 'production')",
        site.a_id
    );
    let domain = format!("UPDATE domains SET status = 'active', redirect_to = NULL WHERE hostname = '{SHOP}'");
    let settings = format!("WHERE project_id = '{}'", site.a_id);
    let here = format!("UPDATE project_auth SET passkeys = true, passkeys_rp_id = '{NAME}' {settings}");
    let own = format!("https://{default}");
    let taken = [
        (NAME, PAGE, format!("UPDATE domains SET status = 'issuing' WHERE hostname = '{SHOP}'"), domain.clone(), away),
        (NAME, PAGE, format!("UPDATE domains SET redirect_to = '{WWW}' WHERE hostname = '{SHOP}'"), domain, away),
        (
            NAME,
            PAGE,
            format!("UPDATE project_auth SET passkeys = false {settings}"),
            here.clone(),
            "404 passkey_disabled",
        ),
        (
            NAME,
            PAGE,
            format!("UPDATE project_auth SET passkeys_rp_id = '{WWW}' {settings}"),
            here,
            "404 passkey_disabled",
        ),
        (
            default.as_str(),
            own.as_str(),
            format!("UPDATE service_runtimes SET public = false {production}"),
            format!("UPDATE service_runtimes SET public = true {production}"),
            away,
        ),
    ];
    for (n, (name, page, away, back, refusal)) in (0..).zip(taken) {
        site.set(owner, json!({ "enabled": true, "rp_id": name })).await.assert(StatusCode::OK, "");
        let says = Says::at(page);
        let asked = session.asked().await;
        let (mut device, made) = Passkey::create(&asked["options"], &says);
        assert_eq!(session.add(&asked, &made).await.status, StatusCode::OK, "{name}");
        let (adding, entering) = (session.asked().await, site.asked().await);
        let made = Passkey::create(&adding["options"], &says).1;
        let signed = device.sign(&entering["options"], &says);
        site.silently(&away).await;
        assert_eq!(refused(&session.add(&adding, &made).await), refusal, "{away}");
        assert_eq!(refused(&site.answer(&entering, &signed).await), refusal, "{away}");
        assert_eq!(site.kept().await, (2 * n + 1, 3 * n + 1), "{away}");
        site.silently(&back).await;
        site.stack.app.state.enduser.forget_workspace(site.stack.owner.workspace_id);
        assert_eq!(session.add(&adding, &made).await.status, StatusCode::OK, "{back}");
        assert_eq!(site.answer(&entering, &signed).await.status, StatusCode::OK, "{back}");
    }
    site.stack.teardown().await;
}

/// Whoever knows only the first step of an account with a second one changes nothing of its passkeys, and where the
/// project asks for a recent proof neither does an old sign-in. Guests have none, and there are ten at most.
#[tokio::test]
async fn passkeys_are_changed_by_whoever_may_change_the_ways_in() {
    let site = Site::with_passkeys().await;
    let says = Says::at(PAGE);
    let session = Session::new(&site).await;
    let (_, id) = session.new_passkey().await;
    let own = format!("/passkeys/{id}");
    let asked = session.asked().await;
    let answer = Passkey::create(&asked["options"], &says).1;
    let calls = [
        (Method::POST, ASK, json!({})),
        (Method::POST, ADD, json!({ "challenge_id": asked["challenge_id"], "credential": answer })),
        (Method::DELETE, own.as_str(), json!(null)),
    ];
    let set = async |api_auth: Value| {
        let path = format!("/v1/projects/{}/auth", site.a_id);
        let body = json!({ "api_auth": api_auth });
        site.stack.app.patch(&path, &site.stack.owner.auth, body).await.assert(StatusCode::OK, "");
    };
    let every = async |session: &Session<'_>, refusal: &str| {
        for (method, path, body) in &calls {
            let r = session.call(method.clone(), path, Some(body.clone())).await;
            assert_eq!(refused(&r), refusal, "{method} {path}: {}", r.text);
        }
        assert_eq!(site.kept().await, (1, 1), "{refusal}");
    };

    set(json!({ "secure_password_change": true })).await;
    site.sql("UPDATE auth_private.sessions SET auth_time = auth_time - interval '11 minutes'").await;
    every(&session, "400 reauthentication_needed").await;
    set(json!({ "secure_password_change": false })).await;
    site.authenticator_app(Some(site.a_id)).await;
    every(&session, "403 insufficient_aal").await;
    // Names are no way in.
    let r = session.call(Method::PATCH, &own, Some(json!({ "friendly_name": "mine" }))).await;
    assert_eq!((r.status, &session.listed().await[0]["friendly_name"]), (StatusCode::OK, &json!("mine")), "{}", r.text);
    site.sql("DELETE FROM auth_private.factors WHERE kind = 'totp'").await;

    set(json!({ "anonymous": true })).await;
    let key = [("apikey", site.a.as_str())];
    let signup = Some(json!({ "data": {} }));
    let guest = site.call(&api_host(&site.a), Method::POST, "/auth/v1/signup", &key, signup).await;
    let guest = Session::of(&site, "", &guest);
    assert_eq!(refused(&guest.post(ASK, json!({})).await), "403 no_authorization");
    let asked = site.question((Some(site.a_id), NAME), Purpose::Add, Some(&guest.id()), 0).await;
    let r = guest.add(&asked, &Passkey::create(&asked["options"], &says).1).await;
    assert_eq!(refused(&r), "403 no_authorization");

    // Those of a name from before do not count, and are shown still.
    let ana = site.person().await;
    for _ in 1..MAX_PASSKEYS {
        site.passkey(ana, Some(site.a_id), &says).await;
    }
    let named = format!("UPDATE auth_private.factors SET rp_id = '{NAME}'");
    site.sql(&named).await;
    let asked = site.question((Some(site.a_id), NAME), Purpose::Add, Some(&session.id()), 0).await;
    let answer = Passkey::create(&asked["options"], &says).1;
    for r in [session.post(ASK, json!({})).await, session.add(&asked, &answer).await] {
        assert_eq!(refused(&r), "422 too_many_passkeys");
    }
    site.sql(&format!("UPDATE auth_private.factors SET rp_id = 'old.test' WHERE id = '{id}'")).await;
    assert_eq!(session.add(&asked, &answer).await.status, StatusCode::OK);
    assert_eq!(session.listed().await.len(), MAX_PASSKEYS + 1);

    // A ban, and a session that is over.
    let calls: [(Method, &str, Option<Value>); 4] = [
        (Method::GET, "/passkeys", None),
        (Method::POST, ASK, None),
        (Method::PATCH, &own, Some(json!({ "friendly_name": "yours" }))),
        (Method::DELETE, &own, None),
    ];
    let every = async |refusal: &str| {
        for (method, path, body) in &calls {
            assert_eq!(refused(&session.call(method.clone(), path, body.clone()).await), refusal, "{method} {path}");
        }
    };
    site.sql("UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day'").await;
    every("403 user_banned").await;
    site.sql("UPDATE auth.users SET status = 'active', banned_until = NULL").await;
    site.sql("UPDATE auth_private.sessions SET expires_at = now()").await;
    every("403 session_not_found").await;
    let left = "SELECT count(*) FROM auth_private.factors WHERE kind = 'passkey' AND name <> 'yours'";
    assert_eq!(site.stack.scalar(left).await, 11);
    site.stack.teardown().await;
}

/// An app sees and changes its own accounts' passkeys: not the person's, which open the sign-in pages, nor those of
/// another project or of somebody else, whose ids say nothing. At a preview there are none.
#[tokio::test]
async fn nobody_elses_passkey_is_there() {
    let site = Site::with_passkeys().await;
    let (session, says, bound) = (Session::new(&site).await, Says::at(PAGE), Says::at(PAGE).name(NAME));
    let (ana, bo) = (site.person().await, site.stack.account(site.a_id, "bo@example.test").await);
    let of_bo = site.passkey(bo, Some(site.a_id), &bound).await;
    for project in [None, Some(site.b_id)] {
        site.passkey(ana, project, &says).await;
    }
    let ids = "SELECT string_agg(id::text, ' ') FROM auth_private.factors";
    let ids = site.stack.text(ids.to_owned()).await;
    assert_eq!(session.listed().await, Vec::<Value>::new());
    let nobody = Uuid::now_v7().to_string();
    let mut answers = BTreeSet::new();
    for id in ids.split(' ').chain([nobody.as_str(), "mine"]) {
        let path = format!("/passkeys/{id}");
        for (method, body) in [(Method::PATCH, Some(json!({ "friendly_name": "mine" }))), (Method::DELETE, None)] {
            let r = session.call(method, &path, body).await;
            assert_eq!(refused(&r), "404 validation_failed", "{id}");
            answers.insert(r.text);
        }
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    let left = "SELECT string_agg(DISTINCT name, ' ') || count(*) FROM auth_private.factors";
    assert_eq!(site.stack.text(left.to_owned()).await, "Phone3");

    // A device's word that it has made what somebody has already is not taken. One of another project is another one.
    let (mine, _) = session.new_passkey().await;
    for (passkey, whose) in [(&mine, "theirs"), (&of_bo, "Bo's")] {
        let asked = session.asked().await;
        let r = session.add(&asked, &passkey.made(&asked["options"], &says)).await;
        assert_eq!(refused(&r), "422 webauthn_credential_exists", "{whose}");
    }
    assert_eq!(site.kept().await, (4, 1), "a refused one uses up nothing");
    let elsewhere = site.passkey(ana, Some(site.b_id), &bound).await;
    let asked = session.asked().await;
    let r = session.add(&asked, &elsewhere.made(&asked["options"], &says)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    let visitor = Session::at(&site, "/preview/pr-7").await;
    let own = format!("/passkeys/{}", session.listed().await[0]["id"].as_str().unwrap());
    for (method, path) in [
        (Method::GET, "/passkeys"),
        (Method::POST, ASK),
        (Method::POST, ADD),
        (Method::PATCH, own.as_str()),
        (Method::DELETE, own.as_str()),
        (Method::POST, ASK_ANYBODY),
        (Method::POST, SIGN_IN),
    ] {
        let r = visitor.call(method.clone(), path, Some(json!({}))).await;
        assert_eq!(refused(&r), "404 passkey_disabled", "{method} {path}");
    }
    let key = [("apikey", site.a.as_str())];
    let r = site.call(&api_host(&site.a), Method::GET, "/preview/pr-7/auth/v1/settings", &key, None).await;
    assert_eq!((r.status, &r.body["passkeys_enabled"]), (StatusCode::OK, &json!(false)), "{}", r.text);
    assert_eq!(site.kept().await, (6, 2));
    // Whether there are any comes before the question who asks.
    for (project, refusal) in [(&site.a, "403 bad_jwt"), (&site.b, "404 passkey_disabled")] {
        let key = [("apikey", project.as_str())];
        let r = site.call(&api_host(project), Method::GET, "/auth/v1/passkeys", &key, None).await;
        assert_eq!(refused(&r), refusal);
    }
    site.stack.teardown().await;
}

/// `admin.passkey.listPasskeys` and `admin.passkey.deletePasskey`: a project's server sees the passkeys of its own
/// accounts as their owners do and takes one away, also while the project has them off. Every session of the account in
/// this project ends with it, and its owner hears of it.
#[tokio::test]
async fn a_key_sees_the_passkeys_of_its_accounts_and_takes_them_away() {
    let site = Site::with_passkeys().await;
    let (mut owner, says) = (Session::new(&site).await, Says::at(PAGE));
    let account = claims_of(&owner.access)["sub"].as_str().unwrap().to_owned();
    let list = async || {
        let r = site.by_key(Method::GET, &format!("{account}/passkeys")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body.as_array().unwrap().clone()
    };
    let remove = async |id: &str| site.by_key(Method::DELETE, &format!("{account}/passkeys/{id}")).await;
    assert_eq!(list().await, Vec::<Value>::new());
    let (mut phone, id) = owner.new_passkey().await;
    let (_, tablet) = owner.new_passkey().await;
    let mut waiting = site.entered(&mut phone, &says).await;
    let listed = list().await;
    assert_eq!(listed, owner.listed().await);
    assert_eq!((listed.len(), listed[0]["last_used_at"].is_string()), (2, true), "{listed:?}");

    // Somebody else's, the account's in another project, the person's, and what is none. Then whom this project does
    // not have.
    let (ana, bo) = (site.person().await, site.stack.account(site.a_id, "bo@example.test").await);
    for (whose, project) in [(bo, Some(site.a_id)), (ana, Some(site.b_id)), (ana, None)] {
        site.passkey(whose, project, &says).await;
    }
    let ids = "SELECT string_agg(id::text, ' ') FROM auth_private.factors WHERE name = 'Phone'";
    let (ids, nobody) = (site.stack.text(ids.to_owned()).await, Uuid::now_v7().to_string());
    let mut answers = BTreeSet::new();
    for id in ids.split(' ').chain([nobody.as_str(), "mine"]) {
        let r = remove(id).await;
        assert_eq!(refused(&r), "404 validation_failed", "{id}");
        answers.insert(r.text);
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    let blogs = site.stack.account(site.b_id, "cy@example.test").await.to_string();
    for (whose, refusal) in [(blogs.as_str(), "404 user_not_found"), ("me", "404 validation_failed")] {
        for (method, path) in [(Method::GET, String::new()), (Method::DELETE, format!("/{id}"))] {
            let r = site.by_key(method.clone(), &format!("{whose}/passkeys{path}")).await;
            assert_eq!(refused(&r), refusal, "{method} {whose}");
        }
    }
    assert_eq!((list().await, site.kept().await.0), (listed, 5));

    site.set(&site.stack.owner.auth, json!({ "enabled": false })).await.assert(StatusCode::OK, "");
    assert_eq!(refused(&owner.call(Method::GET, "/passkeys", None).await), "404 passkey_disabled");
    let elsewhere = site.sign_in(&site.b, "").await;
    let r = remove(&id.to_string()).await;
    assert_eq!((r.status, r.text.as_str()), (StatusCode::NO_CONTENT, ""));
    assert_eq!(refused(&remove(&id.to_string()).await), "404 validation_failed", "it is gone");
    let left: Vec<Value> = list().await.into_iter().map(|passkey| passkey["id"].clone()).collect();
    assert_eq!(left, [json!(tablet)]);
    for session in [&mut owner, &mut waiting] {
        assert_eq!(refused(&site.get_user(&site.a, "", &session.access).await), "403 session_not_found");
        assert_eq!(refused(&session.refresh().await), "400 refresh_token_not_found");
    }
    let r = site.refresh(&site.b, "", elsewhere.body["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "another project's go on: {}", r.text);
    let added = "A passkey was added to your Shop account";
    assert_eq!(site.told(), [added, added, "A passkey was removed from your Shop account"]);
    assert_eq!(site.events("way_removed").await, "way_removed passkey key");
    let removed = (account.clone(), json!({ "fields": [], "kinds": ["passkey"] }));
    assert_eq!(site.relayed("auth.factor_deleted", 1).await, [removed]);

    site.set(&site.stack.owner.auth, json!({ "enabled": true })).await.assert(StatusCode::OK, "");
    let r = site.use_passkey(&mut phone, &says).await;
    assert_eq!(refused(&r), "400 webauthn_verification_failed", "{}", r.text);
    site.stack.teardown().await;
}

/// A new password ends no passkey, whether the account's owner has set it or a key: the mail about it says how many
/// still sign in, and where they can be removed.
#[tokio::test]
async fn the_mail_about_a_new_password_counts_the_accounts_passkeys() {
    const NEW: &str = "violet lantern orbit";
    let site = Site::with_passkeys().await;
    let ana = site.person().await;
    let passkey = async |project, name: &str| site.passkey(ana, project, &Says::at(PAGE).name(name)).await;
    // What opens another project, the sign-in pages, or nothing since the name is another one.
    for (project, name) in [(Some(site.b_id), NAME), (None, HOST), (Some(site.a_id), "old.test")] {
        passkey(project, name).await;
    }
    let mailed = || {
        let mails = site.stack.app.state.mailer.captured().into_iter();
        let texts = mails.filter(|mail| mail.subject == "Your password for Shop was changed").map(|mail| mail.text);
        texts.collect::<Vec<_>>()
    };
    let session = Session::new(&site).await;
    let change = async |n: usize| {
        let r = session.call(Method::PUT, "/user", Some(json!({ "password": format!("{NEW} {n}") }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let mails = mailed();
        assert_eq!(mails.len(), n, "{mails:?}");
        mails[n - 1].clone()
    };
    let told = change(1).await;
    assert!(!told.contains("passkey") && !told.contains("/account"), "{told}");
    assert!(told.contains("If that was not you, open this page and press the button there."), "{told}");
    passkey(Some(site.a_id), NAME).await;
    let one = "A passkey still signs in to your account. If it is not yours, remove it in Shop or ask its support.";
    let told = change(2).await;
    assert!(told.contains(one), "{told}");
    site.set(&site.stack.owner.auth, json!({ "enabled": false })).await.assert(StatusCode::OK, "");
    let told = change(3).await;
    assert!(!told.contains("passkey"), "switched off they open nothing: {told}");
    site.set(&site.stack.owner.auth, json!({ "enabled": true })).await.assert(StatusCode::OK, "");

    passkey(Some(site.a_id), NAME).await;
    let (path, key) = (format!("/auth/v1/admin/users/{ana}"), [("apikey", site.a_secret.as_str())]);
    let body = Some(json!({ "password": format!("{NEW} 4") }));
    let r = site.call(&api_host(&site.a), Method::PUT, &path, &key, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let two = "2 passkeys still sign in to your account. If one of them is not yours, remove it in Shop or ask its";
    let mails = mailed();
    assert!(mails.len() == 4 && mails[3].contains(two), "{mails:?}");
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ signing in

/// `signInWithPasskey` as supabase-js makes it: the question names nobody, and the answer to it is a session like any
/// other. Neither a closed project nor a consent that was withdrawn keeps the owner of an account out.
#[tokio::test]
async fn an_app_signs_in_with_a_passkey() {
    let site = Site::with_passkeys().await;
    let session = Session::new(&site).await;
    let (mut phone, id) = session.new_passkey().await;
    assert_eq!(session.listed().await[0].get("last_used_at"), None);
    let written = async || (site.kept().await, site.sessions().await);
    let before = written().await;

    let captcha = json!({ "gotrue_meta_security": { "captcha_token": "none" } });
    let r = site.page(ASK_ANYBODY, Some(captcha)).await;
    assert_eq!((r.status, r.headers["cache-control"].to_str().unwrap()), (StatusCode::OK, "no-store"), "{}", r.text);
    let asked = r.body;
    assert_eq!(keys(&asked), ["challenge_id", "expires_at", "options"]);
    let left = asked["expires_at"].as_i64().unwrap() - OffsetDateTime::now_utc().unix_timestamp();
    assert!((290..=300).contains(&left), "{asked}");
    let options = json!({
        "challenge": asked["options"]["challenge"], "timeout": 300_000, "rpId": NAME,
        "userVerification": "preferred",
    });
    assert_eq!(asked["options"], options);
    for _ in 0..50 {
        site.asked().await;
    }
    assert_eq!(written().await, before, "asking writes nothing");

    let r = site.answer(&asked, &phone.sign(&asked["options"], &Says::at(PAGE))).await;
    assert_eq!((r.status, r.headers["cache-control"].to_str().unwrap()), (StatusCode::OK, "no-store"), "{}", r.text);
    let parts = ["access_token", "expires_at", "expires_in", "refresh_token", "token_type", "user"];
    assert_eq!(keys(&r.body), parts);
    let mut entered = Session::of(&site, "", &r);
    let account = claims_of(&session.access)["sub"].clone();
    assert_eq!((&claims_of(&entered.access)["sub"], &r.body["user"]["id"]), (&account, &account));
    assert_ne!(entered.id(), session.id());
    assert_eq!(entered.level(), "aal2 passkey");
    assert_eq!((entered.refresh().await.status, entered.level().as_str()), (StatusCode::OK, "aal2 passkey"));
    assert_eq!(entered.user().await["id"], account);
    let listed = entered.listed().await;
    assert_eq!((listed.len(), &listed[0]["id"]), (1, &json!(id)));
    assert!(listed[0]["last_used_at"].is_string(), "{listed:?}");
    assert_eq!(written().await, ((1, before.0.1 + 1), before.1 + 1));

    let settings = format!("/v1/projects/{}/auth", site.a_id);
    let closed = json!({ "api_auth": { "signup": "closed" } });
    site.stack.app.patch(&settings, &site.stack.owner.auth, closed).await.assert(StatusCode::OK, "");
    site.sql("UPDATE auth.consents SET withdrawn_at = now()").await;
    let r = site.use_passkey(&mut phone, &Says::at("https://www.shop.test")).await;
    assert_eq!((r.status, &r.body["user"]["id"]), (StatusCode::OK, &account), "{}", r.text);
    let consents = "SELECT string_agg(DISTINCT project_id::text, ' ') FROM auth.consents WHERE withdrawn_at IS NULL";
    assert_eq!(site.stack.text(consents.to_owned()).await, site.a_id.to_string(), "given again, and nowhere else");
    site.stack.teardown().await;
}

/// What a passkey opens has passed the second step when the device has checked who holds it, now and when it was added.
/// That holds as long as the passkey is there. Whoever takes it away goes on without the step, at once, and every other
/// session that it opened is over.
#[tokio::test]
async fn a_passkey_is_the_second_step_as_long_as_it_is_there() {
    let site = Site::with_passkeys().await;
    let flags = |flags: u8| Says::at(PAGE).flags(flags);
    let mut session = Session::new(&site).await;
    let (mut phone, id) = session.new_passkey().await;
    let asked = session.asked().await;
    let (mut key, made) = Passkey::create(&asked["options"], &flags(PRESENT));
    assert_eq!(session.add(&asked, &made).await.status, StatusCode::OK, "a key without a PIN");
    site.authenticator_app(Some(site.a_id)).await;

    let mut mine = site.entered(&mut phone, &Says::at(PAGE)).await;
    let mut other = site.entered(&mut phone, &Says::at(PAGE)).await;
    let mut unchecked = site.entered(&mut phone, &flags(PRESENT | BACKUP_ELIGIBLE)).await;
    let mut by_key = site.entered(&mut key, &flags(PRESENT | VERIFIED)).await;
    // What only the second step of an account that has one may do.
    for (session, level, status) in [
        (&mine, "aal2 passkey", StatusCode::OK),
        (&other, "aal2 passkey", StatusCode::OK),
        (&unchecked, "aal1 passkey", StatusCode::FORBIDDEN),
        (&by_key, "aal1 passkey", StatusCode::FORBIDDEN),
        (&session, "aal1 password", StatusCode::FORBIDDEN),
    ] {
        let r = session.post(ASK, json!({})).await;
        assert_eq!((session.level().as_str(), r.status), (level, status), "{}", r.text);
    }

    let r = mine.call(Method::DELETE, &format!("/passkeys/{id}"), None).await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.text);
    for gone in [&mut other, &mut unchecked] {
        assert_eq!(refused(&site.get_user(&site.a, "", &gone.access).await), "403 session_not_found");
        assert_eq!(refused(&gone.refresh().await), "400 refresh_token_not_found");
    }
    assert_eq!(mine.level(), "aal2 passkey", "its token says so still");
    assert_eq!(refused(&mine.post(ASK, json!({})).await), "403 insufficient_aal", "and nobody believes it");
    for (session, level) in
        [(&mut mine, "aal1 passkey"), (&mut by_key, "aal1 passkey"), (&mut session, "aal1 password")]
    {
        assert_eq!(session.refresh().await.status, StatusCode::OK, "{level}");
        assert_eq!(session.level(), level);
    }
    let r = site.use_passkey(&mut phone, &Says::at(PAGE)).await;
    assert_eq!(refused(&r), "400 webauthn_verification_failed", "it was removed");
    site.stack.teardown().await;
}

/// What a device has signed opens one session, however often it is sent, at the same moment too. A device that counts
/// has to go on from where it was: so a copy of it shows.
#[tokio::test]
async fn an_answer_opens_one_session() {
    let site = Site::with_passkeys().await;
    let says = Says::at(PAGE);
    let (mut phone, _) = Session::new(&site).await.new_passkey().await;
    let before = site.sessions().await;
    let used = "400 webauthn_challenge_not_found";
    let asked = site.asked().await;
    let signed = phone.sign(&asked["options"], &says);
    let answers = join_all((0..6).map(|_| site.answer(&asked, &signed))).await;
    let count = |said: &str| answers.iter().map(refused).filter(|answer| answer.starts_with(said)).count();
    assert_eq!((count("200 "), count(used)), (1, 5));
    assert_eq!(refused(&site.answer(&asked, &signed).await), used, "later");
    let again = phone.sign(&asked["options"], &says);
    assert_eq!(refused(&site.answer(&asked, &again).await), used, "signed once more");
    assert_eq!((site.sessions().await - before, site.kept().await), (1, (1, 2)));

    let counted = |count: u32| Says { count: Some(count), ..says.clone() };
    let copied = "400 webauthn_verification_failed";
    for (count, fits) in [(8, true), (8, false), (7, false), (0, false), (9, true)] {
        let r = site.use_passkey(&mut phone, &counted(count)).await;
        if fits {
            assert_eq!(r.status, StatusCode::OK, "{count}: {}", r.text);
        } else {
            assert_eq!(refused(&r), copied, "{count}");
        }
    }
    let (one, two) = (site.asked().await, site.asked().await);
    let first = phone.sign(&one["options"], &counted(10));
    let second = phone.sign(&two["options"], &counted(10));
    let (first, second) = tokio::join!(site.answer(&one, &first), site.answer(&two, &second));
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 400], "{} {}", first.text, second.text);
    assert_eq!(site.sessions().await - before, 4);
    site.stack.teardown().await;
}

/// An answer counts where it was asked for: at this project, to sign in, for five minutes and from a page of its app.
/// What it says of itself is said back to the app, for nobody has looked anything up.
#[tokio::test]
async fn an_answer_counts_only_where_it_was_asked_for() {
    let site = Site::with_passkeys().await;
    let says = Says::at(PAGE);
    let session = Session::new(&site).await;
    let (mut phone, _) = session.new_passkey().await;
    let before = (site.kept().await, site.sessions().await);
    let (shop, id) = ((Some(site.a_id), NAME), session.id());
    let unknown = "400 webauthn_challenge_not_found";
    let asked = site.asked().await;
    let mixed = json!({ "challenge_id": site.asked().await["challenge_id"], "options": asked["options"] });
    let sign_in = Purpose::SignIn;
    for (what, asked, refusal) in [
        ("two questions", mixed, unknown),
        ("asked a session to add one", session.asked().await, unknown),
        ("asked nobody to add one", site.question(shop, Purpose::Add, None, 0).await, unknown),
        ("asked a session to sign in", site.question(shop, sign_in, Some(&id), 0).await, unknown),
        ("another project's", site.question((Some(site.b_id), NAME), sign_in, None, 0).await, unknown),
        ("the pages'", site.question((None, NAME), sign_in, None, 0).await, unknown),
        ("of another name", site.question((Some(site.a_id), WWW), sign_in, None, 0).await, unknown),
        ("five minutes later", site.question(shop, sign_in, None, 300).await, "400 webauthn_challenge_expired"),
    ] {
        let r = site.answer(&asked, &phone.sign(&asked["options"], &says)).await;
        assert_eq!(refused(&r), refusal, "{what}: {}", r.text);
    }
    let nobodys = says.clone().client(json!({ "challenge": encode(&[7; 40]) }));
    assert_eq!(refused(&site.answer(&asked, &phone.sign(&asked["options"], &nobodys)).await), unknown, "nobody asked");
    for origin in site.elsewhere() {
        let r = site.answer(&asked, &phone.sign(&asked["options"], &Says::at(&origin))).await;
        assert_eq!(refused(&r), "400 webauthn_verification_failed", "{origin}");
        assert_eq!(r.body["message"], ORIGIN, "{origin}");
    }
    for (says, why) in unfit(&says, "webauthn.create") {
        let r = site.answer(&asked, &phone.sign(&asked["options"], &says)).await;
        assert_eq!(refused(&r), "400 webauthn_verification_failed", "{why}");
        assert_eq!(r.body["message"], format!("Credential verification failed: {why}"));
    }
    assert_eq!((site.kept().await, site.sessions().await), before);
    let slow = site.question(shop, sign_in, None, 290).await;
    let r = site.answer(&slow, &phone.sign(&slow["options"], &says)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    site.stack.teardown().await;
}

/// Whoever guesses learns nothing: all that comes of looking a passkey up gets one answer, and after thirty of them the
/// address waits a minute. The app's own server does not, for it speaks for everybody.
#[tokio::test]
async fn whoever_guesses_learns_nothing_and_has_to_wait() {
    let site = Site::with_passkeys().await;
    let (says, bound) = (Says::at(PAGE), Says::at(PAGE).name(NAME));
    let counted = |count: u32| Says { count: Some(count), ..bound.clone() };
    let shop = Some(site.a_id);
    let (ana, bo) = (site.person().await, site.stack.account(site.a_id, "bo@example.test").await);
    let mut phone = site.passkey(ana, shop, &bound).await;
    let mut key = site.passkey(ana, shop, &counted(7)).await;
    let mut of_blog = site.passkey(ana, Some(site.b_id), &bound).await;
    let mut of_the_pages = site.passkey(ana, None, &bound).await;
    let mut from_before = site.passkey(ana, shop, &Says::at(PAGE).name("old.test")).await;
    let mut of_bo = site.passkey(bo, shop, &bound).await;
    of_bo.handle.clone_from(&phone.handle);
    let mut gone = site.passkey(ana, shop, &bound).await;
    let id = HEXLOWER.encode(&gone.id);
    site.sql(&format!("DELETE FROM auth_private.factors WHERE credential_id = decode('{id}', 'hex')")).await;
    let made = json!({
        "challenge": encode(b"anything"), "rp": { "id": NAME }, "user": { "id": encode(&phone.handle) },
    });
    let mut unknown = Passkey::create(&made, &says).0;
    let mut forged = Passkey::create(&made, &says).0;
    forged.id.clone_from(&phone.id);
    let before = (site.kept().await, site.sessions().await);
    let (host, server) = (api_host(&site.a), [("apikey", site.a_secret.as_str())]);
    let r = site.call(&host, Method::GET, "/auth/v1/settings", &server, None).await;
    assert_eq!(r.status, StatusCode::OK, "its key is a known one from now on: {}", r.text);

    let asked = site.asked().await;
    let options = &asked["options"];
    let answers = [
        ("nobody has it", unknown.sign(options, &says)),
        ("it was removed", gone.sign(options, &says)),
        ("another project's", of_blog.sign(options, &says)),
        ("the person's, for the sign-in pages", of_the_pages.sign(options, &says)),
        ("of the name before", from_before.sign(options, &bound)),
        ("signed with another key", forged.sign(options, &says)),
        ("it says that it is somebody else's", of_bo.sign(options, &says)),
        ("it could be copied before", phone.sign(options, &says.clone().flags(PRESENT | VERIFIED))),
        ("its counter stands still", key.sign(options, &counted(7))),
    ];
    let refusal = json!({ "code": "webauthn_verification_failed", "message": "Credential verification failed" });
    for (what, signed) in &answers {
        let r = site.answer(&asked, signed).await;
        assert_eq!((r.status, &r.body), (StatusCode::BAD_REQUEST, &refusal), "{what}");
    }
    assert_eq!((site.kept().await, site.sessions().await), before);
    let used = "SELECT count(*) FROM auth_private.factors WHERE last_used_at IS NOT NULL OR sign_count NOT IN (0, 7)";
    assert_eq!(site.stack.scalar(used).await, 0);

    // What is refused before that is no guess: an app that is set up wrong locks nobody out.
    for _ in 0..40 {
        let r = site.answer(&asked, &phone.sign(options, &Says::at("https://evil.shop.test"))).await;
        assert_eq!(refused(&r), "400 webauthn_verification_failed");
    }
    let r = site.answer(&asked, &phone.sign(options, &says)).await;
    assert_eq!(r.status, StatusCode::OK, "the question was good all the time: {}", r.text);
    for _ in answers.len()..40 {
        site.answer(&asked, &unknown.sign(options, &says)).await;
    }
    let r = site.use_passkey(&mut phone, &says).await;
    assert_eq!(refused(&r), "429 over_request_rate_limit");
    assert_eq!(r.headers["retry-after"], "60");
    let (path, here) = (format!("/auth/v1{SIGN_IN}"), "203.0.113.7:40000");
    let (elsewhere, public) = ("198.51.100.61:40000", [("apikey", site.a.as_str())]);
    for (what, peer, key) in [("another address", elsewhere, &public), ("the app's server", here, &server)] {
        let asked = site.asked().await;
        let body = said(&asked, &phone.sign(&asked["options"], &says)).to_string();
        let r = site.call_from(peer, &host, Method::POST, &path, key, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{what}: {}", r.text);
    }
    site.stack.teardown().await;
}

/// Whoever may not come in does not with a passkey either: a ban, and an account that the app has deleted. An address
/// that nobody has confirmed keeps nobody out who was in to add one: the password opens the account as well.
#[tokio::test]
async fn a_passkey_does_not_get_past_what_holds_for_everybody() {
    let site = Site::with_passkeys().await;
    let says = Says::at(PAGE);
    let (mut phone, _) = Session::new(&site).await.new_passkey().await;
    let before = (site.kept().await, site.sessions().await);
    let account = |change: &str| format!("UPDATE auth.consents SET {change} WHERE project_id = '{}'", site.a_id);
    let person = |change: &str| format!("UPDATE auth.users SET {change} WHERE email = '{EMAIL}'");
    let banned = "status = 'banned', banned_until = now() + interval '1 day'";
    for (away, back, refusal) in [
        (person(banned), person("status = 'active', banned_until = NULL"), "403 user_banned"),
        (account("banned_until = 'infinity'"), account("banned_until = NULL"), "403 user_banned"),
        (account("deleted_at = now()"), account("deleted_at = NULL"), "400 webauthn_verification_failed"),
    ] {
        site.sql(&away).await;
        assert_eq!(refused(&site.use_passkey(&mut phone, &says).await), refusal, "{away}");
        assert_eq!((site.kept().await, site.sessions().await), before, "{away}");
        site.sql(&back).await;
    }
    site.sql(&account("email_confirmed_at = NULL, confirmed_by = NULL")).await;
    assert_eq!(site.use_passkey(&mut phone, &says).await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// A stranger signed up with the address of somebody else, where a project confirms none, and added a passkey. Nobody
/// vouched for that account, so nothing that the stranger has opens it once the owner of the address signs in with a
/// mailed code. Where a mail, a provider, the project's key or an import did vouch, the passkey stays with the account.
#[tokio::test]
async fn a_passkey_left_by_a_stranger_opens_nothing_for_them() {
    const LEE: &str = "lee@example.test";
    let site = Site::with_passkeys().await;
    let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
    let post = async |path: &str, body: Value| site.call(&host, Method::POST, path, &key, Some(body)).await;
    let by_code = async |email: &str| {
        let r = post("/auth/v1/otp", json!({ "email": email })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        post("/auth/v1/verify", json!({ "email": email, "token": site.mailed_code(email), "type": "email" })).await
    };
    let account = |session: &Session<'_>| claims_of(&session.access)["sub"].clone();
    let path = format!("/v1/projects/{}/auth", site.a_id);
    let unconfirmed = json!({ "api_auth": { "confirm_email": false } });
    site.stack.app.patch(&path, &site.stack.owner.auth, unconfirmed).await.assert(StatusCode::OK, "");

    let r = post("/auth/v1/signup", json!({ "email": LEE, "password": PASSWORD })).await;
    let stranger = Session::of(&site, "", &r);
    let (mut device, _) = stranger.new_passkey().await;
    let beside = site.entered(&mut device, &Says::at(PAGE)).await;
    let owner = Session::of(&site, "", &by_code(LEE).await);
    assert_eq!(account(&owner), account(&stranger), "it is the owner's account now");
    for session in [&stranger, &beside] {
        assert_eq!(refused(&site.get_user(&site.a, "", &session.access).await), "403 session_not_found");
    }
    let r = site.use_passkey(&mut device, &Says::at(PAGE)).await;
    assert_eq!(refused(&r), "400 webauthn_verification_failed");
    assert!(owner.listed().await.is_empty());

    let says = Says::at(PAGE).name(NAME);
    for by in ["inside", "provider", "key", "source"] {
        let (id, email) = (Uuid::now_v7(), format!("{by}@example.test"));
        site.sql(&format!(
            "INSERT INTO auth.users (id, email, email_verified) VALUES ('{id}', NULL, false); \
             INSERT INTO auth.consents (user_id, project_id, email, confirmed_by, email_confirmed_at) \
             VALUES ('{id}', '{}', '{email}', '{by}', now())",
            site.a_id
        ))
        .await;
        let mut device = site.passkey(id, Some(site.a_id), &says).await;
        let before = site.entered(&mut device, &says).await;
        let owner = Session::of(&site, "", &by_code(&email).await);
        let after = site.entered(&mut device, &says).await;
        for session in [&before, &owner, &after] {
            assert_eq!(account(session), json!(id), "{by}");
            assert_eq!(site.get_user(&site.a, "", &session.access).await.status, StatusCode::OK, "{by}");
        }
    }
    site.stack.teardown().await;
}

/// Chrome with its own device in software runs the script of the sign-in pages, and supabase-js in a page of the app.
/// The tests above write what a browser would send.
#[tokio::test]
#[ignore = "needs node, Chrome and npm ci in tests/conformance; CI runs it in its own job"]
async fn a_browser_uses_passkeys_on_the_pages_and_in_an_app() {
    let site = Site::with_passkeys().await;
    site.allow_passkeys(true).await;
    let back = url::form_urlencoded::byte_serialize(format!("{PAGE}/auth/callback").as_bytes()).collect::<String>();
    let sign_in = format!(
        "{PAGES}/authorize?response_type=code&client_id={}&redirect_uri={back}&scope=openid%20email&state=st-1\
         &nonce=n-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        site.a
    );
    let envs = vec![
        ("SERVER", serve(site.stack.app.state.clone(), None).await),
        ("SIGN_IN", sign_in),
        ("PAGE", PAGE.to_owned()),
        ("API", format!("https://{}", api_host(&site.a))),
        ("KEY", site.a.clone()),
        ("EMAIL", EMAIL.to_owned()),
        ("PASSWORD", PASSWORD.to_owned()),
    ];
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/conformance");
    let out = node(&dir, &["passkeys.mjs"], envs).await;
    let said = [&out.stdout, &out.stderr].map(|text| String::from_utf8_lossy(text));
    assert!(out.status.success(), "{}\n{}", said[0], said[1]);
    assert_eq!(site.kept().await.0, 0, "both were taken away again");
    site.stack.teardown().await;
}
