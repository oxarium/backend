//! "That was not me" (auth.md, Phase B): the button in our mails about changes. What one press ends and what it leaves,
//! for whom a link is, which mails have one, and what is under way when somebody presses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/app.rs"]
mod app;
#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/devices.rs"]
mod devices;
#[path = "common/google.rs"]
mod google_stub;
#[path = "common/two_projects.rs"]
mod two_projects;

use app::{NAME, PAGE, Session, id_of, refused};
use browser::Browser;
use common::authenticator::{Passkey, Says};
use common::stack::{HOST, api_host};
use data_encoding::BASE64URL_NOPAD;
use devices::{PAGES, shown};
use futures_util::future::join_all;
use google_stub::Google;
use http::{Method, StatusCode};
use oxarium_backend::mailer::Captured;
use serde_json::{Value, json};
use two_projects::{Answer, EMAIL, PASSWORD, Site, site_with};
use uuid::Uuid;

const PREVIEW: &str = "/preview/pr-7";
const NEW_PASSWORD: &str = "violet lantern orbit seven";
/// Whom a button is for, as the mail and the page say it.
const EVERYWHERE: &str = "This signs you out of every app of Acme, and your passwords stop working in all of them.";
const AT_SHOP: &str = "This signs you out of Shop, and your password stops working there.";
/// What becomes of an authenticator app, before the press and after it.
const STAYS: &str = "An authenticator app stays, also one that somebody else has added.";
/// The one answer of a link that does nothing.
const OVER: &str = "This link has been used, or it is older than seven days. Nothing was changed now.";

/// Our client at Google, and the one of Shop's app on a phone: an ID token for that signs in at the API.
const CLIENT: &str = "cid.apps.googleusercontent.com";
const SECRET: &str = "google-secret-value";
const ON_A_PHONE: &str = "ios.apps.googleusercontent.com";

/// Two projects where people sign in in every way there is, at Shop, which is on the web, as on the pages, and hear of
/// a new browser. Google is a stand-in.
async fn busy() -> (Site, Google) {
    let google = Google::start(CLIENT, SECRET).await;
    let (issuer, host) = (google.issuer().to_owned(), google.host().to_owned());
    let site = site_with(move |vars| {
        vars.insert("AUTH_GOOGLE_ISSUER".into(), issuer);
        vars.insert("OUTBOUND_ALLOW_HOSTS".into(), host);
    })
    .await;
    site.on_the_web().await;
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let body = json!({
        "enabled": true, "slug": "kopi", "notify_new_device": true,
        "methods": { "google": true, "email_code": true, "password": true, "passkey": true },
        "google": { "client_id": CLIENT, "client_secret": SECRET },
        "providers": [{ "key": "google", "enabled": true, "extra_client_ids": [ON_A_PHONE],
                        "id_token_without_nonce": true }],
    });
    app.put(&format!("/v1/workspaces/{}/auth", owner.workspace_id), &owner.auth, body).await.assert(StatusCode::OK, "");
    let body = json!({ "api_auth": { "manual_linking": true, "passkeys": { "enabled": true, "rp_id": NAME } } });
    app.patch(&format!("/v1/projects/{}/auth", site.a_id), &owner.auth, body).await.assert(StatusCode::OK, "");
    (site, google)
}

/// The link of a button: where it leads, and what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    host: String,
    path: String,
    t: String,
}

impl Link {
    /// The one in the text of a mail.
    fn of(text: &str) -> Option<Self> {
        let link = text.split_whitespace().find(|word| word.contains("/not-me?t="))?;
        let (place, t) = link.strip_prefix("https://")?.split_once("?t=")?;
        let (host, path) = place.split_once('/')?;
        Some(Self { host: host.to_owned(), path: format!("/{path}"), t: t.to_owned() })
    }
}

impl Site {
    async fn sql(&self, text: &str) {
        let mut admin = self.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(text.to_owned())).execute(&mut admin).await.unwrap();
    }

    /// As if nobody had asked for a code or guessed a password for a while. An authenticator app may pass with the code
    /// that it has shown before.
    async fn later(&self) {
        self.sql(
            "DELETE FROM auth_private.attempts; UPDATE auth_private.factors SET last_step = 0; \
             UPDATE auth_private.codes SET created_at = created_at - interval '2 minutes'",
        )
        .await;
    }

    /// The newest mail to `to` whose subject has `about` in it.
    fn told(&self, to: &str, about: &str) -> Captured {
        let mut mails = self.stack.app.state.mailer.captured().into_iter().rev();
        let found = mails.find(|mail| mail.to == to && mail.subject.contains(about));
        found.unwrap_or_else(|| panic!("nobody has told {to}: {about}"))
    }

    /// The button of the newest mail to Ana whose subject has `about` in it.
    fn link(&self, about: &str) -> Link {
        self.link_to(EMAIL, about)
    }

    fn link_to(&self, to: &str, about: &str) -> Link {
        let mail = self.told(to, about);
        Link::of(&mail.text).unwrap_or_else(|| panic!("no button: {}", mail.text))
    }

    /// Somebody opens the link.
    async fn open(&self, link: &Link) -> Answer {
        self.call(&link.host, Method::GET, &format!("{}?t={}", link.path, link.t), &[], None).await
    }

    /// They press the button on the page behind it.
    async fn press(&self, link: &Link) -> Answer {
        self.send(link, &[("sec-fetch-site", "same-origin")]).await
    }

    /// The form of that page comes with these headers.
    async fn send(&self, link: &Link, headers: &[(&str, &str)]) -> Answer {
        let headers = [&[("content-type", "application/x-www-form-urlencoded")][..], headers].concat();
        let form = Some(format!("t={}", link.t));
        self.call_from("203.0.113.9:40000", &link.host, Method::POST, &link.path, &headers, form).await
    }

    /// Somebody at the account Ana has at Shop, and then on her own page, sets a new password: the links of both mails.
    async fn two_links(&self) -> [Link; 2] {
        Session::new(self).await.new_password(NEW_PASSWORD).await;
        let mut browser = Browser::home(self).await;
        browser.send("/account/password", &[("password", "and one more for the pages")]).await;
        assert_eq!(browser.at, "/account?done=password", "{}", browser.page.text);
        ["Your password for Shop was changed", "Your password for Acme was changed"].map(|about| self.link(about))
    }

    /// Somebody types a password into the own form of the app with this key.
    async fn typed(&self, key: &str, prefix: &str, email: &str, password: &str) -> Answer {
        let path = format!("{prefix}/auth/v1/token?grant_type=password");
        let body = json!({ "email": email, "password": password });
        self.call(&api_host(key), Method::POST, &path, &[("apikey", key)], Some(body)).await
    }

    /// Somebody who has Ana's password and an account in each of these projects.
    async fn somebody(&self, email: &str, projects: &[Uuid]) -> Uuid {
        let person = self.stack.user(email).await;
        for project in projects {
            self.stack.join(*project, &[person]).await;
        }
        let ana = self.person().await;
        self.sql(&format!(
            "INSERT INTO auth_private.passwords (user_id, hash) \
             SELECT '{person}', hash FROM auth_private.passwords WHERE user_id = '{ana}'"
        ))
        .await;
        person
    }

    /// Somebody else at both apps, who is signed in to Shop.
    async fn budi(&self) -> (Uuid, Session<'_>) {
        let budi = self.somebody("budi@example.test", &[self.a_id, self.b_id]).await;
        (budi, Session::of(self, "", &self.typed(&self.a, "", "budi@example.test", PASSWORD).await))
    }

    /// Shop's server makes an account, or changes the one in `path`: the account.
    async fn server(&self, method: Method, path: &str, body: Value) -> Uuid {
        let (path, key) = (format!("/auth/v1/admin/users{path}"), [("apikey", self.a_secret.as_str())]);
        let r = self.call(&api_host(&self.a), method, &path, &key, Some(body)).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        id_of(&r)
    }

    /// `sql` with the two apps by their names, and `Acme` for what belongs to neither.
    fn named(&self, sql: &str) -> String {
        let (a, b) = (self.a_id, self.b_id);
        let apps = format!("(VALUES (NULL::uuid, 'Acme'), ('{a}', 'Shop'), ('{b}', 'Blog')) app (id, name)");
        sql.replace("{apps}", &apps)
    }

    /// What there is of `user`: the sessions, the ways in, what waits for somebody, and the browsers that are known.
    /// Each with the app whose account has it, or `Acme` for what a person has for all of them.
    async fn has(&self, user: Uuid) -> String {
        let sql = "SELECT coalesce(string_agg(x.said, ', ' ORDER BY x.said COLLATE \"C\"), '') FROM ( \
            SELECT concat(app.name, ' ', w.what, CASE WHEN count(*) > 1 THEN ' x' || count(*) END) AS said FROM ( \
                SELECT DISTINCT project_id, 'session' FROM auth_private.sessions WHERE user_id = '{user}' \
                UNION ALL SELECT NULL, 'password' FROM auth_private.passwords WHERE user_id = '{user}' \
                UNION ALL SELECT project_id, 'password' FROM auth_private.project_passwords WHERE user_id = '{user}' \
                UNION ALL SELECT project_id, concat(provider, ' ', subject) FROM auth.identities \
                           WHERE user_id = '{user}' AND provider <> 'email' \
                UNION ALL SELECT project_id, concat(kind, CASE WHEN verified_at IS NULL THEN ' unverified' END) \
                            FROM auth_private.factors WHERE user_id = '{user}' \
                UNION ALL SELECT project_id, 'open ' || kind FROM auth_private.challenges \
                           WHERE user_id = '{user}' AND consumed_at IS NULL \
                UNION ALL SELECT project_id, 'unredeemed code' FROM auth_private.grants \
                           WHERE user_id = '{user}' AND consumed_at IS NULL \
                UNION ALL SELECT CASE WHEN flow LIKE 'gotrue|%' THEN \
                                     CASE substr(flow, 8)::jsonb ->> 'c' WHEN '{shop}' THEN '{a}'::uuid \
                                                                         WHEN '{blog}' THEN '{b}'::uuid END END, \
                                 'mailed code' FROM auth_private.codes \
                           WHERE consumed_at IS NULL \
                             AND email IN (SELECT email FROM auth.users WHERE id = '{user}' \
                                           UNION SELECT email FROM auth.consents WHERE user_id = '{user}') \
                UNION ALL SELECT NULL, 'browser' FROM auth_private.devices WHERE user_id = '{user}' \
            ) w (project, what) JOIN {apps} ON app.id IS NOT DISTINCT FROM w.project GROUP BY app.name, w.what) x";
        let sql = sql.replace("{user}", &user.to_string()).replace("{shop}", &self.a).replace("{blog}", &self.b);
        let sql = sql.replace("{a}", &self.a_id.to_string()).replace("{b}", &self.b_id.to_string());
        self.stack.text(self.named(&sql)).await
    }

    /// The events of the newest press: whose they are, what they say, and what went or what the mail was about.
    async fn written(&self) -> String {
        let sql = "SELECT coalesce(string_agg(x.said, ', ' ORDER BY x.said COLLATE \"C\"), '') FROM ( \
            SELECT concat_ws(' ', app.name, e.kind, e.data ->> 'way', e.data ->> 'about') AS said \
              FROM auth_private.account_events e JOIN {apps} ON app.id IS NOT DISTINCT FROM e.project_id \
             WHERE e.data ->> 'by' = 'user' \
               AND e.at = (SELECT max(n.at) FROM auth_private.account_events n WHERE n.kind = 'not_me')) x";
        self.stack.text(self.named(sql)).await
    }

    /// Everything that is kept of anybody, as a sum of each table. What waits for the relay is left out.
    async fn everything(&self) -> String {
        let mut admin = self.stack.admin().await;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT format('%I.%I', schemaname, tablename) FROM pg_tables \
              WHERE schemaname IN ('auth', 'auth_private') AND tablename <> 'outbox' ORDER BY 1",
        )
        .fetch_all(&mut admin)
        .await
        .unwrap();
        let sum = |table: &String| {
            format!("SELECT '{table} ' || coalesce(md5(string_agg(t::text, ' ' ORDER BY t::text)), '-') FROM {table} t")
        };
        let sums = tables.iter().map(sum).collect::<Vec<_>>().join(" UNION ALL ");
        self.stack.text(format!("SELECT string_agg(said, ', ' ORDER BY said) FROM ({sums}) x (said)")).await
    }
}

/// What an app sends for somebody who has the login `sub` at Google.
fn id_token(google: &Google, sub: &str) -> Value {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "iss": google.issuer(), "aud": ON_A_PHONE, "sub": sub, "email": format!("{sub}@gmail.com"),
        "email_verified": true, "iat": now, "exp": now + 300, "jti": Uuid::now_v7(),
    });
    json!({ "provider": "google", "id_token": google.sign(&claims) })
}

impl<'a> Session<'a> {
    /// A sign-in at Shop with the login `sub` at Google.
    async fn with_google(site: &'a Site, google: &Google, sub: &str) -> Self {
        Self::of(site, "", &site.page("/token?grant_type=id_token", Some(id_token(google, sub))).await)
    }

    /// The account gets that login too, and goes on with the session that comes with it.
    async fn connect(&mut self, google: &Google, sub: &str) {
        let mut body = id_token(google, sub);
        body["link_identity"] = json!(true);
        *self = Self::of(self.site, self.prefix, &self.post("/token?grant_type=id_token", body).await);
    }

    async fn new_password(&self, password: &str) {
        let r = self.call(Method::PUT, "/user", Some(json!({ "password": password }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    }

    /// The account gets an authenticator app, and this session passes the step with it: its secret.
    async fn new_app(&mut self) -> String {
        let r = self.post("/factors", json!({ "factor_type": "totp", "friendly_name": "phone" })).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let (id, secret) = (id_of(&r), r.body["totp"]["secret"].as_str().unwrap().to_owned());
        let r = self.post(&format!("/factors/{id}/challenge"), json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let body = json!({ "challenge_id": id_of(&r), "code": shown(&secret, 0) });
        *self = Self::of(self.site, self.prefix, &self.post(&format!("/factors/{id}/verify"), body).await);
        secret
    }

    /// The account gets recovery codes.
    async fn new_codes(&self) -> Vec<String> {
        let r = self.post("/factors/recovery-codes", json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body["codes"].as_array().unwrap().iter().map(|code| code.as_str().unwrap().to_owned()).collect()
    }
}

impl<'a> Browser<'a> {
    /// A new one on the person's own page, signed in with a mailed code.
    async fn home(site: &'a Site) -> Self {
        site.later().await;
        let mut browser = Self::new(site);
        browser.open("/account").await.mailed().await.open("/account").await;
        assert_eq!(browser.at, "/account", "{}", browser.page.text);
        browser
    }

    /// The person signs in with a password that was set since.
    async fn with(&mut self, password: &str) -> &mut Self {
        self.send("/signin/password", &[("email", EMAIL), ("password", password)]).await
    }

    /// Somebody signs in with a passkey.
    async fn passkey(&mut self, device: &mut Passkey) -> &mut Self {
        let said = device.sign(&self.options("/signin/passkey"), &Says::at(PAGES));
        self.send("/signin/passkey", &[("credential", &said.to_string())]).await
    }
}

/// The secret of the authenticator app that the page shows, this once.
fn scanned(browser: &Browser<'_>) -> String {
    let html = &browser.page.text;
    let secret = html.split_once("<p class=\"key\">").unwrap_or_else(|| panic!("no secret: {html}")).1;
    secret.split('<').next().unwrap().to_owned()
}

/// The page says every one of these.
fn says(r: &Answer, status: StatusCode, texts: &[&str]) {
    assert_eq!(r.status, status, "{}", r.text);
    for text in texts {
        assert!(r.text.contains(text), "{text}: {}", r.text);
    }
}

/// The press has done it.
fn pressed(r: &Answer) {
    says(r, StatusCode::OK, &["Everybody is signed out"]);
}

/// The press has done nothing: the link is over.
fn over(r: &Answer) {
    says(r, StatusCode::BAD_REQUEST, &[OVER]);
}

// ------------------------------------------------------------------ what a press takes and what it leaves

/// Somebody who knows Ana's password takes her account at Shop over, one thing after the other. One press on the first
/// mail takes all of it away, at the other app and at the preview too, and she is back with a mailed code. What she had
/// before opens it as it did, and somebody beside her loses nothing.
#[tokio::test]
async fn one_press_takes_away_what_a_thief_has_done() {
    let (site, google) = busy().await;
    let ana = site.person().await;
    let mut own = Session::new(&site).await;
    own.connect(&google, "ana").await;
    let (mut phone, _) = own.new_passkey().await;
    let blog = site.sign_in(&site.b, "").await.body["refresh_token"].as_str().unwrap().to_owned();
    let (budi, mut beside) = site.budi().await;
    let others = site.has(budi).await;
    assert_eq!(others, "Acme password, Shop session");

    let mut thief = Session::new(&site).await;
    thief.new_password(NEW_PASSWORD).await;
    let first = site.link("Your password for Shop was changed");
    let changed = "SELECT updated_at::text FROM auth_private.project_passwords";
    let changed = site.stack.text(changed.to_owned()).await;
    thief.new_app().await;
    thief.new_codes().await;
    thief.connect(&google, "eve").await;
    let (mut theirs, _) = thief.new_passkey().await;
    let r = thief.call(Method::PUT, "/user", Some(json!({ "email": "eve@example.test" }))).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let change = site.mailed_code(EMAIL);
    let mut preview = Session::of(&site, PREVIEW, &site.typed(&site.a, PREVIEW, EMAIL, NEW_PASSWORD).await);

    let about = "the password of your Shop account was changed.";
    says(&site.open(&first).await, StatusCode::OK, &[about, EVERYWHERE, STAYS, "That was not me"]);
    let done = site.press(&first).await;
    pressed(&done);
    let left = "From before, these still open your account: 1 login, 1 passkey.";
    says(&done, StatusCode::OK, &["Your account is signed out of every app of Acme", left, STAYS]);
    assert_eq!(site.has(ana).await, "Shop google ana, Shop passkey, Shop totp");
    let written = "Acme not_me password_changed, Blog not_me, Blog password_ended, Shop not_me password_changed, \
                   Shop password_ended, Shop way_removed google, Shop way_removed passkey, \
                   Shop way_removed recovery_code";
    assert_eq!(site.written().await, written);
    let at_that_time = "SELECT count(*) FROM auth_private.account_events \
                         WHERE kind = 'not_me' AND (data ->> 'changed_at')::timestamptz = '{changed}'";
    assert_eq!(site.stack.scalar(&at_that_time.replace("{changed}", &changed)).await, 3, "{changed}");

    for session in [&mut own, &mut thief, &mut preview] {
        assert_eq!(refused(&session.call(Method::GET, "/user", None).await), "403 session_not_found");
        assert_eq!(refused(&session.refresh().await), "400 refresh_token_not_found");
    }
    assert_eq!(refused(&site.refresh(&site.b, "", &blog).await), "400 refresh_token_not_found");
    for (prefix, password) in [("", NEW_PASSWORD), ("", PASSWORD), (PREVIEW, NEW_PASSWORD)] {
        let r = site.typed(&site.a, prefix, EMAIL, password).await;
        assert_eq!(refused(&r), "400 invalid_credentials", "{prefix}");
    }
    assert_eq!(refused(&site.sign_in(&site.b, "").await), "400 invalid_credentials");
    assert_eq!(refused(&site.use_passkey(&mut theirs, &Says::at(PAGE)).await), "400 webauthn_verification_failed");
    let stranger = Session::with_google(&site, &google, "eve").await.user().await;
    assert_ne!(stranger["id"], json!(ana), "that login is somebody else's now: {stranger}");
    let r = site.page("/verify", Some(json!({ "email": EMAIL, "token": change, "type": "email_change" }))).await;
    assert_eq!(refused(&r), "403 otp_expired");

    // She is back. The app that she does not have still asks for a code where something is changed.
    site.later().await;
    let back = Session::by_mail(&site).await;
    assert_eq!((back.level().as_str(), &back.user().await["id"]), ("aal1 otp", &json!(ana)));
    let again = Some(json!({ "password": "a password that only she knows" }));
    assert_eq!(refused(&back.call(Method::PUT, "/user", again.clone()).await), "401 insufficient_aal");
    assert_eq!(site.entered(&mut phone, &Says::at(PAGE)).await.level(), "aal2 passkey");
    assert_eq!(Session::with_google(&site, &google, "ana").await.user().await["id"], json!(ana));

    // The support sees that she has said it, and takes the app off.
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let account = format!("/v1/projects/{}/users/{ana}", site.a_id);
    let detail = app.get(&account, &owner.auth).await;
    let said = detail.body["events"].as_array().unwrap().iter().find(|event| event["kind"] == "not_me").unwrap();
    assert_eq!((&said["by"], &said["about"]), (&json!("user"), &json!("password_changed")), "{}", detail.text);
    let when = "SELECT DISTINCT data ->> 'changed_at' FROM auth_private.account_events WHERE kind = 'not_me'";
    let audit = json!({
        "actor": "user", "about": "password_changed", "changed_at": site.stack.text(when.to_owned()).await,
        "password": true, "ways": ["google", "passkey"], "recovery_codes": true, "second_step": true,
    });
    assert_eq!(site.relayed("user.not_me", 1).await, [(ana.to_string(), audit)]);
    app.post(&format!("{account}/second-step/reset"), &owner.auth, json!({})).await.assert(StatusCode::OK, "");
    site.later().await;
    let r = Session::by_mail(&site).await.call(Method::PUT, "/user", again).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);

    assert_eq!(site.has(budi).await, others);
    assert_eq!(beside.refresh().await.status, StatusCode::OK);
    site.stack.teardown().await;
}

/// The same on the sign-in pages, by somebody who reads her mails and goes on to the apps from there. The first mail is
/// the one about their browser, and that is forgotten too. Whoever is at a page that waits for something is out.
#[tokio::test]
async fn one_press_takes_away_what_a_thief_has_done_on_the_pages() {
    let (site, _google) = busy().await;
    let ana = site.person().await;
    let mut phone = site.passkey(ana, None, &Says::at(PAGES)).await;
    let mut own = Browser::home(&site).await;

    let mut thief = Browser::home(&site).await;
    let first = site.link("New sign-in to Acme");
    thief.send("/account/password", &[("password", NEW_PASSWORD)]).await;
    assert_eq!(thief.at, "/account?done=password", "{}", thief.page.text);
    let (mut theirs, made) = Passkey::create(&thief.options("/account/passkey"), &Says::at(PAGES));
    thief.send("/account/passkey", &[("credential", &made.to_string())]).await;
    assert_eq!(thief.at, "/account?done=passkey", "{}", thief.page.text);
    thief.send("/account/step", &[("name", "phone")]).await;
    let secret = scanned(&thief);
    thief.send("/account/step/verify", &[("code", &shown(&secret, 0))]).await;
    assert!(thief.page.text.contains("<ul class=\"key\">"), "no recovery codes: {}", thief.page.text);
    thief.open("/account").await.send("/account/email", &[("email", "eve@example.test")]).await;
    let mut change = thief.fields("/account/email/verify");
    change.insert("code".to_owned(), site.mailed_code("eve@example.test"));
    assert!(thief.enter(&site.b).await.onward().await.is_some(), "{}", thief.page.text);
    let blog = thief.redeem(&site.b, &site.b_secret).await;
    assert_eq!(blog.status, StatusCode::OK, "{}", blog.text);
    assert!(thief.enter(&site.a).await.onward().await.is_some(), "{}", thief.page.text);
    let mut waits = Browser::at(&site, &site.a).await;
    waits.with(NEW_PASSWORD).await;
    assert!(waits.asks("/signin/step"), "{}", waits.page.text);

    let about = "your Acme account was signed in from a new browser.";
    says(&site.open(&first).await, StatusCode::OK, &[about, EVERYWHERE, STAYS]);
    let done = site.press(&first).await;
    pressed(&done);
    says(&done, StatusCode::OK, &["these still open your account: 1 passkey.", STAYS, "href=\"/account\""]);
    let cookie = done.headers["set-cookie"].to_str().unwrap();
    assert!(cookie.starts_with("__Host-oxa_sso=;"), "{cookie}");
    assert_eq!(site.has(ana).await, "Acme browser, Acme passkey, Acme totp");
    let written = "Acme not_me new_browser, Blog not_me, Blog password_ended, Shop not_me, Shop password_ended";
    assert_eq!(site.written().await, written);

    let r = thief.redeem(&site.a, &site.a_secret).await;
    assert_eq!((r.status, &r.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_grant")), "{}", r.text);
    let r = site.get_user(&site.b, "", blog.body["access_token"].as_str().unwrap()).await;
    assert_eq!(refused(&r), "403 session_not_found");
    waits.step(&shown(&secret, 30)).await;
    assert_eq!((waits.page.status, waits.sso()), (StatusCode::BAD_REQUEST, None), "{}", waits.page.text);
    assert!(thief.post("/account/email/verify", change).await.asks("/signin/password"), "{}", thief.page.text);
    assert_eq!(site.person().await, ana, "she has her address still");
    assert!(own.open("/account").await.asks("/signin/password"), "{}", own.page.text);
    for password in [PASSWORD, NEW_PASSWORD] {
        let mut late = Browser::at(&site, &site.a).await;
        late.with(password).await;
        assert_eq!((late.page.status, late.sso()), (StatusCode::UNAUTHORIZED, None), "{}", late.page.text);
    }
    let mut late = Browser::at(&site, &site.a).await;
    late.passkey(&mut theirs).await;
    assert_eq!((late.page.status, late.sso()), (StatusCode::UNAUTHORIZED, None), "{}", late.page.text);

    // With the mailbox alone nobody is in: that app asks. Her own passkey is both steps, and the support takes it off.
    site.later().await;
    own.open("/account").await.mailed().await;
    assert!(own.asks("/signin/step") && own.sso().is_none(), "{}", own.page.text);
    own.open("/signin").await.passkey(&mut phone).await.open("/account").await;
    assert_eq!(own.at, "/account", "{}", own.page.text);
    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let person = format!("/v1/workspaces/{}/users/{ana}", owner.workspace_id);
    let detail = app.get(&person, &owner.auth).await;
    let said = detail.body["events"].as_array().unwrap().iter().find(|event| event["kind"] == "not_me").unwrap();
    assert_eq!((&said["by"], &said["about"]), (&json!("user"), &json!("new_browser")), "{}", detail.text);
    let audit = site.relayed("user.not_me", 1).await;
    let (whom, said) = &audit[0];
    assert_eq!((whom, &said["about"], &said["ways"]), (&ana.to_string(), &json!("new_browser"), &json!(["passkey"])));
    let more = ["password", "recovery_codes", "second_step"].map(|name| said[name] == true);
    assert_eq!(more, [true; 3], "{said}");
    app.post(&format!("{person}/second-step/reset"), &owner.auth, json!({})).await.assert(StatusCode::OK, "");
    let _ = Browser::home(&site).await;
    site.stack.teardown().await;
}

/// Each mail has a link of its own, and the oldest is enough: it takes whatever came since, and the later ones are over
/// with it. Pressed the other way round, the older one still takes what came before the newer. Of many who press at the
/// same moment one does it.
#[tokio::test]
async fn the_oldest_mail_is_enough_and_a_link_counts_once() {
    let (site, google) = busy().await;
    let ana = site.person().await;
    let (password, passkey) = ("Your password for Shop was changed", "A passkey was added to your Shop account");
    let session = Session::new(&site).await;
    session.new_password(NEW_PASSWORD).await;
    session.new_passkey().await;
    let (first, second) = (site.link(password), site.link(passkey));
    let all = join_all((0..8).map(|_| site.press(&first))).await;
    let (done, late): (Vec<&Answer>, Vec<&Answer>) = all.iter().partition(|r| r.status == StatusCode::OK);
    assert_eq!((done.len(), late.len()), (1, 7), "{:?}", all.iter().map(|r| r.status).collect::<Vec<_>>());
    late.into_iter().for_each(over);
    assert_eq!(site.has(ana).await, "");
    let left = site.everything().await;
    for link in [&first, &second] {
        says(&site.open(link).await, StatusCode::OK, &["That was not me"]);
        over(&site.press(link).await);
    }
    assert_eq!(site.everything().await, left);
    assert_eq!(site.relayed("user.not_me", 1).await.len(), 1);

    site.later().await;
    let mut session = Session::by_mail(&site).await;
    session.new_password(NEW_PASSWORD).await;
    session.connect(&google, "eve").await;
    session.new_passkey().await;
    let (first, second) = (site.link(password), site.link(passkey));
    pressed(&site.press(&second).await);
    assert_eq!(site.has(ana).await, "Shop google eve");
    let written = "Acme not_me passkey_added, Blog not_me, Shop not_me passkey_added, Shop password_ended, \
                   Shop way_removed passkey";
    assert_eq!(site.written().await, written);
    pressed(&site.press(&first).await);
    assert_eq!(site.has(ana).await, "");
    let written = "Acme not_me password_changed, Blog not_me, Shop not_me password_changed, Shop way_removed google";
    assert_eq!(site.written().await, written);
    for link in [&first, &second] {
        over(&site.press(link).await);
    }
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ for whom it is

/// An account without a person is alone with its link, and the person of the same address, who has another app and a
/// password, loses nothing by it. It stays so for that link once the account is theirs: one that was used stays used,
/// one that was not takes this account alone. A link from after that is for all of theirs, and those presses leave it.
#[tokio::test]
async fn a_link_of_an_account_alone_stays_one_for_it_alone() {
    const EVA: &str = "eva@example.test";
    const GIVEN: &str = "a password that Shop has given";
    let (password, passkey) = ("Your password for Shop was changed", "A passkey was added to your Shop account");
    let (site, _google) = busy().await;
    let eva = site.somebody(EVA, &[site.b_id]).await;
    let blog = site.typed(&site.b, "", EVA, PASSWORD).await.body["refresh_token"].as_str().unwrap().to_owned();
    let body = json!({ "email": EVA, "password": GIVEN, "email_confirm": true });
    let account = site.server(Method::POST, "", body).await;
    let session = Session::of(&site, "", &site.typed(&site.a, "", EVA, GIVEN).await);
    session.new_password(NEW_PASSWORD).await;
    session.new_passkey().await;
    assert_eq!(site.has(account).await, "Shop passkey, Shop password, Shop session");
    let (first, second) = (site.link_to(EVA, password), site.link_to(EVA, passkey));
    for (link, about) in [(&first, password), (&second, passkey)] {
        let (mail, page) = (site.told(EVA, about).text, site.open(link).await);
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        for text in [&mail, &page.text] {
            assert!(text.contains(AT_SHOP) && !text.contains("every app"), "{text}");
        }
    }

    let done = site.press(&second).await;
    pressed(&done);
    let gone = "Your account is signed out of Shop, and your password no longer works there.";
    says(&done, StatusCode::OK, &[gone]);
    assert!(!done.text.contains("Acme account"), "{}", done.text);
    assert_eq!(site.has(account).await, "");
    assert_eq!(site.written().await, "Shop not_me passkey_added, Shop password_ended, Shop way_removed passkey");
    assert_eq!(site.relayed("user.not_me", 1).await[0].0, account.to_string());
    assert_eq!(site.has(eva).await, "Acme password, Blog session");

    site.later().await;
    let session = Session::mailed(&site, EVA).await;
    assert_eq!(session.user().await["id"], json!(account));
    session.new_passkey().await;
    let third = site.link_to(EVA, passkey);
    says(&site.open(&third).await, StatusCode::OK, &[EVERYWHERE]);
    over(&site.press(&second).await);
    assert_eq!(site.has(eva).await, "Acme password, Blog session, Shop passkey, Shop session");
    let done = site.press(&first).await;
    pressed(&done);
    says(&done, StatusCode::OK, &[gone, "The password of your Acme account opens it too, and still works."]);
    assert_eq!(site.has(eva).await, "Acme password, Blog session");
    assert_eq!(site.written().await, "Shop not_me password_changed, Shop way_removed passkey");
    let r = site.typed(&site.a, "", EVA, PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK, "as the page has said: {}", r.text);

    pressed(&site.press(&third).await);
    assert_eq!(site.has(eva).await, "");
    let written = "Acme not_me passkey_added, Blog not_me, Blog password_ended, Shop not_me passkey_added, \
                   Shop password_ended";
    assert_eq!(site.written().await, written);
    assert_eq!(refused(&site.refresh(&site.b, "", &blog).await), "400 refresh_token_not_found");
    for link in [&first, &second, &third] {
        over(&site.press(link).await);
    }
    site.stack.teardown().await;
}

/// The server of an app may give an account another address, and reads what is mailed there. The button in such a mail
/// reaches that account alone. The person whose account it was keeps everything, and their own link is over.
#[tokio::test]
async fn an_address_from_the_apps_server_reaches_nobody_else() {
    const EVE: &str = "eve@example.test";
    let (site, _google) = busy().await;
    let ana = site.person().await;
    let _ = site.sign_in(&site.b, "").await;
    Session::new(&site).await.new_password(NEW_PASSWORD).await;
    let hers = site.link("Your password for Shop was changed");
    site.server(Method::PUT, &format!("/{ana}"), json!({ "email": EVE, "email_confirm": true })).await;
    let left = "Acme password, Blog session";
    assert_eq!(site.has(ana).await, left);

    let session = Session::of(&site, "", &site.typed(&site.a, "", EVE, NEW_PASSWORD).await);
    assert_eq!(session.user().await["id"], json!(ana), "the account is the same one");
    session.new_passkey().await;
    let link = site.link_to(EVE, "A passkey was added to your Shop account");
    says(&site.open(&link).await, StatusCode::OK, &[AT_SHOP]);
    over(&site.press(&hers).await);
    pressed(&site.press(&link).await);
    assert_eq!(site.written().await, "Shop not_me passkey_added, Shop password_ended, Shop way_removed passkey");
    assert_eq!(site.has(ana).await, left);
    let r = site.typed(&site.a, "", EVE, NEW_PASSWORD).await;
    assert_eq!(refused(&r), "400 invalid_credentials");
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ links and forms that are none

/// A link that we have not made, or not for the place where it is, gets the page of one that is over, and nothing is
/// written. Whoever tries many of them waits.
#[tokio::test]
async fn a_link_that_we_have_not_made_does_nothing() {
    let (site, _google) = busy().await;
    let ana = site.person().await;
    let [shop, pages] = site.two_links().await;
    let at = |link: &Link, host: String, path: &str| Link { host, path: path.to_owned(), t: link.t.clone() };
    let mut wrong = vec![
        at(&shop, api_host(&site.a), "/preview/pr-7/auth/v1/not-me"),
        at(&shop, api_host(&site.b), "/auth/v1/not-me"),
        at(&shop, HOST.to_owned(), "/not-me"),
        at(&pages, api_host(&site.a), "/auth/v1/not-me"),
    ];
    for link in [&shop, &pages] {
        let said = BASE64URL_NOPAD.decode(link.t.as_bytes()).unwrap();
        // What has changed, when, whose it is and where the mail went; and the seal of all that.
        for part in [0, 8, 24, 40, 56] {
            let mut said = said.clone();
            said[part] ^= 1;
            wrong.push(Link { t: BASE64URL_NOPAD.encode(&said), ..link.clone() });
        }
        let texts = [link.t[..75].to_owned(), format!("{}A", link.t), String::new()];
        wrong.extend(texts.map(|t| Link { t, ..link.clone() }));
    }
    let before = site.everything().await;
    for link in &wrong {
        over(&site.open(link).await);
        over(&site.press(link).await);
    }
    assert_eq!(site.everything().await, before);

    // One page for all of them, so it does not say which it was. The browser came between the two mails.
    for (link, left) in [(&pages, "Acme browser"), (&shop, "")] {
        pressed(&site.press(link).await);
        assert_eq!(site.has(ana).await, left);
        let made_up = Link { t: wrong[4].t.clone(), ..link.clone() };
        let (used, unknown) = (site.press(link).await, site.press(&made_up).await);
        over(&used);
        assert_eq!((used.status, used.text), (unknown.status, unknown.text));
    }
    let mut tries = 0;
    while site.press(&wrong[4]).await.status == StatusCode::BAD_REQUEST {
        tries += 1;
        assert!(tries < 60, "nobody counts them");
    }
    assert_eq!(site.press(&shop).await.status, StatusCode::TOO_MANY_REQUESTS);
    says(&site.open(&shop).await, StatusCode::OK, &["That was not me"]);
    site.stack.teardown().await;
}

/// The page asks and its button presses: whoever opens a link, however often, or asks only for its head, changes
/// nothing. Neither does a form of another site, nor one that does not say where it comes from.
#[tokio::test]
async fn only_the_button_of_our_own_page_presses() {
    let (site, _google) = busy().await;
    let ana = site.person().await;
    let [shop, pages] = site.two_links().await;
    let before = site.everything().await;
    for link in [&shop, &pages] {
        let path = format!("{}?t={}", link.path, link.t);
        for method in [Method::GET, Method::HEAD] {
            let calls = (0..50).map(|_| site.call(&link.host, method.clone(), &path, &[], None));
            let all = join_all(calls).await;
            assert!(all.iter().all(|r| r.status == StatusCode::OK), "{method} {}", link.path);
        }
        let page = site.open(link).await;
        let (form, field) = (format!(" action=\"{}\"", link.path), format!(" name=\"t\" value=\"{}\"", link.t));
        says(&page, StatusCode::OK, &[&form, &field]);
        assert_eq!(page.headers["referrer-policy"], "same-origin");
        let own = format!("https://{}", link.host);
        let foreign: [&[(&str, &str)]; 6] = [
            &[],
            &[("origin", "null")],
            &[("origin", "https://evil.example")],
            &[("sec-fetch-site", "same-site"), ("origin", &own)],
            &[("sec-fetch-site", "cross-site"), ("origin", &own)],
            &[("sec-fetch-site", "cross-site")],
        ];
        for headers in foreign {
            let r = site.send(link, headers).await;
            says(&r, StatusCode::FORBIDDEN, &["Nothing was changed. Open the link in the email again"]);
        }
    }
    assert_eq!(site.everything().await, before);

    // An older browser says no more than whose page it was.
    for (link, left) in [(&pages, "Acme browser"), (&shop, "")] {
        pressed(&site.send(link, &[("origin", &format!("https://{}", link.host))]).await);
        assert_eq!(site.has(ana).await, left);
    }
    site.stack.teardown().await;
}
