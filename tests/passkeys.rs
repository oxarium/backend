//! Passkeys (auth.md "Phase B: passkeys") from outside, with a device in software: who gets in with one on the sign-in
//! pages and who does not, and that nobody is told why.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "common/browser.rs"]
mod browser;
mod common;
#[path = "common/devices.rs"]
mod devices;
#[path = "common/two_projects.rs"]
mod two_projects;

use browser::Browser;
use common::authenticator::{BACKUP_ELIGIBLE, PRESENT, Passkey, Says, VERIFIED, decode, encode};
use common::stack::HOST;
use data_encoding::HEXLOWER;
use devices::{PAGES, shown};
use futures_util::future::join_all;
use http::{Method, StatusCode};
use oxarium_backend::enduser::factors::MAX_PASSKEYS;
use oxarium_backend::enduser::flow::{Macs, PRE_COOKIE, runtime_key};
use oxarium_backend::enduser::pages::{CSP, PASSKEY_SCRIPT};
use oxarium_backend::enduser::passkeys::{Challenge, Purpose, Question, Site as Bound};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use time::{Duration, OffsetDateTime};
use two_projects::{EMAIL, Site, claims_of, site, site_with};
use uuid::Uuid;

const PATH: &str = "/signin/passkey";
/// The one answer to whatever does not fit.
const REFUSED: &str = "This passkey cannot sign you in here.";
const ADD: &str = "/account/passkey";
const RENAME: &str = "/account/passkey/rename";
const REMOVE: &str = "/account/passkey/remove";
const DONE: &str = "/account?done=passkey";

impl Site {
    async fn sql(&self, text: &str) {
        let mut admin = self.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(text.to_owned())).execute(&mut admin).await.unwrap();
    }

    /// Sessions of the pages, and answers of devices that were used.
    async fn written(&self) -> (i64, i64) {
        let sessions = "SELECT count(*) FROM auth_private.sessions WHERE project_id IS NULL";
        let used = "SELECT count(*) FROM auth_private.challenges WHERE kind = 'webauthn'";
        (self.stack.scalar(sessions).await, self.stack.scalar(used).await)
    }

    /// Passkeys, and questions that were answered.
    async fn kept(&self) -> (i64, i64) {
        let passkeys = self.stack.scalar("SELECT count(*) FROM auth_private.factors WHERE kind = 'passkey'").await;
        (passkeys, self.written().await.1)
    }

    /// The ids of the passkeys, the oldest first.
    async fn ids(&self) -> Vec<String> {
        let ids = "SELECT string_agg(id::text, ' ' ORDER BY created_at, id) FROM auth_private.factors \
                    WHERE kind = 'passkey'";
        self.stack.text(ids.to_owned()).await.split(' ').map(str::to_owned).collect()
    }

    /// What the person has heard of their passkeys by mail.
    fn told(&self) -> Vec<String> {
        let mails = self.stack.app.state.mailer.captured();
        mails.into_iter().map(|mail| mail.subject).filter(|subject| subject.contains("passkey")).collect()
    }

    /// A question of the pages, as the server asks it: `whom` it is for, and so many seconds ago.
    async fn asks(&self, purpose: Purpose, whom: &[u8], seconds: i64) -> Challenge {
        let macs = Macs::new(runtime_key(&self.stack.app.state).await.unwrap(), self.stack.owner.workspace_id);
        let question = Question { site: &Bound::pages(PAGES).unwrap(), purpose, whom };
        question.ask(&macs, OffsetDateTime::now_utc() - Duration::seconds(seconds)).unwrap()
    }

    /// Switches passkeys on or off where nobody tells the runtime.
    async fn silently(&self, on: bool) {
        let update = sqlx::query("UPDATE workspace_auth SET method_passkey = $1").bind(on);
        update.execute(&self.stack.app.owner_db).await.unwrap();
    }
}

impl<'a> Browser<'a> {
    /// A new one on the sign-in page, which no app has sent there.
    async fn waiting(site: &'a Site) -> Self {
        let mut browser = Self::new(site);
        browser.open("/signin").await;
        browser
    }

    /// The button: `device` answers what the page asks it.
    async fn use_passkey(&mut self, device: &mut Passkey, says: &Says) -> &mut Self {
        let said = device.sign(&self.options(PATH), says);
        self.say(&said).await
    }

    /// Sends what a device has said.
    async fn say(&mut self, said: &Value) -> &mut Self {
        self.send(PATH, &[("credential", &said.to_string())]).await
    }

    /// A new one on the person's own page, signed in with their password.
    async fn home(site: &'a Site) -> Self {
        let mut browser = Self::new(site);
        browser.open("/account").await.password().await.open("/account").await;
        assert_eq!(browser.at, "/account", "{}", browser.page.text);
        browser
    }

    /// Sends what a new passkey's device has said.
    async fn add(&mut self, made: &Value) -> &mut Self {
        self.send(ADD, &[("credential", &made.to_string())]).await
    }

    /// Whoever used it is signed in still.
    async fn stays(&mut self) -> bool {
        self.open("/account").await.at == "/account"
    }

    /// The page says as its error `text`, which stands in the forms as well.
    fn refuses(&self, status: StatusCode, text: &str, what: &str) {
        self.says(status, &format!("<p class=\"error\" role=\"alert\">{text}"), what);
    }

    fn says(&self, status: StatusCode, text: &str, what: &str) {
        assert_eq!(self.page.status, status, "{what}: {}", self.page.text);
        assert!(self.page.text.contains(text), "{what}: {}", self.page.text);
    }

    fn policy(&self) -> &str {
        self.page.headers["content-security-policy"].to_str().unwrap()
    }

    /// Nobody is signed in, and the page says `text`.
    fn is_out(&self, status: StatusCode, text: &str, what: &str) {
        assert_eq!((self.page.status, self.sso()), (status, None), "{what}: {}", self.page.text);
        assert!(self.page.text.contains(text) && !self.page.text.contains(EMAIL), "{what}: {}", self.page.text);
    }
}

/// With the method off there is nothing of passkeys on the pages, and no script may run there. With it on, whoever has
/// one is in with it, and nobody asks for the code of their authenticator app: it is both steps, and the apps hear so.
#[tokio::test]
async fn a_passkey_is_both_steps_on_the_pages() {
    let site = site().await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let mut phone = site.passkey(person, None, &says).await;
    site.authenticator_app(None).await;

    let mut browser = Browser::at(&site, &site.a).await;
    assert!(browser.asks("/signin/password") && !browser.asks(PATH), "{}", browser.page.text);
    assert!(!browser.page.text.contains("<script") && !browser.policy().contains("script"), "{}", browser.policy());
    let fields = browser.fields("/signin/password");
    browser.post(PATH, fields).await.is_out(StatusCode::BAD_REQUEST, "This sign-in request is not valid.", "off");

    site.allow_passkeys(true).await;
    let mut browser = Browser::at(&site, &site.a).await;
    assert!(browser.asks(PATH) && browser.asks("/signin/password"), "{}", browser.page.text);
    let button = ">Sign in with a passkey</button><p class=\"or\">or</p></form>";
    assert!(browser.page.text.contains(button), "the line between them comes with it: {}", browser.page.text);
    assert!(browser.policy().starts_with("default-src 'none'; script-src 'self'; style-src"), "{}", browser.policy());
    let options = browser.options(PATH);
    assert_eq!((&options["rpId"], &options["userVerification"]), (&json!(HOST), &json!("required")));
    assert_eq!(options["allowCredentials"], json!([]), "it names nobody's");
    let script = browser.page.text.split_once("<script src=\"").unwrap().1.split('"').next().unwrap().to_owned();
    let mut loaded = Browser::new(&site);
    loaded.open(&script).await;
    assert_eq!((loaded.page.status, loaded.page.text.as_str()), (StatusCode::OK, PASSKEY_SCRIPT), "{script}");
    assert_eq!(loaded.page.headers["content-type"], "text/javascript; charset=utf-8");
    assert_eq!(site.written().await, (0, 0), "asking writes nothing");

    browser.use_passkey(&mut phone, &says).await;
    assert!(browser.sso().is_some() && !browser.asks("/signin/step"), "{}", browser.page.text);
    assert!(browser.onward().await.is_some(), "{}", browser.page.text);
    let r = browser.redeem(&site.a, &site.a_secret).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    let claims = |name: &str| claims_of(r.body[name].as_str().unwrap());
    let (id, access) = (claims("id_token"), claims("access_token"));
    assert_eq!((&id["amr"], &id["aal"]), (&json!(["pop", "mfa"]), &json!("aal2")), "{id}");
    assert_eq!((&access["aal"], &access["sub"]), (&json!("aal2"), &json!(person)), "{access}");
    let methods: Vec<&Value> = access["amr"].as_array().unwrap().iter().map(|entry| &entry["method"]).collect();
    assert_eq!(methods, [&json!("passkey")], "{access}");
    // The session keeps which one it was, and the passkey that it was used.
    let kept = "SELECT concat_ws(' ', s.amr::text, s.step_method, s.step_factor = f.id, s.methods -> 0 ->> 'method', \
                                      (s.methods -> 0 ->> 'factor')::uuid = f.id, f.last_used_at IS NOT NULL) \
                  FROM auth_private.sessions s, auth_private.factors f WHERE f.kind = 'passkey'";
    assert_eq!(site.stack.text(kept.to_owned()).await, "{passkey} passkey t passkey t t");
    assert_eq!(site.written().await, (1, 1));

    browser.enter(&site.b).await;
    assert!(!browser.asks("/signin/step") && browser.onward().await.is_some(), "{}", browser.page.text);
    site.stack.teardown().await;
}

/// Whatever is wrong with an answer, the page says the same and asks anew, and nothing has been written.
#[tokio::test]
async fn whatever_does_not_fit_gets_one_answer() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let mut phone = site.passkey(person, None, &says).await;
    let mut of_shop = site.passkey(person, Some(site.a_id), &says).await;
    let bo = site.stack.user("bo@example.test").await;
    let mut of_bo = site.passkey(bo, None, &says).await;
    of_bo.handle.clone_from(&phone.handle);
    // A security key that counts, and one that had no PIN when it was added.
    let counted = |count: u32| Says { count: Some(count), ..says.clone() };
    let mut key = site.passkey(person, None, &counted(7)).await;
    let mut open = site.passkey(person, None, &says.clone().flags(PRESENT)).await;
    let mut gone = site.passkey(person, None, &says).await;
    let id = HEXLOWER.encode(&gone.id);
    site.sql(&format!("DELETE FROM auth_private.factors WHERE credential_id = decode('{id}', 'hex')")).await;
    let made = json!({
        "challenge": encode(b"anything"), "rp": { "id": HOST }, "user": { "id": encode(&phone.handle) },
    });
    let mut unknown = Passkey::create(&made, &says).0;
    let mut forged = Passkey::create(&made, &says).0;
    forged.id.clone_from(&phone.id);

    let mut browser = Browser::waiting(&site).await;
    let asked = browser.options(PATH);
    let theirs = Browser::waiting(&site).await.options(PATH);
    let flags = |flags: u8| says.clone().flags(flags);
    let client = |client: Value| says.clone().client(client);
    let answers = [
        ("nobody has it", unknown.sign(&asked, &says)),
        ("it was removed", gone.sign(&asked, &says)),
        ("an account's, for its project", of_shop.sign(&asked, &says)),
        ("signed with another key", forged.sign(&asked, &says)),
        ("it says that it is somebody else's", of_bo.sign(&asked, &says)),
        ("nobody was at the device", phone.sign(&asked, &flags(VERIFIED | BACKUP_ELIGIBLE))),
        ("nobody has checked who it was", phone.sign(&asked, &flags(PRESENT | BACKUP_ELIGIBLE))),
        ("nor when it was added", open.sign(&asked, &flags(PRESENT | VERIFIED))),
        ("it could be copied before", phone.sign(&asked, &flags(PRESENT | VERIFIED))),
        ("its counter stands still", key.sign(&asked, &counted(7))),
        ("its counter is gone", key.sign(&asked, &counted(0))),
        ("the name above", phone.sign(&asked, &says.clone().name("auth.example.test"))),
        ("an app's page", phone.sign(&asked, &Says::at("https://app.example.test"))),
        ("another workspace's page", phone.sign(&asked, &Says::at("https://teh.auth.example.test"))),
        ("over http", phone.sign(&asked, &Says::at("http://kopi.auth.example.test"))),
        ("at another port", phone.sign(&asked, &Says::at("https://kopi.auth.example.test:8443"))),
        ("in a frame", phone.sign(&asked, &client(json!({ "crossOrigin": true })))),
        ("made to add one", phone.sign(&asked, &client(json!({ "type": "webauthn.create" })))),
        ("nobody asked", phone.sign(&asked, &client(json!({ "challenge": encode(&[7; 40]) })))),
        ("another browser was asked", phone.sign(&theirs, &says)),
        ("no answer", json!({})),
        ("no JSON object", json!("credential")),
    ];
    let mut before = asked["challenge"].clone();
    for (what, answer) in &answers {
        browser.say(answer).await.is_out(StatusCode::UNAUTHORIZED, REFUSED, what);
        let next = browser.options(PATH)["challenge"].clone();
        assert_ne!(next, before, "{what}: a new question");
        before = next;
    }
    assert_eq!(site.written().await, (0, 0));
    let used = "SELECT count(*) FROM auth_private.factors WHERE last_used_at IS NOT NULL OR sign_count NOT IN (0, 7)";
    assert_eq!(site.stack.scalar(used).await, 0);

    // The devices are fine. One that counts has to go on from where it was.
    assert!(Browser::waiting(&site).await.use_passkey(&mut phone, &says).await.sso().is_some());
    for (count, fits) in [(8, true), (8, false), (u32::MAX, true)] {
        let mut browser = Browser::waiting(&site).await;
        browser.use_passkey(&mut key, &counted(count)).await;
        assert_eq!(browser.sso().is_some(), fits, "{count}: {}", browser.page.text);
    }

    // After too many from one address even the right one has to wait, and the other ways in do not.
    for _ in answers.len()..40 {
        browser.say(&json!({})).await;
    }
    browser.use_passkey(&mut phone, &says).await.is_out(StatusCode::TOO_MANY_REQUESTS, "Too many attempts.", "blocked");
    assert!(browser.password().await.sso().is_some(), "{}", browser.page.text);
    site.stack.teardown().await;
}

/// What a device has signed opens one session, however often it is sent, at the same moment too. It is of use until the
/// page is over, and only to the browser that was asked.
#[tokio::test]
async fn an_answer_counts_once_and_not_for_ever() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let says = Says::at(PAGES);
    let mut phone = site.passkey(site.person().await, None, &says).await;

    let mut browser = Browser::waiting(&site).await;
    let said = phone.sign(&browser.options(PATH), &says);
    let typed = said.to_string();
    let typed = [("credential", typed.as_str())];
    let answers = join_all((0..6).map(|_| browser.once(PATH, &typed))).await;
    let mut statuses: Vec<u16> = answers.iter().map(|answer| answer.status.as_u16()).collect();
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 401, 401, 401, 401, 401]);
    browser.say(&said).await.is_out(StatusCode::UNAUTHORIZED, REFUSED, "once more");
    assert_eq!(site.written().await, (1, 1));
    // The mark that it was used belongs to nobody, so nothing that somebody ends takes it away early.
    let mark = "SELECT concat_ws(' ', user_id IS NULL, project_id IS NULL, expires_at > now() + interval '59 minutes') \
                  FROM auth_private.challenges WHERE kind = 'webauthn'";
    assert_eq!(site.stack.text(mark.to_owned()).await, "t t t");

    let (bound, pre) = (Bound::pages(PAGES).unwrap(), browser.cookie(PRE_COOKIE).unwrap().to_owned());
    let asked = async |purpose, seconds| site.asks(purpose, pre.as_bytes(), seconds).await.to_sign_in(&bound);
    let late = phone.sign(&asked(Purpose::SignIn, 3_600).await, &says);
    browser.say(&late).await.is_out(StatusCode::BAD_REQUEST, "That took too long.", "an hour later");
    let other = phone.sign(&asked(Purpose::Add, 0).await, &says);
    browser.say(&other).await.is_out(StatusCode::UNAUTHORIZED, REFUSED, "asked to add one");
    let slow = phone.sign(&asked(Purpose::SignIn, 3_500).await, &says);
    assert!(browser.say(&slow).await.sso().is_some(), "{}", browser.page.text);
    site.stack.teardown().await;
}

/// Passkeys that somebody switches off open nothing from that moment on, whatever the runtime remembers. Where the
/// sign-in pages have no name of their own, there are none to switch on.
#[tokio::test]
async fn switched_off_is_off_at_once() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let says = Says::at(PAGES);
    let mut phone = site.passkey(site.person().await, None, &says).await;
    let mut browser = Browser::waiting(&site).await;
    site.silently(false).await;
    let mut other = Browser::waiting(&site).await;
    browser.use_passkey(&mut phone, &says).await.is_out(
        StatusCode::BAD_REQUEST,
        "This sign-in request is not valid.",
        "off",
    );
    assert_eq!(site.written().await, (0, 0));
    site.silently(true).await;
    assert!(other.use_passkey(&mut phone, &says).await.sso().is_some(), "{}", other.page.text);
    site.stack.teardown().await;

    let site = site_with(|vars| {
        vars.insert("AUTH_DOMAIN".into(), "auth.203-0-113-5.nip.io".into());
    })
    .await;
    site.silently(true).await;
    let page = site.call("kopi.auth.203-0-113-5.nip.io", Method::GET, "/signin", &[], None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    assert!(page.text.contains("/signin/password") && !page.text.contains("asskey"), "{}", page.text);
    assert_eq!(page.headers["content-security-policy"], CSP);
    site.stack.teardown().await;
}

/// Whoever may not sign in does not with a passkey either, and an address that nobody has proven gets its code first.
#[tokio::test]
async fn a_passkey_does_not_get_past_what_holds_for_everybody() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let says = Says::at(PAGES);
    let mut phone = site.passkey(site.person().await, None, &says).await;
    site.sql("UPDATE auth.users SET status = 'banned', banned_until = now() + interval '1 day'").await;
    let mut browser = Browser::waiting(&site).await;
    browser.use_passkey(&mut phone, &says).await.is_out(
        StatusCode::FORBIDDEN,
        "This account cannot sign in.",
        "banned",
    );
    assert_eq!(site.written().await, (0, 0));

    site.sql("UPDATE auth.users SET status = 'active', banned_until = NULL, email_verified = false").await;
    browser.use_passkey(&mut phone, &says).await.is_out(StatusCode::OK, "Check your email", "unproven");
    assert_eq!(site.written().await, (0, 0));
    assert!(browser.type_code("/signin/code").await.sso().is_some(), "{}", browser.page.text);

    // A project whose account has a second step of its own asks for that one all the same.
    let secret = site.authenticator_app(Some(site.a_id)).await;
    let mut browser = Browser::at(&site, &site.a).await;
    browser.use_passkey(&mut phone, &says).await;
    assert!(browser.sso().is_some() && browser.asks("/signin/step"), "{}", browser.page.text);
    assert!(browser.step(&shown(&secret, 0)).await.onward().await.is_some(), "{}", browser.page.text);
    browser.enter(&site.b).await;
    assert!(!browser.asks("/signin/step") && browser.onward().await.is_some(), "{}", browser.page.text);
    site.stack.teardown().await;
}

/// A passkey is a way in and never makes a second step necessary: beside it the password opens what it opened before,
/// no app hears of it, and no list calls it a factor. A reset of the second step takes the passkeys of that place
/// along.
#[tokio::test]
async fn beside_a_passkey_the_password_is_enough() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    site.passkey(person, None, &says).await;
    site.passkey(person, Some(site.a_id), &says).await;

    let r = site.sign_in(&site.a, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    assert_eq!(claims_of(r.body["access_token"].as_str().unwrap())["aal"], json!("aal1"));
    assert!(r.body["user"]["factors"].as_array().is_none_or(Vec::is_empty), "{}", r.text);
    let mut browser = Browser::at(&site, &site.a).await;
    assert!(browser.password().await.onward().await.is_some(), "{}", browser.page.text);

    let (app, owner) = (&site.stack.app, &site.stack.owner);
    let places = [
        format!("/v1/projects/{}/users/{person}", site.a_id),
        format!("/v1/workspaces/{}/users/{person}", owner.workspace_id),
    ];
    let left = "SELECT count(*) FROM auth_private.factors";
    for (place, left_after) in places.iter().zip([1, 0]) {
        let r = app.get(place, &owner.auth).await;
        r.assert(StatusCode::OK, "");
        assert_eq!(r.body["factors"], json!([]), "{place}: {}", r.text);
        let reset = format!("{place}/second-step/reset");
        app.post(&reset, &owner.auth, json!({ "keep_password": true })).await.assert(StatusCode::OK, "");
        assert_eq!(site.stack.scalar(left).await, left_after, "{place}");
        app.post(&reset, &owner.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");
    }
    let kinds = "SELECT count(*) FROM audit_events \
                  WHERE action = 'user.second_step_reset' AND metadata -> 'kinds' = '[\"passkey\"]'";
    let audited: i64 = sqlx::query_scalar(kinds).fetch_one(&app.state.db).await.unwrap();
    assert_eq!(audited, 2);
    site.stack.teardown().await;
}

/// Nobody is locked out unseen: before a reset the page says whether somebody comes back without a password, with an
/// address that was proved or a provider, and after it the answer and the audit log whether anything is left.
#[tokio::test]
async fn a_reset_says_whether_somebody_can_still_come_in() {
    let site = site().await;
    let (app, owner, says) = (&site.stack.app, &site.stack.owner, Says::at(PAGES));
    let (shop, workspace) = (site.a_id, owner.workspace_id);
    let own = "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ('{shop}', '{id}', 'x');";
    let theirs = "INSERT INTO auth_private.passwords (user_id, hash) VALUES ('{id}', 'x');";
    let mut expected = BTreeMap::new();
    // An account that has what opens it for itself, one that has it from its person, and that person.
    for (whose, project, set) in [("own", Some(shop), own), ("inherited", Some(shop), theirs), ("person", None, theirs)]
    {
        for n in 0..16 {
            let [proved, provider, password, keep] = [1, 2, 4, 8].map(|bit| n & bit != 0);
            let id = site.stack.account(shop, &format!("{whose}{n}@example.test")).await;
            site.passkey(id, project, &says).await;
            let place = if whose == "own" { "'{shop}'" } else { "NULL" };
            let provides = "INSERT INTO auth.identities (user_id, provider, subject, project_id) \
                            VALUES ('{id}', 'google', '{id}', {place});";
            let unproved = "UPDATE auth.users SET email_verified = false WHERE id = '{id}'; \
                            UPDATE auth.consents SET email_confirmed_at = NULL, confirmed_by = NULL \
                             WHERE user_id = '{id}';";
            let sql = [(!proved, unproved), (provider, provides), (password, set)];
            let sql: String = sql.into_iter().filter(|(on, _)| *on).map(|(_, sql)| sql).collect();
            let sql = sql.replace("{place}", place).replace("{shop}", &shop.to_string());
            if !sql.is_empty() {
                site.sql(&sql.replace("{id}", &id.to_string())).await;
            }

            let page = match project {
                Some(project) => format!("/v1/projects/{project}/users/{id}"),
                None => format!("/v1/workspaces/{workspace}/users/{id}"),
            };
            let what = format!("{whose}: proved {proved}, provider {provider}, password {password}, kept {keep}");
            let r = app.get(&page, &owner.auth).await;
            assert_eq!(r.body["recoverable"], json!(proved || provider), "{what}: {}", r.text);
            let r = app.post(&format!("{page}/second-step/reset"), &owner.auth, json!({ "keep_password": keep })).await;
            let way_left = json!(proved || provider || (password && keep));
            assert_eq!((r.status, &r.body["way_left"]), (StatusCode::OK, &way_left), "{what}: {}", r.text);
            expected.insert(id.to_string(), way_left);
        }
    }
    assert_eq!(site.kept().await.0, 0);
    let audited = "SELECT resource_id, metadata -> 'way_left' FROM audit_events \
                    WHERE action = 'user.second_step_reset'";
    let audited: Vec<(String, Value)> = sqlx::query_as(audited).fetch_all(&app.state.db).await.unwrap();
    assert_eq!(audited.into_iter().collect::<BTreeMap<_, _>>(), expected);
    site.stack.teardown().await;
}

/// The console shows passkeys among the ways in: an account's own and the person's, which open it over the sign-in
/// pages. An export names them as well, each where it belongs. Neither says what the device gave us.
#[tokio::test]
async fn the_console_and_exports_name_the_passkeys() {
    let site = site().await;
    let (app, owner, says) = (&site.stack.app, &site.stack.owner, Says::at(PAGES));
    let (person, shop, blog) = (site.person().await, site.a_id, site.b_id);
    let mut devices = Vec::new();
    for project in [None, Some(shop), Some(blog)] {
        devices.push(site.passkey(person, project, &says).await);
    }
    let ids = site.ids().await;
    let account = format!("/v1/projects/{shop}/users/{person}");
    let theirs = format!("/v1/workspaces/{}/users/{person}", owner.workspace_id);
    let mut told = Vec::new();
    for (page, expected) in [(&account, &ids[..2]), (&theirs, &ids[..1])] {
        let r = app.get(page, &owner.auth).await;
        r.assert(StatusCode::OK, "");
        assert!(r.body["methods"].as_array().unwrap().contains(&json!("passkey")), "{}", r.text);
        let mut ways = r.body["ways_in"].as_array().unwrap().clone();
        ways.retain(|way| way["kind"] == "passkey");
        for (way, id) in ways.iter().zip(expected) {
            let created = &way["created_at"];
            let shown = json!({ "id": id, "kind": "passkey", "detail": "Phone", "set_by": "user",
                                "created_at": created, "last_used_at": null });
            assert!(*way == shown && created.is_string(), "{way}");
        }
        assert_eq!((ways.len(), &r.body["factors"]), (expected.len(), &json!([])), "{}", r.text);
        told.push(r.text);
    }
    let all = [json!([ids[0], null]), json!([ids[1], shop]), json!([ids[2], blog])];
    for (page, expected) in [(&account, &[json!([ids[1], null])][..]), (&theirs, &all[..])] {
        let r = app.get(&format!("{page}/export"), &owner.auth).await;
        r.assert(StatusCode::OK, "");
        let passkeys = r.body["passkeys"].as_array().unwrap();
        let places: Vec<_> = passkeys.iter().map(|one| json!([one["id"], one["project_id"]])).collect();
        assert_eq!(places, expected, "{}", r.text);
        let named = |one: &Value| one["name"] == "Phone" && one["rp_id"] == HOST && one["last_used_at"].is_null();
        assert!(passkeys.iter().all(named), "{}", r.text);
        told.push(r.text);
    }
    for part in devices.iter().flat_map(|device| [device.id.clone(), device.public_key()]) {
        for written in [encode(&part), HEXLOWER.encode(&part)] {
            assert!(told.iter().all(|text| !text.contains(&written)), "{written}");
        }
    }
    site.stack.teardown().await;
}

// ------------------------------------------------------------------ the account page

/// A person adds passkeys, names them and removes one: what that takes, what they are told, and who is signed out by
/// it. Whoever knows only the password adds none, for it would let them in after a new password too.
#[tokio::test]
async fn a_person_manages_their_own_passkeys() {
    let site = site().await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let mut browser = Browser::home(&site).await;
    assert!(!browser.page.text.contains("asskey") && browser.policy() == CSP, "{}", browser.page.text);

    site.allow_passkeys(true).await;
    browser.open("/account").await;
    browser.says(StatusCode::OK, "So nobody who only knows your password can add a passkey", "the password alone");
    assert!(!browser.asks(ADD) && browser.policy() == CSP, "{}", browser.page.text);
    let session = "SELECT id::text FROM auth_private.sessions WHERE project_id IS NULL";
    let session: Uuid = site.stack.text(session.to_owned()).await.parse().unwrap();
    let asked = json!({
        "challenge": site.asks(Purpose::Add, session.as_bytes(), 0).await.text(), "rp": { "id": HOST },
        "user": { "id": encode(person.to_string().as_bytes()) },
    });
    let mut form = browser.fields("/account/reauth/code");
    form.insert("credential".to_owned(), Passkey::create(&asked, &says).1.to_string());
    browser.post(ADD, form).await.refuses(StatusCode::FORBIDDEN, "Confirm it is you first.", "past the page");
    assert_eq!(site.kept().await, (0, 0));

    browser.send("/account/reauth/code", &[]).await.type_code("/account/reauth/verify").await;
    let options = browser.options(ADD);
    assert_eq!((&options["rp"]["id"], &options["user"]["name"]), (&json!(HOST), &json!(EMAIL)), "{options}");
    assert_eq!(decode(&options["user"]["id"]), person.to_string().into_bytes());
    assert_eq!((&options["excludeCredentials"], &options["attestation"]), (&json!([]), &json!("none")));
    let selection = &options["authenticatorSelection"];
    assert_eq!((&selection["residentKey"], &selection["userVerification"]), (&json!("required"), &json!("required")));
    assert!(browser.policy().contains("script-src 'self';") && browser.page.text.contains(" data-known=\""));
    let google = Says { aaguid: Uuid::from_u128(0xea9b8d66_4d01_1d21_3ce4_b6b48cb575d4), ..says.clone() };
    let (mut phone, made) = Passkey::create(&options, &google);
    browser.add(&made).await.says(StatusCode::OK, "Google Password Manager</strong><span>added 20", "the first");
    assert_eq!(browser.at, DONE);
    let known = json!([{ "type": "public-key", "id": encode(&phone.id), "transports": ["internal", "hybrid"] }]);
    assert_eq!(browser.options(ADD)["excludeCredentials"], known);

    // Whoever signs in with a passkey has shown more than a password. It says nothing of the mailbox, though.
    let mut second = Browser::waiting(&site).await;
    second.use_passkey(&mut phone, &says).await.open("/account").await;
    second.says(StatusCode::OK, "last used 20", "used");
    assert!(!second.asks("/account/step") && !second.asks("/account/email"), "{}", second.page.text);
    let (mut key, made) = Passkey::create(&second.options(ADD), &says);
    second.add(&made).await.says(StatusCode::OK, "Passkey</strong><span>added 20", "the second");
    let ids = site.ids().await;
    second.send(RENAME, &[("passkey", &ids[1]), ("name", " Blue <key> ")]).await;
    second.says(StatusCode::OK, "Blue &lt;key&gt;</strong><span>added 20", "renamed");
    for name in [" ", "a\u{7}", &"a".repeat(121)] {
        second.send(RENAME, &[("passkey", &ids[1]), ("name", name)]).await;
        second.says(StatusCode::BAD_REQUEST, "Blue &lt;key&gt;</strong><span>added 20", "no name");
    }

    // Somebody else's is not theirs to change.
    let bo = site.stack.user("bo@example.test").await;
    site.passkey(bo, None, &says).await;
    let of_bo = site.ids().await.pop().unwrap();
    second.send(RENAME, &[("passkey", &of_bo), ("name", "mine")]).await.send(REMOVE, &[("passkey", &of_bo)]).await;
    let named = "SELECT string_agg(name, ', ' ORDER BY created_at, id) FROM auth_private.factors";
    assert_eq!(site.stack.text(named.to_owned()).await, "Google Password Manager, Blue <key>, Phone");

    // Out goes whoever came in with the one that goes, but not who removes it.
    let mut others = [Browser::waiting(&site).await, Browser::waiting(&site).await];
    others[0].use_passkey(&mut phone, &says).await;
    others[1].use_passkey(&mut key, &says).await;
    second.send(REMOVE, &[("passkey", &ids[0])]).await;
    assert_eq!(second.at, DONE, "{}", second.page.text);
    assert_eq!((others[0].stays().await, others[1].stays().await), (false, true));
    assert_eq!((browser.stays().await, second.stays().await), (true, true));
    let mut gone = Browser::waiting(&site).await;
    gone.use_passkey(&mut phone, &says).await.is_out(StatusCode::UNAUTHORIZED, REFUSED, "removed");
    let added = "A passkey was added to your Acme account";
    assert_eq!(site.told(), [added, added, "A passkey was removed from your Acme account"]);

    // Where they are off, they can be removed still.
    site.allow_passkeys(false).await;
    second.open("/account").await.says(StatusCode::OK, "Passkeys are switched off here", "off");
    assert!(!second.asks(ADD) && second.policy() == CSP, "{}", second.page.text);
    second.send(REMOVE, &[]).await;
    assert!(second.at == DONE && !second.page.text.contains("asskey"), "{}", second.page.text);
    site.stack.teardown().await;
}

/// An answer adds one passkey, once, for the session that was asked. Nothing is written of any other.
#[tokio::test]
async fn a_passkey_is_added_once_and_for_whom_it_was_asked() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let (mut browser, mut another) = (Browser::home(&site).await, Browser::home(&site).await);
    // As if both had typed a mailed code.
    site.sql("UPDATE auth_private.sessions SET amr = '{otp,pwd}'").await;
    let options = browser.open("/account").await.options(ADD);
    let theirs = another.open("/account").await.options(ADD);
    let session = "SELECT id::text FROM auth_private.sessions WHERE project_id IS NULL ORDER BY id LIMIT 1";
    let session: Uuid = site.stack.text(session.to_owned()).await.parse().unwrap();
    let asked = async |purpose, seconds| {
        let challenge = site.asks(purpose, session.as_bytes(), seconds).await.text();
        let mut options = options.clone();
        options["challenge"] = json!(challenge);
        options
    };
    let made = |options: &Value, says: &Says| Passkey::create(options, says).1;
    let (not_added, late) = ("No passkey was added.", "That took too long.");
    let client = |client: Value| says.clone().client(client);
    let answers = [
        ("another session was asked", not_added, made(&theirs, &says)),
        ("asked to sign in", not_added, made(&asked(Purpose::SignIn, 0).await, &says)),
        ("nobody asked", not_added, made(&options, &client(json!({ "challenge": encode(&[7; 40]) })))),
        ("an hour later", late, made(&asked(Purpose::Add, 3_600).await, &says)),
        ("nobody has checked who it was", not_added, made(&options, &says.clone().flags(PRESENT))),
        ("the name above", not_added, made(&options, &says.clone().name("auth.example.test"))),
        ("an app's page", not_added, made(&options, &Says::at("https://app.example.test"))),
        ("made to sign in", not_added, made(&options, &client(json!({ "type": "webauthn.get" })))),
        ("no answer", not_added, json!({})),
    ];
    for (what, text, answer) in &answers {
        browser.add(answer).await.refuses(StatusCode::BAD_REQUEST, text, what);
    }
    assert_eq!(site.kept().await, (0, 0));

    // The same form more than once, also at the same moment, is one passkey and one mail.
    let (phone, answer) = Passkey::create(&asked(Purpose::Add, 3_500).await, &says);
    let answer = answer.to_string();
    let typed = [("credential", answer.as_str())];
    let answers = join_all((0..4).map(|_| browser.once(ADD, &typed))).await;
    let sent = |answer: &two_projects::Answer| answer.headers.get("location").map(|to| to.to_str().unwrap().to_owned());
    assert!(answers.iter().all(|answer| sent(answer).as_deref() == Some(DONE)), "{:?}", answers[0].text);
    assert_eq!((site.kept().await, site.told().len()), ((1, 1), 1));

    // Its question is used up, and one passkey is not added twice, nor somebody else's.
    let options = browser.open("/account").await.options(ADD);
    let (_, first) = Passkey::create(&options, &says);
    browser.add(&first).await;
    assert_eq!((browser.at.as_str(), site.kept().await), (DONE, (2, 2)), "{}", browser.page.text);
    browser.add(&made(&options, &says)).await.refuses(StatusCode::BAD_REQUEST, late, "asked before");
    let bo = site.stack.user("bo@example.test").await;
    let of_bo = site.passkey(bo, None, &says).await;
    for (what, text, passkey) in [("theirs", "This device has a passkey", &phone), ("Bo's", not_added, &of_bo)] {
        let answer = passkey.made(&browser.options(ADD), &says);
        browser.add(&answer).await.refuses(StatusCode::CONFLICT, text, what);
    }
    assert_eq!((site.kept().await, site.told().len()), ((3, 2), 2));

    // There are ten at most. Those of a name that the pages had before do not count, and say so.
    let made = made(&browser.options(ADD), &says).to_string();
    let form = [("credential", made.as_str())];
    for _ in 2..MAX_PASSKEYS {
        site.passkey(person, None, &says).await;
    }
    assert_eq!(browser.once(ADD, &form).await.status, StatusCode::CONFLICT);
    another.open("/account").await.says(StatusCode::OK, "You have as many passkeys as you can have.", "ten");
    assert!(!another.asks(ADD), "{}", another.page.text);
    let old = &site.ids().await[0];
    site.sql(&format!("UPDATE auth_private.factors SET rp_id = 'old.example.test' WHERE id = '{old}'")).await;
    another.open("/account").await.says(
        StatusCode::OK,
        "<span>made for old.example.test, signs nobody in here</span>",
        "old",
    );
    assert!(another.asks(ADD), "{}", another.page.text);
    // Somebody has switched them off since the page was open.
    site.silently(false).await;
    browser.send(ADD, &form).await.refuses(StatusCode::BAD_REQUEST, "Passkeys are switched off here", "off");
    site.stack.teardown().await;
}

/// Beside an authenticator app a passkey is added after the app's code, without a mail. Who has signed in with the
/// passkey and removes it goes on with the app.
#[tokio::test]
async fn passkeys_beside_an_authenticator_app() {
    let site = site().await;
    site.allow_passkeys(true).await;
    let says = Says::at(PAGES);
    let secret = site.authenticator_app(None).await;
    let mut browser = Browser::new(&site);
    browser.open("/account").await.password().await.step(&shown(&secret, 0)).await.open("/account").await;
    let (mut phone, made) = Passkey::create(&browser.options(ADD), &says);
    browser.add(&made).await;
    assert_eq!(browser.at, DONE, "{}", browser.page.text);

    // The step is too old, or the sign-in.
    let mut form = browser.fields(ADD);
    form.insert("credential".to_owned(), Passkey::create(&browser.options(ADD), &says).1.to_string());
    for at in ["step_at", "auth_time"] {
        site.sql(&format!("UPDATE auth_private.sessions SET {at} = {at} - interval '11 minutes'")).await;
        browser.post(ADD, form.clone()).await.refuses(StatusCode::FORBIDDEN, "Confirm it is you first.", at);
        assert!(!browser.asks(ADD) && !browser.asks(REMOVE), "{at}: {}", browser.page.text);
        site.sql(&format!("UPDATE auth_private.sessions SET {at} = now()")).await;
    }
    assert_eq!(site.kept().await, (1, 1));

    let (mut with_phone, mut other) = (Browser::waiting(&site).await, Browser::waiting(&site).await);
    for one in [&mut with_phone, &mut other] {
        one.use_passkey(&mut phone, &says).await.open("/account").await;
        assert!(one.asks("/account/step/remove"), "{}", one.page.text);
    }
    with_phone.send(REMOVE, &[]).await;
    assert_eq!((with_phone.at.as_str(), site.kept().await.0), (DONE, 0), "{}", with_phone.page.text);
    assert_eq!((with_phone.stays().await, other.stays().await, browser.stays().await), (true, false, true));
    let steps = "SELECT count(*) FROM auth_private.sessions s JOIN auth_private.factors f ON f.id = s.step_factor \
                  WHERE f.kind = 'totp' AND s.step_at IS NOT NULL";
    assert_eq!(site.stack.scalar(steps).await, 2, "both have passed a step that is there");
    site.stack.teardown().await;
}

/// A new password signs everybody else out and ends no passkey: the mail about it says how many open the account still.
#[tokio::test]
async fn the_mail_about_a_new_password_counts_the_passkeys() {
    const NEW: &str = "violet lantern orbit";
    let site = site().await;
    site.allow_passkeys(true).await;
    let (person, says) = (site.person().await, Says::at(PAGES));
    let changed = || {
        let mails = site.stack.app.state.mailer.captured().into_iter();
        let texts = mails.filter(|mail| mail.subject == "Your password for Acme was changed").map(|mail| mail.text);
        texts.collect::<Vec<_>>()
    };
    let mut browser = Browser::home(&site).await;
    browser.send("/account/password", &[("password", &format!("{NEW} one"))]).await;
    assert!(changed().len() == 1 && !changed()[0].contains("passkey"), "{:?}", changed());

    let mut phone = site.passkey(person, None, &says).await;
    browser.open("/account").await.send("/account/password", &[("password", &format!("{NEW} two"))]).await;
    assert!(changed().len() == 2 && changed()[1].contains("A passkey still signs in to your account."));
    // One of a project opens that alone, one of a name from before nothing.
    site.passkey(person, Some(site.a_id), &says).await;
    site.passkey(person, None, &says).await;
    site.sql(
        "UPDATE auth_private.factors SET rp_id = 'old.example.test' WHERE id = (SELECT max(id::text)::uuid \
              FROM auth_private.factors)",
    )
    .await;
    site.passkey(person, None, &says).await;
    let mut lost = Browser::at(&site, &site.a).await;
    lost.follow("view=forgot").await.send("/signin/email", &[("email", EMAIL)]).await.type_code("/signin/code").await;
    lost.send("/signin/password/set", &[("password", &format!("{NEW} three"))]).await;
    assert!(changed().len() == 3 && changed()[2].contains("2 passkeys still sign in to your account."));
    assert_eq!((lost.stays().await, browser.stays().await), (true, false));
    let mut opened = Browser::waiting(&site).await;
    assert!(opened.use_passkey(&mut phone, &says).await.sso().is_some(), "{}", opened.page.text);

    // Switched off they open nothing.
    site.allow_passkeys(false).await;
    lost.open("/account").await.send("/account/password", &[("password", &format!("{NEW} four"))]).await;
    assert!(changed().len() == 4 && !changed()[3].contains("passkey"), "{:?}", changed());
    site.stack.teardown().await;
}
