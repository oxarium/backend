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
use common::authenticator::{BACKUP_ELIGIBLE, PRESENT, Passkey, Says, VERIFIED, encode};
use common::stack::HOST;
use data_encoding::HEXLOWER;
use devices::{PAGES, shown};
use futures_util::future::join_all;
use http::{Method, StatusCode};
use oxarium_backend::enduser::flow::{Macs, PRE_COOKIE, runtime_key};
use oxarium_backend::enduser::pages::{CSP, PASSKEY_SCRIPT};
use oxarium_backend::enduser::passkeys::{Purpose, Question, Site as Bound};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use two_projects::{EMAIL, Site, claims_of, site, site_with};

const PATH: &str = "/signin/passkey";
/// The one answer to whatever does not fit.
const REFUSED: &str = "This passkey cannot sign you in here.";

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
    assert!(!browser.page.text.contains("<script") && browser.policy() == CSP, "{}", browser.page.text);
    let fields = browser.fields("/signin/password");
    browser.post(PATH, fields).await.is_out(StatusCode::BAD_REQUEST, "This sign-in request is not valid.", "off");

    site.allow_passkeys(true).await;
    let mut browser = Browser::at(&site, &site.a).await;
    assert!(browser.asks(PATH) && browser.asks("/signin/password"), "{}", browser.page.text);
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

    let macs = Macs::new(runtime_key(&site.stack.app.state).await.unwrap(), site.stack.owner.workspace_id);
    let (bound, pre) = (Bound::pages(PAGES).unwrap(), browser.cookie(PRE_COOKIE).unwrap().to_owned());
    let asked = |purpose: Purpose, seconds: i64| {
        let question = Question { site: &bound, purpose, whom: pre.as_bytes() };
        question.ask(&macs, OffsetDateTime::now_utc() - Duration::seconds(seconds)).unwrap().to_sign_in(&bound)
    };
    let late = phone.sign(&asked(Purpose::SignIn, 3_600), &says);
    browser.say(&late).await.is_out(StatusCode::BAD_REQUEST, "That took too long.", "an hour later");
    let other = phone.sign(&asked(Purpose::Add, 0), &says);
    browser.say(&other).await.is_out(StatusCode::UNAUTHORIZED, REFUSED, "asked to add one");
    let slow = phone.sign(&asked(Purpose::SignIn, 3_500), &says);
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
        app.post(&reset, &owner.auth, json!({ "keep_password": true })).await.assert(StatusCode::NO_CONTENT, "");
        assert_eq!(site.stack.scalar(left).await, left_after, "{place}");
        app.post(&reset, &owner.auth, json!({})).await.assert(StatusCode::CONFLICT, "conflict");
    }
    let kinds = "SELECT count(*) FROM audit_events \
                  WHERE action = 'user.second_step_reset' AND metadata -> 'kinds' = '[\"passkey\"]'";
    let audited: i64 = sqlx::query_scalar(kinds).fetch_one(&app.state.db).await.unwrap();
    assert_eq!(audited, 2);
    site.stack.teardown().await;
}
