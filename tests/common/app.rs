//! The app of project A: where it is on the web, and somebody's session at the project's API. For the tests with two
//! projects.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use http::{Method, StatusCode};
use oxarium_backend::enduser::relay::relay_workspace;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::authenticator::{Passkey, Says};
use crate::common::stack::{APPS_DOMAIN, api_host};
use crate::two_projects::{Answer, EMAIL, Site, claims_of, site};

/// Domains of Shop: two of production, one that waits for its certificate, one that only redirects, and a preview's.
pub const SHOP: &str = "app.shop.test";
pub const WWW: &str = "www.shop.test";
pub const WAITING: &str = "waiting.shop.test";
pub const REDIRECTS: &str = "old.shop.test";
pub const OF_PR_7: &str = "pr-7.shop.test";
/// The page of Shop's app that asks for passkeys, which are bound to the name above its two domains.
pub const PAGE: &str = "https://app.shop.test";
pub const NAME: &str = "shop.test";

/// The two halves of `registerPasskey`.
pub const ASK: &str = "/passkeys/registration/options";
pub const ADD: &str = "/passkeys/registration/verify";

/// The two halves of `signInWithPasskey`.
pub const ASK_ANYBODY: &str = "/passkeys/authentication/options";
pub const SIGN_IN: &str = "/passkeys/authentication/verify";

impl Site {
    /// Shop gets a web service in each of its environments, with the domains above. Its default hostname is the answer.
    pub async fn on_the_web(&self) -> String {
        let domains = [
            ("production", SHOP, "active", None),
            ("production", WWW, "active", None),
            ("production", WAITING, "issuing", None),
            ("production", REDIRECTS, "active", Some(SHOP)),
            ("preview", OF_PR_7, "active", None),
        ];
        self.stack.on_the_web(self.a_id, &domains).await;
        format!("pages-{}.{APPS_DOMAIN}", self.a)
    }

    /// [`site`] whose Shop is on the web and has passkeys on.
    pub async fn with_passkeys() -> Self {
        let site = site().await;
        site.on_the_web().await;
        let on = json!({ "api_auth": { "passkeys": { "enabled": true, "rp_id": NAME } } });
        let path = format!("/v1/projects/{}/auth", site.a_id);
        site.stack.app.patch(&path, &site.stack.owner.auth, on).await.assert(StatusCode::OK, "");
        site
    }

    /// A call of Shop's server about the account in `path`.
    pub async fn by_key(&self, method: Method, path: &str) -> Answer {
        let (path, key) = (format!("/auth/v1/admin/users/{path}"), [("apikey", self.a_secret.as_str())]);
        self.call(&api_host(&self.a), method, &path, &key, None).await
    }

    /// A page of Shop's app, where nobody has signed in, calls its API.
    pub async fn page(&self, path: &str, body: Option<Value>) -> Answer {
        let (path, key) = (format!("/auth/v1{path}"), [("apikey", self.a.as_str())]);
        self.call(&api_host(&self.a), Method::POST, &path, &key, body).await
    }

    /// What the app gets for the browser of somebody who signs in.
    pub async fn asked(&self) -> Value {
        let r = self.page(ASK_ANYBODY, None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// Hands in what a device has signed for it.
    pub async fn answer(&self, asked: &Value, signed: &Value) -> Answer {
        self.page(SIGN_IN, Some(said(asked, signed))).await
    }

    /// Both.
    pub async fn use_passkey(&self, device: &mut Passkey, says: &Says) -> Answer {
        let asked = self.asked().await;
        self.answer(&asked, &device.sign(&asked["options"], says)).await
    }

    /// The session that it opens.
    pub async fn entered(&self, device: &mut Passkey, says: &Says) -> Session<'_> {
        Session::of(self, "", &self.use_passkey(device, says).await)
    }

    /// The events of all accounts whose kind is like `kind`, each with its way and who did it, sorted.
    pub async fn events(&self, kind: &str) -> String {
        let sql = "SELECT coalesce(string_agg(e, ', ' ORDER BY e), '') \
                     FROM (SELECT concat_ws(' ', kind, data ->> 'way', data ->> 'by') AS e \
                             FROM auth_private.account_events WHERE kind LIKE '{kind}') events";
        self.stack.text(sql.replace("{kind}", kind)).await
    }

    /// The audit log of `action`: whose account it was and what it says, oldest first.
    pub async fn audit(&self, action: &str) -> Vec<(String, Value)> {
        sqlx::query_as("SELECT resource_id, metadata FROM audit_events WHERE action = $1 ORDER BY occurred_at, id")
            .bind(action)
            .fetch_all(&self.stack.app.state.db)
            .await
            .unwrap()
    }

    /// The same, once `count` rows have come there from the workspace.
    pub async fn relayed(&self, action: &str, count: usize) -> Vec<(String, Value)> {
        for _ in 0..50 {
            // The relay that the call began may have the rows for a moment.
            relay_workspace(&self.stack.app.state, self.stack.owner.workspace_id).await.unwrap();
            let audit = self.audit(action).await;
            if audit.len() == count {
                return audit;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        self.audit(action).await
    }
}

/// It holds the tokens that whoever opened it got.
pub struct Session<'a> {
    pub site: &'a Site,
    /// `/preview/<name>` of a preview, empty for production.
    pub prefix: &'a str,
    pub access: String,
    pub refresh: String,
}

impl<'a> Session<'a> {
    pub fn of(site: &'a Site, prefix: &'a str, answer: &Answer) -> Self {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        let token = |name: &str| answer.body[name].as_str().unwrap().to_owned();
        Self { site, prefix, access: token("access_token"), refresh: token("refresh_token") }
    }

    /// A sign-in with the password.
    pub async fn at(site: &'a Site, prefix: &'a str) -> Self {
        Self::of(site, prefix, &site.sign_in(&site.a, prefix).await)
    }

    pub async fn new(site: &'a Site) -> Self {
        Self::at(site, "").await
    }

    /// A sign-in with a password that was set since.
    pub async fn with(site: &'a Site, password: &str) -> Self {
        let (path, key) = ("/auth/v1/token?grant_type=password", [("apikey", site.a.as_str())]);
        let body = json!({ "email": EMAIL, "password": password });
        Self::of(site, "", &site.call(&api_host(&site.a), Method::POST, path, &key, Some(body)).await)
    }

    /// A sign-in with a mailed code.
    pub async fn by_mail(site: &'a Site) -> Self {
        Self::mailed(site, EMAIL).await
    }

    /// The same by whoever reads the mail to `email`.
    pub async fn mailed(site: &'a Site, email: &str) -> Self {
        let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
        let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": email }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let body = json!({ "email": email, "token": site.mail(email).0, "type": "email" });
        Self::of(site, "", &site.call(&host, Method::POST, "/auth/v1/verify", &key, Some(body)).await)
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Answer {
        let (key, bearer) = (self.site.a.as_str(), format!("Bearer {}", self.access));
        let path = format!("{}/auth/v1{path}", self.prefix);
        let headers = [("apikey", key), ("authorization", bearer.as_str())];
        self.site.call(&api_host(key), method, &path, &headers, body).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Answer {
        self.call(Method::POST, path, Some(body)).await
    }

    /// What the app gets for the browser of somebody who adds a passkey.
    pub async fn asked(&self) -> Value {
        let r = self.post(ASK, json!({})).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    /// Hands in what a device has said to it.
    pub async fn add(&self, asked: &Value, credential: &Value) -> Answer {
        self.post(ADD, said(asked, credential)).await
    }

    /// Both: a new device, and the passkey that the account has of it.
    pub async fn new_passkey(&self) -> (Passkey, Uuid) {
        let asked = self.asked().await;
        let (device, made) = Passkey::create(&asked["options"], &Says::at(PAGE));
        let r = self.add(&asked, &made).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        (device, id_of(&r))
    }

    /// The user object, asked for now.
    pub async fn user(&self) -> Value {
        let r = self.call(Method::GET, "/user", None).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        r.body
    }

    pub fn level(&self) -> String {
        level(&self.access)
    }

    /// Its id.
    pub fn id(&self) -> String {
        claims_of(&self.access)["session_id"].as_str().unwrap().to_owned()
    }

    /// Goes on with the refresh token.
    pub async fn refresh(&mut self) -> Answer {
        let r = self.site.refresh(&self.site.a, self.prefix, &self.refresh).await;
        if r.status == StatusCode::OK {
            *self = Self::of(self.site, self.prefix, &r);
        }
        r
    }
}

/// What a page sends back of what it was `asked`.
pub fn said(asked: &Value, credential: &Value) -> Value {
    json!({ "challenge_id": asked["challenge_id"], "credential": credential })
}

/// What an access token says: the level, and the methods from the newest on.
pub fn level(access: &str) -> String {
    let claims = claims_of(access);
    let methods = claims["amr"].as_array().unwrap().iter().map(|method| method["method"].as_str().unwrap());
    std::iter::once(claims["aal"].as_str().unwrap()).chain(methods).collect::<Vec<_>>().join(" ")
}

/// How a call was refused: its status and its code.
pub fn refused(r: &Answer) -> String {
    format!("{} {}", r.status.as_u16(), r.body["code"].as_str().unwrap_or(&r.text))
}

pub fn id_of(r: &Answer) -> Uuid {
    r.body["id"].as_str().unwrap().parse().unwrap()
}
