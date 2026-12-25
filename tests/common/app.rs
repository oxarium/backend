//! The app of project A: where it is on the web, and somebody's session at the project's API. For the tests with two
//! projects.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use http::{Method, StatusCode};
use oxarium_backend::enduser::relay::relay_workspace;
use serde_json::{Value, json};
use uuid::Uuid;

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

impl Site {
    /// Shop gets a web service in each of its environments, with the domains above. Its default hostname is the answer.
    pub async fn on_the_web(&self) -> String {
        let (app, service) = (&self.stack.app, Uuid::now_v7());
        let add = "INSERT INTO services (id, project_id, workspace_id, name, kind) VALUES ($1, $2, $3, 'web', 'web')";
        let add = sqlx::query(add).bind(service).bind(self.a_id).bind(self.stack.owner.workspace_id);
        add.execute(&app.owner_db).await.unwrap();
        let run = "INSERT INTO service_runtimes (id, service_id, environment_id, project_id, cpu_millis, memory_bytes, \
                                                 public) \
                   SELECT gen_random_uuid(), $1, id, project_id, 250, 268435456, true FROM environments \
                    WHERE project_id = $2";
        sqlx::query(run).bind(service).bind(self.a_id).execute(&app.owner_db).await.unwrap();
        let name = "INSERT INTO domains (id, workspace_id, project_id, environment_id, service_id, hostname, status, \
                                         redirect_to, verification_token) \
                    SELECT gen_random_uuid(), e.workspace_id, e.project_id, e.id, $1, d.hostname, d.status, \
                           d.target, 'x' \
                      FROM environments e JOIN unnest($3::text[], $4::text[], $5::text[], $6::text[]) \
                                               AS d (kind, hostname, status, target) ON d.kind = e.kind \
                     WHERE e.project_id = $2";
        let kinds = ["production", "production", "production", "production", "preview"];
        let states = ["active", "active", "issuing", "active", "active"];
        let targets = [None, None, None, Some(SHOP), None];
        let name = sqlx::query(name).bind(service).bind(self.a_id).bind(kinds);
        let name = name.bind([SHOP, WWW, WAITING, REDIRECTS, OF_PR_7]).bind(states).bind(targets);
        assert_eq!(name.execute(&app.owner_db).await.unwrap().rows_affected(), 5);
        app.state.enduser.forget_workspace(self.stack.owner.workspace_id);
        format!("web-{}.{APPS_DOMAIN}", self.a)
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
        let (host, key) = (api_host(&site.a), [("apikey", site.a.as_str())]);
        let r = site.call(&host, Method::POST, "/auth/v1/otp", &key, Some(json!({ "email": EMAIL }))).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let body = json!({ "email": EMAIL, "token": site.mail(EMAIL).0, "type": "email" });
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
