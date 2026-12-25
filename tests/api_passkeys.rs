//! Passkeys of a project's own accounts (auth.md "Phase B: passkeys"), with a device in software: which name they may
//! be bound to, and who gives them another one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/devices.rs"]
mod devices;
#[path = "common/two_projects.rs"]
mod two_projects;

use authenticator::Says;
use common::stack::APPS_DOMAIN;
use common::{Auth, Resp};
use http::StatusCode;
use serde_json::{Value, json};
use two_projects::{Site, site};
use uuid::Uuid;

/// Domains of Shop: two of production, one that waits for its certificate, one that only redirects, and a preview's.
const SHOP: &str = "app.shop.test";
const WWW: &str = "www.shop.test";
const WAITING: &str = "waiting.shop.test";
const REDIRECTS: &str = "old.shop.test";
const OF_PR_7: &str = "pr-7.shop.test";

impl Site {
    async fn sql(&self, text: &str) {
        let mut admin = self.stack.admin().await;
        sqlx::raw_sql(sqlx::AssertSqlSafe(text.to_owned())).execute(&mut admin).await.unwrap();
    }

    /// Shop gets a web service in each of its environments, with the domains above. Its default hostname is the answer.
    async fn on_the_web(&self) -> String {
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

    /// What the audit log says of the newest change of a project's settings.
    async fn audited(&self) -> Value {
        let newest =
            "SELECT metadata FROM audit_events WHERE action = 'auth.settings_updated' ORDER BY id DESC LIMIT 1";
        sqlx::query_scalar(newest).fetch_one(&self.stack.app.owner_db).await.unwrap()
    }
}

fn refused(r: &Resp, code: &str, what: &str) {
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

    refused(&site.set(owner, json!({ "enabled": true })).await, "required", "on without a name");
    let elsewhere = format!("web-pr-7-{}.{APPS_DOMAIN}", site.a);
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
        refused(&site.set(owner, json!({ "enabled": true, "rp_id": name })).await, code, name);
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
    refused(&site.set(owner, json!({ "rp_id": "elsewhere.test" })).await, "not_a_hostname", "no need to ask");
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
    refused(&site.set(&token, json!({ "rp_id": WWW, "enabled": true })).await, "not_alone", "with the switch");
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
