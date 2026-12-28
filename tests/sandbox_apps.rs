//! What a project's own code may do with sandboxes (contract sandboxes.md "From an app"): at the project's address, with
//! its secret key.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/sandboxes.rs"]
mod sandboxes;

use common::Auth;
use common::server::DATABASES;
use http::StatusCode;
use sandboxes::Site;
use serde_json::{Value, json};

const APPS_DOMAIN: &str = "apps.example.test";
/// What a server has that can have sign-in.
const SIGN_IN: [(&str, &str); 4] = [
    ("AUTH_DOMAIN", "auth.example.test"),
    ("AUTH_UPSTREAMS", "10.90.0.7:8081"),
    ("MAIL_SMTP_URL", "smtp://mail.example.test:1025?tls=none"),
    ("MAIL_FROM", "Oxarium <login@example.test>"),
];

/// A project whose workspace has no sign-in, and its address.
async fn site() -> (Site, String) {
    let s = Site::with(&[&DATABASES[..], &SIGN_IN[..]].concat()).await;
    let label: String = sqlx::query_scalar("SELECT ref FROM projects WHERE id = $1")
        .bind(s.project)
        .fetch_one(&s.server.app.owner_db)
        .await
        .unwrap();
    (s, format!("{label}.{APPS_DOMAIN}"))
}

fn owner(s: &Site) -> &Auth {
    &s.server.owner.auth
}

/// The service that a request to `host` goes to.
async fn leads_to(s: &Site, host: &str) -> Option<Value> {
    s.server.router.snapshot().await.service_for(host).cloned()
}

// ------------------------------------------------------------------ the address

#[tokio::test]
async fn the_address_of_a_project_is_there_as_soon_as_its_code_may_have_sandboxes() {
    let (s, host) = site().await;
    let before = s.server.router.snapshot().await.generation();
    assert_eq!(leads_to(&s, &host).await, None);

    s.sets(owner(&s), "people_and_app").await.assert(StatusCode::OK, "");
    let routes = s.server.router.snapshot().await;
    assert!(routes.generation() > before);
    let calls = routes.service_for(&host).unwrap();
    assert_eq!(calls["platform"], "auth");
    assert_eq!(
        (&calls["upstreams"][0]["address"], &calls["upstreams"][0]["port"]),
        (&json!("10.90.0.7"), &json!(8081))
    );
    // A whole file goes through it, and somebody waits for a sandbox to run.
    let limits = &calls["limits"];
    assert_eq!((&limits["max_body_bytes"], &limits["response_head_timeout_s"]), (&json!(101 << 20), &json!(80)));

    // Whoever signs in there gets to the same place, and everybody else's address stays as it was.
    let settings = format!("/v1/workspaces/{}/auth", s.server.owner.workspace_id);
    let on = json!({ "enabled": true, "slug": "kopi" });
    s.server.app.put(&settings, owner(&s), on).await.assert(StatusCode::OK, "");
    assert_eq!(leads_to(&s, &host).await.unwrap()["id"], calls["id"]);
    let sign_in = leads_to(&s, "kopi.auth.example.test").await.unwrap();
    assert!(sign_in["platform"] == "auth" && sign_in["id"] != calls["id"], "{sign_in}");
    s.sets(owner(&s), "people").await.assert(StatusCode::OK, "");
    assert_eq!(leads_to(&s, &host).await.unwrap(), sign_in);

    // Without the one and the other it is gone.
    let off = json!({ "enabled": false });
    s.server.app.put(&settings, owner(&s), off).await.assert(StatusCode::OK, "");
    assert_eq!(leads_to(&s, &host).await, None);
}
