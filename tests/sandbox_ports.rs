//! Addresses for ports of sandboxes (contract sandboxes.md "An address for a port"): who gets one, what opens it, and
//! what the routers hear of it. The test plays the server and its router.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/sandboxes.rs"]
mod sandboxes;

use common::agent::new_key;
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::compute::{parse_operator_certificate, store_operator_certificate};
use sandboxes::Site;
use serde_json::{Value, json};
use uuid::Uuid;

const BELOW: &str = ".apps.example.test";

/// The operator has a certificate for these names.
async fn certified(s: &Site, names: &[&str]) -> Uuid {
    let (key, names) = (new_key(), names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>());
    let cert = rcgen::CertificateParams::new(names).unwrap().self_signed(&key).unwrap();
    let state = &s.server.app.state;
    let cert = parse_operator_certificate(&cert.pem(), &key.serialize_pem(), &state.fleet.provider).unwrap();
    store_operator_certificate(state, &cert).await.unwrap()
}

/// A server with a certificate for all names below the domain of its apps.
async fn site() -> Site {
    let s = Site::start().await;
    certified(&s, &[&format!("*{BELOW}")]).await;
    s
}

fn owner(s: &Site) -> &Auth {
    &s.server.owner.auth
}

fn small() -> Value {
    json!({ "memory_mb": 128 })
}

async fn opens(s: &Site, who: &Auth, id: &Value, body: Value) -> Resp {
    s.server.app.post(&format!("/v1/sandboxes/{}/ports", id.as_str().unwrap()), who, body).await
}

/// The address of a port, as the owner gets it.
async fn address(s: &Site, id: &Value, body: Value) -> Value {
    let r = opens(s, owner(s), id, body).await;
    r.assert(StatusCode::OK, "");
    r.body
}

fn host_of(address: &Value) -> &str {
    address["address"].as_str().unwrap().strip_prefix("https://").unwrap()
}

#[track_caller]
fn wrong(r: &Resp) -> (&str, &str) {
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    let error = &r.body["errors"][0];
    (error["field"].as_str().unwrap(), error["code"].as_str().unwrap())
}

// ------------------------------------------------------------------ one address and one key

#[tokio::test]
async fn a_port_has_one_address_and_one_key() {
    let s = site().await;
    // Also before the sandbox runs.
    let id = s.made(owner(&s), s.prod, small()).await["id"].clone();
    let first = address(&s, &id, json!({ "port": 5173 })).await;
    let (host, key) = (host_of(&first), first["key"].as_str().unwrap());
    let name = host.strip_suffix(BELOW).and_then(|name| name.strip_prefix("sbx-")).unwrap();
    assert!(name.len() == 16 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "{host}");
    assert_eq!(key.len(), 43, "32 bytes");
    let url = format!("https://{host}/?key={key}");
    assert_eq!(first, json!({ "port": 5173, "url": url, "address": format!("https://{host}"), "key": key }));

    s.runs(&id).await;
    assert_eq!(address(&s, &id, json!({ "port": 5173 })).await, first);
    let of_another_port = address(&s, &id, json!({ "port": 3000 })).await;
    let second = s.running(owner(&s), s.prod, small()).await["id"].clone();
    let of_another_sandbox = address(&s, &second, json!({ "port": 5173 })).await;
    for what in ["address", "key"] {
        let all = [&first, &of_another_port, &of_another_sandbox].map(|a| a[what].as_str().unwrap());
        assert!(all[0] != all[1] && all[0] != all[2] && all[1] != all[2], "{all:?}");
    }

    // The key is noted nowhere.
    let noted: Vec<String> =
        sqlx::query_scalar("SELECT a::text FROM sandbox_addresses a").fetch_all(&s.server.app.owner_db).await.unwrap();
    assert!(noted.len() == 3 && !noted.concat().contains(key), "{noted:?}");
}

#[tokio::test]
async fn a_sandbox_has_eight_of_them_at_most() {
    let s = site().await;
    let id = s.running(owner(&s), s.prod, small()).await["id"].clone();
    for (body, code) in [
        (json!({}), "required"),
        (json!({ "port": null }), "required"),
        (json!({ "port": 0 }), "out_of_range"),
        (json!({ "port": -1 }), "out_of_range"),
        (json!({ "port": 65536 }), "out_of_range"),
    ] {
        assert_eq!(wrong(&opens(&s, owner(&s), &id, body).await), ("port", code));
    }
    let mut all = Vec::new();
    for port in [1, 22, 80, 3000, 5173, 8000, 8080, 65535] {
        all.push(address(&s, &id, json!({ "port": port })).await);
    }
    assert_eq!(wrong(&opens(&s, owner(&s), &id, json!({ "port": 9000 })).await), ("port", "too_many"));
    for known in &all {
        assert_eq!(address(&s, &id, json!({ "port": known["port"] })).await, *known);
    }
    // Another sandbox has eight of its own.
    let second = s.running(owner(&s), s.prod, small()).await["id"].clone();
    address(&s, &second, json!({ "port": 9000 })).await;

    s.end(owner(&s), &id).await.assert(StatusCode::NO_CONTENT, "");
    opens(&s, owner(&s), &id, json!({ "port": 80 })).await.assert(StatusCode::CONFLICT, "sandbox_ended");
}

#[tokio::test]
async fn whoever_may_go_into_a_sandbox_opens_its_ports() {
    let s = site().await;
    let (app, ws) = (&s.server.app, s.server.owner.workspace_id);
    let mut people = Vec::new();
    for (name, role) in [("one", "developer"), ("other", "developer"), ("viewer", "viewer")] {
        people.push(app.add_member(owner(&s), ws, &format!("{name}@example.com"), role).await.auth);
    }
    let (_, token) = app.create_token(owner(&s), ws, &["sandboxes:run"], None).await;
    let staging = s.running(&people[0], s.staging, small()).await["id"].clone();
    let prod = s.running(&people[0], s.prod, small()).await["id"].clone();
    let of_token = s.running(&token, s.prod, small()).await["id"].clone();
    let nobodys = json!(Uuid::now_v7());
    for (who, id, status, code) in [
        (&people[0], &staging, StatusCode::OK, ""),
        (&people[0], &prod, StatusCode::OK, ""),
        // One of somebody else: away from production.
        (&people[1], &staging, StatusCode::OK, ""),
        (&people[1], &prod, StatusCode::FORBIDDEN, "forbidden"),
        (&people[2], &staging, StatusCode::FORBIDDEN, "forbidden"),
        (&token, &of_token, StatusCode::OK, ""),
        (&token, &staging, StatusCode::NOT_FOUND, "not_found"),
        (&people[0], &nobodys, StatusCode::NOT_FOUND, "not_found"),
        (&Auth::None, &staging, StatusCode::UNAUTHORIZED, ""),
    ] {
        opens(&s, who, id, json!({ "port": 80 })).await.assert(status, code);
    }
    let entered = s.audited("sandbox.entered").await;
    assert_eq!((entered.len(), &entered[0]["resource"]["id"]), (1, &staging));
}

#[tokio::test]
async fn a_name_needs_a_certificate_that_is_good_for_it() {
    let mut s = Site::start().await;
    let id = s.running(owner(&s), s.prod, small()).await["id"].clone();
    let port = json!({ "port": 80 });
    opens(&s, owner(&s), &id, port.clone()).await.assert(StatusCode::CONFLICT, "no_address");
    // Neither a name of its own nor one that is good for the names beside it.
    certified(&s, &["shop.apps.example.test", "*.example.test"]).await;
    opens(&s, owner(&s), &id, port.clone()).await.assert(StatusCode::CONFLICT, "no_address");
    certified(&s, &["console.example.test", "*.apps.example.test"]).await;
    address(&s, &id, port.clone()).await;

    // Where every name gets one from a CA, the operator's is only there until then.
    s = Site::with(&[("ACME_HOSTS", "true"), ("ACME_DIRECTORY_URL", "https://acme.example.test/directory")]).await;
    certified(&s, &["*.apps.example.test"]).await;
    let id = s.running(owner(&s), s.prod, small()).await["id"].clone();
    opens(&s, owner(&s), &id, port).await.assert(StatusCode::CONFLICT, "no_address");
}
