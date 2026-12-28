//! Addresses for ports of sandboxes (contract sandboxes.md "An address for a port"): who gets one, what opens it, and
//! what the routers hear of it. The test plays the server and its router.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/sandboxes.rs"]
mod sandboxes;

use std::time::{Duration, Instant};

use common::agent::new_key;
use common::http_router::Routes;
use common::server::address_of;
use common::{Auth, Resp};
use data_encoding::BASE64;
use http::StatusCode;
use oxarium_backend::compute::{self, parse_operator_certificate, store_operator_certificate};
use oxarium_backend::crypto::sha256;
use oxarium_backend::effects::Effects;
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

/// What the routers know of an address, and which snapshot says so.
async fn led_to(s: &Site, address: &Value) -> (i64, Option<Value>) {
    let snapshot = s.server.router.snapshot().await;
    let all = snapshot.0["sandboxes"].as_array().cloned().unwrap_or_default();
    (snapshot.generation(), all.into_iter().find(|to| to["hostname"] == host_of(address)))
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

// ------------------------------------------------------------------ what the routers hear

#[tokio::test]
async fn the_routers_lead_to_a_port_as_long_as_its_sandbox_runs() {
    let s = Site::start().await;
    let certificate = certified(&s, &[&format!("*{BELOW}")]).await;
    let id = s.made(owner(&s), s.prod, small()).await["id"].clone();
    let port = address(&s, &id, json!({ "port": 5173 })).await;
    let Routes(before) = s.server.router.snapshot().await;
    assert!(before.get("sandboxes").is_none(), "nothing runs there yet");

    s.runs(&id).await;
    let (began, entry) = led_to(&s, &port).await;
    let key = sha256(port["key"].as_str().unwrap().as_bytes());
    let mut there = json!({
        "hostname": host_of(&port), "certificate_id": certificate, "address": address_of(id.as_str().unwrap()),
        "port": 5173, "key_sha256": BASE64.encode(&key), "as_localhost": false,
        "limits": { "max_requests": 64, "max_body_bytes": 104_857_600, "response_head_timeout_s": 60 },
    });
    assert_eq!(entry.as_ref(), Some(&there));
    // Whoever asks for it once more changes nothing.
    assert_eq!(address(&s, &id, json!({ "port": 5173 })).await, port);
    assert_eq!(led_to(&s, &port).await, (began, entry));

    // The last call says how what listens there is asked, and a second port stands beside the first.
    let local = address(&s, &id, json!({ "port": 5173, "as_localhost": true })).await;
    assert_eq!(local, port);
    there["as_localhost"] = json!(true);
    let (changed, entry) = led_to(&s, &port).await;
    assert!(changed > began && entry == Some(there), "{entry:?}");
    let second = address(&s, &id, json!({ "port": 3000 })).await;
    assert_eq!(led_to(&s, &second).await.1.unwrap()["port"], 3000);
    // It is no service, and none of the names that people have.
    let routes = s.server.router.snapshot().await;
    assert!(routes.host(host_of(&port)).is_none() && routes.0["sandboxes"].as_array().unwrap().len() == 2);

    s.end(owner(&s), &id).await.assert(StatusCode::NO_CONTENT, "");
    let Routes(after) = s.server.router.snapshot().await;
    assert!(after.get("sandboxes").is_none(), "{after}");
}

#[tokio::test]
async fn an_address_is_good_as_soon_as_it_is_given() {
    let s = site().await;
    let id = s.running(owner(&s), s.prod, small()).await["id"].clone();
    let router = &s.server.router;
    let has = router.snapshot().await.generation();
    router.routes(has, 0).await.assert(204, "");

    let (app, who) = (s.server.app.clone(), owner(&s).clone());
    let path = format!("/v1/sandboxes/{}/ports", id.as_str().unwrap());
    let opening = tokio::spawn(async move { app.post(&path, &who, json!({ "port": 80 })).await });
    let asked = router.routes(has, 10).await;
    asked.assert(200, "");
    let next = Routes(asked.body);
    assert_eq!(next.0["sandboxes"][0]["port"], 80);
    // It has that one when it asks for what comes after it, and not before.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!opening.is_finished());
    router.routes(next.generation(), 0).await.assert(204, "");
    let answer = tokio::time::timeout(Duration::from_secs(1), opening).await.expect("an answer at once").unwrap();
    answer.assert(StatusCode::OK, "");

    // One that says nothing holds nobody up for long.
    let begun = Instant::now();
    address(&s, &id, json!({ "port": 81 })).await;
    let took = begun.elapsed();
    assert!((1_900..5_000).contains(&took.as_millis()), "{took:?}");
}

#[tokio::test]
async fn however_a_sandbox_ends_nobody_is_led_to_it_any_longer() {
    let s = site().await;
    let (app, state) = (&s.server.app, &s.server.app.state);
    let begun = async |environment: Uuid| {
        let id = s.running(owner(&s), environment, small()).await["id"].clone();
        let port = address(&s, &id, json!({ "port": 80 })).await;
        assert!(led_to(&s, &port).await.1.is_some());
        (id, port)
    };
    let gone = async |port: &Value, how: &str| assert_eq!(led_to(&s, port).await.1, None, "{how}");

    // Its server says so, and its container is still there.
    let (id, port) = begun(s.prod).await;
    s.says(&[Site::word(&id, "stopping", &json!({ "end": "out_of_memory" }))]).await;
    gone(&port, "its server has ended it").await;
    // Its time is over, and its server says nothing.
    let (_, port) = begun(s.prod).await;
    s.later(1_000).await;
    compute::maintenance(state).await;
    gone(&port, "its time is over").await;
    let (_, port) = begun(s.staging).await;
    app.delete(&format!("/v1/environments/{}", s.staging), owner(&s)).await.assert(StatusCode::NO_CONTENT, "");
    gone(&port, "its environment is deleted").await;
    let (_, port) = begun(s.prod).await;
    s.sets(owner(&s), "off").await.assert(StatusCode::OK, "");
    gone(&port, "the project has switched them off").await;
    s.sets(owner(&s), "people").await.assert(StatusCode::OK, "");

    // Its server is taken away. Where there are sandboxes no call does that, so this is what one would do.
    let (_, port) = begun(s.prod).await;
    let node: Uuid = sqlx::query_scalar("SELECT id FROM nodes").fetch_one(&app.owner_db).await.unwrap();
    let mut tx = state.db.begin().await.unwrap();
    let http_routes_changed = oxarium_backend::sandboxes::forget_node(&mut tx, node).await.unwrap();
    assert!(http_routes_changed, "nobody tells the routers");
    Effects { http_routes_changed, ..Effects::default() }.commit(state, tx).await.unwrap();
    gone(&port, "its server is taken away").await;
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
