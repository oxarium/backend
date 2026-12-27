//! Fleet: the agent protocol over real TLS with client certificates (join,
//! renewal, long-poll, reports), health, the scheduler and node lifecycle.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::{Duration, Instant};

use common::agent::{SimAgent, cert_der, csr_pem, new_key};
use common::{Resp, TestApp, User};
use futures_util::FutureExt;
use http::StatusCode;
use oxarium_backend::effects::Effects;
use oxarium_backend::fleet::pki::NodeCsr;
use oxarium_backend::fleet::{health, scheduler};
use oxarium_backend::password::PasswordService;
use oxarium_backend::state::AppState;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

/// Runs scheduler passes until one is not skipped (another pass may hold the lock).
async fn schedule(app: &TestApp) {
    for _ in 0..100 {
        let outcome = scheduler::run_pass(&app.state, true).await.unwrap();
        if !outcome.skipped {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("scheduler lock never free");
}

async fn node(app: &TestApp, owner: &User, id: Uuid) -> Value {
    let r = app.get(&format!("/v1/admin/nodes/{id}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

async fn create_workload(app: &TestApp, owner: &User, name: &str, pool: &str, replicas: u32, memory: i64) -> Uuid {
    let r = app
        .post(
            "/v1/admin/workloads",
            &owner.auth,
            json!({
                "name": name, "pool": pool, "replicas": replicas,
                "spec": { "image": "registry.example/proxy:1.0", "resources": { "cpu_millis": 100, "memory_bytes": memory } },
            }),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.text);
    r.id_at("/id")
}

async fn workload(app: &TestApp, owner: &User, id: Uuid) -> Value {
    let r = app.get(&format!("/v1/admin/workloads/{id}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body
}

fn instance_ids(desired: &Value) -> Vec<String> {
    desired["instances"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap().to_owned()).collect()
}

/// Marks a node's last report `secs` ago and runs a health sweep.
async fn age_reports(app: &TestApp, node_id: Uuid, secs: i64) {
    sqlx::query("UPDATE nodes SET last_report_at = now() - make_interval(secs => $2) WHERE id = $1")
        .bind(node_id)
        .bind(secs as f64)
        .execute(&app.db)
        .await
        .unwrap();
    health::run_once(&app.state).await.unwrap();
}

async fn admin_audit(app: &TestApp, owner: &User, prefix: &str) -> Vec<Value> {
    let r = app.get(&format!("/v1/admin/audit?action={prefix}&limit=100"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text);
    r.body["data"].as_array().unwrap().clone()
}

#[tokio::test]
async fn join_tokens_are_single_use_expiring_and_pool_bound() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;

    let created = app.join_token(&owner.auth, "edge").await;
    let token = created.body["token"].as_str().unwrap().to_owned();
    let parts: Vec<&str> = token.splitn(3, '_').collect();
    assert_eq!((parts[0], parts[1].len(), parts[2].len()), ("oxj", 26, 43), "{token}");
    assert!(parts[1].bytes().all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)));
    assert!(parts[2].bytes().all(|b| b.is_ascii_alphanumeric()));
    assert_eq!(
        created.body["command"].as_str().unwrap(),
        format!("oxarium-node join --server https://localhost:8443 --token {token} --ca-pin {}", fleet.pin)
    );
    // The secret is shown once: listings carry no token.
    let listed = app.get("/v1/admin/join-tokens", &owner.auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1);
    assert!(listed.body["data"][0].get("token").is_none());
    assert!(!listed.text.contains(&token));
    let stored: Vec<u8> = sqlx::query_scalar("SELECT secret_hash FROM join_tokens").fetch_one(&app.db).await.unwrap();
    assert_eq!(stored.len(), 32, "only a SHA-256 of the secret is stored");

    // Malformed, unknown, and wrong-secret tokens: one generic answer.
    let mut agent = app.agent(&fleet);
    let mut wrong_secret = token.clone();
    let last = wrong_secret.pop().unwrap();
    wrong_secret.push(if last == 'a' { 'b' } else { 'a' });
    let unknown = format!("oxj_01jabcdefghjkmnpqrstvwxyz0_{}", "a".repeat(43));
    for bad in ["nope", "oxj_short_x", unknown.as_str(), wrong_secret.as_str()] {
        agent.join(bad, "edge-1").await.assert(401, "join_token_invalid");
    }
    agent.join("", "edge-1").await.assert(422, "validation_failed");
    let mut body = agent.join_body(&token, "edge-1");
    body["labels"] = json!({ "pool": "system" });
    agent.join_with(&body).await.assert(422, "validation_failed");

    // A join request cannot pick its pool: the token decides.
    let mut body = agent.join_body(&token, "edge-1");
    body["pool"] = json!("system");
    let joined = agent.join_with(&body).await;
    joined.assert(201, "");
    assert_eq!(joined.body["pool"], "edge");
    assert_eq!(joined.body["overlay_address"], "10.90.0.1");
    assert_eq!(joined.body["instance_subnet"], "10.96.1.0/24");

    // Used once: a second node cannot reuse it.
    let mut second = app.agent(&fleet);
    second.join(&token, "edge-2").await.assert(401, "join_token_invalid");
    assert!(app.get("/v1/admin/join-tokens", &owner.auth).await.body["data"].as_array().unwrap().is_empty());

    // Expired and revoked tokens are refused the same way.
    let expiring = app.join_token(&owner.auth, "edge").await;
    sqlx::query("UPDATE join_tokens SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(expiring.id_at("/id"))
        .execute(&app.db)
        .await
        .unwrap();
    second.join(expiring.body["token"].as_str().unwrap(), "edge-2").await.assert(401, "join_token_invalid");
    let revoked = app.join_token(&owner.auth, "edge").await;
    app.delete(&format!("/v1/admin/join-tokens/{}", revoked.id_at("/id")), &owner.auth)
        .await
        .assert(StatusCode::NO_CONTENT, "");
    second.join(revoked.body["token"].as_str().unwrap(), "edge-2").await.assert(401, "join_token_invalid");
    app.delete(&format!("/v1/admin/join-tokens/{}", revoked.id_at("/id")), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");

    // Expiry bounds.
    for minutes in [4, 1441] {
        app.post("/v1/admin/join-tokens", &owner.auth, json!({ "pool": "edge", "expires_in_minutes": minutes }))
            .await
            .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");
    }
    app.post("/v1/admin/join-tokens", &owner.auth, json!({ "pool": "moon" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    let audit = admin_audit(&app, &owner, "join_token.").await;
    assert_eq!(audit.len(), 4, "3 created + 1 revoked");
    let joined = admin_audit(&app, &owner, "node.joined").await;
    assert_eq!(joined.len(), 1);
    assert_eq!(joined[0]["actor"]["type"], "system");
}

#[tokio::test]
async fn concurrent_joins_redeem_a_token_once_and_never_share_addresses() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;

    let token = app.join_token(&owner.auth, "compute").await.body["token"].as_str().unwrap().to_owned();
    let mut tasks = Vec::new();
    for i in 0..8 {
        let mut agent = app.agent(&fleet);
        let token = token.clone();
        tasks.push(tokio::spawn(async move { agent.join(&token, &format!("race-{i}")).await.status }));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap());
    }
    assert_eq!(statuses.iter().filter(|s| **s == 201).count(), 1, "{statuses:?}");
    assert_eq!(statuses.iter().filter(|s| **s == 401).count(), 7, "{statuses:?}");

    // Different tokens at once: distinct overlay addresses and subnets.
    let mut tasks = Vec::new();
    for i in 0..6 {
        let token = app.join_token(&owner.auth, "compute").await.body["token"].as_str().unwrap().to_owned();
        let mut agent = app.agent(&fleet);
        tasks.push(tokio::spawn(async move {
            let r = agent.join(&token, &format!("par-{i}")).await;
            r.assert(201, "");
            (
                r.body["overlay_address"].as_str().unwrap().to_owned(),
                r.body["instance_subnet"].as_str().unwrap().to_owned(),
            )
        }));
    }
    let mut overlays = std::collections::BTreeSet::new();
    let mut subnets = std::collections::BTreeSet::new();
    for task in tasks {
        let (overlay, subnet) = task.await.unwrap();
        overlays.insert(overlay);
        subnets.insert(subnet);
    }
    assert_eq!((overlays.len(), subnets.len()), (6, 6));
    assert!(!overlays.contains("10.90.0.1"), "the first node keeps .1");
}

#[tokio::test]
async fn certificates_pin_identity_and_renewal() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let token = app.join_token(&owner.auth, "edge").await.body["token"].as_str().unwrap().to_owned();
    let mut agent = app.agent(&fleet);
    let joined = agent.join(&token, "edge-1").await;
    joined.assert(201, "");
    let node_id = agent.node_id.unwrap();

    // CA pin: SHA-256 over the CA certificate's SubjectPublicKeyInfo DER.
    let ca_der = cert_der(joined.body["ca_pem"].as_str().unwrap());
    assert_eq!(ca_der, fleet.ca);
    let (_, ca) = x509_parser::parse_x509_certificate(&ca_der).unwrap();
    let spki = ca.tbs_certificate.subject_pki.raw;
    let pin = format!("sha256:{}", data_encoding::HEXLOWER.encode(&oxarium_backend::crypto::sha256(spki)));
    assert_eq!(pin, fleet.pin);
    assert!(ca.is_ca());

    // Node certificate: CN = node id, SAN URI urn:oxarium:node:<id>, 24 h, client auth.
    let der = cert_der(joined.body["certificate_pem"].as_str().unwrap());
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let cn = cert.subject().iter_common_name().next().unwrap().as_str().unwrap().to_owned();
    assert_eq!(cn, node_id.to_string());
    let san = cert.subject_alternative_name().unwrap().unwrap();
    let uris: Vec<String> = san
        .value
        .general_names
        .iter()
        .filter_map(|n| match n {
            x509_parser::extensions::GeneralName::URI(u) => Some((*u).to_owned()),
            _ => None,
        })
        .collect();
    assert_eq!(uris, vec![format!("urn:oxarium:node:{node_id}")]);
    let lifetime = cert.validity().not_after.timestamp() - cert.validity().not_before.timestamp();
    assert!((24 * 3600..=24 * 3600 + 600).contains(&lifetime), "{lifetime}");
    assert!(joined.body["renew_after"].is_string());

    // No certificate: 401. A certificate from another CA: refused in TLS.
    let mut anonymous = app.agent(&fleet);
    anonymous.desired(0, 0).await.assert(401, "client_certificate_required");
    let forged_key = new_key();
    let mut params = rcgen::CertificateParams::new(vec![format!("urn:oxarium:node:{node_id}")]).unwrap();
    params.distinguished_name.push(rcgen::DnType::CommonName, node_id.to_string());
    let forged = params.self_signed(&forged_key).unwrap().pem();
    anonymous.key = forged_key;
    anonymous.use_certificate(forged);
    assert!(anonymous.try_call("GET", "/agent/v1/desired?wait=0", None).await.is_err(), "foreign CA accepted");

    // Renewal: a new key, same identity.
    let fresh_key = new_key();
    let renewed = agent.call("POST", "/agent/v1/certificate", Some(&json!({ "csr_pem": csr_pem(&fresh_key) }))).await;
    renewed.assert(200, "");
    agent.key = fresh_key;
    agent.use_certificate(renewed.body["certificate_pem"].as_str().unwrap().to_owned());
    let desired = agent.desired(0, 0).await;
    desired.assert(200, "");
    assert_eq!(desired.body["node"]["id"], node_id.to_string());
    agent.call("POST", "/agent/v1/certificate", Some(&json!({ "csr_pem": "garbage" }))).await.assert(422, "");

    // Expired certificate: 401 certificate_expired, but it may still renew
    // within the grace period.
    let now = time::OffsetDateTime::now_utc();
    let csr = NodeCsr::parse(&csr_pem(&agent.key)).unwrap();
    let old = app.state.fleet.ca.issue_node_cert(&csr, node_id, now - time::Duration::days(2)).unwrap();
    agent.use_certificate(old.certificate_pem);
    agent.desired(0, 0).await.assert(401, "certificate_expired");
    agent.report(0, json!([]), json!([])).await.assert(401, "certificate_expired");
    let rescued = agent.call("POST", "/agent/v1/certificate", Some(&json!({ "csr_pem": csr_pem(&agent.key) }))).await;
    rescued.assert(200, "");
    let ancient = app.state.fleet.ca.issue_node_cert(&csr, node_id, now - time::Duration::days(9)).unwrap();
    agent.use_certificate(ancient.certificate_pem);
    agent
        .call("POST", "/agent/v1/certificate", Some(&json!({ "csr_pem": csr_pem(&agent.key) })))
        .await
        .assert(401, "certificate_expired");
    agent.use_certificate(rescued.body["certificate_pem"].as_str().unwrap().to_owned());
    agent.desired(0, 0).await.assert(200, "");

    // A genuine certificate for an id the fleet does not know: revoked.
    let csr = NodeCsr::parse(&csr_pem(&agent.key)).unwrap();
    let stranger = app.state.fleet.ca.issue_node_cert(&csr, Uuid::now_v7(), now).unwrap();
    agent.use_certificate(stranger.certificate_pem);
    agent.desired(0, 0).await.assert(403, "node_revoked");
}

#[tokio::test]
async fn long_poll_answers_newer_generations_waits_and_wakes_fast() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let agent = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    let node_id = agent.node_id.unwrap();

    // Newer than `since`: immediately.
    // (Bounds are loose: they catch a poll that waits out `wait`, not a
    // slow host; wake latency is measured from the commit below.)
    let first = agent.desired(0, 30).await;
    first.assert(200, "");
    assert!(first.elapsed < Duration::from_secs(10), "{:?}", first.elapsed);
    let generation = first.body["generation"].as_i64().unwrap();
    assert!(generation >= 1);
    assert_eq!(first.body["node"]["status"], "ready");
    assert_eq!(first.body["node"]["pool"], "edge");
    assert_eq!(first.body["network"]["overlay_address"], "10.90.0.1");
    assert_eq!(first.body["network"]["overlay_cidr"], "10.90.0.0/16");
    assert_eq!(first.body["network"]["instance_subnet"], "10.96.1.0/24");

    // Nothing newer: 204 once the wait ends.
    let idle = agent.desired(generation, 1).await;
    idle.assert(204, "");
    assert!(idle.elapsed >= Duration::from_millis(900) && idle.elapsed < Duration::from_secs(10), "{:?}", idle.elapsed);

    // Bad parameters.
    agent.call("GET", "/agent/v1/desired?wait=61", None).await.assert(422, "validation_failed");
    agent.call("GET", "/agent/v1/desired?since=-1", None).await.assert(422, "validation_failed");

    // A change wakes a held poll within 1 s of its commit (same replica).
    let mut conn = agent.conn().await.unwrap();
    let path = format!("/agent/v1/desired?since={generation}&wait=30");
    let held = tokio::spawn(async move {
        let response = conn.send("GET", &path, None).await.unwrap();
        (response, Instant::now())
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    app.post_empty(&format!("/v1/admin/nodes/{node_id}/cordon"), &owner.auth).await.assert(StatusCode::OK, "");
    let committed_at = Instant::now();
    let (woke, woke_at) = held.await.unwrap();
    let latency = woke_at.saturating_duration_since(committed_at);
    woke.assert(200, "");
    assert!(latency < Duration::from_secs(1), "wake took {latency:?} after the commit");
    assert!(woke.body["generation"].as_i64().unwrap() > generation);
    assert_eq!(woke.body["node"]["status"], "cordoned");
}

#[tokio::test]
async fn long_poll_wakes_across_replicas() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let mut agent = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    let node_id = agent.node_id.unwrap();

    // A second replica: same database and CA, its own listener and LISTEN connection.
    let passwords = PasswordService::with_params(4, 64, 1, 1).await.unwrap();
    let replica = AppState::new(app.state.config.clone(), app.db.clone(), passwords).await.unwrap();
    assert_eq!(replica.fleet.ca.pin, fleet.pin, "replicas share the CA");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    agent.addr = listener.local_addr().unwrap();
    tokio::spawn(oxarium_backend::fleet::listener::serve(listener, replica.clone(), std::future::pending()));
    tokio::spawn(oxarium_backend::fleet::hub::run_listener(replica.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let generation = agent.desired(0, 0).await.body["generation"].as_i64().unwrap();
    let mut latencies = Vec::new();
    for (i, action) in ["cordon", "uncordon", "cordon"].iter().enumerate() {
        let mut conn = agent.conn().await.unwrap();
        let path = format!("/agent/v1/desired?since={}&wait=30", generation + i as i64);
        let held = tokio::spawn(async move {
            let response = conn.send("GET", &path, None).await.unwrap();
            (response, Instant::now())
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The change happens on the first replica; latency counts from its commit.
        app.post_empty(&format!("/v1/admin/nodes/{node_id}/{action}"), &owner.auth).await.assert(StatusCode::OK, "");
        let committed_at = Instant::now();
        let (woke, woke_at) = held.await.unwrap();
        latencies.push(woke_at.saturating_duration_since(committed_at));
        woke.assert(200, "");
        assert_eq!(woke.body["generation"].as_i64().unwrap(), generation + i as i64 + 1);
    }
    assert!(latencies.iter().all(|l| *l < Duration::from_secs(1)), "{latencies:?}");
}

#[tokio::test]
async fn reports_drive_readiness_and_health_with_audited_transitions() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let token = app.join_token(&owner.auth, "edge").await.body["token"].as_str().unwrap().to_owned();
    let mut agent = app.agent(&fleet);
    agent.join(&token, "edge-1").await.assert(201, "");
    let node_id = agent.node_id.unwrap();

    let joined = node(&app, &owner, node_id).await;
    assert_eq!((joined["status"].as_str(), joined["health"].as_str()), (Some("joining"), Some("unknown")));
    let generation = agent.desired(0, 0).await.body["generation"].as_i64().unwrap();

    let ack = agent.report(generation, json!([]), json!([])).await;
    ack.assert(200, "");
    assert_eq!(ack.body["report_interval_seconds"], 10);
    assert!(ack.body["server_time"].is_string());
    let ready = node(&app, &owner, node_id).await;
    assert_eq!((ready["status"].as_str(), ready["health"].as_str()), (Some("ready"), Some("healthy")));
    assert_eq!(ready["usage"]["load1"], 0.25);
    assert_eq!(ready["agent_version"], "0.3.0-sim");
    // Becoming ready changes the desired state (status), so the generation moves.
    assert!(agent.desired(generation, 0).await.status == 200);

    // Validation.
    let mut bad = SimAgent::report_body(1, json!([]), json!([]));
    bad["agent_version"] = json!("");
    agent.call("POST", "/agent/v1/report", Some(&bad)).await.assert(422, "validation_failed");
    agent.call("POST", "/agent/v1/report", Some(&json!({ "nope": 1 }))).await.assert(422, "");

    // Silence: suspect after 20 s, down after 60 s; one audit event each way.
    age_reports(&app, node_id, 45).await;
    assert_eq!(node(&app, &owner, node_id).await["health"], "suspect");
    age_reports(&app, node_id, 180).await;
    assert_eq!(node(&app, &owner, node_id).await["health"], "down");
    health::run_once(&app.state).await.unwrap();
    health::run_once(&app.state).await.unwrap();
    let overview = app.get("/v1/admin/overview", &owner.auth).await;
    assert_eq!(overview.body["nodes"]["down"], 1);
    let events = admin_audit(&app, &owner, "node.health_changed").await;
    assert_eq!(events.len(), 1, "no flooding: {events:?}");
    assert_eq!(events[0]["metadata"]["to"], "down");

    agent.report(generation, json!([]), json!([])).await.assert(200, "");
    assert_eq!(node(&app, &owner, node_id).await["health"], "healthy");
    let events = admin_audit(&app, &owner, "node.health_changed").await;
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["metadata"]["from"], "down");
    assert_eq!(admin_audit(&app, &owner, "node.ready").await.len(), 1);
}

/// Reports what the server has, and answers with what the console takes it for (CPUs, memory, disk) and with the
/// generation of what the server is to run.
async fn has_now(app: &TestApp, owner: &User, agent: &SimAgent, capacity: Value) -> ([i64; 3], i64) {
    let mut body = SimAgent::report_body(1, json!([]), json!([]));
    body["capacity"] = capacity;
    agent.call("POST", "/agent/v1/report", Some(&body)).await.assert(200, "");
    let node = node(app, owner, agent.node_id.unwrap()).await;
    let has = ["cpu_millis", "memory_bytes", "disk_bytes"].map(|what| node["capacity"][what].as_i64().unwrap());
    (has, agent.desired(0, 0).await.body["generation"].as_i64().unwrap())
}

/// A server that is started again with more memory, or less, is taken for what it has from the first report on.
#[tokio::test]
async fn a_server_is_taken_for_what_it_has_now() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let agent = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    let gib = 1_i64 << 30;
    let status = async |id: Uuid| {
        schedule(&app).await;
        let status = workload(&app, &owner, id).await["status"].clone();
        (status["placed"].as_i64().unwrap(), status["unschedulable_reason"].as_str().map(ToOwned::to_owned))
    };
    let no_memory = Some("insufficient_memory".to_owned());
    let large = create_workload(&app, &owner, "large", "edge", 1, 12 * gib).await;
    assert_eq!(status(large).await, (0, no_memory.clone()));

    let size =
        |cpu: i64, memory: i64, disk: i64| json!({ "cpu_millis": cpu, "memory_bytes": memory, "disk_bytes": disk });
    let (has, generation) = has_now(&app, &owner, &agent, size(8000, 16 * gib, 200 * gib)).await;
    assert_eq!(has, [8000, 16 * gib, 200 * gib]);
    assert_eq!(status(large).await, (1, None));

    // The same again changes nothing, and neither does a kernel that shows a little less memory of the same server.
    let (_, before) = has_now(&app, &owner, &agent, size(8000, 16 * gib, 200 * gib)).await;
    assert!(before > generation, "the workload came");
    assert_eq!(has_now(&app, &owner, &agent, size(8000, 15 * gib, 200 * gib)).await, (has, before));
    // An agent that does not say it, or could not measure it: its report is as good as any other.
    let nothing = size(0, 0, 0);
    for other in [Value::Null, json!({ "cpu_millis": 16000 }), nothing] {
        assert_eq!(has_now(&app, &owner, &agent, other.clone()).await, (has, before), "{other}");
    }

    // One that is really smaller is no large one any more. What runs there stays, and nothing new comes to it.
    let (has, after) = has_now(&app, &owner, &agent, size(2000, 15 * gib - 1, 200 * gib)).await;
    assert_eq!((has, after), ([2000, 15 * gib - 1, 200 * gib], before + 1), "the server hears its new limits once");
    let (has, _) = has_now(&app, &owner, &agent, size(2000, 4 * gib, 150 * gib)).await;
    assert_eq!(has, [2000, 4 * gib, 150 * gib]);
    assert_eq!(status(large).await, (1, None));
    let small = create_workload(&app, &owner, "small", "edge", 1, gib).await;
    assert_eq!(status(small).await, (0, no_memory));
    let most: (i64, i64) = sqlx::query_as("SELECT most_cpu_millis, most_memory_bytes FROM nodes WHERE id = $1")
        .bind(agent.node_id)
        .fetch_one(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(most, (8000, 16 * gib));
}

/// What the agent of a server that runs everything says that its containers may hold together is what the console may give
/// there, from the join on. Without its word the scheduler's reserve stays with the server, and in the other pools a
/// server has all of its memory for them.
#[tokio::test]
async fn a_server_has_for_instances_what_its_agent_says() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let mib = 1_i64 << 20;
    let has = |together: Option<i64>| {
        let mut has = json!({ "cpu_millis": 1000, "memory_bytes": 968 * mib, "disk_bytes": 20_i64 << 30 });
        if let Some(together) = together {
            has["workload_memory_bytes"] = json!(together * mib);
        }
        has
    };
    let for_instances = async |agent: &SimAgent| -> i64 {
        let what = sqlx::query_scalar("SELECT placeable_memory_bytes / 1048576 FROM nodes WHERE id = $1");
        what.bind(agent.node_id).fetch_one(&app.owner_db).await.unwrap()
    };
    for (pool, without, with) in [("system", 968 - 256, 588), ("compute", 968, 968)] {
        let token = app.join_token(&owner.auth, pool).await.body["token"].as_str().unwrap().to_owned();
        let mut agent = app.agent(&fleet);
        let mut joins = agent.join_body(&token, pool);
        joins["capacity"] = has(Some(588));
        agent.join_with(&joins).await.assert(201, "");
        assert_eq!(for_instances(&agent).await, with, "{pool}, when it joins");
        // An agent that goes back to an older one says nothing of it any more. More than there is cannot be.
        for (together, left) in [(None, without), (Some(588), with), (Some(969), without)] {
            let (now, _) = has_now(&app, &owner, &agent, has(together)).await;
            assert_eq!((now[1], for_instances(&agent).await), (968 * mib, left), "{pool}: {together:?}");
        }
    }
    // One that is so small that the reserve is all of it has nothing for them.
    sqlx::query("UPDATE nodes SET memory_bytes = 1048576").execute(&app.owner_db).await.unwrap();
    let left: Vec<i64> = sqlx::query_scalar("SELECT placeable_memory_bytes FROM nodes ORDER BY pool")
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(left, [mib, 0]);
}

#[tokio::test]
async fn scheduler_spreads_fits_memory_and_explains_what_it_cannot_place() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let mut edges = Vec::new();
    for i in 0..3 {
        edges.push(app.ready_node(&fleet, &owner.auth, "edge", &format!("edge-{i}")).await);
    }
    let free = app.ready_node(&fleet, &owner.auth, "db-free", "free-1").await;
    // Joined but never reported: not eligible.
    let token = app.join_token(&owner.auth, "edge").await.body["token"].as_str().unwrap().to_owned();
    let mut joining = app.agent(&fleet);
    joining.join(&token, "edge-new").await.assert(201, "");

    let gib = 1_i64 << 30;
    let proxy = create_workload(&app, &owner, "proxy", "edge", 3, gib).await;
    schedule(&app).await;
    for edge in &edges {
        let desired = edge.desired(0, 0).await;
        let instances = desired.body["instances"].as_array().unwrap();
        assert_eq!(instances.len(), 1, "one replica per node: {}", desired.text);
        assert_eq!(instances[0]["workload_id"], proxy.to_string());
        assert_eq!(instances[0]["desired_state"], "running");
        assert_eq!(instances[0]["spec"]["image"], "registry.example/proxy:1.0");
        assert_eq!(instances[0]["spec"]["resources"]["memory_bytes"], gib);
    }
    assert!(joining.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty());
    assert!(free.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty(), "pools are separate");
    let status = workload(&app, &owner, proxy).await;
    assert_eq!(status["status"]["placed"], 3);
    assert!(status["status"]["unschedulable_reason"].is_null());

    // Memory: 8 GiB nodes. 16 GiB fits only with db-free's 4x overcommit.
    let big_free = create_workload(&app, &owner, "big-free", "db-free", 1, 16 * gib).await;
    let big_edge = create_workload(&app, &owner, "big-edge", "edge", 1, 16 * gib).await;
    schedule(&app).await;
    assert_eq!(workload(&app, &owner, big_free).await["status"]["placed"], 1);
    let refused = workload(&app, &owner, big_edge).await;
    assert_eq!(refused["status"]["placed"], 0);
    assert_eq!(refused["status"]["unschedulable_reason"], "insufficient_memory");
    let overview = app.get("/v1/admin/overview", &owner.auth).await;
    assert_eq!(overview.body["workloads"], json!({ "total": 3, "unschedulable": 1 }));
    let edge_pool = overview.body["pools"].as_array().unwrap().iter().find(|p| p["pool"] == "edge").unwrap().clone();
    assert_eq!(edge_pool["nodes"], 4);
    assert_eq!(edge_pool["instances"], 3);
    assert_eq!(edge_pool["allocated"]["memory_bytes"], 3 * gib);

    // Partly placeable: reason says how many (6 GiB fits once beside the proxy).
    app.patch(
        &format!("/v1/admin/workloads/{big_edge}"),
        &owner.auth,
        json!({ "replicas": 4, "spec": {
        "image": "registry.example/proxy:1.0", "resources": { "cpu_millis": 100, "memory_bytes": 6 * gib } } }),
    )
    .await
    .assert(StatusCode::OK, "");
    schedule(&app).await;
    let partly = workload(&app, &owner, big_edge).await;
    assert_eq!(partly["status"]["placed"], 3);
    assert_eq!(partly["status"]["unschedulable_reason"], "insufficient_memory");

    // Deleting a workload requires its name and clears its instances.
    app.delete_json(&format!("/v1/admin/workloads/{big_edge}"), &owner.auth, json!({ "confirm_name": "nope" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    app.delete_json(&format!("/v1/admin/workloads/{big_edge}"), &owner.auth, json!({ "confirm_name": "big-edge" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    for edge in &edges {
        assert_eq!(edge.desired(0, 0).await.body["instances"].as_array().unwrap().len(), 1);
    }
    app.post(
        "/v1/admin/workloads",
        &owner.auth,
        json!({ "name": "proxy", "pool": "edge", "replicas": 1,
        "spec": { "image": "registry.example/proxy:1.0", "resources": { "cpu_millis": 100, "memory_bytes": gib } } }),
    )
    .await
    .assert(StatusCode::CONFLICT, "name_taken");
}

#[tokio::test]
async fn down_nodes_lose_their_instances_to_healthy_ones() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    let wl = create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let (on, off) =
        if a.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty() { (&b, &a) } else { (&a, &b) };
    let first = instance_ids(&on.desired(0, 0).await.body);
    assert_eq!(first.len(), 1);

    // Keep the other node fresh while `on` goes silent.
    age_reports(&app, on.node_id.unwrap(), 180).await;
    off.report(0, json!([]), json!([])).await.assert(200, "");
    let detail = workload(&app, &owner, wl).await;
    assert_eq!(detail["instances"][0]["state"], "lost");
    schedule(&app).await;
    let moved = instance_ids(&off.desired(0, 0).await.body);
    assert_eq!(moved.len(), 1);
    assert_ne!(moved, first, "a new instance, not the lost one");
    assert!(on.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty());
    assert_eq!(workload(&app, &owner, wl).await["status"]["placed"], 1);

    // A down node can be removed without draining.
    let on_id = on.node_id.unwrap();
    app.delete_json(&format!("/v1/admin/nodes/{on_id}"), &owner.auth, json!({ "confirm_name": "wrong" }))
        .await
        .assert(StatusCode::UNPROCESSABLE_ENTITY, "confirmation_mismatch");
    let hostname = node(&app, &owner, on_id).await["hostname"].as_str().unwrap().to_owned();
    app.delete_json(&format!("/v1/admin/nodes/{on_id}"), &owner.auth, json!({ "confirm_name": hostname }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    on.desired(0, 0).await.assert(403, "node_revoked");
}

#[tokio::test]
async fn a_node_that_was_not_heard_in_a_standstill_is_not_down() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let silent = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await.node_id.unwrap();
    app.ready_node(&fleet, &owner.auth, "edge", "edge-2").await;
    sqlx::query("UPDATE nodes SET last_report_at = now() - interval '3 minutes' WHERE id = $1")
        .bind(silent)
        .execute(&app.db)
        .await
        .unwrap();

    // The first sweep after it, and one that stood still itself before it wrote.
    health::sweep(&app.state, Some(&mut health::Sweeps::default())).await.unwrap();
    assert_eq!(node(&app, &owner, silent).await["health"], "suspect");
    let long_ago = OffsetDateTime::now_utc() - Duration::from_secs(60);
    assert!(oxarium_backend::repo::fleet::refresh_health(&app.db, Some(long_ago)).await.unwrap().is_empty());
    assert_eq!(node(&app, &owner, silent).await["health"], "suspect");

    // As silent while the sweeps come in time.
    health::run_once(&app.state).await.unwrap();
    assert_eq!(node(&app, &owner, silent).await["health"], "down");
}

#[tokio::test]
async fn the_only_node_keeps_its_instances_while_it_is_silent() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let first = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    let first_id = first.node_id.unwrap();
    create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let had = instance_ids(&first.desired(0, 0).await.body);
    assert_eq!(had.len(), 1);

    // It is said to be down, and nothing changes on it. Not when it is back either.
    age_reports(&app, first_id, 180).await;
    assert_eq!(node(&app, &owner, first_id).await["health"], "down");
    schedule(&app).await;
    assert_eq!(instance_ids(&first.desired(0, 0).await.body), had);
    first.report(0, json!([]), json!([])).await.assert(200, "");
    schedule(&app).await;
    assert_eq!(instance_ids(&first.desired(0, 0).await.body), had);

    // With another one they go there.
    let second = app.ready_node(&fleet, &owner.auth, "edge", "edge-2").await;
    age_reports(&app, first_id, 180).await;
    schedule(&app).await;
    assert_eq!(instance_ids(&second.desired(0, 0).await.body).len(), 1);
}

#[tokio::test]
async fn drain_is_make_before_break_and_removal_fences_the_node() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    let wl = create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let a_id = a.node_id.unwrap();
    let original = instance_ids(&a.desired(0, 0).await.body);
    assert_eq!(original.len(), 1);
    a.report_running(&a.desired(0, 0).await.body).await.assert(200, "");

    // Not drained, healthy: removal refused.
    app.delete_json(&format!("/v1/admin/nodes/{a_id}"), &owner.auth, json!({ "confirm_name": "edge-a" }))
        .await
        .assert(StatusCode::CONFLICT, "node_not_drained");

    // Drain with nowhere to go: the instance stays (no break before make).
    let drained = app.post_empty(&format!("/v1/admin/nodes/{a_id}/drain"), &owner.auth).await;
    drained.assert(StatusCode::OK, "");
    assert_eq!((drained.body["status"].as_str(), drained.body["drained"].as_bool()), (Some("draining"), Some(false)));
    schedule(&app).await;
    assert_eq!(instance_ids(&a.desired(0, 0).await.body), original);
    // The replacement has nowhere to go: reported with the most specific code.
    assert_eq!(workload(&app, &owner, wl).await["status"]["unschedulable_reason"], "no_ready_nodes");

    // A new node arrives: replacement first, the old one stays until it runs.
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    schedule(&app).await;
    let replacement = instance_ids(&b.desired(0, 0).await.body);
    assert_eq!(replacement.len(), 1);
    assert_eq!(instance_ids(&a.desired(0, 0).await.body), original, "old instance kept until the new one runs");
    assert_eq!(node(&app, &owner, a_id).await["drained"], false);
    b.report_running(&b.desired(0, 0).await.body).await.assert(200, "");
    schedule(&app).await;
    assert!(a.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty());
    let a_node = node(&app, &owner, a_id).await;
    assert_eq!((a_node["status"].as_str(), a_node["drained"].as_bool()), (Some("draining"), Some(true)));
    assert!(workload(&app, &owner, wl).await["status"]["unschedulable_reason"].is_null());

    // Peers: b sees a (and not itself) until a is removed.
    let peers = b.desired(0, 0).await.body["network"]["peers"].clone();
    assert_eq!(peers.as_array().unwrap().len(), 1);
    assert_eq!(peers[0]["node_id"], a_id.to_string());
    assert_eq!(peers[0]["endpoint"], "192.0.2.10:51820");
    assert_eq!(peers[0]["allowed_ips"], json!(["10.90.0.1/32", "10.96.1.0/24"]));

    // Removal fences the node: its held long-poll ends with 403, every call after too.
    let generation = a.desired(0, 0).await.body["generation"].as_i64().unwrap();
    let mut conn = a.conn().await.unwrap();
    let path = format!("/agent/v1/desired?since={generation}&wait=30");
    let held = tokio::spawn(async move {
        let response = conn.send("GET", &path, None).await.unwrap();
        (response, Instant::now())
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    app.delete_json(&format!("/v1/admin/nodes/{a_id}"), &owner.auth, json!({ "confirm_name": "edge-a" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    let removed_at = Instant::now();
    let (fenced, fenced_at) = held.await.unwrap();
    fenced.assert(403, "node_revoked");
    assert!(fenced_at.saturating_duration_since(removed_at) < Duration::from_secs(1));
    a.report(generation, json!([]), json!([])).await.assert(403, "node_revoked");
    a.call("POST", "/agent/v1/certificate", Some(&json!({ "csr_pem": csr_pem(&a.key) })))
        .await
        .assert(403, "node_revoked");
    schedule(&app).await;
    assert!(b.desired(0, 0).await.body["network"]["peers"].as_array().unwrap().is_empty());
    let listed = app.get("/v1/admin/nodes", &owner.auth).await;
    assert_eq!(listed.body["data"].as_array().unwrap().len(), 1);
    let all = app.get("/v1/admin/nodes?include_removed=true", &owner.auth).await;
    assert_eq!(all.body["data"].as_array().unwrap().len(), 2);
    app.post_empty(&format!("/v1/admin/nodes/{a_id}/uncordon"), &owner.auth).await.assert(StatusCode::CONFLICT, "");
    app.get("/v1/admin/nodes?health=sick", &owner.auth).await.assert(StatusCode::UNPROCESSABLE_ENTITY, "");

    // Its addresses are never handed out again.
    let c = app.ready_node(&fleet, &owner.auth, "edge", "edge-c").await;
    assert_eq!(c.join["overlay_address"], "10.90.0.3");
    let events: Vec<String> =
        admin_audit(&app, &owner, "node.").await.iter().map(|e| e["action"].as_str().unwrap().to_owned()).collect();
    for action in ["node.joined", "node.ready", "node.draining", "node.removed"] {
        assert!(events.iter().any(|e| e == action), "{action} missing from {events:?}");
    }
}

/// A report locks its node row, then updates its instances. A scheduler pass
/// that deleted a retired instance and only then bumped the node deadlocked
/// with it (seen against real agents: Postgres aborted the pass after
/// `deadlock_timeout`). Every writer of instance rows now locks their nodes
/// first, so the pass waits on the node and the report goes through.
#[tokio::test]
async fn scheduler_passes_lock_nodes_before_instances_like_reports() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let a_id = a.node_id.unwrap();
    a.report_running(&a.desired(0, 0).await.body).await.assert(200, "");
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    app.post_empty(&format!("/v1/admin/nodes/{a_id}/drain"), &owner.auth).await.assert(StatusCode::OK, "");
    schedule(&app).await;
    b.report_running(&b.desired(0, 0).await.body).await.assert(200, "");
    // The next pass deletes a's retired instance and bumps a. Meanwhile a
    // report from a holds its node row...
    let mut report = app.db.begin().await.unwrap();
    sqlx::query("UPDATE nodes SET last_report_at = now() WHERE id = $1")
        .bind(a_id)
        .execute(&mut *report)
        .await
        .unwrap();
    let pass = tokio::spawn({
        let state = app.state.clone();
        async move { scheduler::run_pass(&state, true).await }
    });
    let waiting = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&app.db)
        .await
        .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while waiting().await == 0 {
        assert!(Instant::now() < deadline, "the scheduler pass never waited on the report's node lock");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // ...and then updates its instances: the pass must not hold them yet.
    let started = Instant::now();
    sqlx::query("UPDATE instances SET reported_at = now() WHERE node_id = $1")
        .bind(a_id)
        .execute(&mut *report)
        .await
        .expect("the report's instance update failed (deadlock)");
    // A wait on the pass's locks would deadlock (the pass waits on ours);
    // the bound only has to tell "not blocked" from "blocked".
    assert!(started.elapsed() < Duration::from_secs(3), "the report waited on the scheduler pass");
    report.commit().await.unwrap();
    let outcome = pass.await.unwrap().expect("the scheduler pass failed (deadlock)");
    assert!(!outcome.skipped);
    assert_eq!(outcome.plan.deletes.len(), 1);
    assert!(a.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty());
    assert_eq!(node(&app, &owner, a_id).await["drained"], true);
}

#[tokio::test]
async fn cordoned_nodes_keep_instances_but_get_no_new_ones() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "compute", "c-a").await;
    let b = app.ready_node(&fleet, &owner.auth, "compute", "c-b").await;
    let wl = create_workload(&app, &owner, "svc", "compute", 2, 1 << 30).await;
    schedule(&app).await;
    let a_id = a.node_id.unwrap();
    app.post_empty(&format!("/v1/admin/nodes/{a_id}/cordon"), &owner.auth).await.assert(StatusCode::OK, "");
    app.patch(&format!("/v1/admin/workloads/{wl}"), &owner.auth, json!({ "replicas": 4 }))
        .await
        .assert(StatusCode::OK, "");
    schedule(&app).await;
    assert_eq!(a.desired(0, 0).await.body["instances"].as_array().unwrap().len(), 1, "kept, nothing added");
    assert_eq!(b.desired(0, 0).await.body["instances"].as_array().unwrap().len(), 3);
    assert_eq!(a.desired(0, 0).await.body["node"]["status"], "cordoned");
    app.post_empty(&format!("/v1/admin/nodes/{a_id}/uncordon"), &owner.auth).await.assert(StatusCode::OK, "");
    assert_eq!(node(&app, &owner, a_id).await["status"], "ready");
}

#[tokio::test]
async fn nodes_only_see_and_report_their_own_state() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let (owner_node, other) =
        if a.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty() { (&b, &a) } else { (&a, &b) };
    let desired = owner_node.desired(0, 0).await.body;
    let instance = desired["instances"][0]["id"].as_str().unwrap().to_owned();

    // The identity is the certificate; query parameters cannot change it.
    let other_id = other.node_id.unwrap().to_string();
    let r = other.call("GET", &format!("/agent/v1/desired?wait=0&node_id={}", owner_node.node_id.unwrap()), None).await;
    assert_eq!(r.body["node"]["id"], other_id);
    assert!(r.body["instances"].as_array().unwrap().is_empty());

    // Reports about another node's instance change nothing.
    other
        .report(0, json!([{ "id": instance, "generation": 1, "state": "failed", "message": "forged" }]), json!([]))
        .await
        .assert(200, "");
    let state: String = sqlx::query_scalar("SELECT state FROM instances WHERE id = $1::uuid")
        .bind(&instance)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(state, "pending");
    owner_node.report_running(&desired).await.assert(200, "");
    let state: String = sqlx::query_scalar("SELECT state FROM instances WHERE id = $1::uuid")
        .bind(&instance)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(state, "running");
}

#[tokio::test]
async fn a_report_is_stored_without_the_character_0() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let node = app.ready_node(&fleet, &owner.auth, "edge", "edge-1").await;
    create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let desired = node.desired(0, 0).await.body;
    let instance = &desired["instances"][0];
    let said = json!([{
        "id": instance["id"], "generation": instance["generation"], "state": "failed", "restarts": 0,
        "message": "one\0two \u{1F980}"
    }]);
    node.report(desired["generation"].as_i64().unwrap(), said, json!([])).await.assert(200, "");
    let kept: (String, String) = sqlx::query_as("SELECT state, message FROM instances WHERE id = $1::uuid")
        .bind(instance["id"].as_str())
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(kept, ("failed".to_owned(), "onetwo \u{1F980}".to_owned()));
}

#[tokio::test]
async fn restart_operations_run_at_most_once() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    let wl = create_workload(&app, &owner, "proxy", "edge", 1, 1 << 30).await;
    schedule(&app).await;
    let (node_a, other) =
        if a.desired(0, 0).await.body["instances"].as_array().unwrap().is_empty() { (&b, &a) } else { (&a, &b) };
    let instance = workload(&app, &owner, wl).await["instances"][0]["id"].as_str().unwrap().to_owned();

    // Concurrent requests: one operation.
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let app = app.clone();
        let auth = owner.auth.clone();
        let path = format!("/v1/admin/instances/{instance}/restart");
        tasks.push(tokio::spawn(async move { app.post_empty(&path, &auth).await }));
    }
    let mut accepted: Vec<Resp> = Vec::new();
    for task in tasks {
        let r = task.await.unwrap();
        if r.status == StatusCode::ACCEPTED {
            accepted.push(r);
        } else {
            r.assert(StatusCode::CONFLICT, "conflict");
        }
    }
    assert_eq!(accepted.len(), 1);
    let op = &accepted[0].body;
    assert_eq!((op["kind"].as_str(), op["state"].as_str()), (Some("instance.restart"), Some("pending")));
    let op_id = op["id"].as_str().unwrap().to_owned();

    let desired = node_a.desired(0, 0).await.body;
    assert_eq!(desired["operations"].as_array().unwrap().len(), 1);
    assert_eq!(desired["operations"][0]["id"], op_id);
    assert_eq!(desired["operations"][0]["params"]["instance_id"], instance);
    assert!(desired["operations"][0]["deadline"].is_string());
    assert!(other.desired(0, 0).await.body["operations"].as_array().unwrap().is_empty());

    // Another node cannot complete it.
    other.report(0, json!([]), json!([{ "id": op_id, "state": "failed" }])).await.assert(200, "");
    let state = |app: TestApp, id: String| async move {
        sqlx::query_scalar::<_, String>("SELECT state FROM operations WHERE id = $1::uuid")
            .bind(id)
            .fetch_one(&app.db)
            .await
            .unwrap()
    };
    assert_eq!(state(app.clone(), op_id.clone()).await, "pending");

    node_a.report(0, json!([]), json!([{ "id": op_id, "state": "running" }])).await.assert(200, "");
    assert_eq!(state(app.clone(), op_id.clone()).await, "running");
    node_a
        .report(0, json!([]), json!([{ "id": op_id, "state": "succeeded", "result": { "restarts": 1 } }]))
        .await
        .assert(200, "");
    assert_eq!(state(app.clone(), op_id.clone()).await, "succeeded");
    // Final states are immutable; the operation leaves the desired state.
    node_a.report(0, json!([]), json!([{ "id": op_id, "state": "failed" }])).await.assert(200, "");
    assert_eq!(state(app.clone(), op_id.clone()).await, "succeeded");
    assert!(node_a.desired(0, 0).await.body["operations"].as_array().unwrap().is_empty());

    // Done: a new restart may be queued.
    app.post_empty(&format!("/v1/admin/instances/{instance}/restart"), &owner.auth)
        .await
        .assert(StatusCode::ACCEPTED, "");
    app.post_empty(&format!("/v1/admin/instances/{}/restart", Uuid::now_v7()), &owner.auth)
        .await
        .assert(StatusCode::NOT_FOUND, "not_found");
    let audit = admin_audit(&app, &owner, "instance.restart_requested").await;
    assert_eq!(audit.len(), 2);
}

#[tokio::test]
async fn spec_changes_roll_out_as_new_generations() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let mut nodes = Vec::new();
    for i in 0..2 {
        nodes.push(app.ready_node(&fleet, &owner.auth, "system", &format!("sys-{i}")).await);
    }
    let wl = create_workload(&app, &owner, "dns", "system", 2, 256 << 20).await;
    schedule(&app).await;
    for n in &nodes {
        n.report_running(&n.desired(0, 0).await.body).await.assert(200, "");
    }
    let updated = app
        .patch(
            &format!("/v1/admin/workloads/{wl}"),
            &owner.auth,
            json!({ "spec": {
            "image": "registry.example/dns:2.0", "resources": { "cpu_millis": 100, "memory_bytes": 256 << 20 } } }),
        )
        .await;
    updated.assert(StatusCode::OK, "");
    assert_eq!(updated.body["generation"], 2);
    // Converges: each pass moves at most one replica; nodes report what they run.
    for _ in 0..10 {
        schedule(&app).await;
        for n in &nodes {
            n.report_running(&n.desired(0, 0).await.body).await.assert(200, "");
        }
    }
    let mut instances = Vec::new();
    for n in &nodes {
        let desired = n.desired(0, 0).await.body;
        instances.extend(desired["instances"].as_array().unwrap().iter().cloned());
    }
    assert_eq!(instances.len(), 2, "{instances:?}");
    for instance in &instances {
        assert_eq!(instance["generation"], 2);
        assert_eq!(instance["spec"]["image"], "registry.example/dns:2.0");
    }
    let detail = workload(&app, &owner, wl).await;
    assert_eq!(detail["status"]["running"], 2);
}

#[tokio::test]
async fn join_rate_is_limited_per_address() {
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("AGENT_JOIN_RATE_PER_MINUTE".into(), "3".into());
    })
    .await;
    let _owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let mut agent = app.agent(&fleet);
    for _ in 0..3 {
        agent.join("nope", "edge-1").await.assert(401, "join_token_invalid");
    }
    agent.join("nope", "edge-1").await.assert(429, "rate_limited");
}

async fn fleet_counters(app: &TestApp) -> (i64, i64, i64) {
    sqlx::query_as("SELECT peers_version, peers_applied, routes_generation FROM fleet_state")
        .fetch_one(&app.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn peer_set_changes_bump_after_commit_and_propagate_once() {
    let app = TestApp::spawn_cloud().await;
    let owner = app.setup_owner().await;
    let fleet = app.start_fleet().await;
    let a = app.ready_node(&fleet, &owner.auth, "edge", "edge-a").await;
    // The join bumped the version after its commit, before it answered.
    let (version, applied, _) = fleet_counters(&app).await;
    assert_eq!((version, applied), (1, 0));
    let before = a.desired(0, 0).await.body["generation"].as_i64().unwrap();
    let outcome = scheduler::run_pass(&app.state, true).await.unwrap();
    assert!(outcome.peers_propagated);
    assert_eq!(fleet_counters(&app).await.1, 1, "recorded after the pass committed");
    assert!(a.desired(0, 0).await.body["generation"].as_i64().unwrap() > before, "nodes re-read their peers");
    assert!(!scheduler::run_pass(&app.state, true).await.unwrap().peers_propagated, "nothing pending");

    // A debounced pass leaves the change pending.
    let b = app.ready_node(&fleet, &owner.auth, "edge", "edge-b").await;
    assert_eq!(fleet_counters(&app).await.0, 2);
    let debounced = scheduler::run_pass(&app.state, false).await.unwrap();
    assert!(debounced.peers_pending && !debounced.peers_propagated);
    assert!(scheduler::run_pass(&app.state, true).await.unwrap().peers_propagated);
    assert_eq!(fleet_counters(&app).await.1, 2);

    // A replica that may have missed a bump (it just started, or a bump
    // failed) propagates once without a version change; a debounced pass
    // keeps that owed.
    app.state.fleet.owe_peers();
    assert!(!scheduler::run_pass(&app.state, false).await.unwrap().peers_propagated);
    assert!(scheduler::run_pass(&app.state, true).await.unwrap().peers_propagated);
    assert!(!scheduler::run_pass(&app.state, true).await.unwrap().peers_propagated);

    // Removing a node bumps it too.
    let b_id = b.node_id.unwrap();
    app.post_empty(&format!("/v1/admin/nodes/{b_id}/drain"), &owner.auth).await.assert(StatusCode::OK, "");
    app.delete_json(&format!("/v1/admin/nodes/{b_id}"), &owner.auth, json!({ "confirm_name": "edge-b" }))
        .await
        .assert(StatusCode::NO_CONTENT, "");
    assert_eq!(fleet_counters(&app).await.0, 3);
}

#[tokio::test]
async fn a_request_cancelled_mid_commit_still_bumps_routes_and_peers() {
    let app = TestApp::spawn_cloud().await;
    let (peers, _, routes) = fleet_counters(&app).await;
    let probe = Uuid::now_v7();
    let mut tx = app.state.db.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO router_reports (instance_id, node_id, router_version, databases) VALUES ($1, $1, 'probe', 0)",
    )
    .bind(probe)
    .execute(&mut *tx)
    .await
    .unwrap();
    let effects = Effects { routes_changed: true, peers_changed: true, ..Effects::default() };
    // The request is dropped after the first poll, while its COMMIT is in
    // flight (a client that went away, a request timeout).
    let finished = effects.commit(&app.state, tx).now_or_never();
    assert!(finished.is_none(), "the commit finished within its first poll");

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (peers_now, _, routes_now) = fleet_counters(&app).await;
        if peers_now > peers && routes_now > routes {
            break;
        }
        assert!(Instant::now() < deadline, "a cancelled commit lost its bumps: routes {routes_now}, peers {peers_now}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let committed: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM router_reports WHERE instance_id = $1)")
        .bind(probe)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert!(committed);
    // Published on this replica too (held route long-polls wake).
    let (rx, _) = app.state.databases.routes.subscribe();
    assert!(*rx.borrow() > routes);
}
