//! The ACME client against Pebble (compute.md "The ACME client"). `scripts/test.sh` starts
//! Pebble with validation forced and sets `TEST_ACME_DIRECTORY_URL`, `TEST_ACME_CA_FILE` and `TEST_ACME_MANAGEMENT_URL`;
//! without them the test says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::{Arc, Mutex};

use axum::Json;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use common::TestApp;
use oxarium_backend::compute::acme::AcmeIssuer;
use oxarium_backend::compute::domains::{Issued, Issuer};
use oxarium_backend::outbound::{self, Request};

fn pebble() -> Option<(String, String, String)> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let found = match (var("TEST_ACME_DIRECTORY_URL"), var("TEST_ACME_CA_FILE"), var("TEST_ACME_MANAGEMENT_URL")) {
        (Some(directory), Some(ca), Some(management)) => Some((directory, ca, management)),
        _ => None,
    };
    if found.is_none() {
        eprintln!("skipped: no Pebble (TEST_ACME_*; see scripts/test.sh)");
    }
    found
}

fn authority(url: &str) -> String {
    let url = url::Url::parse(url).unwrap();
    format!("{}:{}", url.host_str().unwrap(), url.port_or_known_default().unwrap())
}

async fn app_for(directory: &str, ca_file: &str, management: &str) -> TestApp {
    // Why a step is tried again stands only in the log.
    let _ = tracing_subscriber::fmt().with_max_level(tracing::Level::WARN).with_test_writer().try_init();
    let allow = format!("{},{}", authority(directory), authority(management));
    let (directory, ca_file) = (directory.to_owned(), ca_file.to_owned());
    TestApp::spawn_with(move |env| {
        env.insert("ACME_DIRECTORY_URL".to_owned(), directory);
        env.insert("ACME_CA_FILE".to_owned(), ca_file);
        env.insert("ACME_CONTACT_EMAIL".to_owned(), "ops@example.com".to_owned());
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), allow);
    })
    .await
}

/// `Issued` without the key.
fn describe(issued: &Issued) -> String {
    match issued {
        Issued::Pending(c) => format!("pending({})", c.len()),
        Issued::Later => "later".to_owned(),
        Issued::Ready { not_after, .. } => format!("ready(until {not_after})"),
        Issued::Failed(reason, detail) => format!("failed({reason}: {detail})"),
        Issued::Limited(detail) => format!("limited({detail})"),
    }
}

/// What a check does with a step's challenges: the routers get them, here `seconds` ago.
async fn publish(app: &TestApp, issued: &Issued, seconds: f64) {
    let Issued::Pending(challenges) = issued else { return };
    for c in challenges {
        sqlx::query(
            "INSERT INTO acme_challenges (hostname, token, key_authorization, created_at) \
             VALUES ($1, $2, $3, now() - make_interval(secs => $4)) \
             ON CONFLICT (token) DO UPDATE SET created_at = EXCLUDED.created_at",
        )
        .bind(&c.hostname)
        .bind(&c.token)
        .bind(&c.key_authorization)
        .bind(seconds)
        .execute(&app.owner_db)
        .await
        .unwrap();
    }
}

/// Steps the way the domain check does, until the order ends.
async fn finish(app: &TestApp, issuer: &AcmeIssuer, hostname: &str) -> Issued {
    finish_all(app, issuer, &[hostname.to_owned()]).await
}

/// The same for one certificate with several names.
async fn finish_all(app: &TestApp, issuer: &AcmeIssuer, names: &[String]) -> Issued {
    let mut seen = Vec::new();
    for _ in 0..40 {
        let issued = match names {
            [hostname] => issuer.issue(&app.state, hostname).await,
            _ => issuer.issue_for_all(&app.state, names).await,
        };
        seen.push(describe(&issued));
        if !matches!(issued, Issued::Pending(_) | Issued::Later) {
            return issued;
        }
        publish(app, &issued, 5.0).await;
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("{names:?}: no certificate after 40 steps: {seen:?}");
}

async fn answered(app: &TestApp, hostname: &str) -> Option<bool> {
    sqlx::query_scalar("SELECT answered FROM acme_orders WHERE hostname = $1")
        .bind(hostname)
        .fetch_optional(&app.state.db)
        .await
        .unwrap()
}

/// Pebble's management API: the status of a certificate by serial.
async fn status_at_ca(app: &TestApp, management: &str, ca_file: &str, chain_pem: &str) -> String {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes()).next().unwrap().unwrap();
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    let url = format!("{management}/cert-status-by-serial/{}", cert.raw_serial_as_string().replace(':', ""));
    let roots = CertificateDer::pem_file_iter(ca_file).unwrap().map(Result::unwrap).collect();
    let request = Request { tls: Some(outbound::tls_with_roots(roots).unwrap()), ..Request::get(&url) };
    let answer = outbound::fetch(&app.state, request).await.unwrap();
    let body = answer.json().unwrap_or_default();
    body["Status"].as_str().unwrap_or_else(|| panic!("{} {:?}", answer.status, answer.body)).to_owned()
}

/// A stand-in for a CA whose servers do not know each other's nonces at once: it refuses the first
/// `refusals` signed requests, each with a new nonce, then makes the account, and takes no order. Its
/// directory, and the nonce of every request for an account.
async fn forgetful_ca(refusals: usize) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let directory = serde_json::json!({
        "newNonce": format!("{base}/nonce"), "newAccount": format!("{base}/account"),
        "newOrder": format!("{base}/order"), "revokeCert": format!("{base}/revoke"),
    });
    let account = {
        let (asked, base) = (asked.clone(), base.clone());
        move |body: String| async move {
            let jws: serde_json::Value = serde_json::from_str(&body).unwrap();
            let protected =
                data_encoding::BASE64URL_NOPAD.decode(jws["protected"].as_str().unwrap().as_bytes()).unwrap();
            let protected: serde_json::Value = serde_json::from_slice(&protected).unwrap();
            let mut asked = asked.lock().unwrap();
            asked.push(protected["nonce"].as_str().unwrap().to_owned());
            let nonce = [("replay-nonce", format!("nonce-{}", asked.len()))];
            if asked.len() <= refusals {
                let refusal = serde_json::json!({ "type": "urn:ietf:params:acme:error:badNonce", "detail": "unknown" });
                return (StatusCode::BAD_REQUEST, nonce, Json(refusal)).into_response();
            }
            (StatusCode::CREATED, nonce, [("location", format!("{base}/account/1"))]).into_response()
        }
    };
    let no_order = serde_json::json!({ "type": "urn:ietf:params:acme:error:malformed", "detail": "no orders here" });
    let router = axum::Router::new()
        .route("/directory", get(move || async move { Json(directory) }))
        .route("/nonce", get(|| async { ([("replay-nonce", "nonce-0")], "") }))
        .route("/account", post(account))
        .route("/order", post(move || async move { (StatusCode::BAD_REQUEST, Json(no_order)) }));
    tokio::spawn(async move { axum::serve(listener, router).await.ok() });
    (format!("{base}/directory"), asked)
}

/// A CA answers from several servers, and one of them may not know the nonce that another has given: the
/// request is sent again with the nonce of the refusal, three times, and only then the step waits for its next turn.
#[tokio::test]
async fn a_refused_nonce_is_followed_by_the_new_one() {
    for (refusals, asked_for) in [(0, 1), (3, 4), (4, 4)] {
        let (directory, asked) = forgetful_ca(refusals).await;
        let (url, allow) = (directory.clone(), authority(&directory));
        let app = TestApp::spawn_with(move |env| {
            env.insert("ACME_DIRECTORY_URL".to_owned(), url);
            env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), allow);
        })
        .await;
        let issuer = AcmeIssuer::from_config(&app.state.config.compute).unwrap().expect("ACME_DIRECTORY_URL is set");
        let issued = issuer.issue(&app.state, "shop.example.com").await;
        let nonces: Vec<String> = (0..asked_for).map(|n| format!("nonce-{n}")).collect();
        assert_eq!(*asked.lock().unwrap(), nonces, "{refusals} refusals");
        // With an account the CA is asked for an order, which this one refuses for good.
        let made = matches!(&issued, Issued::Failed("acme_failed", detail) if detail.contains("no orders here"));
        assert_eq!(made, refusals < asked_for, "{refusals} refusals: {}", describe(&issued));
        assert!(made || matches!(issued, Issued::Later), "{refusals} refusals: {}", describe(&issued));
    }
}

/// The console of a server without a domain: a certificate for its address, of six days, as
/// Let's Encrypt gives them (its profile `shortlived`, which Pebble has too).
#[tokio::test]
async fn an_address_gets_a_certificate_of_a_few_days() {
    let Some((directory, ca_file, management)) = pebble() else { return };
    let app = app_for(&directory, &ca_file, &management).await;
    let issuer = AcmeIssuer::from_config(&app.state.config.compute).unwrap().expect("ACME_DIRECTORY_URL is set");
    let issued = finish(&app, &issuer, "203.0.113.5").await;
    let Issued::Ready { chain_pem, key_pem, not_after } = issued else { panic!("{}", describe(&issued)) };
    let provider = oxarium_backend::fleet::tls::provider();
    let parsed = oxarium_backend::compute::parse_operator_certificate(&chain_pem, &key_pem, &provider).unwrap();
    assert_eq!(parsed.names, ["203.0.113.5"]);
    let days = (not_after - time::OffsetDateTime::now_utc()).whole_days();
    assert!((1..10).contains(&days), "{days} days");
}

/// As many names as a certificate of sandboxes has: each has a challenge of its own, which is asked for at that name.
#[tokio::test]
async fn one_certificate_names_fifty_hosts() {
    let Some((directory, ca_file, management)) = pebble() else { return };
    let app = app_for(&directory, &ca_file, &management).await;
    let issuer = AcmeIssuer::from_config(&app.state.config.compute).unwrap().expect("ACME_DIRECTORY_URL is set");
    let of = uuid::Uuid::now_v7().simple().to_string();
    let mut names: Vec<String> = (10..60).map(|n| format!("sbx-{n}-{of}.apps.example.com")).collect();
    let first = issuer.issue_for_all(&app.state, &names).await;
    let Issued::Pending(challenges) = &first else { panic!("{}", describe(&first)) };
    let mut asked_at: Vec<&str> = challenges.iter().map(|c| c.hostname.as_str()).collect();
    asked_at.sort_unstable();
    assert_eq!(asked_at, names);
    let mut tokens: Vec<&str> = challenges.iter().map(|c| c.token.as_str()).collect();
    tokens.sort_unstable();
    tokens.dedup();
    assert_eq!(tokens.len(), 50);
    let issued = finish_all(&app, &issuer, &names).await;
    let Issued::Ready { chain_pem, key_pem, .. } = issued else { panic!("{}", describe(&issued)) };
    let provider = oxarium_backend::fleet::tls::provider();
    let mut parsed = oxarium_backend::compute::parse_operator_certificate(&chain_pem, &key_pem, &provider).unwrap();
    parsed.names.sort();
    names.sort();
    assert_eq!(parsed.names, names);
    assert_eq!(answered(&app, &names[0]).await, None, "the order is gone");
}

#[tokio::test]
async fn a_certificate_is_issued_step_by_step_and_revoked() {
    let Some((directory, ca_file, management)) = pebble() else { return };
    let app = app_for(&directory, &ca_file, &management).await;
    let issuer = AcmeIssuer::from_config(&app.state.config.compute).unwrap().expect("ACME_DIRECTORY_URL is set");
    let hostname = format!("shop-{}.example.com", uuid::Uuid::now_v7().simple());

    // The first step makes the order and its challenge. The CA is told at a later one, and only when the routers have
    // had the challenge for a while: not while it is out nowhere, not when it came out just now (dated ahead here,
    // so that a slow machine does not make it old).
    let first = issuer.issue(&app.state, &hostname).await;
    let Issued::Pending(challenges) = &first else { panic!("not pending") };
    let [challenge] = challenges.as_slice() else { panic!("{} challenges", challenges.len()) };
    assert!(challenge.key_authorization.starts_with(&format!("{}.", challenge.token)));
    assert_eq!(answered(&app, &hostname).await, Some(false));
    for (out_for, told) in [(None, false), (Some(-30.0), false), (Some(5.0), true)] {
        if let Some(seconds) = out_for {
            publish(&app, &first, seconds).await;
        }
        let Issued::Pending(again) = issuer.issue(&app.state, &hostname).await else { panic!("not pending") };
        assert_eq!(again.len(), 1, "the same challenge stays published");
        assert_eq!(again[0].token, challenge.token);
        assert_eq!(answered(&app, &hostname).await, Some(told), "out for {out_for:?} s");
    }

    let Issued::Ready { chain_pem, key_pem, not_after } = finish(&app, &issuer, &hostname).await else {
        panic!("not issued")
    };
    assert!(not_after > time::OffsetDateTime::now_utc() + time::Duration::days(1));
    let parsed = oxarium_backend::compute::parse_operator_certificate(
        &chain_pem,
        &key_pem,
        &oxarium_backend::fleet::tls::provider(),
    )
    .expect("the chain and the key belong together");
    assert_eq!(parsed.names, std::slice::from_ref(&hostname));
    assert_eq!(answered(&app, &hostname).await, None, "the order is gone");

    // The account is stored once, its key sealed; a second hostname on another
    // replica's issuer uses the same account.
    let sealed: Vec<u8> = sqlx::query_scalar("SELECT key_sealed FROM acme_accounts WHERE directory_url = $1")
        .bind(&directory)
        .fetch_one(&app.state.db)
        .await
        .unwrap();
    assert!(!sealed.windows(5).any(|w| w == [0x06, 0x08, 0x2a, 0x86, 0x48]), "no EC key OID in the clear");
    let other = AcmeIssuer::from_config(&app.state.config.compute).unwrap().unwrap();
    let second = format!("www-{}.example.com", uuid::Uuid::now_v7().simple());
    let done = finish(&app, &other, &second).await;
    assert!(matches!(done, Issued::Ready { .. }), "{}", describe(&done));
    let accounts: i64 =
        sqlx::query_scalar("SELECT count(*) FROM acme_accounts").fetch_one(&app.state.db).await.unwrap();
    assert_eq!(accounts, 1);

    assert_eq!(status_at_ca(&app, &management, &ca_file, &chain_pem).await, "Valid");
    issuer.revoke(&app.state, &chain_pem).await;
    assert_eq!(status_at_ca(&app, &management, &ca_file, &chain_pem).await, "Revoked");
}
