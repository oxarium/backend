//! The ACME client against Pebble (compute.md "The ACME client"). `scripts/test.sh` starts
//! Pebble with validation forced and sets `TEST_ACME_DIRECTORY_URL`, `TEST_ACME_CA_FILE` and `TEST_ACME_MANAGEMENT_URL`;
//! without them the test says so and passes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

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

/// Steps the way the domain check does, until the order ends.
async fn finish(app: &TestApp, issuer: &AcmeIssuer, hostname: &str) -> Issued {
    let mut seen = Vec::new();
    for _ in 0..40 {
        let issued = issuer.issue(&app.state, hostname).await;
        seen.push(describe(&issued));
        if !matches!(issued, Issued::Pending(_) | Issued::Later) {
            return issued;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("{hostname}: no certificate after 40 steps: {seen:?}");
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

#[tokio::test]
async fn a_certificate_is_issued_step_by_step_and_revoked() {
    let Some((directory, ca_file, management)) = pebble() else { return };
    let app = app_for(&directory, &ca_file, &management).await;
    let issuer = AcmeIssuer::from_config(&app.state.config.compute).unwrap().expect("ACME_DIRECTORY_URL is set");
    let hostname = format!("shop-{}.example.com", uuid::Uuid::now_v7().simple());

    // The first step makes the order and publishes the challenge; the CA is told
    // only at the next step, once the routers have had it.
    let Issued::Pending(first) = issuer.issue(&app.state, &hostname).await else { panic!("not pending") };
    assert_eq!(first.len(), 1);
    assert!(first[0].key_authorization.starts_with(&format!("{}.", first[0].token)));
    assert_eq!(answered(&app, &hostname).await, Some(false));
    let Issued::Pending(again) = issuer.issue(&app.state, &hostname).await else { panic!("not pending") };
    assert_eq!(again.len(), 1, "the same challenge stays published");
    assert_eq!(again[0].token, first[0].token);
    assert_eq!(answered(&app, &hostname).await, Some(true));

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
