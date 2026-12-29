//! Names for ports of sandboxes where each name needs a certificate from a CA (contract sandboxes.md "An address for a
//! port"): they are made beforehand, fifty in one certificate. The test plays the CA, the server and its router.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

#[path = "common/sandboxes.rs"]
mod sandboxes;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::agent::new_key;
use common::{Auth, Resp};
use http::StatusCode;
use oxarium_backend::compute;
use oxarium_backend::compute::domains::{BoxFut, Challenge, Issued, Issuer};
use oxarium_backend::repo::sandbox_names;
use oxarium_backend::sandboxes::names;
use oxarium_backend::state::AppState;
use sandboxes::Site;
use serde_json::{Value, json};
use time::OffsetDateTime;

const BELOW: &str = ".apps.example.test";
const REFUSAL: &str = "DNS problem: NXDOMAIN looking up A for sbx-0.apps.example.test";

/// It asks for its challenges until the test lets it give the certificate, or refuse.
#[derive(Default)]
struct Ca {
    gives: AtomicBool,
    /// So many times.
    refuses: AtomicU32,
    /// The names of each time that it was asked.
    asked: Mutex<Vec<Vec<String>>>,
}

impl Ca {
    fn asked(&self) -> Vec<Vec<String>> {
        self.asked.lock().unwrap().clone()
    }
}

impl Issuer for Ca {
    /// The platform's own hosts: they have tests of their own.
    fn issue<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, Issued> {
        Box::pin(async { Issued::Later })
    }

    fn issue_for_all<'a>(&'a self, _: &'a AppState, names: &'a [String]) -> BoxFut<'a, Issued> {
        Box::pin(async move {
            self.asked.lock().unwrap().push(names.to_vec());
            if self.refuses.try_update(SeqCst, SeqCst, |left| left.checked_sub(1)).is_ok() {
                return Issued::Failed("acme_failed", REFUSAL.to_owned());
            }
            if !self.gives.load(SeqCst) {
                let challenge = |name: &String| {
                    let token = name.replace('.', "_");
                    Challenge { hostname: name.clone(), key_authorization: format!("{token}.thumbprint"), token }
                };
                return Issued::Pending(names.iter().map(challenge).collect());
            }
            let key = new_key();
            let cert = rcgen::CertificateParams::new(names.to_vec()).unwrap().self_signed(&key).unwrap();
            let not_after = OffsetDateTime::now_utc() + time::Duration::days(90);
            Issued::Ready { chain_pem: cert.pem(), key_pem: key.serialize_pem(), not_after }
        })
    }

    fn revoke<'a>(&'a self, _: &'a AppState, _: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async {})
    }
}

/// A server with a domain, as the installer leaves it, and this CA.
async fn site() -> (Site, Arc<Ca>) {
    let ca = Arc::new(Ca::default());
    let s = Site::with(&[("ACME_HOSTS", "true"), ("ACME_DIRECTORY_URL", "https://acme.example.test/directory")]).await;
    s.server.app.state.compute.domains.set_issuer(ca.clone());
    (s, ca)
}

/// The same, and a sandbox that runs. The CA gives what it is asked for at once.
async fn willing() -> (Site, Arc<Ca>, Value) {
    let (s, ca) = site().await;
    ca.gives.store(true, SeqCst);
    let id = runs(&s).await;
    (s, ca, id)
}

fn owner(s: &Site) -> &Auth {
    &s.server.owner.auth
}

async fn runs(s: &Site) -> Value {
    s.running(owner(s), s.prod, json!({ "memory_mb": 128 })).await["id"].clone()
}

async fn opens(s: &Site, id: &Value, port: u16) -> Resp {
    let path = format!("/v1/sandboxes/{}/ports", id.as_str().unwrap());
    s.server.app.post(&path, owner(s), json!({ "port": port })).await
}

/// The name of a port.
async fn name(s: &Site, id: &Value, port: u16) -> String {
    let r = opens(s, id, port).await;
    r.assert(StatusCode::OK, "");
    r.body["address"].as_str().unwrap().strip_prefix("https://").unwrap().to_owned()
}

/// No name now: what the answer says, and in how many seconds it is worth asking again.
#[track_caller]
fn none(r: &Resp) -> (&str, u64) {
    r.assert(StatusCode::CONFLICT, "no_address");
    (r.body["detail"].as_str().unwrap(), r.headers["retry-after"].to_str().unwrap().parse().unwrap())
}

/// Looks until there is something, for ten seconds at most.
async fn until<T>(what: &str, look: impl AsyncFn() -> Option<T>) -> T {
    for _ in 0..200 {
        if let Some(found) = look().await {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("not within ten seconds: {what}");
}

async fn sql(s: &Site, statement: &'static str) {
    sqlx::query(statement).execute(&s.server.app.owner_db).await.unwrap();
}

/// What the routers have of the certificates with many names: their ids and names.
async fn certificates(s: &Site) -> Vec<(Value, Vec<String>)> {
    let snapshot = s.server.router.snapshot().await.0;
    let all = snapshot["certificates"].as_array().unwrap().iter();
    let named = |c: &Value| serde_json::from_value::<Vec<String>>(c["names"].clone()).unwrap();
    all.map(|c| (c["id"].clone(), named(c))).filter(|(_, names)| names.len() > 1).collect()
}

/// The certificate that the routers show at a name.
async fn shown_at(s: &Site, name: &str) -> Value {
    let snapshot = s.server.router.snapshot().await.0;
    let ports = snapshot["sandboxes"].as_array().unwrap();
    ports.iter().find(|port| port["hostname"] == name).expect("no router leads there")["certificate_id"].clone()
}

async fn challenged(s: &Site) -> Vec<String> {
    let snapshot = s.server.router.snapshot().await.0;
    let all = snapshot["acme_challenges"].as_array().unwrap();
    all.iter().map(|c| c["hostname"].as_str().unwrap().to_owned()).collect()
}

#[tokio::test]
async fn the_first_port_waits_for_a_certificate_with_fifty_names() {
    let (s, ca) = site().await;
    let id = runs(&s).await;
    compute::maintenance(&s.server.app.state).await;
    assert!(ca.asked().is_empty(), "nobody has asked for a port yet");

    let (app, who) = (s.server.app.clone(), owner(&s).clone());
    let path = format!("/v1/sandboxes/{}/ports", id.as_str().unwrap());
    let opening = tokio::spawn(async move { app.post(&path, &who, json!({ "port": 5173 })).await });
    // The routers can answer the CA at every one of the names.
    let mut at = until("fifty challenges", async || Some(challenged(&s).await).filter(|at| at.len() == 50)).await;
    at.sort();
    at.dedup();
    assert!(at.len() == 50 && at.iter().all(|name| name.starts_with("sbx-") && name.ends_with(BELOW)), "{at:?}");
    assert!(!opening.is_finished());

    ca.gives.store(true, SeqCst);
    let answer = opening.await.unwrap();
    answer.assert(StatusCode::OK, "");
    let first = answer.body["address"].as_str().unwrap().strip_prefix("https://").unwrap().to_owned();
    let [(certificate, mut names)] = certificates(&s).await.try_into().unwrap();
    names.sort();
    assert!(names == at && names.contains(&first), "{first}: {names:?}");
    assert_eq!(shown_at(&s, &first).await, certificate);
    assert!(challenged(&s).await.is_empty());
    let asked = ca.asked();
    assert!(asked.iter().all(|names| *names == asked[0]), "each step is about the same names");

    // The next ones are there already.
    let second = name(&s, &id, 3000).await;
    assert!(second != first && names.contains(&second), "{second}");
    assert_eq!(shown_at(&s, &second).await, certificate);
    assert_eq!(name(&s, &id, 5173).await, first);
    assert_eq!(ca.asked().len(), asked.len());
}

#[tokio::test]
async fn the_next_names_are_made_before_the_last_one_is_given() {
    let (s, ca, id) = willing().await;
    let first = name(&s, &id, 80).await;
    assert_eq!(certificates(&s).await.len(), 1);
    sql(&s, "UPDATE sandbox_names SET free = free[1:11]").await;
    let state = &s.server.app.state;
    let second = name(&s, &id, 81).await;
    let two = until("another certificate", async || {
        names::go_on(state);
        Some(certificates(&s).await).filter(|all| all.len() == 2)
    })
    .await;
    // There are enough now, and the older ones go first.
    let asked = ca.asked().len();
    let third = name(&s, &id, 82).await;
    let of_first = two.iter().find(|(_, names)| names.contains(&first)).unwrap();
    assert!(of_first.1.contains(&second) && of_first.1.contains(&third));
    compute::maintenance(state).await;
    assert_eq!((certificates(&s).await.len(), ca.asked().len()), (2, asked));
}

#[tokio::test]
async fn a_week_has_ten_certificates() {
    let (s, ca, id) = willing().await;
    name(&s, &id, 80).await;
    sql(&s, "UPDATE sandbox_names SET free = '{}', created_at = now() - interval '6 days'").await;
    let nine = "INSERT INTO sandbox_names (id, domain, state, names, free, created_at) \
                SELECT gen_random_uuid(), 'apps.example.test', 'over', '{x}'::text[], '{}'::text[], now() - interval '3 days' \
                FROM generate_series(1, 9)";
    sql(&s, nine).await;
    let asked = ca.asked().len();
    let r = opens(&s, &id, 81).await;
    let (says, again) = none(&r);
    assert!(says.contains("500 names in seven days"), "{says}");
    assert!((86_300..=86_400).contains(&again), "the first of them is a week ago in a day, not in {again} s");
    assert_eq!(ca.asked().len(), asked);

    sql(&s, "UPDATE sandbox_names SET created_at = now() - interval '169 hours' WHERE state = 'good'").await;
    name(&s, &id, 81).await;
}

#[tokio::test]
async fn a_certificate_stays_as_long_as_somebody_needs_it() {
    let (s, ca, id) = willing().await;
    let state = &s.server.app.state;
    let first = shown_at(&s, &name(&s, &id, 80).await).await;
    // It ends in less than two days: no name is given out of it any more.
    let given = "SELECT extract(epoch FROM given_until - now())::float8 / 86400 FROM sandbox_names";
    let days: f64 = sqlx::query_scalar(given).fetch_one(&s.server.app.owner_db).await.unwrap();
    assert!((87.9..=88.0).contains(&days), "{days} days");
    sql(&s, "UPDATE sandbox_names SET given_until = now()").await;
    let other = runs(&s).await;
    let second = shown_at(&s, &name(&s, &other, 80).await).await;
    assert_ne!(first, second);

    let there = async || certificates(&s).await.into_iter().map(|(id, _)| id).collect::<Vec<Value>>();
    compute::maintenance(state).await;
    let both = there().await;
    assert!(both.len() == 2 && both.contains(&first) && both.contains(&second), "one sandbox still has the first");
    s.end(owner(&s), &id).await.assert(StatusCode::NO_CONTENT, "");
    compute::maintenance(state).await;
    assert_eq!(there().await, [second]);

    // Names that are on their way go too where they are of no use any more: the server has another domain, or a
    // certificate for all of them. A sandbox that has one keeps it.
    ca.gives.store(false, SeqCst);
    sql(&s, "UPDATE sandbox_names SET free = free[1:1] WHERE state = 'good'").await;
    name(&s, &other, 81).await;
    until_challenged(&s, 50).await;
    let let_go = async || {
        let mut tx = state.db.begin().await.unwrap();
        assert!(sandbox_names::let_go(&mut tx, None).await.unwrap(), "nobody tells the routers");
        tx.commit().await.unwrap();
        compute::routes::changed(state).await;
    };
    let_go().await;
    assert_eq!((challenged(&s).await.len(), there().await.len()), (0, 1));
    s.end(owner(&s), &other).await.assert(StatusCode::NO_CONTENT, "");
    let_go().await;
    assert_eq!(there().await.len(), 0);
}

async fn until_challenged(s: &Site, at_least: usize) {
    until("the challenges", async || {
        names::go_on(&s.server.app.state);
        Some(challenged(s).await).filter(|at| at.len() >= at_least)
    })
    .await;
}

#[tokio::test]
async fn whoever_asks_reads_why_the_ca_has_refused() {
    let (s, ca, id) = willing().await;
    ca.refuses.store(2, SeqCst);
    // The first call waits for the second answer of the CA, too.
    for takes in [5..10, 0..3] {
        let begun = Instant::now();
        let r = opens(&s, &id, 80).await;
        let (says, again) = none(&r);
        assert!(says.ends_with(REFUSAL) && (880..=900).contains(&again), "in {again} s: {says}");
        assert!(takes.contains(&begun.elapsed().as_secs()), "{:?}", begun.elapsed());
        assert_eq!(ca.asked().len(), 2, "it is not asked again before");
    }
    // A quarter of an hour later it is, for the same names.
    sql(&s, "UPDATE sandbox_names SET next_step_at = now()").await;
    name(&s, &id, 80).await;
    let asked = ca.asked();
    assert!(asked.len() == 3 && asked.iter().all(|names| *names == asked[0]), "{}", asked.len());
}

/// It looks at fifty names at once, from several places: one answer that it did not get in time costs some seconds, not
/// a quarter of an hour.
#[tokio::test]
async fn one_refusal_costs_some_seconds() {
    let (s, ca, id) = willing().await;
    ca.refuses.store(1, SeqCst);
    let begun = Instant::now();
    name(&s, &id, 80).await;
    assert!((5..10).contains(&begun.elapsed().as_secs()), "{:?}", begun.elapsed());
    let asked = ca.asked();
    assert!(asked.len() == 2 && asked[0] == asked[1], "{}", asked.len());
}

/// Whoever has asked may be gone when the certificate comes.
#[tokio::test]
async fn an_order_goes_on_without_whoever_has_asked() {
    let (s, ca) = site().await;
    let id = runs(&s).await;
    let begun = Instant::now();
    let r = opens(&s, &id, 80).await;
    let (says, again) = none(&r);
    assert!(says.contains("is being made") && again == 10, "in {again} s: {says}");
    let took = begun.elapsed();
    assert!((25..30).contains(&took.as_secs()), "{took:?}");

    ca.gives.store(true, SeqCst);
    until("the certificate", async || certificates(&s).await.pop()).await;
    let asked = ca.asked().len();
    name(&s, &id, 80).await;
    assert_eq!(ca.asked().len(), asked);
}
