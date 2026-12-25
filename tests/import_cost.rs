//! What an import of 100,000 users costs, and what another project of the workspace feels of it meanwhile.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use http::StatusCode;
use oxarium_backend::imports::source::{self, Source, SourceConn};
use oxarium_backend::imports::{accounts, users};
use oxarium_backend::repo::imports::ImportRow;
use oxarium_backend::state::AppState;
use serde_json::json;
use sqlx::{Connection, PgConnection};
use two_projects::{Site, site_with};
use uuid::Uuid;

const CLIENTS: usize = 8;
const PASSWORD: &str = "src-pw-Q9x7-unusual";

const SEED: &str = r#"
    CREATE SCHEMA auth;
    CREATE TABLE auth.users (id uuid PRIMARY KEY, email varchar(255), encrypted_password varchar(255),
        email_confirmed_at timestamptz, invited_at timestamptz, confirmation_sent_at timestamptz,
        last_sign_in_at timestamptz, raw_app_meta_data jsonb, raw_user_meta_data jsonb, created_at timestamptz,
        updated_at timestamptz, phone text, phone_confirmed_at timestamptz, banned_until timestamptz,
        is_sso_user boolean NOT NULL DEFAULT false, deleted_at timestamptz, is_anonymous boolean NOT NULL DEFAULT false);
    CREATE TABLE auth.identities (provider_id text NOT NULL, user_id uuid NOT NULL REFERENCES auth.users,
        identity_data jsonb NOT NULL, provider text NOT NULL, last_sign_in_at timestamptz, created_at timestamptz,
        id uuid PRIMARY KEY DEFAULT gen_random_uuid());
    CREATE INDEX ON auth.identities (user_id);
    CREATE TYPE auth.factor_status AS ENUM ('unverified', 'verified');
    CREATE TABLE auth.mfa_factors (id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES auth.users,
        status auth.factor_status NOT NULL, secret text);
    CREATE INDEX ON auth.mfa_factors (user_id);
    INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at, confirmation_sent_at, last_sign_in_at,
                            raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
        SELECT gen_random_uuid(), 'user' || n || '@example.com',
               '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', now() - interval '99 days',
               now() - interval '100 days', now() - interval '3 days',
               '{"provider": "email", "providers": ["email", "google"], "plan": "pro"}',
               jsonb_build_object('full_name', 'User Number ' || n, 'locale', 'id-ID', 'avatar_url',
                                  'https://pictures.example.com/a/' || md5(n::text) || '/' || md5((n + 1)::text) || '.png'),
               now() - interval '100 days', now() - interval '3 days'
          FROM generate_series(1, 100000) n;
    INSERT INTO auth.identities (provider_id, user_id, identity_data, provider, last_sign_in_at, created_at)
        SELECT u.id::text, u.id, jsonb_build_object('sub', u.id, 'email', u.email, 'email_verified', true), 'email',
               u.last_sign_in_at, u.created_at FROM auth.users u;
    INSERT INTO auth.identities (provider_id, user_id, identity_data, provider, last_sign_in_at, created_at)
        SELECT md5(u.id::text), u.id, jsonb_build_object('sub', md5(u.id::text), 'email', u.email, 'email_verified', true),
               'google', u.last_sign_in_at, u.created_at FROM auth.users u WHERE u.id::text < '5555';
"#;

/// MiB of `field` in this process's status.
fn memory(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|line| line.starts_with(field)).unwrap();
    line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
}

fn quantiles(mut times: Vec<Duration>) -> String {
    times.sort_unstable();
    let at = |q: f64| times[((times.len() - 1) as f64 * q) as usize].as_secs_f64() * 1000.0;
    format!("{} calls, p50 {:.2} ms, p99 {:.2} ms, most {:.2} ms", times.len(), at(0.5), at(0.99), at(1.0))
}

/// One person of the project B, who asks for the user and refreshes until `done`.
async fn client(site: &Site, done: &AtomicBool, tokens: (String, String)) -> (Vec<Duration>, Vec<Duration>) {
    let (mut access, mut refresh) = tokens;
    let (mut gets, mut refreshes) = (Vec::new(), Vec::new());
    while !done.load(Ordering::Acquire) {
        let began = Instant::now();
        let r = site.get_user(&site.b, "", &access).await;
        gets.push(began.elapsed());
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let began = Instant::now();
        let r = site.refresh(&site.b, "", &refresh).await;
        refreshes.push(began.elapsed());
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        access = r.body["access_token"].as_str().unwrap().to_owned();
        refresh = r.body["refresh_token"].as_str().unwrap().to_owned();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    (gets, refreshes)
}

/// [`CLIENTS`] of them at once.
async fn clients(site: &Site, done: &AtomicBool, what: &str, out: &mut String) {
    let mut tokens = Vec::new();
    for _ in 0..CLIENTS {
        let r = site.sign_in(&site.b, "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let token = |name: &str| r.body[name].as_str().unwrap().to_owned();
        tokens.push((token("access_token"), token("refresh_token")));
    }
    let all = join_all(tokens.into_iter().map(|tokens| client(site, done, tokens))).await;
    let (gets, refreshes): (Vec<_>, Vec<_>) = all.into_iter().unzip();
    let (gets, refreshes) = (quantiles(gets.concat()), quantiles(refreshes.concat()));
    out.push_str(&format!("{what}: getUser {gets}\n{what}: refresh {refreshes}\n"));
}

async fn seed() -> (String, String) {
    let pg = common::router::PgTarget::from_env();
    let name = format!("oxsrc_{}", &Uuid::now_v7().simple().to_string()[20..]);
    let mut admin = PgConnection::connect(&pg.admin_url).await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SET password_encryption = 'scram-sha-256'; CREATE ROLE {name} LOGIN PASSWORD '{PASSWORD}'"
    )))
    .execute(&mut admin)
    .await
    .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} OWNER {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let mut db = PgConnection::connect(&pg.url_for(&name)).await.unwrap();
    sqlx::raw_sql(SEED).execute(&mut db).await.unwrap();
    let grants = format!("GRANT USAGE ON SCHEMA auth TO {name}; GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {name}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(grants)).execute(&mut db).await.unwrap();
    sqlx::raw_sql("VACUUM ANALYZE").execute(&mut db).await.unwrap();
    db.close().await.ok();
    let url = format!("postgresql://{name}:{PASSWORD}@{}/{name}?sslmode=disable", pg.addr);
    (name, url)
}

async fn run_import(state: &AppState, row: &ImportRow, src: &mut SourceConn) -> String {
    accounts::import(state, row, src, &|| Ok(())).await.unwrap().to_string()
}

async fn run_survey(state: &AppState, row: &ImportRow, src: &mut SourceConn) -> String {
    let began = Instant::now();
    let report = accounts::survey(state, row, src).await.unwrap();
    format!("the look before the cutover: {:.1} s, {} there\n", began.elapsed().as_secs_f64(), report.existing)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_import_of_a_hundred_thousand_users() {
    let host = common::router::PgTarget::from_env().addr;
    let site = site_with(|env| {
        env.insert("OUTBOUND_ALLOW_HOSTS".to_owned(), host);
    })
    .await;
    let mut out = String::from("\n");
    let (name, url) = seed().await;
    let app = &site.stack.app;
    let body = json!({ "supabase": { "database_url": url }, "request_cutover": false });
    let r = app.post(&format!("/v1/projects/{}/imports", site.a_id), &site.stack.owner.auth, body).await;
    r.assert(StatusCode::CREATED, "");
    let id = r.id_at("/id");
    let row = oxarium_backend::repo::imports::get(&app.db, id).await.unwrap().unwrap();
    let from = Source::parse(&url, None).unwrap();

    // The source alone: how long its reading takes, and what a batch weighs.
    let mut src = source::connect(&app.state, &from).await.unwrap();
    let began = Instant::now();
    let mut reader = users::Reader::new(&mut src).await.unwrap();
    let (mut batches, mut bytes, mut most) = (0, 0, 0);
    while let Some(batch) = reader.next(&mut src).await.unwrap() {
        let size = serde_json::to_string(&batch).unwrap().len();
        (batches, bytes, most) = (batches + 1, bytes + size, most.max(size));
    }
    out.push_str(&format!("reading alone: {:.1} s, {batches} batches\n", began.elapsed().as_secs_f64()));
    out.push_str(&format!("a batch: {} KiB on average, {} KiB at most\n", bytes / batches / 1024, most / 1024));

    // Without an import.
    let done = AtomicBool::new(false);
    let stop = async {
        tokio::time::sleep(Duration::from_secs(20)).await;
        done.store(true, Ordering::Release);
    };
    tokio::join!(clients(&site, &done, "without", &mut out), stop);

    for run in ["first run", "again"] {
        let done = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(0));
        let before = memory("VmRSS");
        let (over, highest) = (done.clone(), peak.clone());
        let watch = tokio::spawn(async move {
            while !over.load(Ordering::Acquire) {
                highest.fetch_max(memory("VmRSS"), Ordering::AcqRel);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let (state, row, over) = (app.state.clone(), row.clone(), done.clone());
        let mut src = source::connect(&app.state, &from).await.unwrap();
        let importing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let began = Instant::now();
            let summary = run_import(&state, &row, &mut src).await;
            let took = began.elapsed();
            over.store(true, Ordering::Release);
            (took, summary)
        });
        clients(&site, &done, run, &mut out).await;
        let (took, summary) = importing.await.unwrap();
        watch.await.unwrap();
        out.push_str(&format!(
            "{run}: {:.1} s, memory {before} MiB before and {} MiB at most, {summary}\n",
            took.as_secs_f64(),
            peak.load(Ordering::Acquire),
        ));
    }
    out.push_str(&run_survey(&app.state, &row, &mut src).await);
    println!("{out}");
    let mut admin = PgConnection::connect(&common::router::PgTarget::from_env().admin_url).await.unwrap();
    for sql in [format!("DROP DATABASE {name} WITH (FORCE)"), format!("DROP ROLE {name}")] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    }
    site.stack.teardown().await;
}
