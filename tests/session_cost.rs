//! What 150,000 sessions of an import cost: bringing them, bringing them again, and the looks at the source afterwards;
//! and what another project of the workspace feels of it meanwhile.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
#[path = "common/two_projects.rs"]
mod two_projects;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use http::StatusCode;
use oxarium_backend::imports::report::{CutoverReport, Report};
use oxarium_backend::imports::sessions::{self, Limits};
use oxarium_backend::imports::source::{self, Source};
use oxarium_backend::imports::{accounts, follow};
use oxarium_backend::repo;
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
        factor_type text NOT NULL, status auth.factor_status NOT NULL, secret text);
    CREATE INDEX ON auth.mfa_factors (user_id);
    CREATE TYPE auth.aal_level AS ENUM ('aal1', 'aal2', 'aal3');
    CREATE TABLE auth.sessions (id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
        created_at timestamptz, updated_at timestamptz, factor_id uuid, aal auth.aal_level, not_after timestamptz,
        refreshed_at timestamp, user_agent text, ip inet, tag text, oauth_client_id uuid,
        refresh_token_hmac_key text, refresh_token_counter bigint, scopes text);
    CREATE INDEX ON auth.sessions (user_id);
    CREATE TABLE auth.refresh_tokens (id bigserial PRIMARY KEY, token varchar(255) UNIQUE, user_id varchar(255),
        revoked boolean, created_at timestamptz, updated_at timestamptz, parent varchar(255),
        session_id uuid REFERENCES auth.sessions ON DELETE CASCADE);
    CREATE INDEX ON auth.refresh_tokens (session_id, revoked);

    INSERT INTO auth.users (id, email, encrypted_password, email_confirmed_at, confirmation_sent_at, last_sign_in_at,
                            raw_app_meta_data, raw_user_meta_data, created_at, updated_at)
        SELECT gen_random_uuid(), 'user' || n || '@example.com',
               '$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy', now() - interval '99 days',
               now() - interval '100 days', now() - interval '3 days',
               '{"provider": "email", "providers": ["email"], "plan": "pro"}',
               jsonb_build_object('full_name', 'User Number ' || n, 'locale', 'id-ID'),
               now() - interval '100 days', now() - interval '3 days'
          FROM generate_series(1, 100000) n;
    INSERT INTO auth.identities (provider_id, user_id, identity_data, provider, last_sign_in_at, created_at)
        SELECT u.id::text, u.id, jsonb_build_object('sub', u.id, 'email', u.email, 'email_verified', true), 'email',
               u.last_sign_in_at, u.created_at FROM auth.users u;
    -- Every other user has two, and a quarter of all of them have signed tokens.
    INSERT INTO auth.sessions (id, user_id, created_at, updated_at, aal, refreshed_at, user_agent, ip)
        SELECT gen_random_uuid(), u.id, now() - interval '30 days', now() - make_interval(mins => (u.n % 5000)::int),
               'aal1', (now() - make_interval(mins => (u.n % 5000)::int)) AT TIME ZONE 'UTC',
               'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
               '203.0.113.7'
          FROM (SELECT id, row_number() OVER () AS n FROM auth.users) u CROSS JOIN generate_series(1, 2) k
         WHERE k = 1 OR u.n % 2 = 0;
    UPDATE auth.sessions SET refresh_token_counter = 5, refresh_token_hmac_key =
        translate(rtrim(encode(sha256(convert_to(id::text, 'UTF8')), 'base64'), '='), '+/', '-_')
     WHERE id::text < '4';
    -- The others have used three tokens, and have one.
    INSERT INTO auth.refresh_tokens (token, user_id, revoked, created_at, updated_at, parent, session_id)
        SELECT left(md5(s.id::text || k), 12), s.user_id, k < 4, now(), now(),
               CASE WHEN k > 1 THEN left(md5(s.id::text || (k - 1)), 12) END, s.id
          FROM auth.sessions s CROSS JOIN generate_series(1, 4) k WHERE s.refresh_token_hmac_key IS NULL ORDER BY k;
"#;

/// A minute in which everybody is there: one session in sixty gets a new token, and fifty end.
const MINUTE: &str = r#"
    CREATE TEMP TABLE used AS SELECT id, user_id, refresh_token_hmac_key IS NULL AS random FROM auth.sessions
        WHERE abs(hashtext(id::text || clock_timestamp()::date)) % 60 = 7;
    UPDATE auth.sessions s SET refresh_token_counter = refresh_token_counter + 1 FROM used u
     WHERE u.id = s.id AND NOT u.random;
    WITH old AS (UPDATE auth.refresh_tokens t SET revoked = true FROM used u
                  WHERE u.random AND t.session_id = u.id AND NOT t.revoked RETURNING t.token, t.session_id, t.user_id)
    INSERT INTO auth.refresh_tokens (token, user_id, revoked, created_at, updated_at, parent, session_id)
        SELECT left(md5(o.token || 'next'), 12), o.user_id, false, now(), now(), o.token, o.session_id FROM old o;
    DELETE FROM auth.sessions WHERE id IN (SELECT id FROM used ORDER BY id LIMIT 50);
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

/// Does `work` in a task of its own while [`CLIENTS`] of them go on, and says what each of the two felt.
async fn beside(site: &Site, what: &str, out: &mut String, work: impl Future<Output = String> + Send + 'static) {
    let mut tokens = Vec::new();
    for _ in 0..CLIENTS {
        let r = site.sign_in(&site.b, "").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        let token = |name: &str| r.body[name].as_str().unwrap().to_owned();
        tokens.push((token("access_token"), token("refresh_token")));
    }
    let done = Arc::new(AtomicBool::new(false));
    let before = memory("VmRSS");
    let peak = Arc::new(AtomicU64::new(before));
    let (over, highest) = (done.clone(), peak.clone());
    let watch = tokio::spawn(async move {
        while !over.load(Ordering::Acquire) {
            highest.fetch_max(memory("VmRSS"), Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let over = done.clone();
    let work = tokio::spawn(async move {
        let began = Instant::now();
        let summary = work.await;
        let took = began.elapsed();
        over.store(true, Ordering::Release);
        (took, summary)
    });
    let all = join_all(tokens.into_iter().map(|tokens| client(site, &done, tokens))).await;
    let (took, summary) = work.await.unwrap();
    watch.await.unwrap();
    let (gets, refreshes): (Vec<_>, Vec<_>) = all.into_iter().unzip();
    out.push_str(&format!(
        "{what}: {:.1} s, memory {before} MiB before and {} MiB at most, {summary}\n{what}: getUser {}\n\
         {what}: refresh {}\n",
        took.as_secs_f64(),
        peak.load(Ordering::Acquire),
        quantiles(gets.concat()),
        quantiles(refreshes.concat()),
    ));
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
    for sql in [
        // Nothing else writes while a look is measured.
        "ALTER SYSTEM SET autovacuum = off".to_owned(),
        "ALTER SYSTEM SET max_wal_size = '8GB'".to_owned(),
        "SELECT pg_reload_conf()".to_owned(),
        format!("CREATE DATABASE {name} OWNER {name}"),
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    }
    let mut db = PgConnection::connect(&pg.url_for(&name)).await.unwrap();
    sqlx::raw_sql(SEED).execute(&mut db).await.unwrap();
    let grants = format!("GRANT USAGE ON SCHEMA auth TO {name}; GRANT SELECT ON ALL TABLES IN SCHEMA auth TO {name}");
    sqlx::raw_sql(sqlx::AssertSqlSafe(grants)).execute(&mut db).await.unwrap();
    sqlx::raw_sql("VACUUM ANALYZE").execute(&mut db).await.unwrap();
    db.close().await.ok();
    let url = format!("postgresql://{name}:{PASSWORD}@{}/{name}?sslmode=disable", pg.addr);
    (name, url)
}

/// The next look, now: how long it took, and what stands of the looks afterwards.
async fn look(state: &AppState) -> (Duration, String) {
    sqlx::raw_sql("UPDATE import_follows SET due_at = now()").execute(&state.db).await.unwrap();
    let follow = follow::due(state, &[]).await.unwrap();
    let began = Instant::now();
    follow::look(state, &follow).await;
    let took = began.elapsed();
    let stands = "SELECT format('renewed %s, ended %s, silent %s, the round is %s', renewed, ended, silent_since, \
                    CASE WHEN round_after = '00000000-0000-0000-0000-000000000000' THEN 'through' ELSE 'on' END) \
                    FROM import_follows";
    (took, sqlx::query_scalar(stands).fetch_one(&state.db).await.unwrap())
}

/// Bytes of WAL that the whole server writes while `work` goes on, from a checkpoint on.
async fn wal<T>(admin: &mut PgConnection, work: impl Future<Output = T>) -> (i64, T) {
    sqlx::raw_sql("CHECKPOINT").execute(&mut *admin).await.unwrap();
    let from: String =
        sqlx::query_scalar("SELECT pg_current_wal_insert_lsn()::text").fetch_one(&mut *admin).await.unwrap();
    let done = work.await;
    let bytes = "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), $1::pg_lsn)::bigint";
    (sqlx::query_scalar(bytes).bind(from).fetch_one(&mut *admin).await.unwrap(), done)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sessions_of_a_hundred_thousand_users() {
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
    let row = repo::imports::get(&app.db, id).await.unwrap().unwrap();
    let from = Source::parse(&url, None).unwrap();

    let mut src = source::connect(&app.state, &from).await.unwrap();
    let began = Instant::now();
    let report = accounts::survey(&app.state, &row, &from, &mut src).await.unwrap();
    let found = serde_json::to_string(&report.sessions).unwrap();
    out.push_str(&format!("the look before the cutover: {:.1} s, {found}\n", began.elapsed().as_secs_f64()));
    let mut src = source::connect(&app.state, &from).await.unwrap();
    let began = Instant::now();
    accounts::import(&app.state, &row, &mut src, &|| Ok(())).await.unwrap();
    out.push_str(&format!("the users: {:.1} s\n", began.elapsed().as_secs_f64()));

    beside(&site, "nothing", &mut out, async {
        tokio::time::sleep(Duration::from_secs(15)).await;
        String::new()
    })
    .await;
    let mut follow_after = None;
    for run in ["the sessions", "the sessions again"] {
        let (state, row, url) = (app.state.clone(), row.clone(), url.clone());
        let (told, after) = tokio::sync::oneshot::channel();
        beside(&site, run, &mut out, async move {
            let from = Source::parse(&url, None).unwrap();
            let brought = sessions::import(&state, &row, &from, Limits::default(), &|| Ok(())).await.unwrap();
            told.send(brought.follow_after).unwrap();
            brought.report.to_string()
        })
        .await;
        follow_after = after.await.unwrap();
    }

    let mut admin = site.stack.admin().await;
    sqlx::raw_sql("VACUUM ANALYZE").execute(&mut admin).await.unwrap();
    let sizes = "SELECT string_agg(format('%s %s MiB', x, pg_total_relation_size(x::regclass) / 1048576), ', ') \
                   FROM unnest(ARRAY['auth_private.sessions', 'auth_private.refresh_tokens', \
                                     'auth_private.moved_accounts']) x";
    let sizes: String = sqlx::query_scalar(sizes).fetch_one(&mut admin).await.unwrap();
    out.push_str(&format!("{sizes}\n"));

    sqlx::query("UPDATE imports SET state = 'cutting_over' WHERE id = $1").bind(id).execute(&app.db).await.unwrap();
    let row = repo::imports::get(&app.db, id).await.unwrap().unwrap();
    let cut = CutoverReport { sessions: Some(json!({})), follow_after, ..Default::default() };
    let report = Report { cutover: Some(cut), ..Default::default() };
    oxarium_backend::service::imports::cutover_done(&app.state, &row, report).await.unwrap();

    // A whole round at which nothing is new.
    let (mut times, mut written, mut stands) = (Vec::new(), 0, String::new());
    for _ in 0..21 {
        let (bytes, (took, now)) = wal(&mut admin, look(&app.state)).await;
        times.push(took);
        written += bytes;
        stands = now;
    }
    out.push_str(&format!(
        "21 looks at nothing new: {}, WAL {} KiB in all, {stands}\n",
        quantiles(times),
        written / 1024
    ));

    let mut there = PgConnection::connect(&common::router::PgTarget::from_env().url_for(&name)).await.unwrap();
    for minute in ["a minute of everybody", "and the next one"] {
        sqlx::raw_sql(MINUTE).execute(&mut there).await.unwrap();
        sqlx::raw_sql("DROP TABLE used").execute(&mut there).await.unwrap();
        let (bytes, (took, stands)) = wal(&mut admin, look(&app.state)).await;
        out.push_str(&format!("{minute}: {:.2} s, WAL {} KiB, {stands}\n", took.as_secs_f64(), bytes / 1024));
    }
    there.close().await.ok();

    let state = app.state.clone();
    beside(&site, "ten looks", &mut out, async move {
        let mut stands = String::new();
        for _ in 0..10 {
            stands = look(&state).await.1;
        }
        stands
    })
    .await;

    println!("{out}");
    admin.close().await.ok();
    let mut admin = PgConnection::connect(&common::router::PgTarget::from_env().admin_url).await.unwrap();
    for sql in [format!("DROP DATABASE {name} WITH (FORCE)"), format!("DROP ROLE {name}")] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await.unwrap();
    }
    site.stack.teardown().await;
}
