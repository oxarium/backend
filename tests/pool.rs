//! The control-plane pool (`src/pool.rs`): a statement is one round trip, a
//! connection comes back at once, three stay open and nothing is closed for
//! being surplus, a connection is replaced at its lifetime before it closes
//! and once after it was used and then rested;
//! background work takes turns (`turns.rs`). Counted as server connections in
//! `pg_stat_activity`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{RUNTIME_ROLE, TestApp};
use oxarium_backend::pool::{Db, Settings, seldom};
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Server connections with this application name, as Postgres counts them.
async fn named(app: &TestApp, name: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = $1")
        .bind(name)
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

/// The runtime role's connection options, under a name of the test's own.
fn runtime_options(app: &TestApp, name: &str) -> PgConnectOptions {
    (*app.state.db.connect_options()).clone().application_name(name)
}

/// The schema owner's connection options, under a name of the test's own.
fn owner_options(app: &TestApp, name: &str) -> PgConnectOptions {
    (*app.owner_db.connect_options()).clone().application_name(name)
}

fn settings(max: u32, min_open: u32) -> Settings {
    Settings { min_open, ..Settings::new(max, Duration::from_secs(1800)) }
}

/// A TCP proxy in front of the database that counts the client's turns to
/// speak: one per round trip.
struct Proxy {
    port: u16,
    turns: Arc<AtomicU64>,
}

async fn proxy(host: String, port: u16) -> Proxy {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = listener.local_addr().unwrap().port();
    let turns = Arc::new(AtomicU64::new(0));
    let counted = turns.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let server = tokio::net::TcpStream::connect((host.as_str(), port)).await.unwrap();
            tokio::spawn(relay(client, server, counted.clone()));
        }
    });
    Proxy { port: local, turns }
}

async fn relay(client: tokio::net::TcpStream, server: tokio::net::TcpStream, turns: Arc<AtomicU64>) {
    let (mut from_client, mut to_client) = client.into_split();
    let (mut from_server, mut to_server) = server.into_split();
    // The client speaks first; a new turn begins when it speaks after an answer.
    let answered = Arc::new(AtomicBool::new(true));
    let heard = answered.clone();
    let up = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = from_client.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            if answered.swap(false, Ordering::SeqCst) {
                turns.fetch_add(1, Ordering::SeqCst);
            }
            to_server.write_all(&buf[..n]).await?;
        }
    };
    let down = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = from_server.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), std::io::Error>(());
            }
            heard.store(true, Ordering::SeqCst);
            to_client.write_all(&buf[..n]).await?;
        }
    };
    let _ = tokio::join!(up, down);
}

/// Ten different statements, one after another, as a handler runs them.
const TEN: [&str; 10] = [
    "SELECT 1",
    "SELECT 2",
    "SELECT 3",
    "SELECT 4",
    "SELECT 5",
    "SELECT 6",
    "SELECT 7",
    "SELECT 8",
    "SELECT 9",
    "SELECT 10",
];

async fn handler(db: &Db) {
    for sql in TEN {
        sqlx::query(sql).fetch_one(db).await.unwrap();
    }
}

#[tokio::test]
async fn ten_statements_are_ten_round_trips_on_one_connection() {
    let app = TestApp::spawn().await;
    let name = "pool-test-ten";
    let options = runtime_options(&app, name);
    let proxy = proxy(options.get_host().to_owned(), options.get_port()).await;
    let db = Db::connect_with(options.host("127.0.0.1").port(proxy.port), settings(5, 1)).await.unwrap();
    // The first run prepares the statements (a round trip more each).
    handler(&db).await;
    let before = proxy.turns.load(Ordering::SeqCst);
    handler(&db).await;
    let turns = proxy.turns.load(Ordering::SeqCst) - before;
    assert_eq!(turns, 10, "round trips for ten statements");
    assert_eq!(db.opened(), 1, "connections opened");
    assert_eq!(named(&app, name).await, 1, "backends");
    db.close().await;
}

#[tokio::test]
async fn a_statement_dropped_in_the_middle_leaves_nothing_for_the_next() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(runtime_options(&app, "pool-test-dropped"), settings(1, 1)).await.unwrap();
    let dropped =
        tokio::time::timeout(Duration::from_millis(200), sqlx::query("SELECT pg_sleep(1), 1 AS old").fetch_one(&db))
            .await;
    assert!(dropped.is_err(), "the statement was still running");
    let answer: i32 = sqlx::query_scalar("SELECT 2").fetch_one(&db).await.unwrap();
    assert_eq!(answer, 2);
    let again: String = sqlx::query_scalar("SELECT 'mine'").fetch_one(&db).await.unwrap();
    assert_eq!(again, "mine");
    db.close().await;
}

/// The next user of the only connection is not in a transaction: no
/// transaction id, and `now()` moves on.
async fn not_in_a_transaction(db: &Db) {
    let xact: Option<String> =
        sqlx::query_scalar("SELECT pg_current_xact_id_if_assigned()::text").fetch_one(db).await.unwrap();
    assert_eq!(xact, None, "a transaction id is still assigned");
    let first: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now())::float8").fetch_one(db).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let second: f64 = sqlx::query_scalar("SELECT extract(epoch FROM now())::float8").fetch_one(db).await.unwrap();
    assert!(second > first, "now() stands still: a transaction is open");
}

#[tokio::test]
async fn a_transaction_dropped_without_a_commit_is_rolled_back() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(owner_options(&app, "pool-test-rollback"), settings(1, 1)).await.unwrap();
    sqlx::query("CREATE TABLE pool_test_rows (n int)").execute(&db).await.unwrap();
    {
        let mut tx = db.begin().await.unwrap();
        sqlx::query("INSERT INTO pool_test_rows VALUES (1)").execute(&mut *tx).await.unwrap();
    }
    not_in_a_transaction(&db).await;
    let inside = {
        let db = db.clone();
        tokio::spawn(async move {
            let mut tx = db.begin().await.unwrap();
            sqlx::query("INSERT INTO pool_test_rows VALUES (2)").execute(&mut *tx).await.unwrap();
            panic!("a panic inside the transaction");
        })
    };
    assert!(inside.await.unwrap_err().is_panic());
    not_in_a_transaction(&db).await;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM pool_test_rows").fetch_one(&db).await.unwrap();
    assert_eq!(rows, 0, "the rows of both are gone");
    db.close().await;
}

#[tokio::test]
async fn a_failed_statement_then_commit_does_what_sqlx_does() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(owner_options(&app, "pool-test-failed"), settings(1, 1)).await.unwrap();
    sqlx::query("CREATE TABLE pool_test_failed (n int)").execute(&db).await.unwrap();

    let mut ours = db.begin().await.unwrap();
    sqlx::query("INSERT INTO pool_test_failed VALUES (1)").execute(&mut *ours).await.unwrap();
    let failed = sqlx::query("SELECT 1 / 0").execute(&mut *ours).await;
    assert!(failed.is_err());
    let ours = ours.commit().await;

    let mut theirs = app.owner_db.begin().await.unwrap();
    sqlx::query("INSERT INTO pool_test_failed VALUES (2)").execute(&mut *theirs).await.unwrap();
    let failed = sqlx::query("SELECT 1 / 0").execute(&mut *theirs).await;
    assert!(failed.is_err());
    let theirs = theirs.commit().await;

    assert_eq!(ours.is_ok(), theirs.is_ok(), "ours {ours:?}, sqlx {theirs:?}");
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM pool_test_failed").fetch_one(&db).await.unwrap();
    assert_eq!(rows, 0, "an aborted transaction commits nothing");
    not_in_a_transaction(&db).await;
    db.close().await;
}

#[tokio::test]
async fn waiters_are_served_in_order_without_a_timeout() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(
        runtime_options(&app, "pool-test-waiters"),
        Settings { acquire_timeout: Duration::from_secs(5), ..settings(2, 2) },
    )
    .await
    .unwrap();
    let held = vec![db.acquire().await.unwrap(), db.acquire().await.unwrap()];
    let served = Arc::new(Mutex::new(Vec::new()));
    let mut waiters = Vec::new();
    for i in 0..10 {
        let (db, served) = (db.clone(), served.clone());
        waiters.push(tokio::spawn(async move {
            let conn = db.acquire().await.unwrap();
            served.lock().unwrap().push(i);
            tokio::time::sleep(Duration::from_millis(10)).await;
            conn.done();
        }));
        // Each one waits before the next comes.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let started = Instant::now();
    for conn in held {
        conn.done();
    }
    for waiter in waiters {
        waiter.await.unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(2), "the waiters took {:?}", started.elapsed());
    assert_eq!(*served.lock().unwrap(), (0..10).collect::<Vec<_>>(), "served in the order they came");
    assert_eq!(db.opened(), 2, "no connection beyond the maximum");
    db.close().await;
}

#[tokio::test]
async fn a_backend_ended_while_its_connection_waits_is_replaced() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(runtime_options(&app, "pool-test-terminated"), settings(1, 1)).await.unwrap();
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&db).await.unwrap();
    let ended: bool =
        sqlx::query_scalar("SELECT pg_terminate_backend($1)").bind(pid).fetch_one(&app.owner_db).await.unwrap();
    assert!(ended);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let answer: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&db).await.unwrap();
    assert_eq!(answer, 1);
    let new_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&db).await.unwrap();
    assert_ne!(new_pid, pid);
    db.close().await;
}

#[tokio::test]
async fn set_local_and_transaction_locks_end_with_their_transaction() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(owner_options(&app, "pool-test-local"), settings(1, 1)).await.unwrap();
    let before: String = sqlx::query_scalar("SHOW statement_timeout").fetch_one(&db).await.unwrap();
    for commit in [true, false] {
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SET LOCAL statement_timeout = '1234ms'").execute(&mut *tx).await.unwrap();
        sqlx::query("SELECT pg_advisory_xact_lock(424242)").execute(&mut *tx).await.unwrap();
        if commit {
            tx.commit().await.unwrap();
        } else {
            drop(tx);
        }
        let after: String = sqlx::query_scalar("SHOW statement_timeout").fetch_one(&db).await.unwrap();
        assert_eq!(after, before, "SET LOCAL outlived its transaction (commit: {commit})");
        // One statement in a transaction of its own: nothing stays held on the owner's pool.
        let free: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock(424242)").fetch_one(&app.owner_db).await.unwrap();
        assert!(free, "the transaction lock outlived its transaction (commit: {commit})");
    }
    db.close().await;
}

/// The app's own server connections (the pool and the LISTEN one), as Postgres counts them.
async fn app_connections(app: &TestApp) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND usename = $1")
        .bind(RUNTIME_ROLE)
        .fetch_one(&app.owner_db)
        .await
        .unwrap()
}

/// What each of the app's server connections does, for a failure message.
async fn activity(app: &TestApp) -> String {
    let rows: Vec<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT state, to_char(backend_start, 'HH24:MI:SS.MS'), left(query, 120) FROM pg_stat_activity \
         WHERE datname = current_database() AND usename = $1 ORDER BY backend_start",
    )
    .bind(RUNTIME_ROLE)
    .fetch_all(&app.owner_db)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(state, start, query)| format!("  {start:?} {state:?} {query:?}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test]
async fn an_idle_app_rests_on_three_and_the_listen_one() {
    let app = TestApp::spawn().await;
    // Ten quiet minutes in seventy seconds: a connection beyond the three goes after 2 s.
    app.state.db.lower_times(Duration::from_secs(2), Duration::from_secs(1800), Duration::from_millis(200));
    let resting = i64::from(3.min(app.state.db.max_connections())) + 1;
    // Every task main.rs starts, and no requests.
    let background = oxarium_backend::background::spawn(&app.state);
    tokio::time::sleep(Duration::from_secs(15)).await;
    let (mut samples, mut most) = (0, 0);
    let until = tokio::time::Instant::now() + Duration::from_secs(70);
    while tokio::time::Instant::now() < until {
        let mut count = app_connections(&app).await;
        // For a moment there is one more: a fresh one opens before the one that it replaces goes.
        for _ in 0..3 {
            if count <= resting {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            count = app_connections(&app).await;
        }
        most = most.max(count);
        samples += 1;
        if count != resting {
            panic!(
                "{count} server connections at sample {samples} (three and LISTEN: {resting}); \
                 open {}, ready {}, turns free {}:\n{}",
                app.state.db.size(),
                app.state.db.num_idle(),
                app.state.turns.available(),
                activity(&app).await
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(samples > 200, "{samples} samples");
    eprintln!("an idle app: {most} server connections over {samples} samples");
    for task in background.tasks {
        task.abort();
    }
    background.analytics.abort();
}

/// The server processes behind the connections with this application name.
async fn pids(app: &TestApp, name: &str) -> HashSet<i32> {
    sqlx::query_scalar("SELECT pid FROM pg_stat_activity WHERE application_name = $1")
        .bind(name)
        .fetch_all(&app.owner_db)
        .await
        .unwrap()
        .into_iter()
        .collect()
}

#[tokio::test]
async fn a_connection_that_was_used_and_rests_is_replaced_once() {
    let app = TestApp::spawn().await;
    let (name, idle) = ("pool-test-rest", Duration::from_secs(2));
    let options = Settings { idle, keeper_every: Duration::from_millis(50), ..settings(5, 3) };
    let db = Db::connect_with(runtime_options(&app, name), options).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while db.size() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let opened = db.opened();
    assert_eq!((db.size(), opened), (3, 3));
    // Nobody had them: they stay, however long they rest.
    let new = pids(&app, name).await;
    tokio::time::sleep(idle * 2).await;
    assert_eq!((db.refreshed(), pids(&app, name).await), (0, new.clone()));
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut conn = db.acquire().await.unwrap();
        sqlx::query("SELECT count(*) FROM pg_class").execute(&mut *conn).await.unwrap();
        held.push(conn);
    }
    drop(held);
    // Each comes back after a ping: a statement that does not wait for them finds none and opens a fourth.
    while db.num_idle() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!((db.num_idle(), db.opened()), (3, opened));
    // One goes on being used, the other two rest: only those are replaced, and there are never fewer than three.
    let (mut last, mut pause) = (Instant::now(), Duration::ZERO);
    let mut busy = 0;
    while db.refreshed() < 2 && Instant::now() < deadline {
        busy = sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&db).await.unwrap();
        pause = pause.max(last.elapsed());
        last = Instant::now();
        assert!(db.size() >= 3, "{} open while one is replaced", db.size());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(db.refreshed() >= 2, "{} replaced", db.refreshed());
    assert!(new.contains(&busy) || pause >= idle, "one in use was replaced (the longest pause: {pause:?})");
    // Then that one rests as well.
    let mut now = pids(&app, name).await;
    while (now.len() != 3 || !now.is_disjoint(&new)) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        now = pids(&app, name).await;
    }
    assert!(now.len() == 3 && now.is_disjoint(&new), "{now:?} after {new:?}");
    // The fresh ones have done nothing: they stay.
    let refreshed = db.refreshed();
    tokio::time::sleep(idle * 2).await;
    assert_eq!((db.refreshed(), db.opened() - opened, db.size()), (refreshed, refreshed, 3));
    assert_eq!(pids(&app, name).await, now);
    db.close().await;
}

async fn pid_of_the_next(db: &Db) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(db).await.unwrap()
}

#[tokio::test]
async fn the_connection_that_was_opened_first_does_the_work() {
    let app = TestApp::spawn().await;
    let (name, idle) = ("pool-test-order", Duration::from_secs(2));
    let options = Settings { idle, keeper_every: Duration::from_millis(50), ..settings(5, 3) };
    let db = Db::connect_with(runtime_options(&app, name), options).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while db.size() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let all = pids(&app, name).await;
    assert_eq!(all.len(), 3);
    // It alone works, and rests: the fresh one has its place, before the two that nobody had.
    assert!(all.contains(&pid_of_the_next(&db).await));
    while db.refreshed() < 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // From here on the keeper replaces nothing.
    db.lower_times(Duration::from_secs(600), Duration::from_secs(1800), Duration::from_millis(50));
    let first = pid_of_the_next(&db).await;
    assert!(!all.contains(&first), "a replacement goes behind the others: {first} of {all:?}");
    // The others come back after it, and it goes on.
    let (one, two, three) = (db.acquire().await.unwrap(), db.acquire().await.unwrap(), db.acquire().await.unwrap());
    one.done();
    three.done();
    two.done();
    assert_eq!(pid_of_the_next(&db).await, first);
    // While somebody has it, the next one works, and only then.
    let one = db.acquire().await.unwrap();
    let second = pid_of_the_next(&db).await;
    assert_eq!((second != first, pid_of_the_next(&db).await), (true, second));
    one.done();
    assert_eq!(pid_of_the_next(&db).await, first);
    db.close().await;
}

/// The statements that begin with `text` and that the only connection of the pool keeps prepared.
async fn kept(db: &Db, text: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_prepared_statements WHERE position($1 in statement) = 1")
        .bind(text)
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_pass_that_comes_once_a_minute_keeps_only_what_it_says_again() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(runtime_options(&app, "pool-test-seldom"), settings(1, 1)).await.unwrap();
    for _ in 0..2 {
        seldom(async {
            let all: Vec<i32> = sqlx::query_scalar("SELECT n + 1 FROM unnest($1::int[]) n")
                .bind(vec![1, 2])
                .fetch_all(&db)
                .await
                .unwrap();
            let one: Option<i32> = sqlx::query_scalar("SELECT n + 2 FROM unnest($1::int[]) n LIMIT 1")
                .bind(vec![1])
                .fetch_optional(&db)
                .await
                .unwrap();
            sqlx::query("SELECT n + 3 FROM unnest($1::int[]) n").bind(vec![1]).execute(&db).await.unwrap();
            assert_eq!((all, one), (vec![2, 3], Some(3)));
        })
        .await;
    }
    assert_eq!(kept(&db, "SELECT n +").await, 0, "said once in each pass");
    // A step for each workspace says the same again and again.
    seldom(async {
        for workspace in 0..3 {
            let sum: i32 = sqlx::query_scalar("SELECT n + 4 FROM unnest($1::int[]) n")
                .bind(vec![workspace])
                .fetch_one(&db)
                .await
                .unwrap();
            assert_eq!(sum, workspace + 4);
        }
    })
    .await;
    assert_eq!(kept(&db, "SELECT n + 4").await, 1, "said again in one pass");
    // What a request says stays, also what a pass said before it.
    sqlx::query("SELECT n + 3 FROM unnest($1::int[]) n").bind(vec![1]).execute(&db).await.unwrap();
    assert_eq!(kept(&db, "SELECT n + 3").await, 1, "said by a request");
    db.close().await;
}

#[tokio::test]
async fn the_lifetime_passes_under_load_and_no_request_opens_a_connection() {
    let app = TestApp::spawn().await;
    let db = Db::connect_with(
        runtime_options(&app, "pool-test-lifetime"),
        Settings {
            lifetime: Duration::from_secs(2),
            keeper_every: Duration::from_millis(100),
            ..Settings::new(5, Duration::from_secs(2))
        },
    )
    .await
    .unwrap();
    // The keeper opens the other two of the three.
    let deadline = Instant::now() + Duration::from_secs(5);
    while db.size() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(db.size(), 3);
    let opened = db.opened();
    let slowest = Arc::new(Mutex::new(Duration::ZERO));
    let stop = Arc::new(AtomicBool::new(false));
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let (db, slowest, stop) = (db.clone(), slowest.clone(), stop.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let started = Instant::now();
                    sqlx::query("SELECT 1").execute(&db).await.unwrap();
                    let took = started.elapsed();
                    let mut slowest = slowest.lock().unwrap();
                    *slowest = (*slowest).max(took);
                }
            })
        })
        .collect();
    // The event, not a time: the load runs until each of the first three was replaced.
    let deadline = Instant::now() + Duration::from_secs(30);
    while db.replaced() < 3 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.store(true, Ordering::SeqCst);
    for worker in workers {
        worker.await.unwrap();
    }
    assert!(db.replaced() >= 3, "{} replaced within 30 s under load", db.replaced());
    assert_eq!(db.opened() - opened, db.replaced(), "every connection opened under load is a replacement");
    eprintln!("the slowest statement under load: {:?}", *slowest.lock().unwrap());
    db.close().await;
}

#[tokio::test]
async fn a_request_does_not_wait_for_a_slow_background_step() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let state = app.state.clone();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let pass = tokio::spawn(async move {
        let _turn = state.turns.take("pool test").await;
        let mut conn = state.db.acquire().await.unwrap();
        held_tx.send(()).unwrap();
        sqlx::query("SELECT pg_sleep(3)").execute(&mut *conn).await.unwrap();
    });
    held_rx.await.unwrap();
    assert_eq!(app.state.turns.available(), 0, "the pass holds the only turn");
    let started = std::time::Instant::now();
    let listed = app.get("/v1/workspaces", &owner.auth).await;
    let took = started.elapsed();
    assert_eq!(listed.status, http::StatusCode::OK, "{}", listed.text);
    assert!(took < Duration::from_secs(1), "the request waited {took:?} behind the pass");
    pass.await.unwrap();
    assert_eq!(app.state.turns.available(), app.state.turns.size());
}

#[tokio::test]
async fn a_pass_refused_a_connection_gives_its_turn_back() {
    let app = TestApp::spawn().await;
    let max = app.state.db.max_connections();
    // Requests hold every connection.
    let mut held = Vec::new();
    for _ in 0..max {
        held.push(app.state.db.acquire().await.unwrap());
    }
    // The gate defers a pass then, without a turn.
    let gate = oxarium_backend::http::inflight::PassGate::default();
    assert!(gate.enter(&app.state, "pool test pass").await.is_none());
    assert_eq!(app.state.turns.available(), app.state.turns.size());
    // A pass that waits for a connection anyway fails after the acquire timeout and
    // gives its turn back with the error.
    let state = app.state.clone();
    let pass = tokio::spawn(async move {
        let _turn = state.turns.take("pool test").await;
        sqlx::query("SELECT 1").execute(&state.db).await.map(|_| ())
    });
    let refused = tokio::time::timeout(Duration::from_secs(30), pass).await.unwrap().unwrap();
    assert!(matches!(refused, Err(sqlx::Error::PoolTimedOut)), "{refused:?}");
    assert_eq!(app.state.turns.available(), app.state.turns.size());
    drop(held);
    let again = tokio::time::timeout(Duration::from_secs(1), app.state.turns.take("pool test")).await;
    assert!(again.is_ok(), "the next pass takes the turn at once");
}

#[tokio::test]
async fn the_listen_loop_reads_a_route_change_while_a_turn_is_held() {
    let app = TestApp::spawn().await;
    let _fleet = app.start_fleet().await;
    let (mut routes, _) = app.state.compute.routes.subscribe();
    let generation = *routes.borrow() + 1_000;
    // A long step holds the only turn past the loop's 5 s re-read, which now waits for it.
    let state = app.state.clone();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (end_tx, end_rx) = tokio::sync::oneshot::channel::<()>();
    let step = tokio::spawn(async move {
        let _turn = state.turns.take("pool test: a long step").await;
        held_tx.send(()).unwrap();
        let _ = end_rx.await;
    });
    held_rx.await.unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    sqlx::query("SELECT pg_notify($1, $2)")
        .bind(oxarium_backend::repo::compute::HTTP_ROUTES_CHANNEL)
        .bind(generation.to_string())
        .execute(&app.owner_db)
        .await
        .unwrap();
    let arrived = tokio::time::timeout(Duration::from_millis(100), routes.wait_for(|g| *g >= generation)).await;
    assert!(arrived.is_ok_and(|seen| seen.is_ok()), "the route change waited for the turn");
    drop(end_tx);
    step.await.unwrap();
}
