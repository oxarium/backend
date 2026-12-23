//! The control-plane pool keeps its demand (plus a spare above five
//! connections) and gives the rest back, even under light periodic work
//! (1 GB servers: each connection that worked is ~9 MiB of its server),
//! without churn under a steady load; background work takes turns
//! (`turns.rs`). Counted as server connections in `pg_stat_activity`, not
//! memory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::{RUNTIME_ROLE, TestApp};
use oxarium_backend::spare::{self, Demand};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Connection, PgConnection, PgPool};

/// The pool's server connections, as Postgres counts them.
async fn server_connections(probe: &mut PgConnection, name: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM pg_stat_activity WHERE application_name = $1")
        .bind(name)
        .fetch_one(probe)
        .await
        .unwrap()
}

/// Waits (up to 2 s) until Postgres counts at most `most` of them; the count.
async fn settles_at_most(probe: &mut PgConnection, name: &str, most: i64) -> i64 {
    let mut count = server_connections(probe, name).await;
    for _ in 0..40 {
        if count <= most {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        count = server_connections(probe, name).await;
    }
    count
}

/// One query at a time, every 50 ms, for `rounds` rounds.
async fn light_work(pool: &PgPool, rounds: usize) {
    for _ in 0..rounds {
        sqlx::query("SELECT 1").execute(pool).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn the_pool_keeps_its_demand_and_gives_the_rest_back() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL (see scripts/test.sh)");
    let name = format!("pool-test-{}", uuid::Uuid::now_v7().simple());
    let options: PgConnectOptions = url.parse::<PgConnectOptions>().unwrap().application_name(&name);
    let mut probe = PgConnection::connect(&url).await.unwrap();

    // Production uses a minute for both; the test the same rules, faster.
    let demand: Arc<Demand> = Demand::new(Duration::from_millis(300), Duration::from_millis(300));
    let pool = spare::options(&demand, 5)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(60))
        .connect_with(options)
        .await
        .unwrap();
    demand.attach(&pool);

    // A burst opens all five; young connections stay.
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(pool.acquire().await.unwrap());
    }
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(pool.size(), 5);
    assert_eq!(server_connections(&mut probe, &name).await, 5);

    // Light periodic work touches every connection in turn (oldest first),
    // so `idle_timeout` alone would keep all five; once they are older than
    // `min_age`, all but the demand are closed (no spare in a pool of five).
    light_work(&pool, 20).await;
    let after_light = settles_at_most(&mut probe, &name, 2).await;
    assert!(after_light <= 2, "{after_light} server connections after light work");
    assert!(pool.size() >= 1);

    // A steady load of three at a time. With no spare a fourth connection that sqlx opens while
    // a returned one is on its way back is closed again once it is older than `min_age`: churn
    // is bounded by `min_age` (10 s in production). A pool whose `min_age` outlasts the load
    // opens each connection once and keeps it.
    let steady_name = format!("{name}-steady");
    let steady_demand: Arc<Demand> = Demand::new(Duration::from_millis(300), Duration::from_secs(3));
    let steady = spare::options(&steady_demand, 5)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(60))
        .connect_with(url.parse::<PgConnectOptions>().unwrap().application_name(&steady_name))
        .await
        .unwrap();
    steady_demand.attach(&steady);
    let queries = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let (pool, queries) = (steady.clone(), queries.clone());
            tokio::spawn(async move {
                let until = tokio::time::Instant::now() + Duration::from_millis(1500);
                while tokio::time::Instant::now() < until {
                    sqlx::query("SELECT pg_sleep(0.005)").execute(&pool).await.unwrap();
                    queries.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let under_load = server_connections(&mut probe, &steady_name).await;
    assert!(under_load >= 3, "{under_load} server connections under a load of three");
    assert!(steady_demand.demand() > 1.5, "demand {}", steady_demand.demand());
    for worker in workers {
        worker.await.unwrap();
    }
    let (opened, queries) = (steady_demand.opened(), queries.load(Ordering::Relaxed));
    assert!(queries > 100, "{queries} queries");
    assert!(opened <= 5, "{opened} connections opened for {queries} queries (churn)");
    assert_eq!(steady_demand.closed(), 0, "none closed younger than min_age");

    // The load stops: once they are older than `min_age`, back to the demand.
    tokio::time::sleep(Duration::from_secs(3)).await;
    light_work(&steady, 20).await;
    let after_load = settles_at_most(&mut probe, &steady_name, 2).await;
    assert!(after_load <= 2, "{after_load} server connections after the load stopped");
    steady.close().await;

    // A connection in use is never closed as surplus.
    let mut busy = pool.acquire().await.unwrap();
    light_work(&pool, 12).await;
    sqlx::query("SELECT 1").execute(&mut *busy).await.unwrap();
    assert!(pool.size() >= 2);
    drop(busy);

    pool.close().await;
    assert_eq!(settles_at_most(&mut probe, &name, 0).await, 0);
    probe.close().await.ok();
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
async fn an_idle_app_rests_on_one_connection_and_the_listen_one() {
    let app = TestApp::spawn().await;
    let max = app.state.db.options().get_max_connections();
    if max > spare::SMALL_POOL {
        eprintln!("skipped: a pool of {max} keeps a spare and has {} turns", app.state.turns.size());
        return;
    }
    // Every task main.rs starts, and no requests.
    let background = oxarium_backend::background::spawn(&app.state);
    // All tickers start together; the first passes may meet the pool's 10 s minimum age.
    tokio::time::sleep(Duration::from_secs(15)).await;
    let (mut most, mut samples) = (0, 0);
    let until = tokio::time::Instant::now() + Duration::from_secs(70);
    while tokio::time::Instant::now() < until {
        let count = app_connections(&app).await;
        most = most.max(count);
        samples += 1;
        // For now 3: sqlx gives a dropped connection back in a task of its own, after a ping, so
        // a statement right after another finds nothing idle and opens a second connection. The
        // pool type of our own makes this 2 again.
        if count > 3 {
            panic!(
                "{count} server connections at sample {samples} (pool and LISTEN: 2, one more for now); \
                 pool size {}, idle {}, \
                 turns free {}:\n{}",
                app.state.db.size(),
                app.state.db.num_idle(),
                app.state.turns.available(),
                activity(&app).await
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(samples > 200, "{samples} samples");
    assert!(most >= 1, "the pool keeps one");
    for task in background.tasks {
        task.abort();
    }
    background.analytics.abort();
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
    let max = app.state.db.options().get_max_connections();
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
