//! The control-plane pool keeps its demand plus one spare connection and
//! gives the rest back, even under light periodic work (1 GB servers: each
//! connection is a ~5–12 MB server process), without churn under a steady
//! load. Counted as server connections in `pg_stat_activity`, not memory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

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
async fn the_pool_keeps_its_demand_and_one_spare() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL (see scripts/test.sh)");
    let name = format!("pool-test-{}", uuid::Uuid::new_v4().simple());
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
    // `min_age`, all but the demand and one spare are closed.
    light_work(&pool, 20).await;
    let after_light = settles_at_most(&mut probe, &name, 2).await;
    assert!(after_light <= 2, "{after_light} server connections after light work");
    assert!(pool.size() >= 1);

    // A steady load of three at a time keeps its connections: the demand
    // rises, so they are neither closed nor opened again and again.
    let opened_before = demand.opened();
    let queries = Arc::new(AtomicU64::new(0));
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let (pool, queries) = (pool.clone(), queries.clone());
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
    let under_load = server_connections(&mut probe, &name).await;
    assert!(under_load >= 3, "{under_load} server connections under a load of three");
    assert!(demand.demand() > 1.5, "demand {}", demand.demand());
    for worker in workers {
        worker.await.unwrap();
    }
    // sqlx may open one while a returned connection is still on its way
    // back; churn would open one for a large share of the queries.
    let (opened, queries) = (demand.opened() - opened_before, queries.load(Ordering::Relaxed));
    assert!(queries > 100, "{queries} queries");
    assert!(opened * 50 < queries, "{opened} connections opened for {queries} queries (churn)");

    // The load stops: back to the demand and one spare.
    light_work(&pool, 20).await;
    let after_load = settles_at_most(&mut probe, &name, 2).await;
    assert!(after_load <= 2, "{after_load} server connections after the load stopped");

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
