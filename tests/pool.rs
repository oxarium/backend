//! The control-plane pool gives back connections it no longer needs, even
//! under light periodic work (1 GB servers: each one is a ~12 MB server
//! process).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;

#[tokio::test]
async fn a_pool_under_light_periodic_work_shrinks_to_one_spare() {
    let url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL (see scripts/test.sh)");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .min_connections(1)
        .idle_timeout(Duration::from_secs(60))
        .connect(&url)
        .await
        .expect("connect");

    // A burst opens all five.
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(pool.acquire().await.expect("acquire"));
    }
    drop(held);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(pool.size(), 5);

    // Light periodic work: one query at a time, every 100 ms. Idle
    // connections are handed out oldest first, so this alone keeps all five
    // warm and `idle_timeout` never fires; the shrinker closes the four that
    // were never needed together.
    let shrinker = tokio::spawn(oxarium_backend::shrink_idle(pool.clone(), Duration::from_millis(100), 5));
    for _ in 0..25 {
        sqlx::query("SELECT 1").execute(&pool).await.expect("query");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(pool.size() <= 2, "pool still holds {} connections", pool.size());
    assert!(pool.size() >= 1);

    // A connection in use is never a spare: with one held through two
    // windows and the periodic work on another, both stay open.
    let busy = pool.acquire().await.expect("busy");
    for _ in 0..12 {
        sqlx::query("SELECT 1").execute(&pool).await.expect("query");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(pool.size(), 2);
    drop(busy);

    pool.close().await;
    tokio::time::timeout(Duration::from_secs(2), shrinker).await.expect("shrinker ends with the pool").expect("join");
}
