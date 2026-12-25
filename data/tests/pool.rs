//! The pool against a real Postgres (`OXA_DATA_TEST_PG`, as `pg18.rs`; nothing tested without it):
//! reuse, the version on a new connection, `NOTIFY pgrst`, a connection ended while idle (a
//! router's farewell), the bound, and the idle limit.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::time::{Duration, Instant};

use oxa_data::conn::{Conn, ConnError};
use std::sync::Arc;

use oxa_data::pool::{Dial, IDLE, Pool, Room};
use tokio::net::TcpStream;

const APP: &str = "oxa-pool-test";

/// One test at a time: they share the schema `_platform` and count the connections of [`APP`].
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Direct {
    addr: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        let conn =
            Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", APP)]).await?;
        Ok(conn)
    }
}

async fn admin(addr: &str) -> Conn<TcpStream> {
    let stream = TcpStream::connect(addr).await.unwrap();
    Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap()
}

async fn count(admin: &mut Conn<TcpStream>) -> i64 {
    let sql = format!("SELECT count(*) FROM pg_stat_activity WHERE application_name = '{APP}'");
    let v = admin.query_value(&sql).await.unwrap().unwrap().unwrap();
    std::str::from_utf8(&v).unwrap().parse().unwrap()
}

#[tokio::test]
async fn the_pool_reuses_looks_and_closes_idle_ones() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let _alone = ALONE.lock().await;
    let mut a = admin(&addr).await;
    let setup = "CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:7'$$";
    assert!(a.simple(setup).await.unwrap().is_none(), "setup");

    let pool = Pool::new(Direct { addr: addr.clone() }, 2);
    let first = pool.get().await.unwrap();
    assert_eq!(first.version.as_deref(), Some(&b"e:7"[..]), "a new connection reads the version");
    pool.put(first);
    let again = pool.get().await.unwrap();
    assert_eq!(again.version, None, "the idle one is reused");
    assert_eq!(count(&mut a).await, 1);

    // NOTIFY pgrst reaches the idle connection; the look hears it.
    pool.put(again);
    assert!(a.simple("NOTIFY pgrst, 'reload schema'").await.unwrap().is_none());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let heard = pool.get().await.unwrap();
    assert!(pool.take_stale(), "NOTIFY pgrst marks the cache stale");
    assert!(!pool.take_stale());
    assert_eq!(heard.version, None);

    // The bound: two out, the third waits until one comes back.
    let second = pool.get().await.unwrap();
    assert_eq!(pool.out(), 2);
    let waited = tokio::time::timeout(Duration::from_millis(200), pool.get()).await;
    assert!(waited.is_err(), "a third waits");
    let started = Instant::now();
    let (third, ()) = tokio::join!(pool.get(), async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        pool.put(second);
    });
    let third = third.unwrap();
    assert!(started.elapsed() >= Duration::from_millis(90));
    assert_eq!(third.version, None, "it got the one that came back");
    pool.put(third);
    pool.put(heard);
    assert_eq!((pool.out(), pool.idle()), (0, 2));
    assert_eq!(count(&mut a).await, 2);

    // Ended while idle (the farewell a router or an operator sends): dropped by the look.
    let sql = format!("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE application_name = '{APP}'");
    assert!(a.query_value(&sql).await.unwrap().is_ok());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let fresh = pool.get().await.unwrap();
    assert_eq!(fresh.version.as_deref(), Some(&b"e:7"[..]), "both ended ones were dropped, a new one opened");
    assert_eq!(pool.idle(), 0);
    pool.put(fresh);

    // Idle for IDLE: closed by the sweep.
    let now = Instant::now();
    assert_eq!(pool.sweep(now), 1, "before the limit it stays");
    assert_eq!(pool.sweep(now + IDLE), 0, "then it is closed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&mut a).await, 0, "closed with a Terminate");

    a.simple("DROP SCHEMA _platform CASCADE").await.unwrap();
    a.close().await.unwrap();
}

/// Two logins under one cap of 3: `oxa_service` takes at most 2 and leaves the last place to
/// visitors; a request that finds the cap full takes the place of the other login's idle
/// connection; with none idle it waits.
#[tokio::test]
async fn two_logins_share_one_cap_and_visitors_keep_the_last_place() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let _alone = ALONE.lock().await;
    let mut a = admin(&addr).await;
    let setup = "CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:7'$$";
    assert!(a.simple(setup).await.unwrap().is_none(), "setup");
    let cap = std::sync::Arc::new(tokio::sync::Semaphore::new(3));
    let service = Arc::new(Pool::sharing(Direct { addr: addr.clone() }, cap.clone(), 2));
    let user = Arc::new(Pool::sharing(Direct { addr: addr.clone() }, cap.clone(), 3));
    let (u, s): (Arc<dyn Room>, Arc<dyn Room>) = (user.clone(), service.clone());
    user.give_room(Arc::downgrade(&s));
    service.give_room(Arc::downgrade(&u));

    let s1 = service.get().await.unwrap();
    let s2 = service.get().await.unwrap();
    let more = tokio::time::timeout(Duration::from_millis(150), service.get()).await;
    assert!(more.is_err(), "oxa_service never takes the last place");
    let u1 = user.get().await.unwrap();
    assert_eq!(cap.available_permits(), 0);
    let full = tokio::time::timeout(Duration::from_millis(150), user.get()).await;
    assert!(full.is_err(), "the cap is full and nothing of the other login is idle");

    // One of the service's connections goes idle: the waiting visitor takes its place.
    let (u2, ()) = tokio::join!(user.get(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        service.put(s1);
    });
    let u2 = u2.unwrap();
    assert_eq!((service.idle(), service.out(), user.out()), (0, 1, 2), "the idle one was closed for it");
    assert_eq!(cap.available_permits(), 0);
    drop(s2);
    drop(u1);
    drop(u2);
    assert_eq!(cap.available_permits(), 3, "dropped connections give their places back");

    // The other way: visitors' idle connections fill the cap; the service takes the place of one.
    let all = [user.get().await.unwrap(), user.get().await.unwrap(), user.get().await.unwrap()];
    for lease in all {
        user.put(lease);
    }
    assert_eq!((user.idle(), cap.available_permits()), (3, 0));
    let s3 = tokio::time::timeout(Duration::from_secs(1), service.get()).await.expect("not kept waiting").unwrap();
    assert_eq!(user.idle(), 2, "an idle visitor connection made room");
    drop(s3);
    while user.close_one_idle() {}
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&mut a).await, 0, "the closed connections are gone");
}

#[tokio::test]
async fn a_connection_that_comes_back_goes_to_the_request_that_waited_longest() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let _alone = ALONE.lock().await;
    let mut a = admin(&addr).await;
    let setup = "CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:7'$$";
    assert!(a.simple(setup).await.unwrap().is_none(), "setup");

    let pool = Arc::new(Pool::new(Direct { addr: addr.clone() }, 1));
    let only = pool.get().await.unwrap();
    // Two wait, the first before the second.
    let first = tokio::spawn({
        let pool = pool.clone();
        async move { pool.get().await.map(|lease| (Instant::now(), lease)) }
    });
    while pool.take_waited() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let second = tokio::spawn({
        let pool = pool.clone();
        async move { pool.get().await.map(|lease| (Instant::now(), lease)) }
    });
    while pool.take_waited() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // It comes back: to the first, and a request that arrives now does not take it either.
    pool.put(only);
    let newcomer = tokio::time::timeout(Duration::from_millis(100), pool.get()).await;
    assert!(newcomer.is_err(), "a newcomer queues behind those that wait");
    let (first_at, lease) = first.await.unwrap().unwrap();
    assert!(!second.is_finished(), "the second still waits");
    pool.put(lease);
    let (second_at, lease) = second.await.unwrap().unwrap();
    assert!(first_at < second_at);
    pool.put(lease);
    // Waiters that gave up are skipped: the connection is idle again and served at once.
    let again = tokio::time::timeout(Duration::from_millis(100), pool.get()).await;
    assert!(again.is_ok_and(|l| l.is_ok()), "the newcomer that gave up does not hold it");
}
