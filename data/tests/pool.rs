//! The pool against a real Postgres (`OXA_DATA_TEST_PG`, as `pg18.rs`; nothing tested without it):
//! reuse, the version on a new connection, `NOTIFY pgrst`, a connection ended while idle, the
//! bound, and a router that left the snapshot.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use oxa_data::conn::{Conn, ConnError};
use oxa_data::pool::{Dial, Pool, ROUTER_GONE};
use tokio::net::TcpStream;

const APP: &str = "oxa-pool-test";

struct Direct {
    addr: String,
    router: &'static str,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<(Conn<TcpStream>, String), ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        let conn =
            Conn::start(stream, &[("user", "postgres"), ("database", "postgres"), ("application_name", APP)]).await?;
        Ok((conn, self.router.to_owned()))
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
async fn the_pool_reuses_looks_and_follows_routers() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let mut a = admin(&addr).await;
    let setup = "CREATE SCHEMA IF NOT EXISTS _platform; \
        CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:7'$$";
    assert!(a.simple(setup).await.unwrap().is_none(), "setup");

    let pool = Pool::new(Direct { addr: addr.clone(), router: "r1" }, 2);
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

    // The router left the snapshot: still served for ROUTER_GONE, then closed.
    let now = Instant::now();
    pool.set_routers(HashSet::from(["r1".to_owned()]), now);
    pool.set_routers(HashSet::from(["r2".to_owned()]), now);
    assert_eq!(pool.sweep(now), 1, "within the second it stays");
    assert_eq!(pool.sweep(now + ROUTER_GONE), 0, "then it is closed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(count(&mut a).await, 0, "closed with a Terminate");

    a.simple("DROP SCHEMA _platform CASCADE").await.unwrap();
    a.close().await.unwrap();
}
