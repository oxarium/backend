//! `auth.data_api_embed_too_large()` costs the planner nothing (`OXA_DATA_TEST_PG`, as `pg18.rs`;
//! nothing tested without it): on a table of a million rows, the plans of the planner's SQL are the
//! same with the function and with a plain `NULL` in its place. A copy that is `PARALLEL UNSAFE`
//! (a function's default) shows what is at stake: it takes the parallel plan away from the whole
//! statement.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use oxa_data::budget::{BYTES, Budget, Room};
use oxa_data::cache::ANSWER_MAX;
use oxa_data::conn::{Conn, ConnError};
use oxa_data::parse::{Limits, parse_query};
use oxa_data::plan::{Count, EMBED_TOO_LARGE, EMBED_TOO_LARGE_SQL, PlanLimits, Read, Role, plan_read};
use oxa_data::pool::{Dial, Pool};
use oxa_data::run::Cancel;
use oxa_data::wire::frontend;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::Instant;

struct Direct {
    addr: String,
}

impl Dial for Direct {
    type Stream = TcpStream;

    async fn dial(&self) -> Result<Conn<TcpStream>, ConnError> {
        let stream = TcpStream::connect(&self.addr).await?;
        Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await
    }
}

struct DirectCancel {
    addr: String,
    sent: AtomicUsize,
}

impl Cancel for DirectCancel {
    async fn cancel(&self, key: Bytes, _origin: Option<std::net::SocketAddr>) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        let buf = frontend::cancel_request(&key).unwrap();
        let mut s = TcpStream::connect(&self.addr).await.unwrap();
        s.write_all(&buf).await.unwrap();
        s.flush().await.unwrap();
    }
}

const SETUP: &str = "DO $$BEGIN CREATE ROLE anon NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    DO $$BEGIN CREATE ROLE authenticated NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    DO $$BEGIN CREATE ROLE service_role NOLOGIN BYPASSRLS; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    DO $$BEGIN CREATE ROLE embed_owner NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$; \
    DROP SCHEMA IF EXISTS embed_test CASCADE; CREATE SCHEMA embed_test AUTHORIZATION embed_owner; \
    GRANT USAGE ON SCHEMA embed_test TO service_role; \
    CREATE TABLE embed_test.parents (id int8 PRIMARY KEY, name text NOT NULL); \
    CREATE TABLE embed_test.children (id int8 PRIMARY KEY, parent_id int8 NOT NULL REFERENCES embed_test.parents, \
        payload text NOT NULL); \
    INSERT INTO embed_test.parents SELECT g, 'parent ' || g FROM generate_series(1, 1000) g; \
    INSERT INTO embed_test.children SELECT g, 1 + g % 1000, md5(g::text) FROM generate_series(1, 1000000) g; \
    CREATE INDEX ON embed_test.children (parent_id); \
    ANALYZE embed_test.parents, embed_test.children; \
    GRANT SELECT ON embed_test.parents, embed_test.children TO service_role; \
    CREATE SCHEMA IF NOT EXISTS _platform; \
    CREATE OR REPLACE FUNCTION _platform.data_api_version() RETURNS text LANGUAGE sql AS $$SELECT 'e:1'$$; \
    CREATE SCHEMA IF NOT EXISTS auth; GRANT USAGE ON SCHEMA auth TO anon, authenticated, service_role; \
    CREATE OR REPLACE FUNCTION embed_test.unsafe_copy() RETURNS pg_catalog.json LANGUAGE plpgsql VOLATILE \
        SET search_path = pg_catalog, pg_temp AS $f$ BEGIN RAISE EXCEPTION 'too large'; END $f$; \
    CREATE OR REPLACE FUNCTION embed_test.plan_of(q text) RETURNS text LANGUAGE plpgsql AS $f$ \
    DECLARE line text; plan text := ''; BEGIN \
        FOR line IN EXECUTE 'EXPLAIN (GENERIC_PLAN, COSTS OFF) ' || q LOOP plan := plan || line || E'\\n'; END LOOP; \
        RETURN plan; END $f$";

async fn plan_of(admin: &mut Conn<TcpStream>, sql: &str) -> String {
    assert!(!sql.contains("$q$"));
    let v = admin.query_value(&format!("SELECT embed_test.plan_of($q${sql}$q$)")).await.unwrap();
    let v = v.unwrap_or_else(|e| panic!("{}: {sql}", e.message)).unwrap();
    String::from_utf8(v.to_vec()).unwrap()
}

#[tokio::test]
async fn the_embed_function_leaves_the_plan_alone() {
    let Ok(addr) = std::env::var("OXA_DATA_TEST_PG") else {
        eprintln!("OXA_DATA_TEST_PG is not set: nothing tested");
        return;
    };
    let stream = TcpStream::connect(&addr).await.unwrap();
    let mut admin = Conn::start(stream, &[("user", "postgres"), ("database", "postgres")]).await.unwrap();
    let started = std::time::Instant::now();
    assert!(admin.simple(SETUP).await.unwrap().is_none(), "setup");
    assert!(admin.simple(EMBED_TOO_LARGE_SQL).await.unwrap().is_none(), "the function");
    eprintln!("a million rows in {:?}", started.elapsed());
    let shape = admin
        .query_value(
            "SELECT p.provolatile::text || p.proparallel::text FROM pg_catalog.pg_proc p \
              WHERE p.oid = 'auth.data_api_embed_too_large()'::pg_catalog.regprocedure",
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&shape[..], b"ss", "STABLE PARALLEL SAFE");

    let pool = Pool::new(Direct { addr: addr.clone() }, 2);
    let cancel = DirectCancel { addr: addr.clone(), sent: AtomicUsize::new(0) };
    let schemas = ["embed_test".to_owned()];
    let budget = Budget::new(BYTES);
    let (project, wait) = (budget.project(), Duration::from_secs(10));
    let room = Room { budget: &budget, project: &project, wait, by: Instant::now() + wait, max: ANSWER_MAX };
    let cache = oxa_data::cache::load(&pool, &cancel, &schemas, room).await.unwrap();

    let mut parallel = 0;
    for (relation, q, count) in [
        ("parents", "select=id,name,children(id,payload)&order=id", Count::None),
        ("parents", "select=id,children(id,payload)&children.payload=like.*ab*&order=id&limit=20", Count::Exact),
        ("children", "select=id,payload,parents(name)&payload=like.*ab*&order=id", Count::Exact),
        ("children", "select=id,parents!inner(name,children(id))&parents.name=eq.x&limit=5", Count::Exact),
    ] {
        let query = parse_query(q, &Limits::default()).unwrap();
        let read = Read { schema: "embed_test", relation, query: &query, count, role: Role::Service };
        let plan =
            plan_read(&cache.service_role, &read, &PlanLimits::default()).unwrap_or_else(|e| panic!("{q}: {e:?}"));
        assert!(plan.sql.contains(EMBED_TOO_LARGE), "{q}: the cap is in the SQL");
        let with = plan_of(&mut admin, &plan.sql).await;
        let without = plan_of(&mut admin, &plan.sql.replace(EMBED_TOO_LARGE, "NULL::pg_catalog.json")).await;
        let unsafe_copy = plan_of(&mut admin, &plan.sql.replace(EMBED_TOO_LARGE, "embed_test.unsafe_copy()")).await;
        eprintln!("{relation}?{q} (count {count:?}):\n{with}");
        assert_eq!(with, without, "{relation}?{q}: the function changed the plan");
        if with.contains("Gather") {
            parallel += 1;
            assert!(
                !unsafe_copy.contains("Gather"),
                "a PARALLEL UNSAFE function forbids the parallel plan:\n{unsafe_copy}"
            );
            eprintln!("the same with a PARALLEL UNSAFE function (no parallel plan):\n{unsafe_copy}");
        }
    }
    eprintln!("{parallel} of 4 plans are parallel");

    admin.simple("DROP SCHEMA embed_test CASCADE").await.unwrap();
    admin.close().await.unwrap();
}
