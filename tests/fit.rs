//! What an instance counts on its node (fleet-protocol.md "Fit on a `system` node"): the SQL of
//! `placed_instances!` and `Share` in Rust say the same for every kind of instance.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::TestApp;
use oxarium_backend::domain::Pool;
use oxarium_backend::fleet::scheduler::Share;
use serde_json::json;
use uuid::Uuid;

/// An instance as the macro reads it: id, node, system workload, kind, spec, CPU, memory.
type Row = (Uuid, Uuid, Option<Uuid>, &'static str, String, i64, i64);

#[tokio::test]
async fn placed_instances_counts_what_share_says_for_every_kind() {
    let app = TestApp::spawn().await;
    let pools = [Pool::System, Pool::Compute, Pool::DbFree, Pool::DbPaid, Pool::Edge, Pool::Builder];
    let workloads = [None, Some("http-router"), Some("db-router"), Some("analytics")];
    let specs = [
        json!({}),
        json!({ "sleep_after_s": 300 }),
        json!({ "sleep_after_s": null }),
        json!({ "sleep_after_s": "300" }),
        json!({ "service": { "kind": "web" }, "sleep_after_s": null }),
        json!({ "service": { "kind": "web" }, "sleep_after_s": 1800 }),
        json!({ "service": { "kind": "cron" }, "schedule": { "cron": "* * * * *" }, "sleep_after_s": null }),
        json!({ "service": "not an object" }),
        json!({ "database_id": "x", "sleep_after_s": 3600 }),
        json!({ "database_id": "x", "init": { "mode": "verify" }, "sleep_after_s": null }),
    ];
    let (mut node_ids, mut node_pools) = (Vec::new(), Vec::new());
    for (i, pool) in pools.iter().enumerate() {
        node_ids.push(Uuid::from_u128(0x100 + i as u128));
        node_pools.push(pool.as_str().to_owned());
    }
    let (mut workload_ids, mut workload_names) = (Vec::new(), Vec::new());
    for (i, name) in workloads.iter().enumerate() {
        if let Some(name) = name {
            workload_ids.push(Uuid::from_u128(0x200 + i as u128));
            workload_names.push((*name).to_owned());
        }
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut want: Vec<(Uuid, Share, i64, i64)> = Vec::new();
    let mut n = 0u128;
    for (p, pool) in pools.iter().enumerate() {
        for (w, workload) in workloads.iter().enumerate() {
            for kind in ["container", "postgres", "build", "sandbox"] {
                for spec in &specs {
                    n += 1;
                    let id = Uuid::from_u128(0x10_000 + n);
                    // Odd sizes: the division rounds the same way on both sides.
                    let (cpu, memory) = (1001 + n as i64, (128 << 20) + 3 + n as i64);
                    let workload_id = workload.map(|_| Uuid::from_u128(0x200 + w as u128));
                    rows.push((id, node_ids[p], workload_id, kind, spec.to_string(), cpu, memory));
                    let share = Share::of_instance(*pool, kind, *workload, spec);
                    let (c, m) = share.count(cpu, memory);
                    want.push((id, share, c, m));
                }
            }
        }
    }
    // The tables the macro reads, as CTEs of the same names: every kind without its foreign keys.
    let sql = format!(
        "WITH instances AS (SELECT id, node_id, workload_id, kind, spec_text::jsonb AS spec, cpu_millis, memory_bytes \
                            FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::text[], $6::bigint[], $7::bigint[]) \
                                 AS t(id, node_id, workload_id, kind, spec_text, cpu_millis, memory_bytes)), \
              nodes AS (SELECT * FROM unnest($8::uuid[], $9::text[]) AS n(id, pool)), \
              system_workloads AS (SELECT * FROM unnest($10::uuid[], $11::text[]) AS w(id, name)) \
         SELECT i.id, i.cpu_millis::bigint, i.memory_bytes::bigint FROM {} i ORDER BY i.id",
        oxarium_backend::repo::PLACED_INSTANCES_SQL
    );
    let got: Vec<(Uuid, i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(rows.iter().map(|r| r.0).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.1).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.2).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.3.to_owned()).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.4.clone()).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.5).collect::<Vec<_>>())
        .bind(rows.iter().map(|r| r.6).collect::<Vec<_>>())
        .bind(node_ids)
        .bind(node_pools)
        .bind(workload_ids)
        .bind(workload_names)
        .fetch_all(&app.owner_db)
        .await
        .unwrap();
    assert_eq!(got.len(), want.len());
    let mut seen = std::collections::BTreeSet::new();
    for ((id, cpu, memory), (want_id, share, want_cpu, want_memory)) in got.iter().zip(&want) {
        assert_eq!(id, want_id);
        let row = rows.iter().find(|r| r.0 == *id).unwrap();
        assert_eq!((*cpu, *memory), (*want_cpu, *want_memory), "{share:?}: {row:?}");
        seen.insert(format!("{share:?}"));
    }
    // Every row of the table came up.
    assert_eq!(seen.len(), 4, "{seen:?}");
}
