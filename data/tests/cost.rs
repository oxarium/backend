//! What the parts of a request of many values cost (a side branch; `--release`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::time::Instant;

use oxa_data::parse::{Limits, parse_query};
use oxa_data::plan::{Count, PlanLimits, Read, Role, plan_read};
use oxa_data::statements::Prepared;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn catalogue() -> oxa_data::schema::Schema {
    let json = std::fs::read(std::env::var("CATALOGUE").unwrap()).unwrap();
    oxa_data::catalog::build(&json).unwrap()
}

#[test]
fn cost() {
    let schema = catalogue();
    let select = format!("select=c0,c2,c4,c6,c8,c10,c12,c0,c2,c4,{}", vec!["*"; 249].join(","));
    let small = "select=c0,c1&c0=eq.1&order=c0&limit=10";
    let deep = format!("select={}", (0..600).map(|i| format!("a{i}:v->a->b->c->d->e->f->g->h->i->j->k->l->m->n->o->p")).collect::<Vec<_>>().join(","));
    for threads in [1, 4] {
        for (name, q, n) in [("small", small, 20_000), ("4,000 values", select.as_str(), 400), ("long paths", deep.as_str(), 200)] {
            let run = || {
                let (mut parse, mut plan, mut keep) = (0u128, 0u128, 0u128);
                let mut size = 0;
                let mut statements = Prepared::default();
                for _ in 0..n {
                    let t = Instant::now();
                    let query = match parse_query(q, &Limits::default()) { Ok(q) => q, Err(e) => { eprintln!("{name}: {e}"); return (0, 0, 0, 0) } };
                    parse += t.elapsed().as_nanos();
                    let t = Instant::now();
                    let read = Read { schema: "bench", relation: "wide", query: &query, count: Count::None, role: Role::Anon };
                    let made = match plan_read(&schema, &read, &PlanLimits::default()) { Ok(p) => p, Err(e) => { eprintln!("{name}: {e:?}"); return (0, 0, 0, 0) } };
                    plan += t.elapsed().as_nanos();
                    size = made.sql.len();
                    let types: Vec<u32> = made.params.iter().map(|p| p.type_oid).collect();
                    let t = Instant::now();
                    let _ = statements.take(&made.sql, &types);
                    keep += t.elapsed().as_nanos();
                }
                (parse / n as u128, plan / n as u128, keep / n as u128, size)
            };
            let all: Vec<_> = std::thread::scope(|s| {
                let hs: Vec<_> = (0..threads).map(|_| s.spawn(run)).collect();
                hs.into_iter().map(|h| h.join().unwrap()).collect()
            });
            let (p, l, k, size) = all[0];
            eprintln!("{name}, {threads} threads: parse {} us, plan {} us, key {} us, {size} bytes", p as f64 / 1e3, l as f64 / 1e3, k as f64 / 1e3);
        }
    }
}
