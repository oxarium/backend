//! Migration plans in the server's memory: what it takes to read files as long as they may be, and a plan that was
//! stored when plans still listed everything. Such a one is tens of MiB long. The server starts with it, moves its
//! deployment on, lists and shows it, and never has it whole.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::TestApp;
use common::memory::{alone, most};
use http::StatusCode;
use oxarium_backend::compute::{self, controller};
use oxarium_backend::db::sqlscan::HazardKind;
use oxarium_backend::db::user_migrations::{self, File, LISTED_MAX, MAX_BYTES, MigrationPlan};
use serde_json::{Value, json};
use uuid::Uuid;

/// The server's allocator (`main.rs`): what it keeps for itself counts too.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `LOCK a;` as often as one file may have it.
const MANY: usize = MAX_BYTES / 7;

async fn plan_of(sql: String) -> MigrationPlan {
    let files = [File { name: "0001_long.sql".to_owned(), sql }];
    user_migrations::plan(Uuid::now_v7(), &files, &[]).await.unwrap()
}

/// Four at once, each of a file of 1 MiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_files_are_read_one_after_the_other() {
    if !alone("long_files_are_read_one_after_the_other") {
        return;
    }
    let mut wrong = Vec::new();
    for (what, sql, warnings) in [
        ("many statements", "LOCK a;".repeat(MANY), MANY),
        ("one statement of many words", format!("ALTER TABLE t {}", "a,".repeat((MAX_BYTES - 14) / 2)), 0),
    ] {
        let (plans, kib) = most(async {
            let tasks: Vec<_> = (0..4).map(|_| tokio::spawn(plan_of(sql.clone()))).collect();
            let mut plans = Vec::new();
            for task in tasks {
                plans.push(task.await.unwrap());
            }
            plans
        })
        .await;
        println!("four files of 1 MiB, {what}: {kib} KiB at the most");
        if kib > 48 << 10 {
            wrong.push((what, kib));
        }
        for plan in plans {
            let file = &plan.pending[0];
            assert_eq!((file.warnings_count, file.warnings.len()), (warnings, warnings.min(LISTED_MAX)));
            assert!(!plan.destructive);
        }
    }
    assert!(wrong.is_empty(), "too much: {wrong:?}");
}

/// Of each file of a plan: its name, whether it is destructive, and of its findings and of its warnings how many are
/// listed and how many there are.
fn files(plan: &Value) -> Vec<Value> {
    let listed = |file: &Value, what: &str| file[what].as_array().unwrap().len();
    let file = |f: &Value| {
        json!([
            [f["name"], f["destructive"]],
            [listed(f, "findings"), f["findings_count"]],
            [listed(f, "warnings"), f["warnings_count"]],
        ])
    };
    plan["pending"].as_array().unwrap().iter().map(file).collect()
}

#[tokio::test]
async fn a_long_plan_from_before_is_moved_on_listed_and_shown() {
    if !alone("a_long_plan_from_before_is_moved_on_listed_and_shown") {
        return;
    }
    let app = TestApp::spawn_with(|env| {
        common::cloud(env);
        env.insert("APPS_DOMAIN".to_owned(), "apps.example.test".to_owned());
        env.insert("HTTP_ROUTER_IMAGE".to_owned(), "registry.example/oxarium-http-router:0.4.0".to_owned());
    })
    .await;
    let owner = app.setup_owner().await;
    let _fleet = app.start_fleet().await;
    compute::startup(&app.state).await.unwrap();
    let (_, production) = app.create_project(&owner.auth, owner.workspace_id, "shop").await;
    let deployments = format!("/v1/environments/{production}/deployments");
    let image = format!("registry.example/acme/web@sha256:{}", "01".repeat(32));
    let source = json!({ "type": "images", "images": { "web": image }, "config": "[services.web]\nkind = \"web\"\n" });
    let made = app.post(&deployments, &owner.auth, json!({ "source": source })).await;
    made.assert(StatusCode::CREATED, "");
    let id = made.id_at("/id");
    let deployment = format!("/v1/deployments/{id}");
    // What the first of each leaves for good is there before.
    for path in [&deployments, &deployment] {
        app.get(path, &owner.auth).await.assert(StatusCode::OK, "");
    }

    // As it was stored: everything listed and nothing counted, and in the oldest ones no warnings at all.
    let length: i32 = sqlx::query_scalar(
        "UPDATE deployments SET migration_plan = jsonb_build_object( \
           'database_id', NULL, 'applied_count', 3, 'destructive', true, \
           'after_switch', '[\"0002_many.sql\", \"0003_one.sql\"]'::jsonb, \
           'after_switch_state', NULL, 'after_switch_error', NULL, \
           'pending', jsonb_build_array( \
             jsonb_build_object('name', '0001_first.sql', 'sha256', repeat('1', 64), 'destructive', false, \
                                'transactional', true, 'findings', '[]'::jsonb), \
             jsonb_build_object('name', '0002_many.sql', 'sha256', repeat('2', 64), 'destructive', true, \
                                'transactional', false, \
               'findings', (SELECT jsonb_agg(jsonb_build_object('line', n, 'kind', 'drop', \
                                                                'statement', 'DROP TYPE a') ORDER BY n) \
                            FROM generate_series(1, 150) n), \
               'warnings', (SELECT jsonb_agg(jsonb_build_object('line', n, 'kind', 'lock_table', \
                                                                'statement', 'LOCK a', 'suggestion', $2::text) \
                                             ORDER BY n) \
                            FROM generate_series(1, $3::int) n)), \
             jsonb_build_object('name', '0003_one.sql', 'sha256', repeat('3', 64), 'destructive', true, \
                                'transactional', true, 'warnings', '[]'::jsonb, \
               'findings', '[{\"line\": 1, \"kind\": \"drop\", \"statement\": \"DROP TABLE b\"}]'::jsonb))) \
         WHERE id = $1 RETURNING octet_length(migration_plan::text)",
    )
    .bind(id)
    .bind(HazardKind::LockTable.suggestion())
    .bind(i32::try_from(MANY).unwrap())
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert!(length > 25 << 20, "{length} bytes");

    // The server starts again and looks at what is open: production waits for an admin.
    let ((), started) = most(async {
        compute::startup(&app.state).await.unwrap();
        for _ in 0..20 {
            if !controller::run_pass(&app.state).await.unwrap().more {
                break;
            }
        }
    })
    .await;
    let (listed, listing) = most(app.get(&deployments, &owner.auth)).await;
    let (shown, showing) = most(app.get(&deployment, &owner.auth)).await;
    println!(
        "a stored plan of {} KiB: {started} KiB at the most for a start, {listing} for a list, {showing} for the one",
        length >> 10
    );
    listed.assert(StatusCode::OK, "");
    shown.assert(StatusCode::OK, "");

    let (in_list, whole) = (&listed.body["data"][0]["migrations"], &shown.body["migrations"]);
    assert_eq!(
        files(in_list),
        [
            json!([["0001_first.sql", false], [0, 0], [0, 0]]),
            json!([["0002_many.sql", true], [0, 150], [0, MANY]]),
            json!([["0003_one.sql", true], [0, 1], [0, 0]]),
        ]
    );
    assert_eq!(
        files(whole),
        [
            json!([["0001_first.sql", false], [0, 0], [0, 0]]),
            json!([["0002_many.sql", true], [LISTED_MAX, 150], [LISTED_MAX, MANY]]),
            json!([["0003_one.sql", true], [0, 1], [0, 0]]),
        ],
        "the first ones of the plan"
    );
    let many = &whole["pending"][1];
    assert_eq!(many["findings"][99], json!({ "line": 100, "kind": "drop", "statement": "DROP TYPE a" }));
    assert_eq!(many["warnings"][0]["suggestion"], HazardKind::LockTable.suggestion());
    assert_eq!((&many["sha256"], &many["transactional"]), (&json!("2".repeat(64)), &json!(false)));
    for plan in [in_list, whole] {
        assert_eq!((&plan["destructive"], &plan["applied_count"]), (&json!(true), &json!(3)));
        assert_eq!(plan["after_switch"], json!(["0002_many.sql", "0003_one.sql"]));
        assert_eq!((&plan["database_id"], &plan["after_switch_state"]), (&Value::Null, &Value::Null));
    }

    assert_eq!(shown.body["status"], "awaiting_approval", "{}", shown.body["status"]);
    let approval = app.get(&format!("/v1/approvals/{}", shown.id_at("/approval_id")), &owner.auth).await;
    approval.assert(StatusCode::OK, "");
    let detail = approval.body["resource"]["detail"].as_str().unwrap();
    let names = "migrations: 0001_first.sql, 0002_many.sql (destructive), 0003_one.sql (destructive)";
    assert!(detail.contains(names), "{detail}");

    let most = started.max(listing).max(showing);
    assert!(most <= 16 << 10, "{most} KiB, of a plan of {} KiB", length >> 10);
}
