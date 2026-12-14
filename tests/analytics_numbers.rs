//! AN-02 (insights.md "Numbers of auth and billing"): the counting job copies
//! users, consents and payments from the Workspace DB; analytics answers and
//! the auth `users` counters show the copies.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::stack::Stack;
use http::StatusCode;
use serde_json::Value;
use uuid::Uuid;

/// A consent of `user` to `project`, granted and last seen `granted_days` and
/// `seen_days` ago.
async fn consent(stack: &Stack, user: Uuid, project: Uuid, granted_days: i32, seen_days: i32) {
    let mut admin = stack.admin().await;
    sqlx::query(
        "INSERT INTO auth.consents (user_id, project_id, granted_at, last_seen_at) \
         VALUES ($1, $2, now() - make_interval(days => $3), now() - make_interval(days => $4))",
    )
    .bind(user)
    .bind(project)
    .bind(granted_days)
    .bind(seen_days)
    .execute(&mut admin)
    .await
    .unwrap();
}

async fn paid(stack: &Stack, project: Uuid, environment: Uuid, user: Uuid, mode: &str, days_ago: i32) {
    let mut admin = stack.admin().await;
    sqlx::query(
        "INSERT INTO billing.payments (id, project_id, environment_id, reference, status, mode, amount, currency, \
           product_id, product_key, product_name, kind, price_version, expires_at, user_id, paid_at) \
         VALUES ($1, $2, $3, $4, 'paid', $5, 10000, 'IDR', $6, 'pro', 'Pro', 'one_time', 1, now() + interval '1 day', \
           $7, now() - make_interval(days => $8))",
    )
    .bind(Uuid::now_v7())
    .bind(project)
    .bind(environment)
    .bind(format!("ref-{}", Uuid::now_v7().simple()))
    .bind(mode)
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(days_ago)
    .execute(&mut admin)
    .await
    .unwrap();
}

#[tokio::test]
async fn auth_and_billing_numbers_reach_analytics_and_the_user_counters() {
    let stack = Stack::start().await;
    let (app, auth, ws) = (&stack.app, &stack.owner.auth, stack.owner.workspace_id);
    let (project, environment) = app.create_project(auth, ws, "Numbers").await;
    let analytics = |range: &str| format!("/v1/projects/{project}/analytics?range={range}");

    // Before any count: the numbers are null. (90d: answers are reused for
    // 15 s, so the 7d answer below must not be asked for before the count.)
    let r = app.get(&analytics("90d"), auth).await;
    r.assert(StatusCode::OK, "");
    assert_eq!(r.body["totals"]["new_users"], Value::Null);
    assert_eq!(r.body["numbers_as_of"]["auth"], Value::Null);

    // Four users: new today, new 3 days ago, from 10 days ago (the previous 7
    // days) and from 40 days ago, banned. A fifth user never consented.
    let users = stack.users(5).await;
    consent(&stack, users[0], project, 0, 0).await;
    consent(&stack, users[1], project, 3, 2).await;
    consent(&stack, users[2], project, 10, 10).await;
    consent(&stack, users[3], project, 40, 1).await;
    let mut admin = stack.admin().await;
    sqlx::query("UPDATE auth.users SET status = 'banned', banned_reason = 'test' WHERE id = $1")
        .bind(users[3])
        .execute(&mut admin)
        .await
        .unwrap();
    // Payments: two live payers this week (one paid twice), one the week before, one test payment.
    paid(&stack, project, environment, users[0], "live", 0).await;
    paid(&stack, project, environment, users[0], "live", 1).await;
    paid(&stack, project, environment, users[1], "live", 2).await;
    paid(&stack, project, environment, users[2], "live", 9).await;
    paid(&stack, project, environment, users[3], "test", 1).await;
    // Revenue comes from the control plane's hourly volume copy.
    sqlx::query(
        "INSERT INTO billing_volume_daily (workspace_id, project_id, environment_id, day, mode, currency, \
           paid_amount, paid_count, refunded_amount) \
         VALUES ($1, $2, $3, (now() AT TIME ZONE 'UTC')::date, 'live', 'IDR', 30000, 3, 5000), \
                ($1, $2, $3, (now() AT TIME ZONE 'UTC')::date - 9, 'live', 'IDR', 10000, 1, 0), \
                ($1, $2, $3, (now() AT TIME ZONE 'UTC')::date, 'live', 'USD', 100, 1, 0), \
                ($1, $2, $3, (now() AT TIME ZONE 'UTC')::date, 'test', 'IDR', 99999, 1, 0)",
    )
    .bind(ws)
    .bind(project)
    .bind(environment)
    .execute(&app.owner_db)
    .await
    .unwrap();

    // A live payment waiting for a person (its paid_at still counts a payer).
    stack.scalar(&format!("WITH u AS (UPDATE billing.payments SET status = 'awaiting_review' WHERE user_id = '{}' RETURNING 1) SELECT count(*) FROM u", users[2])).await;

    oxarium_backend::analytics::numbers::maintenance(&app.state).await;
    // Claimed once an hour: a second pass right after counts nothing again.
    oxarium_backend::analytics::numbers::maintenance(&app.state).await;

    // The auth counters of the project and the workspace.
    let r = app.get(&format!("/v1/projects/{project}/auth"), auth).await;
    r.assert(StatusCode::OK, "");
    let users_view = &r.body["users"];
    assert_eq!(
        (&users_view["total"], &users_view["new_7d"], &users_view["active_7d"], &users_view["banned"]),
        (&Value::from(4), &Value::from(2), &Value::from(3), &Value::from(1)),
        "{users_view}"
    );

    let r = app.get(&analytics("7d"), auth).await;
    r.assert(StatusCode::OK, "");
    let (totals, previous) = (&r.body["totals"], &r.body["previous"]);
    assert_eq!(totals["new_users"], 2, "{totals}");
    assert_eq!(previous["new_users"], 1, "{previous}");
    assert_eq!(totals["active_users"], 3, "{totals}");
    assert_eq!(previous["active_users"], Value::Null, "only the last activity is kept");
    assert_eq!(r.body["currency"], "IDR");
    assert_eq!(totals["revenue"], 25000, "paid minus refunded, live only, the largest currency");
    assert_eq!(previous["revenue"], 10000);
    // No visitors: no conversions.
    assert_eq!(totals["signup_conversion"], Value::Null);
    assert_eq!(totals["purchase_conversion"], Value::Null);
    assert!(r.body["numbers_as_of"]["auth"].is_string(), "{}", r.body["numbers_as_of"]);
    assert!(r.body["numbers_as_of"]["billing"].is_string(), "{}", r.body["numbers_as_of"]);

    let payers: (i64, i64) = sqlx::query_as(
        "SELECT payers, payers_previous FROM payer_numbers WHERE environment_id = $1 AND window_h = 168",
    )
    .bind(environment)
    .fetch_one(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(payers, (2, 1), "distinct live payers this week and the week before");

    // 24 h: only today's user is new.
    let r = app.get(&analytics("24h"), auth).await;
    assert_eq!(r.body["totals"]["new_users"], 1, "{}", r.body["totals"]);

    // WS-06: the workspace summary from the same copies.
    let r = app.get(&format!("/v1/workspaces/{ws}/summary?range=7d"), auth).await;
    r.assert(StatusCode::OK, "");
    let b = &r.body;
    assert_eq!(b["range"], "7d");
    let total = stack.scalar("SELECT count(*) FROM auth.users").await;
    let new = stack.scalar("SELECT count(*) FROM auth.users WHERE created_at > now() - interval '7 days'").await;
    let active = stack.scalar("SELECT count(*) FROM auth.users WHERE last_seen_at > now() - interval '7 days'").await;
    assert_eq!(b["users"], serde_json::json!({ "total": total, "new": new, "active": active }), "{b}");
    assert_eq!(b["revenue"][0], serde_json::json!({ "currency": "IDR", "amount": 25000, "previous": 10000 }), "{b}");
    assert_eq!(b["revenue"][1]["currency"], "USD");
    assert_eq!(b["traffic"], serde_json::json!({ "visitors": 0, "pageviews": 0 }));
    assert_eq!(b["firing_alerts"], 0);
    let line = b["by_project"].as_array().unwrap().iter().find(|l| l["project_id"] == project.to_string()).unwrap();
    assert_eq!(
        (&line["name"], &line["users"], &line["revenue"], &line["currency"], &line["visitors"]),
        (&Value::from("Numbers"), &Value::from(4), &Value::from(25000), &Value::from("IDR"), &Value::from(0)),
        "{line}"
    );
    let r = app.get(&format!("/v1/workspaces/{ws}/summary?range=1y"), auth).await;
    r.assert(StatusCode::UNPROCESSABLE_ENTITY, "validation_failed");

    // ProjectSummary.analytics: null while analytics is off, counts once on.
    let summary = format!("/v1/projects/{project}/summary");
    assert_eq!(app.get(&summary, auth).await.body["analytics"], Value::Null);
    let r = app
        .patch(&format!("/v1/projects/{project}/analytics/settings"), auth, serde_json::json!({ "enabled": true }))
        .await;
    r.assert(StatusCode::OK, "");
    assert_eq!(
        app.get(&summary, auth).await.body["analytics"],
        serde_json::json!({ "visitors_7d": 0, "pageviews_7d": 0, "visitors_previous_7d": 0 })
    );

    // ProjectSummary.auth from the counters; billing once a connection covers it.
    let body = app.get(&summary, auth).await.body;
    let sign_ins = stack
        .scalar(&format!(
            "SELECT count(*) FROM auth.consents WHERE project_id = '{project}' AND last_seen_at > now() - interval '24 hours'"
        ))
        .await;
    let a = &body["auth"];
    assert_eq!(
        (&a["enabled"], &a["users"], &a["new_users_7d"], &a["sign_ins_24h"]),
        (&Value::from(true), &Value::from(4), &Value::from(2), &Value::from(sign_ins)),
        "{a}"
    );
    assert!(a["login_url"].is_string(), "{a}");
    assert_eq!(body["billing"], Value::Null, "no payment connection yet");
    sqlx::query(
        "INSERT INTO billing_connections (id, workspace_id, provider, mode, methods) \
         VALUES ($1, $2, 'manual', 'live', ARRAY['manual_transfer'])",
    )
    .bind(Uuid::now_v7())
    .bind(ws)
    .execute(&app.owner_db)
    .await
    .unwrap();
    assert_eq!(
        app.get(&summary, auth).await.body["billing"],
        serde_json::json!({ "currency": "IDR", "revenue_30d": 35000, "payments_30d": 4, "pending_payments": 0,
            "active_subscriptions": 0, "needs_attention": 1 }),
        "live numbers of the production environment"
    );

    stack.teardown().await;
}
