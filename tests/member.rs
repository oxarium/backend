//! Joining and leaving (docs/auth-parity.md section 4, "How joining is stored", "How leaving is
//! stored"): one function moves an account's rows between users, in both directions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::stack::Stack;
use oxarium_backend::enduser::member::{
    self, LEDGER_TABLES, Left, OTHER_TABLES, PERSON_TABLES, PROJECT_TABLES, SENT_TABLES,
};
use sqlx::Connection;
use uuid::Uuid;

/// Every table with a `user_id` column, or a foreign key to `auth.users`, is handled by the move: `billing.*`,
/// `ledger.*` and the outboxes have no foreign key.
#[tokio::test]
async fn every_table_of_a_user_is_moved_or_stays_with_the_person() {
    let stack = Stack::start().await;
    let mut admin = stack.admin().await;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT format('%s.%s', t.table_schema, t.table_name) FROM information_schema.tables t \
          WHERE t.table_type = 'BASE TABLE' AND t.table_schema IN ('auth', 'auth_private', 'billing', 'ledger') \
            AND EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = t.table_schema \
                          AND c.table_name = t.table_name AND c.column_name = 'user_id') \
         UNION \
         SELECT format('%s.%s', n.nspname, c.relname) FROM pg_constraint k \
           JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
          WHERE k.contype = 'f' AND k.confrelid = 'auth.users'::regclass ORDER BY 1",
    )
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert!(tables.len() >= 18, "{tables:?}");
    for t in ["billing.payments", "ledger.accounts", "auth_private.outbox", "billing.outbox"] {
        assert!(tables.iter().any(|x| x == t), "{t} is read: {tables:?}");
    }
    let lists = [PROJECT_TABLES, PERSON_TABLES, OTHER_TABLES, LEDGER_TABLES, SENT_TABLES];
    for table in &tables {
        let t = table.as_str();
        assert!(lists.iter().any(|l| l.contains(&t)), "{t} names a user: handle it in enduser/member.rs");
    }
    // The project's tables have both columns the move uses.
    for table in PROJECT_TABLES {
        let (schema, name) = table.split_once('.').unwrap();
        let columns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns \
              WHERE table_schema = $1 AND table_name = $2 AND column_name IN ('project_id', 'user_id')",
        )
        .bind(schema)
        .bind(name)
        .fetch_one(&mut admin)
        .await
        .unwrap();
        assert_eq!(columns, 2, "{table}");
    }
    admin.close().await.ok();
    stack.teardown().await;
}

#[tokio::test]
async fn an_account_joins_and_leaves_with_its_rows() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (q, _) = app.create_project(&owner.auth, owner.workspace_id, "Blog").await;
    let person = stack.user("vera@example.test").await;
    stack.join(q, &[person]).await;
    let (holder, alone) = (Uuid::now_v7(), stack.user("solo@example.test").await);
    stack.join(p, &[alone]).await;
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)").bind(holder).execute(&mut admin).await.unwrap();
    for sql in [
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) \
         VALUES ($1, $2, 'vera@example.test', 'source')",
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($2, $1, 'account hash')",
        "INSERT INTO auth.identities (user_id, provider, subject, project_id) VALUES ($1, 'github', '42', $2)",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(holder).bind(p).execute(&mut admin).await.unwrap();
    }
    let state = &stack.app.state;
    let mut conn = oxarium_backend::enduser::connect(state, owner.workspace_id).await.unwrap();

    // Joining: the account is the person's now, under the same id; the holder is gone.
    member::join(&mut conn, p, holder, person, true).await.unwrap();
    let row: (Uuid, Option<Uuid>) = sqlx::query_as(
        "SELECT user_id, subject FROM auth.consents WHERE project_id = $1 AND email = 'vera@example.test'",
    )
    .bind(p)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(row, (person, Some(holder)), "the account keeps its id");
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.users WHERE id = $1")
        .bind(holder)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(users, 0, "the holder is deleted");
    for (sql, what) in [
        ("SELECT count(*) FROM auth_private.project_passwords WHERE user_id = $1 AND project_id = $2", "password"),
        ("SELECT count(*) FROM auth.identities WHERE user_id = $1 AND project_id = $2", "identity"),
    ] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(sql)).bind(person).bind(p).fetch_one(&mut admin).await.unwrap();
        assert_eq!(n, 1, "{what} moved to the person, still of the project");
    }
    let shared: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_private.passwords WHERE user_id = $1")
        .bind(person)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(shared, 0, "joining makes nothing the person's");

    // Leaving, with a ban of the person that still lasts: a holder of its own takes the account,
    // the person keeps the other project, and the ban is on both.
    let _ = oxarium_backend::enduser::users::set_ban(&mut conn, person, Some("spam")).await.unwrap().unwrap();
    let Left::Holder(new) = member::leave(&mut conn, p, person).await.unwrap() else { panic!("a holder") };
    let row: (Uuid, Option<Uuid>) = sqlx::query_as(
        "SELECT user_id, subject FROM auth.consents WHERE project_id = $1 AND email = 'vera@example.test'",
    )
    .bind(p)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(row, (new, Some(holder)), "the same account id, a new holder");
    let banned: bool =
        sqlx::query_scalar("SELECT status = 'banned' AND banned_reason = 'spam' FROM auth.users WHERE id = $1")
            .bind(new)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert!(banned, "the ban goes along");
    let banned: bool = sqlx::query_scalar("SELECT status = 'banned' FROM auth.users WHERE id = $1")
        .bind(person)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert!(banned, "and stays with the person");
    let moved: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_private.project_passwords WHERE user_id = $1 AND project_id = $2",
    )
    .bind(new)
    .bind(p)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert_eq!(moved, 1);
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.consents WHERE user_id = $1 AND project_id = $2")
        .bind(person)
        .bind(q)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(kept, 1, "the other project stays the person's");

    // A ban that ended goes nowhere: the holder is active, not banned for good.
    let ended = stack.user("ended@example.test").await;
    stack.join(p, &[ended]).await;
    stack.join(q, &[ended]).await;
    sqlx::query("UPDATE auth.users SET status = 'banned', banned_until = now() - interval '1 day' WHERE id = $1")
        .bind(ended)
        .execute(&mut admin)
        .await
        .unwrap();
    let Left::Holder(free) = member::leave(&mut conn, p, ended).await.unwrap() else { panic!("a holder") };
    let status: (String, Option<String>) =
        sqlx::query_as("SELECT status, banned_until::text FROM auth.users WHERE id = $1")
            .bind(free)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert_eq!(status, ("active".to_owned(), None));

    // A person with a lasting ban keeps their address: the account gets a holder.
    let banned = stack.user("banned@example.test").await;
    stack.join(p, &[banned]).await;
    let _ = oxarium_backend::enduser::users::set_ban(&mut conn, banned, Some("spam")).await.unwrap().unwrap();
    assert!(matches!(member::leave(&mut conn, p, banned).await.unwrap(), Left::Holder(_)));

    // A person with nothing but this account is not left: the row loses its address.
    assert_eq!(member::leave(&mut conn, p, alone).await.unwrap(), Left::Kept);
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM auth.users WHERE id = $1")
        .bind(alone)
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(email, None);
    assert_eq!(member::leave(&mut conn, q, alone).await.unwrap(), Left::NoAccount);

    // Not vouched for: what a stranger may have started ends before the join, waiting codes too.
    let stranger = Uuid::now_v7();
    let target = stack.user("owner@example.test").await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)")
        .bind(stranger)
        .execute(&mut admin)
        .await
        .unwrap();
    for sql in [
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) \
         VALUES ($1, $2, 'owner@example.test', 'outside')",
        "INSERT INTO auth_private.challenges (id, kind, project_id, user_id, email, expires_at) \
         VALUES (gen_random_uuid(), 'email_change_new', $2, $1, 'thief@example.test', now() + interval '1 day')",
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($2, $1, 'stranger')",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(stranger).bind(q).execute(&mut admin).await.unwrap();
    }
    member::join(&mut conn, q, stranger, target, false).await.unwrap();
    for table in ["auth_private.challenges", "auth_private.project_passwords"] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table} WHERE user_id IN ($1, $2)")))
                .bind(stranger)
                .bind(target)
                .fetch_one(&mut admin)
                .await
                .unwrap();
        assert_eq!(n, 0, "{table}: nothing of the stranger's goes along");
    }
    drop(conn);
    admin.close().await.ok();
    stack.teardown().await;
}

/// docs/auth-parity.md section 4: balances move with the account as entries, in the same transaction; a shared
/// ledger's balance stays with the person on leaving.
#[tokio::test]
async fn balances_move_with_the_account() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let person = stack.user("tia@example.test").await;
    let holder = Uuid::now_v7();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)").bind(holder).execute(&mut admin).await.unwrap();
    for sql in [
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) \
         VALUES ($1, $2, 'tia@example.test', 'source')",
        "INSERT INTO ledger.definitions (name, scope, project_id) VALUES ('coins', 'project', $2)",
        "INSERT INTO ledger.accounts (ledger, user_id, balance) VALUES ('coins', $1, 5)",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(holder).bind(p).execute(&mut admin).await.unwrap();
    }
    sqlx::query("INSERT INTO ledger.definitions (name, scope) VALUES ('stars', 'workspace')")
        .execute(&mut admin)
        .await
        .unwrap();
    let balance = |ledger: &'static str, user: Uuid| {
        let stack = &stack;
        async move {
            let mut admin = stack.admin().await;
            let b: Option<i64> =
                sqlx::query_scalar("SELECT balance FROM ledger.accounts WHERE ledger = $1 AND user_id = $2")
                    .bind(ledger)
                    .bind(user)
                    .fetch_optional(&mut admin)
                    .await
                    .unwrap();
            b.unwrap_or(0)
        }
    };
    let mut conn = oxarium_backend::enduser::connect(&stack.app.state, owner.workspace_id).await.unwrap();
    member::join(&mut conn, p, holder, person, true).await.unwrap();
    assert_eq!(balance("coins", person).await, 5, "the holder's balance came along");
    let entries: i64 = sqlx::query_scalar("SELECT count(*) FROM ledger.entries WHERE ledger = 'coins'")
        .fetch_one(&mut admin)
        .await
        .unwrap();
    assert_eq!(entries, 2, "one entry out, one in");

    // Leaving: the project's balance goes along, the shared one stays with the person.
    let other = stack.user("tia.other@example.test").await;
    let (q, _) = app.create_project(&owner.auth, owner.workspace_id, "Blog").await;
    stack.join(q, &[person, other]).await;
    sqlx::query("INSERT INTO ledger.accounts (ledger, user_id, balance) VALUES ('stars', $1, 3)")
        .bind(person)
        .execute(&mut admin)
        .await
        .unwrap();
    let Left::Holder(new) = member::leave(&mut conn, p, person).await.unwrap() else { panic!("a holder") };
    assert_eq!(balance("coins", new).await, 5);
    assert_eq!(balance("coins", person).await, 0);
    assert_eq!(balance("stars", person).await, 3);
    admin.close().await.ok();
    stack.teardown().await;
}

/// docs/auth-parity.md "An account ends in one place": the account and every row of the project under the user go,
/// also old rows of an earlier account; another project's account stays; a holder left with nothing goes.
#[tokio::test]
async fn an_account_ends_with_all_its_rows_in_the_project() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (q, _) = app.create_project(&owner.auth, owner.workspace_id, "Blog").await;
    let person = stack.user("ria@example.test").await;
    stack.join(p, &[person]).await;
    stack.join(q, &[person]).await;
    let holder = Uuid::now_v7();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)").bind(holder).execute(&mut admin).await.unwrap();
    for sql in [
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($2, $1, 'old account')",
        "INSERT INTO auth.identities (user_id, provider, subject, project_id) VALUES ($1, 'github', '7', $2)",
        "INSERT INTO auth.identities (user_id, provider, subject, project_id) VALUES ($1, 'github', '8', $2)",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(person).bind(p).execute(&mut admin).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) \
         VALUES ($1, $2, 'held@example.test', 'source')",
    )
    .bind(holder)
    .bind(p)
    .execute(&mut admin)
    .await
    .unwrap();
    let mut conn = oxarium_backend::enduser::connect(&stack.app.state, owner.workspace_id).await.unwrap();

    assert_eq!(member::end_account(&mut conn, p, person).await.unwrap(), member::Ended::Ended);
    let left = |sql: &'static str, user: Uuid, project: Uuid| {
        let stack = &stack;
        async move {
            let mut admin = stack.admin().await;
            let n: i64 = sqlx::query_scalar(sql).bind(user).bind(project).fetch_one(&mut admin).await.unwrap();
            n
        }
    };
    for sql in [
        "SELECT count(*) FROM auth.consents WHERE user_id = $1 AND project_id = $2",
        "SELECT count(*) FROM auth.identities WHERE user_id = $1 AND project_id = $2",
        "SELECT count(*) FROM auth_private.project_passwords WHERE user_id = $1 AND project_id = $2",
    ] {
        assert_eq!(left(sql, person, p).await, 0, "{sql}");
    }
    let ended = "SELECT count(*) FROM auth_private.ended_accounts WHERE account_id = $1 AND project_id = $2";
    assert_eq!(left(ended, person, p).await, 1, "the id is kept, never given out again");
    let other = "SELECT count(*) FROM auth.consents WHERE user_id = $1 AND project_id = $2";
    assert_eq!(left(other, person, q).await, 1, "the other project's account stays");
    assert_eq!(member::end_account(&mut conn, p, person).await.unwrap(), member::Ended::NoAccount);

    // Coming back: an id of its own, never the ended one.
    let macs = oxarium_backend::enduser::flow::Macs::new([3; 32], owner.workspace_id);
    let user = oxarium_backend::enduser::store::User {
        id: person,
        email: "ria@example.test".to_owned(),
        email_verified: true,
        name: None,
        picture: None,
        status: "active".to_owned(),
    };
    oxarium_backend::enduser::store::consent(&mut conn, &macs, &user, p, "openid", true).await.unwrap();
    let subject: Option<Uuid> =
        sqlx::query_scalar("SELECT subject FROM auth.consents WHERE user_id = $1 AND project_id = $2")
            .bind(person)
            .bind(p)
            .fetch_one(&mut admin)
            .await
            .unwrap();
    assert!(subject.is_some_and(|s| s != person), "{subject:?}");

    // A holder with nothing else goes with its account.
    assert_eq!(member::end_account(&mut conn, p, holder).await.unwrap(), member::Ended::Ended);
    assert_eq!(stack.scalar(&format!("SELECT count(*) FROM auth.users WHERE id = '{holder}'")).await, 0);
    admin.close().await.ok();
    stack.teardown().await;
}

/// docs/auth-parity.md "A deleted project's accounts end too": recorded with the deletion, ended in batches, also
/// after a stop in the middle; a person's account in another project stays.
#[tokio::test]
async fn a_deleted_projects_accounts_end_in_batches() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let ws = owner.workspace_id;
    let (p, _) = app.create_project(&owner.auth, ws, "Shop").await;
    let (q, _) = app.create_project(&owner.auth, ws, "Blog").await;
    let both = stack.user("both@example.test").await;
    let only = stack.user("only@example.test").await;
    stack.join(p, &[both, only]).await;
    stack.join(q, &[both]).await;
    let holder = Uuid::now_v7();
    let mut admin = stack.admin().await;
    sqlx::query("INSERT INTO auth.users (id, email) VALUES ($1, NULL)").bind(holder).execute(&mut admin).await.unwrap();
    for sql in [
        "INSERT INTO auth.consents (user_id, project_id, email, confirmed_by) \
         VALUES ($1, $2, 'held@example.test', 'source')",
        "INSERT INTO auth_private.project_passwords (project_id, user_id, hash) VALUES ($2, $1, 'h')",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql)).bind(holder).bind(p).execute(&mut admin).await.unwrap();
    }
    sqlx::query("INSERT INTO auth.identities (user_id, provider, subject, project_id) VALUES ($1, 'github', '9', $2)")
        .bind(both)
        .bind(p)
        .execute(&mut admin)
        .await
        .unwrap();

    let r =
        app.delete_json(&format!("/v1/projects/{p}"), &owner.auth, serde_json::json!({ "confirm_name": "Shop" })).await;
    assert!(r.status.is_success(), "{}", r.text);
    let recorded: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_project_ends WHERE project_id = $1")
        .bind(p)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(recorded, 1, "recorded with the deletion");

    // One row per table and batch: the first stops in the middle, the next ones go on.
    let state = &app.state;
    assert!(!oxarium_backend::enduser::project_end::run_one(state, ws, p, 1).await.unwrap());
    let mut rounds = 1;
    while !oxarium_backend::enduser::project_end::run_one(state, ws, p, 1).await.unwrap() {
        rounds += 1;
        assert!(rounds < 20, "ends");
    }
    let of = |sql: &'static str| {
        let stack = &stack;
        async move {
            let mut admin = stack.admin().await;
            let n: i64 = sqlx::query_scalar(sql).bind(p).fetch_one(&mut admin).await.unwrap();
            n
        }
    };
    for sql in [
        "SELECT count(*) FROM auth.consents WHERE project_id = $1",
        "SELECT count(*) FROM auth.identities WHERE project_id = $1",
        "SELECT count(*) FROM auth_private.project_passwords WHERE project_id = $1",
    ] {
        assert_eq!(of(sql).await, 0, "{sql}");
    }
    assert_eq!(of("SELECT count(*) FROM auth_private.ended_accounts WHERE project_id = $1").await, 3);
    assert_eq!(stack.scalar(&format!("SELECT count(*) FROM auth.users WHERE id = '{holder}'")).await, 0, "holder");
    assert_eq!(stack.scalar(&format!("SELECT count(*) FROM auth.consents WHERE user_id = '{both}'")).await, 1);
    assert_eq!(stack.scalar(&format!("SELECT count(*) FROM auth.users WHERE id = '{only}'")).await, 1, "persons stay");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_project_ends").fetch_one(&app.db).await.unwrap();
    assert_eq!(left, 0, "the record goes");
    admin.close().await.ok();
    stack.teardown().await;
}

/// docs/auth-parity.md "How ending is stored": an id is never given out twice in a project. After a leave the account
/// keeps the person's id, so the person's next account there gets one of its own instead of failing on the key.
#[tokio::test]
async fn a_person_whose_account_left_comes_back_with_a_new_id() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (p, _) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let (q, _) = app.create_project(&owner.auth, owner.workspace_id, "Blog").await;
    let person = stack.user("noa@example.test").await;
    stack.join(p, &[person]).await;
    stack.join(q, &[person]).await;
    let mut conn = oxarium_backend::enduser::connect(&stack.app.state, owner.workspace_id).await.unwrap();
    let Left::Holder(holder) = member::leave(&mut conn, p, person).await.unwrap() else { panic!("a holder") };
    let mut admin = stack.admin().await;
    // The left account's address changed (by the project's key, say): the person's address is free there.
    sqlx::query("UPDATE auth.consents SET email = 'noa.shop@example.test' WHERE user_id = $1")
        .bind(holder)
        .execute(&mut admin)
        .await
        .unwrap();
    let macs = oxarium_backend::enduser::flow::Macs::new([3; 32], owner.workspace_id);
    let user = oxarium_backend::enduser::store::User {
        id: person,
        email: "noa@example.test".to_owned(),
        email_verified: true,
        name: None,
        picture: None,
        status: "active".to_owned(),
    };
    oxarium_backend::enduser::store::consent(&mut conn, &macs, &user, p, "openid", true).await.unwrap();
    let ids: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT user_id, coalesce(subject, user_id) FROM auth.consents WHERE project_id = $1 ORDER BY granted_at",
    )
    .bind(p)
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert_eq!(ids[0], (holder, person), "the left account keeps its id");
    assert_eq!(ids[1].0, person);
    assert_ne!(ids[1].1, person, "the new account has an id of its own");
    admin.close().await.ok();
    stack.teardown().await;
}

/// A restore in place brings back what was deleted after its moment: a deleted project's accounts end once more, and
/// a deleted attribute is found by its id, so that it can be deleted again.
#[tokio::test]
async fn what_was_deleted_since_does_not_stay_after_a_restore() {
    use oxarium_backend::enduser::{project_end, revoke_restored_sessions};
    use serde_json::json;
    let stack = Stack::start().await;
    let (app, auth, state) = (&stack.app, &stack.owner.auth, &stack.app.state);
    let ws = stack.owner.workspace_id;
    let (shop, _) = app.create_project(auth, ws, "Shop").await;
    let (blog, _) = app.create_project(auth, ws, "Blog").await;
    let person = stack.user("both@example.test").await;
    stack.join(shop, &[person]).await;
    stack.join(blog, &[person]).await;
    let mut attributes = Vec::new();
    for path in [format!("/v1/workspaces/{ws}/attributes"), format!("/v1/projects/{blog}/attributes")] {
        let name = format!("plan_{}", attributes.len());
        let r = app.post(&path, auth, json!({ "name": name, "type": "string" })).await;
        assert!(r.status.is_success(), "{}", r.text);
        attributes.push((r.body["id"].as_str().unwrap().to_owned(), name));
    }

    let r = app.delete_json(&format!("/v1/projects/{shop}"), auth, json!({ "confirm_name": "Shop" })).await;
    assert!(r.status.is_success(), "{}", r.text);
    while !project_end::run_one(state, ws, shop, 100).await.unwrap() {}
    for (id, name) in &attributes {
        let r = app.delete_json(&format!("/v1/attributes/{id}"), auth, json!({ "confirm_name": name })).await;
        assert!(r.status.is_success(), "{}", r.text);
    }
    let accounts = |project: Uuid| format!("SELECT count(*) FROM auth.consents WHERE project_id = '{project}'");
    assert_eq!(stack.scalar(&accounts(shop)).await, 0);

    let [(first, _), (second, _)] = &attributes[..] else { panic!("two attributes") };
    stack
        .restore_in_place(&format!(
            "INSERT INTO auth.consents (user_id, project_id) VALUES ('{person}', '{shop}'); \
             INSERT INTO auth.attributes (id, name, type, scope, project_id) \
             VALUES ('{first}', 'plan_0', 'string', 'workspace', NULL), ('{second}', 'plan_1', 'string', 'project', '{blog}')"
        ))
        .await;
    assert_eq!(stack.scalar(&accounts(shop)).await, 1, "it came back");
    stack.run_system_migrations().await;
    assert_eq!(revoke_restored_sessions(state).await.unwrap(), 1);

    project_end::tick(state).await;
    assert_eq!(stack.scalar(&accounts(shop)).await, 0, "a deleted project has no accounts");
    assert_eq!(stack.scalar(&accounts(blog)).await, 1);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_project_ends").fetch_one(&app.db).await.unwrap();
    assert_eq!(left, 0);
    for (id, name) in &attributes {
        let r = app.delete_json(&format!("/v1/attributes/{id}"), auth, json!({ "confirm_name": name })).await;
        assert!(r.status.is_success(), "{name}: {}", r.text);
    }
    assert_eq!(stack.scalar("SELECT count(*) FROM auth.attributes").await, 0);
    stack.teardown().await;
}
