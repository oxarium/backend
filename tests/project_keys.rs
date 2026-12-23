//! A project's signing keys (auth.md "Signing keys"): a new key is public an hour before it signs,
//! an old token still passes after the switch, two replicas rotating at once make one key, and a
//! row copied to another project or kind does not open.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::TestApp;
use oxarium_backend::enduser::keys::{self, KeyKind};
use serde_json::json;

async fn exec(app: &TestApp, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned())).execute(&app.owner_db).await.unwrap();
}

async fn count(app: &TestApp, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned())).fetch_one(&app.owner_db).await.unwrap()
}

#[tokio::test]
async fn a_new_key_is_public_an_hour_before_it_signs() {
    let app = TestApp::spawn().await;
    let owner = app.setup_owner().await;
    let (project, _) = app.create_project(&owner.auth, owner.workspace_id, "Keys").await;
    let (other, _) = app.create_project(&owner.auth, owner.workspace_id, "Other").await;
    let state = &app.state;

    // The first key, made once although two replicas ask at once.
    let (a, b) = tokio::join!(
        keys::load_project(state, project, KeyKind::Production),
        keys::load_project(state, project, KeyKind::Production)
    );
    let (first, again) = (a.unwrap(), b.unwrap());
    assert_eq!(first.signer.kid, again.signer.kid);
    let rows = format!("SELECT count(*) FROM auth_project_signing_keys WHERE project_id = '{project}'");
    assert_eq!(count(&app, &rows).await, 1);
    let token = first.signer.sign(&json!({ "sub": "x", "exp": 4_000_000_000i64 })).unwrap();
    // A first key whose time has not come on this clock (another replica's is ahead) still signs.
    let (late, _) = app.create_project(&owner.auth, owner.workspace_id, "Late").await;
    keys::load_project(state, late, KeyKind::Production).await.unwrap();
    exec(
        &app,
        &format!(
            "UPDATE auth_project_signing_keys SET signs_from = now() + interval '2 seconds' WHERE project_id = '{late}'"
        ),
    )
    .await;
    assert!(keys::load_project(state, late, KeyKind::Production).await.is_ok(), "the only key signs");
    // The previews' key is another key.
    let preview = keys::load_project(state, project, KeyKind::Preview).await.unwrap();
    assert_ne!(preview.signer.kid, first.signer.kid);
    assert!(preview.verify(&token).is_none(), "production's token at a preview");

    // 90 days on, two replicas rotate at once: one new key, public now, signing in an hour.
    exec(&app, &format!("UPDATE auth_project_signing_keys SET signs_from = now() - interval '91 days' WHERE project_id = '{project}'")).await;
    let (x, y) = tokio::join!(keys::rotate_due(state), keys::rotate_due(state));
    x.unwrap();
    y.unwrap();
    let production = format!("{rows} AND kind = 'production'");
    assert_eq!(count(&app, &production).await, 2, "one new key");
    let next = keys::load_project(state, project, KeyKind::Production).await.unwrap();
    assert_eq!(next.signer.kid, first.signer.kid, "the old key still signs");
    assert_eq!(next.public.len(), 2);
    assert!(next.jwks()["keys"].as_array().unwrap().len() == 2, "the new key is public");

    // An hour later the new key signs, and a token of the old one still passes.
    exec(&app, &format!("UPDATE auth_project_signing_keys SET signs_from = signs_from - interval '1 hour' WHERE project_id = '{project}' AND generation = 2")).await;
    let after = keys::load_project(state, project, KeyKind::Production).await.unwrap();
    assert_ne!(after.signer.kid, first.signer.kid);
    assert!(after.verify(&token).is_some(), "an old token passes after the switch");
    // 25 h after the switch the old key goes.
    exec(&app, &format!("UPDATE auth_project_signing_keys SET signs_from = signs_from - interval '26 hours' WHERE project_id = '{project}' AND generation = 2")).await;
    keys::rotate_due(state).await.unwrap();
    assert_eq!(count(&app, &production).await, 1);

    // A row copied to another project, or to the other kind, does not open.
    exec(&app, &format!(
        "INSERT INTO auth_project_signing_keys (id, project_id, kind, generation, kid, public_key, private_key_id, private_sealed, signs_from) \
         SELECT gen_random_uuid(), '{other}', kind, generation, kid, public_key, private_key_id, private_sealed, signs_from \
           FROM auth_project_signing_keys WHERE project_id = '{project}' AND kind = 'production'"
    )).await;
    assert!(keys::load_project(state, other, KeyKind::Production).await.is_err(), "a copied row does not open");
    exec(&app, &format!("DELETE FROM auth_project_signing_keys WHERE project_id = '{project}' AND kind = 'preview'"))
        .await;
    exec(&app, &format!("UPDATE auth_project_signing_keys SET kind = 'preview' WHERE project_id = '{project}'")).await;
    assert!(
        keys::load_project(state, project, KeyKind::Preview).await.is_err(),
        "a row of the other kind does not open"
    );
}
