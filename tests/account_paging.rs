//! A project's accounts are listed by when they joined, then by id (openapi: "An imported account
//! keeps its old time, so ids say nothing about the order"): the server API's `GET /v1/users` and
//! the console's `GET /v1/projects/{id}/users`, page by page.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::body::Body;
use common::stack::Stack;
use http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use uuid::Uuid;

#[tokio::test]
async fn accounts_page_by_when_they_joined_then_by_id() {
    let stack = Stack::start().await;
    let (app, owner) = (&stack.app, &stack.owner);
    let (project, environment) = app.create_project(&owner.auth, owner.workspace_id, "Shop").await;
    let r = app.post_empty(&format!("/v1/environments/{environment}/auth/secret-key/rotate"), &owner.auth).await;
    r.assert(StatusCode::OK, "");
    let key = r.body["secret_key"].as_str().unwrap().to_owned();
    // Made in this order, so their ids and the accounts' ids grow; they joined the other way round.
    // Two joined at the same moment: the id decides.
    let people = stack.users(4).await;
    stack.join(project, &people).await;
    let subjects: Vec<Uuid> = (0..4).map(|_| Uuid::now_v7()).collect();
    let mut admin = stack.admin().await;
    for (i, (person, subject)) in people.iter().zip(&subjects).enumerate() {
        let minutes = if i == 3 { 1 } else { i64::try_from(i).unwrap() + 1 };
        sqlx::query(
            "UPDATE auth.consents SET subject = $2, granted_at = timestamptz '2026-01-01 00:00:00+00' - make_interval(mins => $3::int) \
              WHERE user_id = $1",
        )
        .bind(person)
        .bind(subject)
        .bind(i32::try_from(minutes).unwrap())
        .execute(&mut admin)
        .await
        .unwrap();
    }
    // Newest join first: people 0 and 3 (the same minute: higher id first), then 1, then 2.
    let pair = |a: usize, b: usize, ids: &[Uuid]| if ids[a] > ids[b] { [a, b] } else { [b, a] };
    let first = pair(0, 3, &subjects);
    let expected_accounts: Vec<Uuid> = [first[0], first[1], 1, 2].iter().map(|i| subjects[*i]).collect();

    // The server API, one at a time.
    let host = stack.api_host_of(project).await;
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..5 {
        let path = match &cursor {
            Some(c) => format!("/v1/users?limit=1&cursor={c}"),
            None => "/v1/users?limit=1".to_owned(),
        };
        let req = Request::get(&path)
            .header("host", &host)
            .header("authorization", format!("Bearer {key}"))
            .body(Body::empty())
            .unwrap();
        let response = oxarium_backend::enduser::runtime::router(stack.app.state.clone()).oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20).await.unwrap();
        let page: Value = serde_json::from_slice(&bytes).unwrap();
        for row in page["data"].as_array().unwrap() {
            seen.push(Uuid::try_parse(row["id"].as_str().unwrap()).unwrap());
        }
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected_accounts);

    // The console's list of the project, two at a time, with the total on the first page.
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..3 {
        let path = match &cursor {
            Some(c) => format!("/v1/projects/{project}/users?limit=2&cursor={c}"),
            None => format!("/v1/projects/{project}/users?limit=2"),
        };
        let r = app.get(&path, &owner.auth).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text);
        assert_eq!(r.body.get("total").and_then(Value::as_i64), cursor.is_none().then_some(4), "{}", r.text);
        for row in r.body["data"].as_array().unwrap() {
            seen.push(Uuid::try_parse(row["id"].as_str().unwrap()).unwrap());
        }
        cursor = r.body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(seen, expected_accounts, "the console lists accounts, by their ids in the project");
    // A cursor of the other kind (an id alone) is not one of these lists.
    let bad = data_encoding::BASE64URL_NOPAD.encode(people[0].as_bytes());
    let r = app.get(&format!("/v1/projects/{project}/users?cursor={bad}"), &owner.auth).await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", r.text);
    stack.teardown().await;
}
