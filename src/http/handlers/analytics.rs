//! Analytics (`openapi.yaml` tag `analytics`).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use http::StatusCode;

use crate::error::AppResult;
use crate::http::extract::{ApiJson, Auth, OperatorAuth};
use crate::http::handlers::path_id;
use crate::models::DataList;
use crate::service::analytics::{self as service, AnalyticsQuery, SettingsUpdate};
use crate::service::analytics_shards as shards;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;

pub async fn get(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(query): Query<AnalyticsQuery>,
) -> AppResult<impl IntoResponse> {
    let body = service::get(&state, &caller, path_id(&project_id)?, query).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], body))
}

pub async fn erase(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<ConfirmNameRequest>,
) -> AppResult<impl IntoResponse> {
    service::erase(&state, &caller, path_id(&project_id)?, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/environments/{id}/analytics/v2/{kind}` (`query`, `overview`,
/// `funnel`, `retention`, `paths`) and `GET …/realtime` (insights.md "Web
/// analytics v2").
pub async fn v2_post(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, kind)): Path<(String, String)>,
    ApiJson(body): ApiJson<serde_json::Value>,
) -> AppResult<impl IntoResponse> {
    let kind = crate::service::analytics_v2::POST_KINDS
        .iter()
        .find(|k| **k == kind)
        .ok_or_else(crate::error::AppError::not_found)?;
    let answer = crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, kind, body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

pub async fn v2_realtime(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    let body = serde_json::Value::Object(serde_json::Map::new());
    let answer =
        crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "realtime", body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

/// `?last=30d` or `?from=…&to=…`, plus the list's own parameters.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsersParams {
    last: Option<String>,
    from: Option<String>,
    to: Option<String>,
    time_zone: Option<String>,
    search: Option<String>,
    sort: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
    before: Option<String>,
}

impl UsersParams {
    /// The shard's body: the range as an object, the rest as given.
    fn body(self) -> AppResult<serde_json::Value> {
        let mut body = serde_json::Map::new();
        match (self.last, self.from, self.to) {
            (Some(last), None, None) => {
                body.insert("range".into(), serde_json::json!({ "last": last }));
            }
            (None, Some(from), Some(to)) => {
                body.insert("range".into(), serde_json::json!({ "from": from, "to": to }));
            }
            (None, None, None) => {}
            _ => return Err(crate::error::AppError::field("range", "last, or from and to")),
        }
        let text =
            [("time_zone", self.time_zone), ("search", self.search), ("sort", self.sort), ("before", self.before)];
        for (k, v) in text {
            if let Some(v) = v {
                body.insert(k.into(), serde_json::Value::String(v));
            }
        }
        for (k, v) in [("limit", self.limit), ("offset", self.offset)] {
            if let Some(v) = v {
                body.insert(k.into(), v.into());
            }
        }
        Ok(serde_json::Value::Object(body))
    }
}

/// `GET …/analytics/v2/users`: identified users seen in the range.
pub async fn v2_users(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(environment_id): Path<String>,
    Query(params): Query<UsersParams>,
) -> AppResult<impl IntoResponse> {
    if params.before.is_some() {
        return Err(crate::error::AppError::field("before", "unknown_field"));
    }
    let answer =
        crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "users", params.body()?).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

/// `GET …/analytics/v2/users/{user_id}`: one user's timeline, newest first.
pub async fn v2_user(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((environment_id, user_id)): Path<(String, String)>,
    Query(params): Query<UsersParams>,
) -> AppResult<impl IntoResponse> {
    if params.search.is_some() || params.sort.is_some() || params.offset.is_some() {
        return Err(crate::error::AppError::bad_request("A timeline takes range, time_zone, before and limit."));
    }
    let mut body = params.body()?;
    body["user_id"] = serde_json::Value::String(user_id);
    let answer = crate::service::analytics_v2::ask(&state, &caller, path_id(&environment_id)?, "user", body).await?;
    Ok(([(http::header::CONTENT_TYPE, "application/json")], answer))
}

pub async fn annotations(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    Query(q): Query<crate::service::analytics_annotations::ListQuery>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(crate::service::analytics_annotations::list(&state, &caller, path_id(&project_id)?, q).await?))
}

pub async fn create_annotation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(body): ApiJson<crate::service::analytics_annotations::NewNote>,
) -> AppResult<impl IntoResponse> {
    let created = crate::service::analytics_annotations::create(&state, &caller, path_id(&project_id)?, body).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn delete_annotation(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path((project_id, annotation_id)): Path<(String, String)>,
) -> AppResult<impl IntoResponse> {
    let (project_id, id) = (path_id(&project_id)?, path_id(&annotation_id)?);
    crate::service::analytics_annotations::delete(&state, &caller, project_id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::settings(&state, &caller, path_id(&project_id)?).await?))
}

pub async fn update_settings(
    State(state): State<AppState>,
    Auth(caller): Auth,
    Path(project_id): Path<String>,
    ApiJson(req): ApiJson<SettingsUpdate>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(service::update_settings(&state, &caller, path_id(&project_id)?, req).await?))
}

// ------------------------------------------------- analytics v2 shards (operators)

pub async fn shards_list(State(state): State<AppState>, _op: OperatorAuth) -> AppResult<impl IntoResponse> {
    Ok(Json(DataList { data: shards::list(&state).await? }))
}

pub async fn shards_register(
    State(state): State<AppState>,
    op: OperatorAuth,
    ApiJson(body): ApiJson<shards::Register>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(shards::register(&state, &op.caller, body).await?)))
}

pub async fn shards_update(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
    ApiJson(body): ApiJson<shards::Change>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::update(&state, &op.caller, path_id(&shard_id)?, body).await?))
}

pub async fn shards_delete(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    shards::delete(&state, &op.caller, path_id(&shard_id)?).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn shards_rebuild(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(shards::rebuild(&state, &op.caller, path_id(&shard_id)?).await?)))
}

pub async fn shards_repin(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(shard_id): Path<String>,
    ApiJson(body): ApiJson<shards::Repin>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::repin(&state, &op.caller, path_id(&shard_id)?, body).await?))
}

pub async fn placement(
    State(state): State<AppState>,
    _op: OperatorAuth,
    Path(environment_id): Path<String>,
) -> AppResult<impl IntoResponse> {
    Ok(Json(shards::placement(&state, path_id(&environment_id)?).await?))
}

pub async fn move_environment(
    State(state): State<AppState>,
    op: OperatorAuth,
    Path(environment_id): Path<String>,
    ApiJson(body): ApiJson<shards::MoveTo>,
) -> AppResult<impl IntoResponse> {
    Ok((StatusCode::ACCEPTED, Json(shards::start_move(&state, &op.caller, path_id(&environment_id)?, body).await?)))
}
