//! The agent listener: TLS 1.3 (rustls, client certificates from the fleet
//! CA), HTTP/1.1 only, 1 MiB bodies, 75 s request timeout (long-polls wait
//! up to 60 s), problem+json errors, and upgrades for the streams of terminals.
//! Separate from the public API: no cookies, no CORS, no `X-Forwarded-For`
//! (agents connect directly).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, Extension, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use http::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use http::{HeaderValue, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioTimer;
use hyper_util::service::TowerToHyperService;
use serde::Deserialize;
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tower::ServiceExt;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::timeout::TimeoutLayer;
use uuid::Uuid;

use crate::compute::terminal;
use crate::config::DataAddr;
use crate::error::{AppError, AppResult, ErrorCode};
use crate::fleet::agent::{self, AgentConn, Desired};
use crate::fleet::model::{JoinRequest, RenewRequest, Report, RouterReport};
use crate::fleet::pki;
use crate::http::extract::{ApiJson, JsonBytes, PeerAddr, parse_json, read_body};
use crate::http::{inflight, middleware};
use crate::in_turn::{Io, in_turn};
use crate::state::AppState;

pub const BODY_LIMIT: usize = 1024 * 1024;
/// The HTTP router's report also carries analytics events (about 250
/// bytes each); a router with more than fit sends a second report.
pub const HTTP_REPORT_BODY_LIMIT: usize = 4 * 1024 * 1024;
/// What a build leaves behind ([`crate::objects::keys::ARTIFACTS_MAX`]).
const BUILD_ARTIFACTS_LIMIT: usize = 2 * 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(75);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Idle keep-alive connections close after this (hyper starts the header
/// timer when a connection goes idle). Shorter than the 10 s report interval
/// on purpose: a node then holds one connection (its long-poll) instead of
/// two, which halves per-node memory (~20 KB per idle TLS connection) for one
/// TLS 1.3 handshake per report (~0.3 ms CPU).
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEADERS: usize = 64;
const MAX_BUF_SIZE: usize = 64 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// The kernel asks a quiet connection whether its other side is still there: after so long, then a few times more. The
/// stream of a terminal may be quiet for long, and a server that has lost its power says nothing.
const QUIET: Duration = Duration::from_secs(25);
const ASK_AGAIN: Duration = Duration::from_secs(10);

/// A connection of this listener as hyper has it.
type Connection = Io<TlsStream<TcpStream>>;

/// An authenticated node (mTLS, see [`agent::authenticate`]).
pub struct NodeCaller(pub Uuid);

fn agent_conn(parts: &Parts) -> AppResult<AgentConn> {
    parts.extensions.get::<AgentConn>().copied().ok_or_else(AppError::client_certificate_required)
}

impl FromRequestParts<AppState> for NodeCaller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let conn = agent_conn(parts)?;
        agent::authenticate(state, &conn, time::Duration::ZERO).await.map(NodeCaller)
    }
}

/// An authenticated DB router (its `db-router` service certificate):
/// `(instance_id, node_id)`.
pub struct RouterCaller(pub Uuid, pub Uuid);

impl FromRequestParts<AppState> for RouterCaller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let conn = agent_conn(parts)?;
        agent::authenticate_router(state, &conn, crate::db::ROUTER_WORKLOAD)
            .await
            .map(|(instance, node)| RouterCaller(instance, node))
    }
}

/// An authenticated HTTP router (its `http-router` service certificate):
/// `(instance_id, node_id)`.
pub struct HttpRouterCaller(pub Uuid, pub Uuid);

impl FromRequestParts<AppState> for HttpRouterCaller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let conn = agent_conn(parts)?;
        agent::authenticate_router(state, &conn, crate::compute::ROUTER_WORKLOAD)
            .await
            .map(|(instance, node)| HttpRouterCaller(instance, node))
    }
}

/// An authenticated `oxa-data` (its `data` service certificate): `(instance_id, node_id)`. Only on
/// the data listener ([`data_router`]).
pub struct DataCaller(pub Uuid, pub Uuid);

impl FromRequestParts<AppState> for DataCaller {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let conn = agent_conn(parts)?;
        agent::authenticate_router(state, &conn, crate::db::DATA_WORKLOAD)
            .await
            .map(|(instance, node)| DataCaller(instance, node))
    }
}

/// Like [`NodeCaller`], but an expired certificate within the renewal grace
/// is accepted (only for `POST /agent/v1/certificate`).
pub struct RenewingNode(pub Uuid);

impl FromRequestParts<AppState> for RenewingNode {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let conn = agent_conn(parts)?;
        agent::authenticate(state, &conn, agent::RENEWAL_GRACE).await.map(RenewingNode)
    }
}

async fn join(
    State(state): State<AppState>,
    parts: axum::extract::Extension<AgentConn>,
    ApiJson(req): ApiJson<JoinRequest>,
) -> AppResult<Response> {
    let created = agent::join(&state, parts.0.peer.ip(), req).await?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn renew(
    State(state): State<AppState>,
    RenewingNode(node_id): RenewingNode,
    ApiJson(req): ApiJson<RenewRequest>,
) -> AppResult<Response> {
    Ok(Json(agent::renew(&state, node_id, req).await?).into_response())
}

async fn instance_certificate(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    Path(instance_id): Path<String>,
    ApiJson(req): ApiJson<RenewRequest>,
) -> AppResult<Response> {
    let instance_id = Uuid::try_parse(&instance_id).map_err(|_| AppError::forbidden())?;
    Ok(Json(agent::instance_certificate(&state, node_id, instance_id, req).await?).into_response())
}

#[derive(Debug, Default, Deserialize)]
struct DesiredQuery {
    since: Option<String>,
    wait: Option<String>,
}

impl DesiredQuery {
    /// `since` (default 0) and `wait` (0–60, default 55).
    fn parse(&self) -> AppResult<(i64, u64)> {
        let mut v = crate::validation::Validator::new();
        let since = match self.since.as_deref() {
            None | Some("") => 0,
            Some(raw) => raw.parse::<u64>().ok().and_then(|n| i64::try_from(n).ok()).unwrap_or_else(|| {
                v.error("since", "invalid_format");
                0
            }),
        };
        let wait = match self.wait.as_deref() {
            None | Some("") => agent::DEFAULT_WAIT,
            Some(raw) => match raw.parse::<u64>() {
                Ok(n) if n <= agent::MAX_WAIT => n,
                _ => {
                    v.error("wait", "invalid_value");
                    0
                }
            },
        };
        v.finish()?;
        Ok((since, wait))
    }
}

fn json_body(body: Vec<u8>) -> Response {
    let mut response = Response::new(axum::body::Body::from(body));
    response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn router_routes(
    State(state): State<AppState>,
    slot: Option<Extension<inflight::Slot>>,
    RouterCaller(router, _): RouterCaller,
    Query(query): Query<DesiredQuery>,
) -> AppResult<Response> {
    let (since, wait) = query.parse()?;
    if !state.config.databases.enabled() {
        return Err(AppError::database_not_ready("Managed databases are not configured on this installation."));
    }
    let slot = slot.as_ref().map(|Extension(slot)| slot);
    match crate::db::routes::routes(&state, router, since, Duration::from_secs(wait), slot).await? {
        crate::db::routes::Routes::Unchanged => Ok(StatusCode::NO_CONTENT.into_response()),
        crate::db::routes::Routes::State(snapshot) => {
            let mut response =
                Response::new(axum::body::Body::from(axum::body::Bytes::from_owner(SharedBody(snapshot))));
            response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
    }
}

/// The cached snapshot body, shared by every router without a copy.
struct SharedBody(Arc<crate::db::routes::Snapshot>);

impl AsRef<[u8]> for SharedBody {
    fn as_ref(&self) -> &[u8] {
        self.0.body.as_slice()
    }
}

async fn router_report(
    State(state): State<AppState>,
    RouterCaller(instance_id, node_id): RouterCaller,
    ApiJson(report): ApiJson<RouterReport>,
) -> AppResult<StatusCode> {
    crate::db::routes::record_report(&state, instance_id, node_id, report).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn http_router_routes(
    State(state): State<AppState>,
    slot: Option<Extension<inflight::Slot>>,
    HttpRouterCaller(router, _): HttpRouterCaller,
    Query(query): Query<DesiredQuery>,
) -> AppResult<Response> {
    let (since, wait) = query.parse()?;
    crate::compute::ensure_enabled(&state)?;
    state.compute.routes_taken.note(router, since);
    // One that has just started has no routes, and serves nobody.
    if since > 0 {
        state.compute.reached.has(router, since);
    }
    let slot = slot.as_ref().map(|Extension(slot)| slot);
    match crate::compute::routes::routes(&state, since, Duration::from_secs(wait), slot).await? {
        crate::db::routes::Routes::Unchanged => Ok(StatusCode::NO_CONTENT.into_response()),
        crate::db::routes::Routes::State(snapshot) => {
            let mut response =
                Response::new(axum::body::Body::from(axum::body::Bytes::from_owner(SharedBody(snapshot))));
            response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
    }
}

async fn http_router_report(
    State(state): State<AppState>,
    HttpRouterCaller(_, _): HttpRouterCaller,
    JsonBytes(body): JsonBytes,
) -> AppResult<StatusCode> {
    let report: crate::compute::routes::HttpRouterReport<'_> = parse_json(&body)?;
    crate::compute::routes::record_report(&state, report).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn data_projects(
    State(state): State<AppState>,
    slot: Option<Extension<inflight::Slot>>,
    DataCaller(instance_id, _): DataCaller,
    Query(query): Query<DesiredQuery>,
) -> AppResult<Response> {
    let (since, wait) = query.parse()?;
    let slot = slot.as_ref().map(|Extension(slot)| slot);
    match crate::service::data_snapshot::follow(&state, instance_id, since, Duration::from_secs(wait), slot).await? {
        None => Ok(StatusCode::NO_CONTENT.into_response()),
        Some(body) => {
            let mut response = Response::new(axum::body::Body::from(axum::body::Bytes::from_owner(SharedSlice(body))));
            response.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(response)
        }
    }
}

/// A snapshot body shared by every `oxa-data` without a copy.
struct SharedSlice(Arc<[u8]>);

impl AsRef<[u8]> for SharedSlice {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

async fn data_report(
    State(state): State<AppState>,
    DataCaller(_, _): DataCaller,
    ApiJson(report): ApiJson<crate::service::data_report::DataReport>,
) -> AppResult<StatusCode> {
    crate::service::data_report::record(&state, report).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn data_revocations(
    State(state): State<AppState>,
    slot: Option<Extension<inflight::Slot>>,
    DataCaller(_, _): DataCaller,
    Query(query): Query<DesiredQuery>,
) -> AppResult<Response> {
    let mut v = crate::validation::Validator::new();
    let since = match query.since.as_deref() {
        None | Some("") => None,
        Some(raw) => raw.parse::<u64>().ok().and_then(|n| i64::try_from(n).ok()).or_else(|| {
            v.error("since", "invalid_format");
            None
        }),
    };
    let wait = match query.wait.as_deref() {
        None | Some("") => agent::DEFAULT_WAIT,
        Some(raw) => match raw.parse::<u64>() {
            Ok(n) if n <= agent::MAX_WAIT => n,
            _ => {
                v.error("wait", "invalid_value");
                0
            }
        },
    };
    v.finish()?;
    let slot = slot.as_ref().map(|Extension(slot)| slot);
    match crate::service::data_revocations::long_poll(&state, since, Duration::from_secs(wait), slot).await? {
        None => Ok(StatusCode::NO_CONTENT.into_response()),
        Some(body) => Ok(json_body(body)),
    }
}

async fn desired(
    State(state): State<AppState>,
    slot: Option<Extension<inflight::Slot>>,
    NodeCaller(node_id): NodeCaller,
    Query(query): Query<DesiredQuery>,
) -> AppResult<Response> {
    let (since, wait) = query.parse()?;
    let slot = slot.as_ref().map(|Extension(slot)| slot);
    match agent::desired(&state, node_id, since, Duration::from_secs(wait), slot).await? {
        Desired::Unchanged => Ok(StatusCode::NO_CONTENT.into_response()),
        Desired::State(body) => Ok(json_body(body)),
    }
}

async fn report(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    JsonBytes(body): JsonBytes,
) -> AppResult<Response> {
    Ok(Json(agent::report(&state, node_id, report_of(&body)?).await?).into_response())
}

/// A report as Postgres can store it: none of its texts has the character 0.
fn report_of(body: &[u8]) -> AppResult<Report> {
    if !std::str::from_utf8(body).is_ok_and(|text| text.contains("\\u0000")) {
        return parse_json(body);
    }
    let mut report: Value = parse_json(body)?;
    without_zeros(&mut report);
    parse_json(&serde_json::to_vec(&report).map_err(AppError::internal)?)
}

fn without_zeros(value: &mut Value) {
    match value {
        Value::String(text) => text.retain(|c| c != '\0'),
        Value::Array(items) => items.iter_mut().for_each(without_zeros),
        Value::Object(fields) => {
            for (name, mut value) in std::mem::take(fields) {
                without_zeros(&mut value);
                fields.insert(name.replace('\0', ""), value);
            }
        }
        _ => {}
    }
}

async fn log_chunk(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    ApiJson(req): ApiJson<crate::compute::logs::ChunkRequest>,
) -> AppResult<Response> {
    Ok(Json(crate::compute::logs::grant(&state, node_id, req).await?).into_response())
}

async fn log_tail(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    body: axum::body::Body,
) -> AppResult<StatusCode> {
    crate::compute::logs::tail(&state, node_id, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /agent/v1/builds/{deployment_id}/artifacts`: what a build leaves behind, brought by the server that runs it.
async fn build_artifacts(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    Path(deployment_id): Path<String>,
    request: Request,
) -> AppResult<StatusCode> {
    let deployment_id = Uuid::try_parse(&deployment_id).map_err(|_| AppError::not_found())?;
    let packed = read_body(request).await?;
    crate::compute::builds::take_artifacts(&state, node_id, deployment_id, &packed).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /agent/v1/streams/{operation_id}`: the server's end of a terminal (contract exec.md). It is handed to whoever
/// has the client, and that has to be this process.
async fn stream(
    State(state): State<AppState>,
    NodeCaller(node_id): NodeCaller,
    Path(operation_id): Path<String>,
    mut request: Request,
) -> AppResult<Response> {
    let asked = request.headers().get(UPGRADE).map(HeaderValue::as_bytes).unwrap_or_default();
    if !asked.eq_ignore_ascii_case(terminal::UPGRADE.as_bytes()) {
        let why = format!("This is a stream: ask for it with `Upgrade: {}`.", terminal::UPGRADE);
        let refusal = AppError::new(StatusCode::UPGRADE_REQUIRED, ErrorCode::BadRequest, why);
        return Ok(([(UPGRADE, terminal::UPGRADE)], refusal).into_response());
    }
    let id = Uuid::try_parse(&operation_id).map_err(|_| AppError::not_found())?;
    let terminals = &state.compute.exec.terminals;
    let Some(client) = terminals.take(id, node_id) else {
        return Err(match crate::repo::commands::console_of(&state.db, id, node_id).await? {
            Some(console) if console != terminals.console => {
                AppError::conflict(ErrorCode::OtherConsole, "Another process of the console waits for this stream.")
            }
            _ => AppError::not_found(),
        });
    };
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let stream = match upgrade.await.map(Upgraded::downcast::<Connection>) {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => return tracing::error!(operation = %id, "the stream of a terminal is no connection of ours"),
            Err(err) => {
                return tracing::debug!(error = %err, operation = %id, "the stream of a terminal did not come about");
            }
        };
        let tls = stream.io.into_inner().into_inner();
        // The process ends with its stream. When it reads nothing, its server takes nothing either, and would hear of
        // the end only behind everything that is still on its way. So that goes with the stream.
        if let Err(err) = tls.get_ref().0.set_zero_linger() {
            tracing::debug!(error = %err, "set_zero_linger failed");
        }
        // Whoever does not wait for it any more closes it.
        drop(client.send((stream.read_buf, tls)));
    });
    let headers = [(CONNECTION, "upgrade"), (UPGRADE, terminal::UPGRADE)];
    Ok((StatusCode::SWITCHING_PROTOCOLS, headers).into_response())
}

/// The `/agent/v1` router with its middleware stack.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/agent/v1/join", post(join))
        .route("/agent/v1/certificate", post(renew))
        .route("/agent/v1/desired", get(desired))
        .route("/agent/v1/report", post(report))
        .route("/agent/v1/instances/{instance_id}/certificate", post(instance_certificate))
        .route("/agent/v1/router/routes", get(router_routes))
        .route("/agent/v1/router/report", post(router_report))
        .route("/agent/v1/http-router/routes", get(http_router_routes))
        .route(
            "/agent/v1/http-router/report",
            post(http_router_report).layer(DefaultBodyLimit::max(HTTP_REPORT_BODY_LIMIT)),
        )
        .route("/agent/v1/logs/chunks", post(log_chunk))
        .route("/agent/v1/logs/tail", post(log_tail))
        .route(
            "/agent/v1/builds/{deployment_id}/artifacts",
            put(build_artifacts).layer(DefaultBodyLimit::max(BUILD_ARTIFACTS_LIMIT)),
        )
        .route("/agent/v1/streams/{operation_id}", get(stream))
        .fallback(|| async { AppError::not_found().into_response() })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, REQUEST_TIMEOUT))
        .layer(from_fn_with_state(state.agent_in_flight.clone(), inflight::limit))
        .layer(CatchPanicLayer::new())
        .layer(from_fn_with_state(state.clone(), middleware::envelope))
        .with_state(state)
}

/// The data listener's router (`DATA_ADDR`): `/agent/v1/data/*` and nothing else, for `data`
/// certificates only. The agent listener does not serve these paths.
pub fn data_router(state: AppState) -> Router {
    Router::new()
        .route("/agent/v1/data/projects", get(data_projects))
        .route("/agent/v1/data/revocations", get(data_revocations))
        .route("/agent/v1/data/report", post(data_report))
        .fallback(|| async { AppError::not_found().into_response() })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(TimeoutLayer::with_status_code(StatusCode::SERVICE_UNAVAILABLE, REQUEST_TIMEOUT))
        .layer(from_fn_with_state(state.agent_in_flight.clone(), inflight::limit))
        .layer(CatchPanicLayer::new())
        .layer(from_fn_with_state(state.clone(), middleware::envelope))
        .with_state(state)
}

/// Connections at once on the data listener: a few `data` instances, each with its long-polls.
const DATA_CONNECTIONS: usize = 64;

/// Descriptors kept back from agents for the API, the database pool and the
/// rest of the process, so a crowd of agents cannot lock operators out.
const RESERVED_FILES: u64 = 256;

/// `AGENT_MAX_CONNECTIONS`, lowered to fit the open-files limit.
fn connection_cap(configured: usize, open_files: Option<u64>) -> usize {
    let Some(limit) = open_files else { return configured };
    let fit = usize::try_from(limit.saturating_sub(RESERVED_FILES)).unwrap_or(usize::MAX).max(16);
    if fit < configured {
        tracing::warn!(
            configured,
            effective = fit,
            open_files = limit,
            "AGENT_MAX_CONNECTIONS lowered to fit the open-files limit; raise `ulimit -n` for more agents"
        );
        return fit;
    }
    configured
}

/// Accepts agent connections until `shutdown` resolves, then drains.
pub async fn serve(listener: TcpListener, state: AppState, shutdown: impl std::future::Future<Output = ()>) {
    let app = router(state.clone());
    let cap = connection_cap(state.config.fleet.max_connections, crate::server::open_files_limit());
    serve_app(listener, state, app, cap, shutdown).await;
}

/// The listener of `DATA_ADDR` and its address: as given, or for `:port` the overlay address of the
/// node on this machine. That is the only one of the nodes' addresses that can be bound here.
async fn bind_data(addr: DataAddr, state: &AppState) -> Result<(TcpListener, SocketAddr), String> {
    let port = match addr {
        DataAddr::At(addr) => return Ok((crate::server::listener("data", addr).await?, addr)),
        DataAddr::OwnNode(port) => port,
    };
    let nodes = {
        let _turn = state.turns.take("data listener").await;
        crate::repo::fleet::overlay_addresses(&state.db).await.map_err(|e| format!("the nodes' addresses: {e}"))?
    };
    let mut refused = None;
    for ip in nodes.iter().filter_map(|address| address.parse::<Ipv4Addr>().ok()) {
        let addr = SocketAddr::from((ip, port));
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok((listener, addr)),
            // Another machine's, or this one's before its agent brings the address up.
            Err(err) if err.kind() == std::io::ErrorKind::AddrNotAvailable => {}
            Err(err) => refused = Some(format!("cannot bind {addr}: {err}")),
        }
    }
    Err(refused.unwrap_or_else(|| "no node's overlay address is on this machine yet".to_owned()))
}

/// Binds `DATA_ADDR` (again and again until the address exists: the agent brings up the overlay),
/// then accepts `oxa-data` connections until `shutdown` resolves, then drains.
pub async fn serve_data_when_bound(addr: DataAddr, state: AppState, shutdown: impl std::future::Future<Output = ()>) {
    tokio::pin!(shutdown);
    let mut pause = Duration::from_secs(1);
    let (listener, bound) = loop {
        match bind_data(addr, &state).await {
            Ok(bound) => break bound,
            Err(err) => tracing::warn!(error = %err, "data listener: cannot bind yet"),
        }
        tokio::select! {
            () = tokio::time::sleep(pause) => {}
            () = &mut shutdown => return,
        }
        pause = (pause * 2).min(Duration::from_secs(30));
    };
    let _ = state.fleet.data_listener.set(bound);
    tracing::info!(addr = %bound, "data listener ready");
    if matches!(addr, DataAddr::OwnNode(_)) {
        // Only now is it known what the instances are told; after a restore they have the address
        // of the server that was lost.
        let _turn = state.turns.take("data workload").await;
        crate::service::data_workload::maintenance(&state).await;
    }
    let app = data_router(state.clone());
    serve_app(listener, state, app, DATA_CONNECTIONS, shutdown).await;
}

async fn serve_app(
    listener: TcpListener,
    state: AppState,
    app: Router,
    cap: usize,
    shutdown: impl std::future::Future<Output = ()>,
) {
    let acceptor = TlsAcceptor::from(state.fleet.tls.clone());
    let slots = Arc::new(Semaphore::new(cap));
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_headers(MAX_HEADERS)
        .max_buf_size(MAX_BUF_SIZE)
        .keep_alive(true);
    let builder = Arc::new(builder);
    let keepalive = socket2::TcpKeepalive::new().with_time(QUIET).with_interval(ASK_AGAIN).with_retries(3);
    // As in [`crate::server::serve`]. A connection that became a stream is neither told nor waited for: whoever has its
    // other end sees to it.
    let (stop_tx, stop_rx) = watch::channel(false);
    let (alive_tx, alive_rx) = watch::channel(());
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(conn) => conn,
                    Err(err) => {
                        tracing::warn!(error = %err, "agent listener: accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    tracing::warn!("agent listener: connection limit reached");
                    continue;
                };
                if let Err(err) = stream.set_nodelay(true) {
                    tracing::debug!(error = %err, "set_nodelay failed");
                }
                if let Err(err) = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive) {
                    tracing::debug!(error = %err, "set_tcp_keepalive failed");
                }
                let acceptor = acceptor.clone();
                let app = app.clone();
                let builder = builder.clone();
                let (mut stop, alive) = (stop_rx.clone(), alive_rx.clone());
                tokio::spawn(async move {
                    let _held = (permit, alive);
                    let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => tls,
                        Ok(Err(err)) => {
                            tracing::debug!(error = %err, peer = %peer, "agent TLS handshake failed");
                            return;
                        }
                        Err(_) => return,
                    };
                    let identity = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|chain| chain.first())
                        .and_then(|cert| pki::peer_identity(cert));
                    let conn = AgentConn { peer, identity };
                    let service = tower::service_fn(move |mut req: http::Request<Incoming>| {
                        req.extensions_mut().insert(conn);
                        req.extensions_mut().insert(PeerAddr(peer));
                        app.clone().oneshot(req)
                    });
                    let (io, service): (Connection, _) = in_turn(tls, TowerToHyperService::new(service));
                    let connection = builder.serve_connection(io, service).with_upgrades();
                    tokio::pin!(connection);
                    let result = tokio::select! {
                        result = connection.as_mut() => result,
                        () = async { let _ = stop.wait_for(|stop| *stop).await; } => {
                            connection.as_mut().graceful_shutdown();
                            connection.await
                        }
                    };
                    if let Err(err) = result {
                        tracing::debug!(error = %err, "agent connection closed with error");
                    }
                });
            }
            () = &mut shutdown => break,
        }
    }

    drop((listener, alive_rx));
    // Held long-polls answer 204 right away, and terminals end.
    state.fleet.begin_shutdown();
    stop_tx.send_replace(true);
    tokio::select! {
        () = alive_tx.closed() => {}
        () = tokio::time::sleep(DRAIN_TIMEOUT) => tracing::warn!("agent listener: drain timeout elapsed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_connections_fit_the_open_files_limit() {
        assert_eq!(connection_cap(10_000, None), 10_000);
        assert_eq!(connection_cap(10_000, Some(524_288)), 10_000);
        assert_eq!(connection_cap(10_000, Some(1024)), 768);
        assert_eq!(connection_cap(10_000, Some(100)), 16);
    }

    #[test]
    fn a_report_has_no_character_that_cannot_be_stored() {
        let mut value = serde_json::json!({ "a\0": ["b\0c", { "d": "\0" }], "e": "\\u0000", "f": 1 });
        without_zeros(&mut value);
        assert_eq!(value, serde_json::json!({ "a": ["bc", { "d": "" }], "e": "\\u0000", "f": 1 }));
        assert!(report_of(b"{ \"nope\": \"\\u0000\" }").is_err(), "what is missing is still said");
    }
}
