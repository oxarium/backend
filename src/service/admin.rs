//! `/v1/admin/*`: instance operators and the fleet. Callers are already
//! verified operators ([`crate::http::extract::OperatorAuth`]); every change
//! is audited as an instance-level event (no workspace), in the same
//! transaction.

use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::compute::exec;
use crate::crypto::new_join_token;
use crate::domain::{NodeHealth, NodeStatus, Pool};
use crate::effects::Effects;
use crate::error::{AppError, AppResult, ErrorCode, unique_violation};
use crate::fleet::model::{
    ContainerSpec, ContainerSpecInput, FleetOverview, JoinToken, JoinTokenCreated, Node, NodeDetail, Operation,
    SystemWorkload, SystemWorkloadDetail, WorkloadCounts, is_workload_name,
};
use crate::models::{AuditEvent, Operator};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::workspaces::ConfirmNameRequest;
use crate::state::AppState;
use crate::validation::{EMAIL_MAX, Page, PageRequest, Validator, normalize_email};

/// Instance restarts must be confirmed by the agent within this time.
const OPERATION_DEADLINE_SECONDS: i32 = 300;
const JOIN_TOKEN_DEFAULT_MINUTES: i64 = 15;

fn confirm(expected: &str, given: Option<&str>, what: &str) -> AppResult<()> {
    if given != Some(expected) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            format!("Type the {what} name exactly to confirm."),
        ));
    }
    Ok(())
}

// ------------------------------------------------------------------ operators

pub async fn list_operators(state: &AppState) -> AppResult<Vec<Operator>> {
    Ok(repo::operators::list(&state.db).await?)
}

#[derive(Debug, Default, Deserialize)]
pub struct GrantOperatorRequest {
    pub email: Option<String>,
}

pub async fn grant_operator(state: &AppState, caller: &Caller, req: GrantOperatorRequest) -> AppResult<Operator> {
    let mut v = Validator::new();
    let raw = v.required("email", req.email.as_deref()).unwrap_or_default();
    if raw.len() > EMAIL_MAX {
        v.error("email", "too_long");
    }
    v.finish()?;
    let email = normalize_email(raw);

    let mut tx = state.db.begin().await?;
    repo::operators::lock_all(&mut tx).await?;
    let account = repo::accounts::find_by_email(&mut *tx, &email).await?.ok_or_else(AppError::not_found)?;
    if !repo::operators::insert(&mut *tx, account.id, &caller.actor()).await? {
        return Err(AppError::conflict(ErrorCode::Conflict, "This account is already an operator."));
    }
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "operator.granted")
            .resource(Resource::new("account", account.id, &account.email))
            .meta(json!({ "email": account.email })),
    )
    .await?;
    let operator = repo::operators::get(&mut *tx, account.id).await?.ok_or_else(AppError::not_found)?;
    tx.commit().await?;
    state.forget_account_sessions(account.id);
    Ok(operator)
}

pub async fn revoke_operator(state: &AppState, caller: &Caller, account_id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let all = repo::operators::lock_all(&mut tx).await?;
    if !all.contains(&account_id) {
        return Err(AppError::not_found());
    }
    if all.len() == 1 {
        return Err(AppError::conflict(ErrorCode::LastOperator, "The last operator cannot be revoked."));
    }
    let operator = repo::operators::get(&mut *tx, account_id).await?.ok_or_else(AppError::not_found)?;
    repo::operators::delete(&mut *tx, account_id).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "operator.revoked")
            .resource(Resource::new("account", account_id, &operator.email))
            .meta(json!({ "email": operator.email })),
    )
    .await?;
    tx.commit().await?;
    state.forget_account_sessions(account_id);
    Ok(())
}

pub async fn audit(state: &AppState, action_prefix: Option<&str>, page: PageRequest) -> AppResult<Page<AuditEvent>> {
    state.audit_queue.flushed_within(crate::audit_queue::READ_WAIT).await;
    let rows = repo::audit::list_instance(&state.db, action_prefix, page.before, page.fetch_limit()).await?;
    Ok(Page::from_rows(rows, page, |e| e.id))
}

// ------------------------------------------------------------------ overview and nodes

pub async fn overview(state: &AppState) -> AppResult<FleetOverview> {
    let nodes = repo::fleet::node_counts(&state.db).await?;
    let pools = repo::fleet::pool_summaries(&state.db).await?;
    let (total, unschedulable) = repo::workloads::counts(&state.db).await?;
    Ok(FleetOverview { nodes, pools, workloads: WorkloadCounts { total, unschedulable } })
}

#[derive(Debug, Default, Deserialize)]
pub struct NodeListQuery {
    pub pool: Option<String>,
    pub health: Option<String>,
    pub include_removed: Option<String>,
}

pub async fn list_nodes(state: &AppState, query: NodeListQuery) -> AppResult<Vec<Node>> {
    let mut v = Validator::new();
    let pool = query.pool.as_deref().filter(|p| !p.is_empty()).and_then(|p| {
        let parsed = Pool::parse(p);
        if parsed.is_none() {
            v.error("pool", "invalid_value");
        }
        parsed
    });
    let health = query.health.as_deref().filter(|h| !h.is_empty()).and_then(|h| {
        let parsed = NodeHealth::parse(h);
        if parsed.is_none() {
            v.error("health", "invalid_value");
        }
        parsed
    });
    let include_removed = match query.include_removed.as_deref() {
        None | Some("") | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            v.error("include_removed", "invalid_value");
            false
        }
    };
    v.finish()?;
    let filter = repo::fleet::NodeFilter { pool, health, include_removed };
    Ok(repo::fleet::list_nodes(&state.db, &filter).await?)
}

pub async fn get_node(state: &AppState, node_id: Uuid) -> AppResult<NodeDetail> {
    let node = repo::fleet::get_node(&state.db, node_id).await?.ok_or_else(AppError::not_found)?;
    let instances = repo::fleet::instances_of_node(&state.db, node_id).await?;
    Ok(NodeDetail { node, instances })
}

#[derive(Clone, Copy, Debug)]
pub enum NodeAction {
    Cordon,
    Uncordon,
    Drain,
}

impl NodeAction {
    fn target(self) -> NodeStatus {
        match self {
            Self::Cordon => NodeStatus::Cordoned,
            Self::Uncordon => NodeStatus::Ready,
            Self::Drain => NodeStatus::Draining,
        }
    }

    fn audit_action(self) -> &'static str {
        match self {
            Self::Cordon => "node.cordoned",
            Self::Uncordon => "node.uncordoned",
            Self::Drain => "node.draining",
        }
    }

    /// Whether `from` may move to this action's status (same status: no-op).
    fn allowed_from(self, from: NodeStatus) -> Result<(), &'static str> {
        use NodeStatus::*;
        match (self, from) {
            (_, Removed) => Err("The node has been removed."),
            (Self::Cordon, Joining | Ready | Cordoned) => Ok(()),
            (Self::Cordon, Draining) => Err("The node is draining; uncordon it to cancel the drain first."),
            (Self::Uncordon, Ready | Cordoned | Draining) => Ok(()),
            (Self::Uncordon, Joining) => Err("The node has not reported yet."),
            (Self::Drain, Joining | Ready | Cordoned | Draining) => Ok(()),
        }
    }
}

/// Cordon / uncordon / drain: status change, the node's desired state
/// (it carries the status) and a scheduler pass.
pub async fn change_node(state: &AppState, caller: &Caller, node_id: Uuid, action: NodeAction) -> AppResult<Node> {
    let mut tx = state.db.begin().await?;
    let node = repo::fleet::lock_node(&mut tx, node_id).await?.ok_or_else(AppError::not_found)?;
    action.allowed_from(node.status).map_err(|msg| AppError::conflict(ErrorCode::Conflict, msg))?;
    let target = action.target();
    let mut bumped = Vec::new();
    if node.status != target {
        repo::fleet::set_status(&mut tx, node_id, target).await?;
        bumped = repo::fleet::bump_generations(&mut tx, &[node_id], false).await?;
        repo::fleet::notify_scheduler(&mut tx).await?;
        let audit = AuditCtx::from_caller(caller);
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(None, action.audit_action())
                .resource(Resource::new("node", node_id, &node.hostname))
                .meta(json!({ "from": node.status, "to": target })),
        )
        .await?;
    }
    tx.commit().await?;
    state.fleet.forget_node(node_id);
    state.fleet.hub.publish_all(&bumped);
    state.fleet.kick_scheduler();
    repo::fleet::get_node(&state.db, node_id).await?.ok_or_else(AppError::not_found)
}

/// Removes a drained or down node: it is fenced (`403 node_revoked` on its
/// next call, its long-poll wakes), its instances and open operations go,
/// and it leaves every peer list. Its addresses are never reused.
pub async fn remove_node(state: &AppState, caller: &Caller, node_id: Uuid, req: ConfirmNameRequest) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let node = repo::fleet::lock_node(&mut tx, node_id).await?.ok_or_else(AppError::not_found)?;
    if node.status == NodeStatus::Removed {
        return Err(AppError::not_found());
    }
    confirm(&node.hostname, req.confirm_name.as_deref(), "node's host")?;
    let drained = node.status == NodeStatus::Draining && node.instances == 0;
    if !drained && node.health != NodeHealth::Down {
        return Err(AppError::conflict(
            ErrorCode::NodeNotDrained,
            "Drain the node until it is empty (or wait until it is down) before removing it.",
        ));
    }
    if repo::databases::instances_on_node(&mut *tx, node_id).await? > 0 {
        return Err(AppError::conflict(
            ErrorCode::NodeNotDrained,
            "Databases still run on this node: move them first (POST /v1/admin/databases/{id}/move, with force if \
             the node is down).",
        ));
    }
    repo::fleet::set_status(&mut tx, node_id, NodeStatus::Removed).await?;
    repo::fleet::evict_node(&mut tx, node_id).await?;
    exec::forget_node(&mut tx, node_id).await?;
    let http_routes_changed = crate::sandboxes::forget_node(&mut tx, node_id).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &[node_id], true).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "node.removed")
            .resource(Resource::new("node", node_id, &node.hostname))
            .meta(json!({ "status": node.status, "health": node.health })),
    )
    .await?;
    Effects { bumped, kick: true, peers_changed: true, http_routes_changed, ..Effects::default() }
        .commit(state, tx)
        .await?;
    state.fleet.forget_node(node_id);
    Ok(())
}

// ------------------------------------------------------------------ join tokens

pub async fn list_join_tokens(state: &AppState) -> AppResult<Vec<JoinToken>> {
    Ok(repo::fleet::list_open_join_tokens(&state.db).await?)
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateJoinTokenRequest {
    pub pool: Option<String>,
    pub expires_in_minutes: Option<i64>,
}

pub async fn create_join_token(
    state: &AppState,
    caller: &Caller,
    req: CreateJoinTokenRequest,
) -> AppResult<JoinTokenCreated> {
    let mut v = Validator::new();
    let pool = match req.pool.as_deref() {
        None | Some("") => {
            v.error("pool", "required");
            None
        }
        Some(raw) => {
            let parsed = Pool::parse(raw);
            if parsed.is_none() {
                v.error("pool", "invalid_value");
            }
            parsed
        }
    };
    let minutes = req.expires_in_minutes.unwrap_or(JOIN_TOKEN_DEFAULT_MINUTES);
    if !(5..=1440).contains(&minutes) {
        v.error("expires_in_minutes", "out_of_range");
    }
    v.finish()?;
    let pool = pool.ok_or_else(|| AppError::field("pool", "required"))?;
    let minutes = i32::try_from(minutes).map_err(AppError::internal)?;

    let id = Uuid::now_v7();
    let (secret, hash) = new_join_token(id)?;
    let mut tx = state.db.begin().await?;
    let token = repo::fleet::insert_join_token(&mut *tx, id, &hash, pool, minutes, &caller.actor()).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "join_token.created")
            .resource(Resource::new("join_token", id, pool.as_str()))
            .meta(json!({ "pool": pool, "expires_in_minutes": minutes })),
    )
    .await?;
    tx.commit().await?;
    let command = state.fleet.join_command(&state.config.fleet.public_url, &secret);
    Ok(JoinTokenCreated { token, secret, command })
}

pub async fn revoke_join_token(state: &AppState, caller: &Caller, id: Uuid) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let token = repo::fleet::revoke_join_token(&mut *tx, id).await?.ok_or_else(AppError::not_found)?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "join_token.revoked")
            .resource(Resource::new("join_token", id, token.pool.as_str()))
            .meta(json!({ "pool": token.pool })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

// ------------------------------------------------------------------ workloads

pub async fn list_workloads(state: &AppState) -> AppResult<Vec<SystemWorkload>> {
    Ok(repo::workloads::list(&state.db).await?)
}

pub async fn get_workload(state: &AppState, id: Uuid) -> AppResult<SystemWorkloadDetail> {
    let workload = repo::workloads::get(&state.db, id).await?.ok_or_else(AppError::not_found)?;
    let instances = repo::fleet::instances_of_workload(&state.db, id).await?;
    Ok(SystemWorkloadDetail { workload, instances })
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateWorkloadRequest {
    pub name: Option<String>,
    pub pool: Option<String>,
    pub replicas: Option<i64>,
    pub spec: Option<ContainerSpecInput>,
}

fn replicas(v: &mut Validator, value: Option<i64>) -> Option<i32> {
    match value {
        None => None,
        Some(n) if (0..=100).contains(&n) => i32::try_from(n).ok(),
        Some(_) => {
            v.error("replicas", "out_of_range");
            None
        }
    }
}

fn spec(v: &mut Validator, input: Option<ContainerSpecInput>, required: bool) -> Option<ContainerSpec> {
    match input {
        Some(input) => Some(input.validate(v, "spec")),
        None => {
            if required {
                v.error("spec", "required");
            }
            None
        }
    }
}

pub async fn create_workload(
    state: &AppState,
    caller: &Caller,
    req: CreateWorkloadRequest,
) -> AppResult<SystemWorkload> {
    let mut v = Validator::new();
    let name = req.name.unwrap_or_default();
    if name.is_empty() {
        v.error("name", "required");
    } else if !is_workload_name(&name) {
        v.error("name", "invalid_format");
    }
    let pool = match req.pool.as_deref() {
        None | Some("") => {
            v.error("pool", "required");
            None
        }
        Some(raw) => {
            let parsed = Pool::parse(raw);
            if parsed.is_none() {
                v.error("pool", "invalid_value");
            }
            parsed
        }
    };
    if req.replicas.is_none() {
        v.error("replicas", "required");
    }
    let count = replicas(&mut v, req.replicas);
    let spec = spec(&mut v, req.spec, true);
    v.finish()?;
    let (Some(pool), Some(count), Some(spec)) = (pool, count, spec) else {
        return Err(AppError::internal("validated workload request lacks fields"));
    };

    let id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    match repo::workloads::insert(&mut *tx, id, &name, pool, count, &spec).await {
        Ok(()) => {}
        Err(err) if unique_violation(&err).is_some() => {
            return Err(AppError::conflict(ErrorCode::NameTaken, "A system workload with this name exists."));
        }
        Err(err) => return Err(err.into()),
    }
    repo::fleet::notify_scheduler(&mut tx).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "workload.created")
            .resource(Resource::new("workload", id, &name))
            .meta(json!({ "pool": pool, "replicas": count, "image": spec.image })),
    )
    .await?;
    tx.commit().await?;
    state.fleet.kick_scheduler();
    repo::workloads::get(&state.db, id).await?.ok_or_else(AppError::not_found)
}

#[derive(Debug, Default, Deserialize)]
pub struct UpdateWorkloadRequest {
    pub replicas: Option<i64>,
    pub spec: Option<ContainerSpecInput>,
}

pub async fn update_workload(
    state: &AppState,
    caller: &Caller,
    id: Uuid,
    req: UpdateWorkloadRequest,
) -> AppResult<SystemWorkload> {
    let mut v = Validator::new();
    let count = replicas(&mut v, req.replicas);
    let spec = spec(&mut v, req.spec, false);
    v.finish()?;

    let mut tx = state.db.begin().await?;
    let current = repo::workloads::lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    let stored: Option<ContainerSpec> = serde_json::from_value(current.spec.clone()).ok();
    let spec_changed = spec.as_ref().is_some_and(|new| stored.as_ref() != Some(new));
    let new_replicas = count.unwrap_or(current.replicas);
    if spec_changed || new_replicas != current.replicas {
        repo::workloads::update(&mut tx, id, new_replicas, spec.as_ref().filter(|_| spec_changed)).await?;
        repo::fleet::notify_scheduler(&mut tx).await?;
        let audit = AuditCtx::from_caller(caller);
        repo::audit::insert(
            &mut *tx,
            &audit.event(None, "workload.updated").resource(Resource::new("workload", id, &current.name)).meta(json!({
                "replicas": { "from": current.replicas, "to": new_replicas },
                "spec_changed": spec_changed,
                "generation": current.generation + i64::from(spec_changed),
            })),
        )
        .await?;
    }
    tx.commit().await?;
    state.fleet.kick_scheduler();
    repo::workloads::get(&state.db, id).await?.ok_or_else(AppError::not_found)
}

pub async fn delete_workload(state: &AppState, caller: &Caller, id: Uuid, req: ConfirmNameRequest) -> AppResult<()> {
    let mut tx = state.db.begin().await?;
    let current = repo::workloads::lock(&mut tx, id).await?.ok_or_else(AppError::not_found)?;
    confirm(&current.name, req.confirm_name.as_deref(), "workload")?;
    let nodes = repo::workloads::delete(&mut tx, id).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &nodes, false).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "workload.deleted")
            .resource(Resource::new("workload", id, &current.name))
            .meta(json!({ "replicas": current.replicas })),
    )
    .await?;
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    Ok(())
}

/// Queues `instance.restart` for the instance's node (at most one open per
/// instance; the agent runs each operation id at most once).
pub async fn restart_instance(state: &AppState, caller: &Caller, instance_id: Uuid) -> AppResult<Operation> {
    let mut tx = state.db.begin().await?;
    // Lock order: the node row before the instance row (as reports do).
    let node_id = repo::workloads::instance_node(&mut tx, instance_id).await?.ok_or_else(AppError::not_found)?;
    repo::fleet::lock_nodes(&mut tx, &[node_id]).await?;
    let target = repo::workloads::lock_instance(&mut tx, instance_id).await?.ok_or_else(AppError::not_found)?;
    if target.node_status == NodeStatus::Removed {
        return Err(AppError::conflict(ErrorCode::Conflict, "The instance's node has been removed."));
    }
    let operation = repo::workloads::insert_operation(
        &mut tx,
        target.node_id,
        instance_id,
        "instance.restart",
        &json!({ "instance_id": instance_id }),
        OPERATION_DEADLINE_SECONDS,
        &caller.actor(),
    )
    .await?
    .ok_or_else(|| AppError::conflict(ErrorCode::Conflict, "A restart of this instance is already in progress."))?;
    let bumped = repo::fleet::bump_generations(&mut tx, &[target.node_id], false).await?;
    let audit = AuditCtx::from_caller(caller);
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(None, "instance.restart_requested")
            .resource(Resource::new("instance", instance_id, &target.workload_name))
            .meta(json!({ "operation_id": operation.id, "node_id": target.node_id })),
    )
    .await?;
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    Ok(operation)
}
