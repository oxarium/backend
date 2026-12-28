//! Sandboxes (contract sandboxes.md): containers for code that nobody has read yet. What people may ask for is in
//! [`crate::service::sandboxes`]; here is what a server gets of one, what its words mean, and what ends one that nobody
//! speaks of any more.

pub mod images;
pub mod names;
pub mod numbers;
pub mod reports;
pub mod servers;
pub mod spec;
pub mod talk;

use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::compute::exec;
use crate::effects::Effects;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::sandboxes::{Changed, Open, SandboxRow, Which};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Who has to hear that sandboxes are in another state.
#[derive(Debug, Default)]
struct News {
    /// Those with something new, and commands in them.
    of: Vec<Uuid>,
    /// The routers lead to one of them now, or no longer.
    ports: bool,
}

/// What the change of a sandbox brings with it: what was in one that has ended ends too, whoever waits hears of it, and
/// the audit log has the end of one that has outlived the call that made it. Those of a project's own code are too many
/// for it. `by`: who has ended it, if somebody has.
async fn follow_up(conn: &mut PgConnection, changed: &[Changed], by: Option<&AuditCtx>) -> Result<News, sqlx::Error> {
    if changed.is_empty() {
        return Ok(News::default());
    }
    let system = AuditCtx::system();
    for c in changed {
        let Some(ended_at) = c.ended_at.filter(|_| !c.of_one_call && c.created_by_type != "app") else { continue };
        let event = by
            .unwrap_or(&system)
            .event(Some(c.workspace_id), "sandbox.ended")
            .resource(Resource::new("sandbox", c.id, &c.image))
            .project(c.project_id)
            .meta(json!({
                "environment_id": c.environment_id,
                "environment_name": c.environment_name,
                "created_by": { "type": c.created_by_type, "id": c.created_by_id, "name": c.created_by_name },
                "end": c.ended_as,
                "duration_s": c.started_at.map(|at| (ended_at - at).whole_seconds()),
            }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    let mut ids: Vec<Uuid> = changed.iter().map(|c| c.id).collect();
    repo::commands::notify(&mut *conn, &ids).await?;
    let ended: Vec<Uuid> = changed.iter().filter(|c| c.ended_at.is_some()).map(|c| c.id).collect();
    if !ended.is_empty() {
        ids.extend(exec::end_in(conn, &ended).await?);
    }
    Ok(News { of: ids, ports: changed.iter().any(|c| c.has_address && c.started_at.is_some()) })
}

fn nodes_of(open: &[Open]) -> Vec<Uuid> {
    let mut nodes: Vec<Uuid> = open.iter().map(|of| of.node_id).collect();
    nodes.sort_unstable();
    nodes.dedup();
    nodes
}

/// Ends sandboxes for everybody. Their servers hear of it with their next desired state, and count them until they are
/// gone.
pub async fn end(
    conn: &mut PgConnection,
    which: Which,
    ended_as: &str,
    detail: Option<&str>,
    by: Option<&AuditCtx>,
) -> AppResult<Effects> {
    let open = repo::sandboxes::open(&mut *conn, which).await?;
    let nodes = nodes_of(&open);
    repo::fleet::lock_nodes(conn, &nodes).await?;
    let ids: Vec<Uuid> = open.iter().map(|of| of.id).collect();
    end_locked(conn, &nodes, &ids, ended_as, detail, by).await
}

async fn end_locked(
    conn: &mut PgConnection,
    nodes: &[Uuid],
    ids: &[Uuid],
    ended_as: &str,
    detail: Option<&str>,
    by: Option<&AuditCtx>,
) -> AppResult<Effects> {
    if ids.is_empty() {
        return Ok(Effects::default());
    }
    let changed = repo::sandboxes::end(&mut *conn, ids, ended_as, detail).await?;
    let news = follow_up(&mut *conn, &changed, by).await?;
    let bumped = repo::fleet::bump_generations(conn, nodes, false).await?;
    Ok(Effects { bumped, commands: news.of, http_routes_changed: news.ports, ..Effects::default() })
}

/// A server is taken away, and nobody will say any more what becomes of its sandboxes. The caller has it locked.
/// Whether the routers have led to one of them.
pub async fn forget_node(conn: &mut PgConnection, node_id: Uuid) -> Result<bool, sqlx::Error> {
    let changed = repo::sandboxes::forget_node(&mut *conn, node_id).await?;
    follow_up(conn, &changed, None).await.map(|news| news.ports)
}

/// Their environments are about to be deleted, and the rows of the sandboxes with them. Those of their containers stay
/// until these are gone. The caller has their servers locked, which end them. Whether the routers have led to one of
/// them.
pub async fn on_owner_deleting(conn: &mut PgConnection, ids: &[Uuid]) -> Result<bool, sqlx::Error> {
    if ids.is_empty() {
        return Ok(false);
    }
    repo::sandboxes::stop(&mut *conn, ids).await?;
    // Whoever waits for one looks, and finds that it is no more.
    repo::commands::notify(&mut *conn, ids).await?;
    repo::sandbox_ports::lead_to(conn, ids).await
}

/// A sandbox as it is now. With that one that nobody speaks of any more has ended.
pub async fn look(state: &AppState, id: Uuid) -> AppResult<Option<SandboxRow>> {
    let sandbox = repo::sandboxes::get(&state.db, id).await?;
    if !sandbox.as_ref().is_some_and(|s| s.overdue) {
        return Ok(sandbox);
    }
    end_overdue(state, Some(id)).await?;
    Ok(repo::sandboxes::get(&state.db, id).await?)
}

/// Ends those that have not begun to run in time, and those whose time has been over for a while without a word of
/// their server.
async fn end_overdue(state: &AppState, only: Option<Uuid>) -> AppResult<()> {
    let nodes = nodes_of(&repo::sandboxes::overdue(&state.db, only).await?);
    if nodes.is_empty() {
        return Ok(());
    }
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &nodes).await?;
    // Somebody may have given one more time meanwhile, or its server has spoken.
    let mut overdue = repo::sandboxes::overdue(&mut *tx, only).await?;
    overdue.retain(|of| nodes.contains(&of.node_id));
    let mut effects = Effects::default();
    for (ran, ended_as, detail) in
        [(true, "time_over", None), (false, "failed", Some("It did not begin to run within ten minutes."))]
    {
        let these: Vec<Open> = overdue.iter().filter(|of| of.ran == ran).copied().collect();
        let ids: Vec<Uuid> = these.iter().map(|of| of.id).collect();
        effects.merge(end_locked(&mut tx, &nodes_of(&these), &ids, ended_as, detail, None).await?);
    }
    effects.commit(state, tx).await
}

/// When the console starts. What all of them may have together may be another number now, and a server hears of that
/// only with a desired state that is newer than the one it has.
pub async fn startup(state: &AppState) -> AppResult<()> {
    let nodes = nodes_of(&repo::sandboxes::open(&state.db, Which::All).await?);
    if nodes.is_empty() {
        return Ok(());
    }
    let mut tx = state.db.begin().await?;
    repo::fleet::lock_nodes(&mut tx, &nodes).await?;
    let bumped = repo::fleet::bump_generations(&mut tx, &nodes, false).await?;
    Effects { bumped, ..Effects::default() }.commit(state, tx).await
}

/// Every minute ([`crate::compute::maintenance`]).
pub async fn maintenance(state: &AppState) {
    let swept = async {
        if servers::allowed(&state.config).is_err() {
            // The operator has switched them off, and those that are there go with that.
            let mut tx = state.db.begin().await?;
            let effects = end(&mut tx, Which::All, "switched_off", None, None).await?;
            effects.commit(state, tx).await?;
        }
        end_overdue(state, None).await?;
        clear_up(state).await?;
        let mut conn = state.db.acquire().await?;
        repo::sandboxes::sweep(&mut conn).await?;
        conn.done();
        Ok::<(), AppError>(())
    };
    if let Err(err) = swept.await {
        tracing::warn!(error = ?err, "ending and deleting sandboxes failed");
    }
    if let Err(err) = names::maintenance(state).await {
        tracing::warn!(error = ?err, "names for ports of sandboxes: clearing up failed");
    }
}

/// What a server and the console do not agree on: containers whose sandbox is no more, those that a server has never
/// had or has lost, and a network that is another one since they were made.
async fn clear_up(state: &AppState) -> AppResult<()> {
    let mut effects = Effects::default();
    let mut tx = state.db.begin().await?;
    let network = spec::network(&mut tx).await?;
    let mut nodes: Vec<Uuid> =
        repo::sandboxes::left_behind(&mut *tx).await?.into_iter().map(|(_, node)| node).collect();
    nodes.extend(repo::sandboxes::unknown_there(&mut *tx).await?.into_iter().map(|(_, node)| node));
    nodes.extend(repo::sandboxes::other_network(&mut *tx, &network.closed, &network.ingress_from).await?);
    nodes.sort_unstable();
    nodes.dedup();
    if nodes.is_empty() {
        return Ok(());
    }
    // What was read before the lock may not be true any more.
    repo::fleet::lock_nodes(&mut tx, &nodes).await?;
    let left: Vec<(Uuid, Uuid)> = repo::sandboxes::left_behind(&mut *tx).await?;
    let left: Vec<Uuid> = left.into_iter().filter(|(_, node)| nodes.contains(node)).map(|(id, _)| id).collect();
    repo::sandboxes::stop(&mut *tx, &left).await?;
    repo::sandboxes::set_network(&mut *tx, &nodes, &network.closed, &network.ingress_from).await?;
    let unknown: Vec<(Uuid, Uuid)> = repo::sandboxes::unknown_there(&mut *tx).await?;
    for node in &nodes {
        let ids: Vec<Uuid> = unknown.iter().filter(|(_, of)| of == node).map(|(id, _)| *id).collect();
        if !ids.is_empty() {
            // Nobody knows whether it has had an address.
            repo::sandboxes::gone(&mut *tx, *node, &ids, &vec![true; ids.len()]).await?;
        }
    }
    effects.bumped = repo::fleet::bump_generations(&mut tx, &nodes, false).await?;
    effects.commit(state, tx).await
}
