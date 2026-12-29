//! What to publish after a transaction committed, and a commit that cannot
//! be cancelled half-way.
//!
//! Node generations are bumped (and NOTIFYed) inside the transaction; the two
//! single-row counters (routes generation, peer-set version) are bumped after
//! the commit through [`crate::coalesce::Coalescer`]. [`Effects::commit`]
//! runs the COMMIT and those bumps in a task of their own: a request that is
//! cancelled while its COMMIT is in flight (client gone, timeout) can no longer
//! leave a committed change without its bump.

use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::state::AppState;

#[derive(Debug, Default)]
pub struct Effects {
    /// Node generations bumped in the transaction (published locally).
    pub bumped: Vec<(Uuid, i64)>,
    pub kick: bool,
    /// A routes generation already bumped (the controller's own bump).
    pub routes: Option<i64>,
    /// Routers must see a committed change ([`crate::db::routes::changed`]).
    pub routes_changed: bool,
    /// The peer set changed: a node joined or was removed
    /// ([`crate::fleet::peers_changed`]).
    pub peers_changed: bool,
    /// HTTP routers must see a committed change ([`crate::compute::routes::changed`]).
    pub http_routes_changed: bool,
    /// Deployments whose services the HTTP routers send to a new version from then on ([`crate::compute::reached`]).
    pub switched: Vec<Uuid>,
    /// Environments the deployment controller must look at
    /// ([`crate::compute::attention`]: queued after the commit).
    pub attention: Vec<Uuid>,
    /// Environments whose managed variables were rotated: their services
    /// restart ([`crate::service::deployments::restart_after_rotation`]).
    pub restart: Vec<Uuid>,
    /// Commands in containers of which there is something new ([`crate::compute::exec::Exec::news`]).
    pub commands: Vec<Uuid>,
    /// A build has left its node or has to, and another one may begin there ([`crate::compute::builds::kick`]).
    pub room_for_builds: bool,
    /// What the platform has to say in the log of a deployment: its environment, the deployment, the line.
    pub said: Vec<(Uuid, Uuid, String)>,
}

impl Effects {
    /// Call after the commit (or use [`Effects::commit`]).
    pub async fn apply(self, state: &AppState) {
        state.fleet.hub.publish_all(&self.bumped);
        state.compute.exec.news(&self.commands);
        if let Some(generation) = self.routes {
            state.databases.routes.publish(generation);
        }
        if self.peers_changed {
            crate::fleet::peers_changed(state).await;
        }
        if self.kick {
            state.fleet.kick_scheduler();
        }
        if self.room_for_builds {
            crate::compute::builds::kick(state);
        }
        if self.routes_changed {
            crate::db::routes::changed(state).await;
        }
        if self.http_routes_changed {
            crate::compute::routes::changed(state).await;
        }
        state.compute.reached.published(&self.switched, state.compute.routes.newest());
        crate::compute::attention(state, &self.attention).await;
        if !self.restart.is_empty() {
            crate::service::deployments::restart_after_rotation(state, &self.restart).await;
        }
        for (environment, deployment, line) in self.said {
            if let Err(error) = crate::compute::logs::write(state, environment, deployment, "release", &[line]).await {
                tracing::warn!(%deployment, %error, "a line is missing in the log of a deployment");
            }
        }
    }

    pub fn merge(&mut self, other: Effects) {
        self.bumped.extend(other.bumped);
        self.kick |= other.kick;
        self.routes = self.routes.max(other.routes);
        self.routes_changed |= other.routes_changed;
        self.peers_changed |= other.peers_changed;
        self.http_routes_changed |= other.http_routes_changed;
        self.switched.extend(other.switched);
        self.attention.extend(other.attention);
        self.restart.extend(other.restart);
        self.commands.extend(other.commands);
        self.room_for_builds |= other.room_for_builds;
        self.said.extend(other.said);
    }

    /// Commits `tx`, then applies the effects, in a detached task: dropping
    /// the returned future (a cancelled request) does not stop either.
    pub async fn commit(self, state: &AppState, tx: crate::pool::Tx) -> AppResult<()> {
        let state = state.clone();
        let task = tokio::spawn(async move {
            tx.commit().await?;
            self.apply(&state).await;
            Ok::<_, AppError>(())
        });
        task.await.map_err(AppError::internal)?
    }
}
