//! What is different when the disks that come back from a backup are those of a project's own services (contract
//! compute.md "Disks"): which services start with them, each as it was then or as it runs now, and what a deployment
//! does whose disks went with a lost server. All the rest is as of an app ([`super::app_restores`]).

use std::collections::HashMap;

use serde_json::{Value, json};
use sqlx::PgConnection;
use sqlx::types::Json;
use uuid::Uuid;

use super::app_backups::{app_of, knows};
use super::app_restores::{fill, new_ones, say};
use crate::apps::backups;
use crate::compute::config::ServiceConfig;
use crate::compute::controller::Homes;
use crate::db::storage;
use crate::effects::Effects;
use crate::error::AppResult;
use crate::platform_backup::recover::IMAGE_LOST;
use crate::repo;
use crate::repo::app_backups::DiskRow;
use crate::repo::app_restores::{Backup, RestoreRow, Tried};
use crate::repo::compute::{DeploymentRow, DeploymentServiceRow, EnvRow, RuntimeRow};
use crate::service::AuditCtx;
use crate::state::AppState;

/// A service, and the disks that it writes to by their keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Writes {
    pub id: Uuid,
    pub name: String,
    pub keys: Vec<String>,
}

impl Writes {
    fn new(id: Uuid, name: &str, config: &Value) -> Self {
        let disks = ServiceConfig::from_stored(config).disks_of(name);
        Self { id, name: name.to_owned(), keys: disks.into_iter().map(|(key, _)| key).collect() }
    }

    /// What a service of a deployment writes to.
    pub(super) fn of(service: &DeploymentServiceRow) -> Self {
        Self::new(service.service_id, &service.service_name, &service.config)
    }

    /// What a service that serves writes to. None: it has never been deployed.
    pub(super) fn now(rt: &RuntimeRow) -> Option<Self> {
        rt.deployment_id.map(|_| Self::new(rt.service_id, &rt.service_name, &rt.config))
    }

    fn to_one_of(&self, keys: &[String]) -> bool {
        self.keys.iter().any(|key| keys.contains(key))
    }
}

// ------------------------------------------------------------------ somebody asks

/// What services were when a deployment served.
pub(super) enum Then {
    /// What they are now.
    Now,
    Other(Vec<DeploymentServiceRow>),
    /// Nobody can start them that way any more.
    Gone,
}

/// The services that a backup is about: those of the deployment that ran then, and those with a disk in it.
pub(super) async fn of_a_backup(conn: &mut PgConnection, project_id: Uuid, from: &Backup) -> AppResult<Vec<Uuid>> {
    let owners: Vec<&str> = from.disks.iter().filter_map(|disk| Some(disk.key.split_once('/')?.0)).collect();
    let released = repo::compute::deployment_services(&mut *conn, from.deployment_id.as_slice()).await?;
    let mut ids: Vec<Uuid> = released.iter().map(|service| service.service_id).collect();
    for service in repo::compute::services_of_project(&mut *conn, project_id).await? {
        if owners.contains(&&*service.name) && !ids.contains(&service.id) {
            ids.push(service.id);
        }
    }
    Ok(ids)
}

/// Each of these services as the newest deployment up to `target` had it: not every deployment releases all of them.
pub(super) async fn as_then(conn: &mut PgConnection, target: &DeploymentRow, services: &[Uuid]) -> AppResult<Then> {
    let services = repo::compute::services_as_of(&mut *conn, target, services).await?;
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, target.environment_id).await?;
    let runs = |then: &DeploymentServiceRow| {
        let now = runtimes.iter().find(|rt| rt.service_id == then.service_id && rt.deployment_id.is_some());
        now.is_some_and(|now| now.image == then.image && now.config == then.config)
    };
    let mut all_run = true;
    for then in services.iter().filter(|then| !runs(then)) {
        all_run = false;
        // Past retention its image may be gone.
        if repo::settings::is_pruned(&mut *conn, then.deployment_id).await? {
            return Ok(Then::Gone);
        }
    }
    Ok(match (services.is_empty(), all_run) {
        (true, _) => Then::Gone,
        (false, true) => Then::Now,
        (false, false) => Then::Other(services),
    })
}

/// Those of the services that run now that start again with these disks. Err: why none does, or one cannot, in words
/// for a person.
pub(super) fn to_start(runtimes: &[RuntimeRow], keys: &[String]) -> Result<Vec<Writes>, String> {
    let services: Vec<Writes> = runtimes.iter().filter_map(Writes::now).filter(|of| of.to_one_of(keys)).collect();
    if services.is_empty() {
        return Err("No service of this project uses a disk of this backup now. Deploy one that does first.".to_owned());
    }
    match without_image(runtimes, services.iter().map(|of| of.id)) {
        Some(why) => Err(why),
        None => Ok(services),
    }
}

/// Why one of these services cannot start again as it is, in words for a person.
pub(super) fn without_image(runtimes: &[RuntimeRow], mut services: impl Iterator<Item = Uuid>) -> Option<String> {
    let gone = |id: Uuid| runtimes.iter().find(|rt| rt.service_id == id && lost_its_image(rt));
    let rt = services.find_map(gone)?;
    Some(format!(
        "The image of `{}` went with a lost server. Deploy the service again: the newest backup of its disks comes back \
         with that. Then an older one can be chosen.",
        rt.service_name
    ))
}

fn lost_its_image(rt: &RuntimeRow) -> bool {
    rt.status_message.as_deref() == Some(IMAGE_LOST)
}

// ------------------------------------------------------------------ after a lost server

/// The services that can start again by themselves when their disks are there: those whose image is still to be had.
pub(super) fn able(runtimes: &[RuntimeRow]) -> Vec<Writes> {
    let can = |rt: &&RuntimeRow| rt.image.is_some() && rt.paused_at.is_none() && !lost_its_image(rt);
    runtimes.iter().filter(can).filter_map(Writes::now).collect()
}

/// Which of the services start again by themselves, and with which of the lost disks. A service whose disk the backup
/// does not have, as far as anybody knows here, holds up no other one. When that is so of all, their server is asked
/// for everything: this console may come from a backup that is older than that one.
pub(super) fn by_themselves(services: &[Writes], lost: &[String], saved: &[String]) -> (Vec<Uuid>, Vec<String>) {
    let without: Vec<&Writes> = services.iter().filter(|of| of.to_one_of(lost)).collect();
    let is_there = |of: &&Writes| of.keys.iter().all(|key| !lost.contains(key) || saved.contains(key));
    let mut they: Vec<&Writes> = without.iter().copied().filter(is_there).collect();
    if they.is_empty() {
        they = without;
    }
    let comes = |key: &&String| they.iter().any(|of| of.keys.contains(key));
    (they.iter().map(|of| of.id).collect(), lost.iter().filter(comes).cloned().collect())
}

/// The set that the disks of a deployment come back from: the newest one whose newest backup has all of them, else the
/// newest one, whose server says what is missing. Not one that has said so of these disks already, or that nobody has
/// the way to any more. `sets`: the newest first, with the disks in the newest backup of each as it is known here.
fn best_set(sets: &[(Uuid, Vec<String>)], tried: &[Tried], wanted: &[String]) -> Option<Uuid> {
    let left: Vec<&(Uuid, Vec<String>)> = sets
        .iter()
        .filter(|(id, _)| !tried.iter().any(|of| of.set_id == Some(*id) && of.in_vain_for(wanted)))
        .collect();
    let whole = left.iter().find(|(_, saved)| wanted.iter().all(|key| saved.contains(key)));
    whole.or(left.first()).map(|(id, _)| *id)
}

/// What went with a lost server comes back from the newest backup for a deployment that starts services with it, and
/// the deployment waits until then. `lost`: the disks that these write to. Err: why nothing comes, in words for a
/// person. The caller holds the environment.
pub async fn bring_back(
    conn: &mut PgConnection,
    state: &AppState,
    env: &EnvRow,
    of: &DeploymentRow,
    lost: &[DiskRow],
) -> AppResult<Result<Effects, String>> {
    let app = app_of(&mut *conn, env.id).await?;
    let none =
        |of: &DiskRow| format!("the disk `{}` went with a lost server, and there is no backup of it. {EMPTY}", of.name);
    // What nobody wanted to have in a backup begins empty beside the others.
    let come: Vec<&DiskRow> = lost.iter().filter(|disk| disk.backed_up).collect();
    let Some((last, since)) = come.iter().filter_map(|disk| Some((*disk, disk.lost_at?))).max_by_key(|(_, at)| *at)
    else {
        return Ok(Err(lost.first().map_or_else(|| "there is nothing to bring back".to_owned(), none)));
    };
    if storage::of(&mut *conn, state).await?.is_none() {
        return Ok(Err("the storage with the backups is not connected to this installation any more".to_owned()));
    }
    let wanted: Vec<String> = come.iter().map(|disk| disk.key.clone()).collect();
    let mut sets = repo::app_backups::sets_of(&mut *conn, env.id).await?;
    sets.retain(|set| backups::way_in(&state.config, &set.place).is_some());
    let ids: Vec<Uuid> = sets.iter().map(|set| set.id).collect();
    let mut saved: HashMap<Uuid, Vec<String>> =
        repo::app_restores::saved_in(&mut *conn, &ids).await?.into_iter().collect();
    let sets: Vec<(Uuid, Vec<String>)> = ids.iter().map(|id| (*id, saved.remove(id).unwrap_or_default())).collect();
    let tried = repo::app_restores::tried(&mut *conn, env.id, since).await?;
    let Some(set_id) = best_set(&sets, &tried, &wanted) else { return Ok(Err(none(last))) };
    let node_id = match home(conn, env, of, set_id).await? {
        Ok(node) => node,
        Err(why) => return Ok(Err(why)),
    };
    let restore = RestoreRow {
        id: Uuid::now_v7(),
        environment_id: env.id,
        node_id,
        deployment_id: of.id,
        deployment_before: app.deployment_id,
        set_id: Some(set_id),
        // The newest one there is.
        backup_id: None,
        undoes: None,
        state: "waiting".to_owned(),
        disks: Json(new_ones(come)),
        databases: Json(Vec::new()),
        databases_at: None,
        error: None,
        finished_at: None,
    };
    let effects = fill(conn, state, &app, &restore, &[], None).await?;
    say(conn, &AuditCtx::system(), &app, &restore, json!({ "cause": "server_lost" }), json!({})).await?;
    Ok(Ok(effects))
}

/// What a person can do then.
const EMPTY: &str = "Deploy with `empty_disks` to begin with empty ones";

/// The server that the disks of a deployment come back to: the one with the others of its environment, else one with
/// room for them and for the services that write to them.
async fn home(
    conn: &mut PgConnection,
    env: &EnvRow,
    of: &DeploymentRow,
    set_id: Uuid,
) -> AppResult<Result<Uuid, String>> {
    let there = repo::app_backups::disks(&mut *conn, env.id).await?.iter().find_map(|disk| disk.node_id);
    let node = match there {
        Some(node) => node,
        None => {
            let services = repo::compute::deployment_services(&mut *conn, &[of.id]).await?;
            let runtimes = repo::compute::runtimes_of_environment(&mut *conn, env.id).await?;
            let at_home = services.iter().filter(|s| ServiceConfig::from_stored(&s.config).at_home());
            let each: Vec<(i64, i64)> = at_home
                .filter_map(|s| runtimes.iter().find(|rt| rt.service_id == s.service_id))
                .map(|rt| (i64::from(rt.cpu_millis), rt.memory_bytes))
                .collect();
            let needs = repo::app_restores::disk_bytes(&mut *conn, set_id, None).await?;
            match Homes::now(conn).await?.find_for(&each, needs) {
                Ok(node) => node,
                Err(why) => return Ok(Err(format!("no server can take the disks from the backup: {why}"))),
            }
        }
    };
    if !knows(conn, node).await? {
        return Ok(Err("the server's agent is too old to bring disks back: upgrade the server first".to_owned()));
    }
    Ok(Ok(node))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(of: &[&str]) -> Vec<String> {
        of.iter().map(|key| (*key).to_owned()).collect()
    }

    fn writes(id: u128, to: &[&str]) -> Writes {
        Writes { id: Uuid::from_u128(id), name: format!("s{id}"), keys: keys(to) }
    }

    #[test]
    fn a_service_whose_disk_is_in_no_backup_holds_up_no_other_one() {
        let services = [writes(1, &["api/data", "api/files"]), writes(2, &["web/data"]), writes(3, &[])];
        let of = |lost: &[&str], saved: &[&str]| {
            let (services, disks) = by_themselves(&services, &keys(lost), &keys(saved));
            (services.iter().map(Uuid::as_u128).collect::<Vec<_>>(), disks)
        };
        let all = ["api/data", "api/files", "web/data", "gone/data"];
        assert_eq!(of(&all, &all), (vec![1, 2], keys(&all[..3])), "one that no service writes to stays lost");
        assert_eq!(of(&all, &["api/data", "web/data"]), (vec![2], keys(&["web/data"])), "all of its disks, or none");
        assert_eq!(of(&["api/files"], &["api/files"]), (vec![1], keys(&["api/files"])), "it still has the other one");
        assert_eq!(of(&all, &[]), (vec![1, 2], keys(&all[..3])), "nobody here knows better: the server is asked");
        assert_eq!(of(&["gone/data"], &all), (vec![], vec![]));
    }

    #[test]
    fn a_deployment_takes_the_newest_backup_that_has_its_disks() {
        let set = |id: u128, saved: &[&str]| (Uuid::from_u128(id), keys(saved));
        let sets = [set(3, &["web/data"]), set(2, &["web/data", "api/data"]), set(1, &["api/data"])];
        let tried = |set: u128, disks: &[&str], why: &str| Tried {
            set_id: Some(Uuid::from_u128(set)),
            keys: keys(disks),
            by_itself: false,
            by_deployment: true,
            why: Some(why.to_owned()),
            finished_at: None,
        };
        let best = |tried: &[Tried], wanted: &[&str]| best_set(&sets, tried, &keys(wanted)).map(|set| set.as_u128());
        assert_eq!(best(&[], &["web/data"]), Some(3));
        assert_eq!(best(&[], &["web/data", "api/data"]), Some(2), "the one with both");
        assert_eq!(best(&[], &["new/data"]), Some(3), "none is known to have it: the newest one is asked");

        let none = tried(3, &["web/data", "api/data"], "no_backup");
        assert_eq!(
            best(std::slice::from_ref(&none), &["web/data"]),
            Some(3),
            "it was the other disk, as far as anybody knows"
        );
        assert_eq!(best(&[none], &["web/data", "api/data", "new/data"]), Some(2));
        assert_eq!(best(&[tried(3, &["web/data"], "moved")], &["api/data"]), Some(2), "nobody has the way to it");
        assert_eq!(best(&[tried(3, &["web/data"], "storage_unreachable")], &["web/data"]), Some(3), "asked anew");
        let all = [3, 2, 1].map(|set| tried(set, &["new/data"], "no_backup"));
        assert_eq!(best(&all, &["new/data"]), None);
        assert_eq!(best_set(&[], &[], &keys(&["web/data"])), None);
    }
}
