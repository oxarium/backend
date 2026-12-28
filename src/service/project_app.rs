//! The app that a project is (apps.md "API"): what of it runs and where, its file, and its disks, of
//! which a person may delete those that the file does not name any more.

use oxa_compose::Plan;
use serde_json::json;
use serde_json::value::RawValue;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::apps::catalogue::{self, Entry};
use crate::apps::source::{self, Draft, Source};
use crate::apps::views::{self, AppAddress, AppSourceText, AppVolume, NewerRevision, ProjectApp};
use crate::compute::controller::address;
use crate::error::{AppError, AppFinding, AppResult, ErrorCode};
use crate::policy::Action;
use crate::principal::Caller;
use crate::repo;
use crate::repo::apps::{VersionRow, VolumeRow};
use crate::repo::audit::Resource;
use crate::repo::compute::ServiceRow;
use crate::service::apps::variables_of;
use crate::service::projects::project_access;
use crate::service::workspaces::ConfirmNameRequest;
use crate::service::{AuditCtx, app_databases};
use crate::state::AppState;

/// A version of an app, planned with the variables that its project has now.
pub(super) struct Version {
    pub row: VersionRow,
    /// What its plan is made from.
    pub draft: Draft,
    /// None: with these variables there is none.
    pub plan: Option<Plan>,
    /// Why it could not be deployed again as it is.
    pub wrong: Vec<AppFinding>,
}

impl Version {
    /// Whether it needs the disk with this key. One that cannot be planned may need every one.
    fn mounts(&self, key: &str) -> bool {
        self.plan.as_ref().is_none_or(|plan| plan.volumes.iter().any(|volume| volume.key == key))
    }
}

/// The newest version of an environment's app and the one that serves, which are often the same.
/// `addon`: what it is called in the project that it was added to.
/// `by_token`: an API token asks. It learns nothing of production's variables from a file that may be
/// its own, as long as no person has said yes to it.
pub(super) async fn versions(
    conn: &mut PgConnection,
    state: &AppState,
    environment_id: Uuid,
    addon: Option<&str>,
    services: &[ServiceRow],
    by_token: bool,
) -> AppResult<Vec<Version>> {
    let mut all: Vec<Version> = Vec::with_capacity(2);
    for row in repo::apps::sources_of(&mut *conn, environment_id).await? {
        // A restart takes the source of the deployment before it.
        if let Some(newest) = all.iter_mut().find(|version| version.row.source.id == row.source.id) {
            newest.row.serves |= row.serves;
            continue;
        }
        let withheld = by_token && !row.wanted;
        let sealed = repo::compute::sealed_variables(&mut *conn, environment_id).await?;
        let mut kept = variables_of(state, environment_id, sealed, withheld)?;
        let source = Source::open(&state.keyring, &row.source)?;
        if !withheld {
            for (name, value) in &source.pending {
                kept.entry(name.clone()).or_insert_with(|| value.as_str().into());
            }
        }
        let (draft, unread) = source.draft(row.source.slug.is_some());
        let databases = app_databases::available(state);
        let (addon, names) = (addon.map(str::to_owned), source::names_of(services));
        let draft = Draft { addon, kept, databases, names, ..draft };
        let mut wrong: Vec<_> = unread.into_iter().map(AppFinding::from).collect();
        let plan = match draft.plan() {
            Ok(plan) => {
                wrong.extend(plan.errors.iter().cloned().map(AppFinding::from));
                Some(plan)
            }
            Err(finding) => {
                wrong.push(finding.into());
                None
            }
        };
        if withheld {
            wrong.clear();
        }
        all.push(Version { row, draft, plan, wrong });
    }
    Ok(all)
}

/// The revision of the catalogue, when it is news. One that serves or is on its way is none. Neither is the first one,
/// when it has failed: it is tried again.
pub(super) fn newer(entry: Option<&Entry>, versions: &[Version]) -> Option<NewerRevision> {
    let serving = versions.iter().any(|version| version.row.serves);
    let taken = |version: &Version, revision: &str| {
        (version.row.serves || version.row.open || !serving) && version.row.source.revision.as_deref() == Some(revision)
    };
    let entry = entry.filter(|entry| !versions.iter().any(|version| taken(version, &entry.revision)))?;
    Some(NewerRevision { revision: entry.revision.clone(), updated_at: entry.updated_at })
}

/// The disks of an app, and which of its services have them.
pub(super) fn volumes(disks: Vec<VolumeRow>, versions: &[Version]) -> Vec<AppVolume> {
    let of = |disk: VolumeRow| {
        let service_names = versions.iter().filter_map(|version| version.plan.as_ref()).find_map(|plan| {
            let volume = plan.volumes.iter().find(|volume| volume.key == disk.key)?;
            let uses = plan.services.iter().filter(|service| volume.services.contains(&service.compose_name));
            Some(uses.map(|service| service.name.clone()).collect())
        });
        AppVolume {
            id: disk.id,
            service_names: service_names.unwrap_or_default(),
            bytes_used: disk.bytes_used,
            in_use: versions.iter().any(|version| version.mounts(&disk.key)),
            name: disk.name,
        }
    };
    disks.into_iter().map(of).collect()
}

async fn production(state: &AppState, project_id: Uuid) -> AppResult<Uuid> {
    let environment = repo::compute::production_environment(&state.db, project_id).await?;
    Ok(environment.ok_or_else(AppError::not_found)?.id)
}

/// `GET /v1/projects/{id}/app`.
pub async fn get(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<ProjectApp> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectRead, project.id)?;
    let app = repo::apps::app(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
    let entry = match &app.slug {
        Some(slug) => catalogue::get(state, slug).await?,
        None => None,
    };
    let environment_id = production(state, project.id).await?;

    let mut conn = state.db.acquire().await?;
    let services = repo::compute::services_of_project(&mut *conn, project.id).await?;
    let versions = versions(&mut conn, state, environment_id, None, &services, caller.principal.is_token()).await?;
    let runtimes = repo::compute::runtimes_of_environment(&mut *conn, environment_id).await?;
    let primary = repo::domains::primary_domains(&mut *conn, environment_id).await?;
    let disks = repo::apps::volumes(&mut *conn, environment_id).await?;
    let file = repo::apps::compose_file_of(&mut *conn, project.id).await?;

    // Shown is what serves; an app that never has is shown as it will be.
    let serving = versions.iter().find(|version| version.row.serves);
    let shown = serving.or(versions.first());
    let plan = shown.and_then(|version| version.plan.as_ref());
    let mut databases = plan.map(views::databases).unwrap_or_default();
    if databases.iter().any(|database| database.shared) {
        let sizes = repo::app_databases::sizes(&mut *conn, environment_id).await?;
        for database in databases.iter_mut().filter(|database| database.shared) {
            database.bytes_used = sizes.iter().find(|(of, _)| *of == database.service).map(|(_, bytes)| *bytes);
        }
    }
    conn.done();
    let reads_file = access.allows_in_project(Action::AppSourceRead, project.id);

    let web = plan.into_iter().flat_map(|plan| &plan.web).filter_map(|web| {
        let name = &plan?.services.iter().find(|service| service.compose_name == web.service)?.name;
        let service = services.iter().find(|service| service.name == *name)?;
        let runs = runtimes.iter().find(|rt| rt.service_id == service.id && rt.deployment_id.is_some() && rt.public);
        let url = runs.zip(state.config.compute.apps_domain.as_deref()).map(|(rt, domain)| {
            let path = web.path.as_deref().unwrap_or_default();
            format!("{}{path}", address(&primary, state.config.public_edge_port, rt, domain))
        });
        Some(AppAddress { service_id: service.id, service_name: service.name.clone(), url })
    });
    let notes = plan.map(|plan| plan.notes.iter().cloned().map(AppFinding::from)).into_iter().flatten();
    Ok(ProjectApp {
        file,
        name: app.name.unwrap_or(project.name),
        revision: shown.and_then(|version| version.row.source.revision.clone()),
        update: newer(entry.as_deref(), &versions),
        installed_at: app.installed_at,
        web: web.collect(),
        volumes: volumes(disks, &versions),
        databases,
        variables: plan.map(|plan| views::variables(plan, reads_file || app.slug.is_some())).unwrap_or_default(),
        notes: shown.into_iter().flat_map(|version| version.wrong.iter().cloned()).chain(notes).collect(),
        // As long as its passwords are not made there are only stand-ins for them.
        login: plan
            .filter(|plan| reads_file && plan.make.is_empty())
            .and_then(|plan| plan.login.clone().map(Into::into)),
        translations: shown
            .and_then(|version| version.draft.settings.as_ref())
            .map(catalogue::translations)
            .unwrap_or_default(),
        slug: app.slug,
    })
}

/// `GET /v1/projects/{id}/app/source`: the file that the next change begins with.
pub async fn source(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<AppSourceText> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AppSourceRead, project.id)?;
    let environment_id = production(state, project.id).await?;
    let newest = repo::apps::sources_of(&state.db, environment_id).await?.into_iter().next();
    let Source { compose, settings, .. } =
        Source::open(&state.keyring, &newest.ok_or_else(AppError::not_found)?.source)?;
    let settings = settings.map(RawValue::from_string).transpose();
    let settings = settings.map_err(|_| AppError::internal("the settings of an app cannot be read"))?;
    Ok(AppSourceText { compose, settings })
}

/// `DELETE /v1/projects/{id}/app/volumes/{volume_id}`: a disk that the app does not use any more. Its
/// data are there for one more day.
pub async fn delete_volume(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    volume_id: Uuid,
    req: ConfirmNameRequest,
) -> AppResult<()> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::AppVolumeDelete, project.id)?;
    let environment_id = production(state, project.id).await?;
    let mut tx = state.db.begin().await?;
    // No deployment of another file begins or ends meanwhile.
    repo::compute::lock_environment(&mut tx, environment_id).await?.ok_or_else(AppError::not_found)?;
    let disks = repo::apps::volumes(&mut *tx, environment_id).await?;
    let disk = disks.into_iter().find(|disk| disk.id == volume_id).ok_or_else(AppError::not_found)?;
    if req.confirm_name.as_deref() != Some(disk.name.as_str()) {
        return Err(AppError::unprocessable(
            ErrorCode::ConfirmationMismatch,
            "Type the name of the disk exactly to confirm deletion.",
        ));
    }
    let services = repo::compute::services_of_project(&mut *tx, project.id).await?;
    let versions = versions(&mut tx, state, environment_id, None, &services, false).await?;
    if versions.iter().any(|version| version.mounts(&disk.key)) {
        return Err(AppError::conflict(
            ErrorCode::VolumeInUse,
            "The app uses this disk. Only one that its compose file does not name any more can be deleted.",
        ));
    }
    repo::apps::delete_volume(&mut *tx, environment_id, disk.id).await?;
    let audit = AuditCtx::from_caller(caller);
    let event = audit
        .event(Some(project.workspace_id), "app.volume_deleted")
        .resource(Resource::new("volume", disk.id, &disk.name))
        .project(project.id)
        .meta(json!({ "bytes_used": disk.bytes_used }));
    repo::audit::insert(&mut *tx, &event).await?;
    tx.commit().await?;
    Ok(())
}
