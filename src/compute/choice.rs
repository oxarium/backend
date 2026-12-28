//! Several apps in one repository (compute.md "Several apps in one repository"). A build that looks for one app and
//! finds more ends with what there is, and a person says which of them run. Each becomes a service of its own, and
//! nothing has to be written into the repository. A compose file beside them can run in their place (apps.md "A compose
//! file in a repository").

use std::collections::BTreeSet;

use serde_json::{Value, json};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::apps::repository;
use crate::compute::config::{self, ServiceConfig};
use crate::compute::model::{DeploymentChoice, FoundApp, FoundCompose, FoundService};
use crate::domain::ServiceKind;
use crate::error::{AppError, AppResult};
use crate::repo;
use crate::repo::audit::Resource;
use crate::repo::compute::{EnvRow, ServiceRow};
use crate::service::AuditCtx;

/// As many as the builder tells.
pub const MAX_APPS: usize = 20;
const MAX_SERVICES: usize = 60;

/// One app of a build's report, which is somebody else's text.
fn app(said: &Value) -> Option<FoundApp> {
    let text = |key: &str| said[key].as_str().map(str::to_owned);
    let is_label = |label: &String| label.len() <= 60 && !label.chars().any(char::is_control);
    // Built in another way it would be another app.
    let build = Some(&said["build"]).filter(|build| !build.is_null()).map(config::build_command);
    Some(FoundApp {
        name: text("name").filter(|name| config::is_service_name(name))?,
        kind: ServiceKind::parse(said["kind"].as_str()?).filter(|kind| *kind != ServiceKind::Cron)?,
        root: text("root").filter(|root| config::is_root(root))?,
        framework: text("framework").or_else(|| text("builder")).filter(is_label),
        build: build.transpose().ok()?,
    })
}

fn file_of(said: &Value) -> Option<&str> {
    said["file"].as_str().filter(|file| repository::is_path(file))
}

/// The compose file of a build's report.
fn compose(said: &Value) -> Option<FoundCompose> {
    let service = |said: &Value| {
        let text = |key: &str, most: usize| {
            said[key].as_str().filter(|text| text.len() <= most && !text.chars().any(char::is_control))
        };
        Some(FoundService {
            name: text("name", 100).filter(|name| !name.is_empty())?.to_owned(),
            built: said["built"].as_bool().unwrap_or_default(),
            image: text("image", 512).map(str::to_owned),
            started: said["started"].as_bool().unwrap_or(true),
        })
    };
    let services: Vec<_> = said["services"].as_array()?.iter().filter_map(service).take(MAX_SERVICES).collect();
    (!services.is_empty()).then_some(FoundCompose { file: file_of(said)?.to_owned(), services })
}

/// What a build that failed lets a person choose from. What makes no sense is passed over.
pub fn of(report: &Value) -> Option<DeploymentChoice> {
    let said = &report["choice"];
    let service_name = said["service"].as_str().filter(|name| config::is_service_name(name))?.to_owned();
    let mut names = BTreeSet::new();
    let apps = said["apps"].as_array().into_iter().flatten().filter_map(app);
    let apps: Vec<FoundApp> = apps.filter(|app| names.insert(app.name.clone())).take(MAX_APPS).collect();
    let compose = compose(&said["compose"]);
    (!apps.is_empty() || compose.is_some()).then_some(DeploymentChoice { service_name, apps, compose })
}

/// The compose file that the repository has set up for Oxarium itself: nobody has to choose it.
pub fn wanted(report: &Value) -> Option<&str> {
    let said = &report["choice"]["compose"];
    file_of(said).filter(|_| said["wanted"].as_bool() == Some(true))
}

/// The settings of a service that runs this app.
fn set_up(config: &mut ServiceConfig, app: &FoundApp) {
    config.build.clone_from(&app.build);
}

/// Whether a service runs this app already.
fn runs(service: &ServiceRow, app: &FoundApp) -> bool {
    let build = ServiceConfig::from_stored(&service.config).build;
    service.root == app.root && (app.build.is_none() || app.build == build)
}

/// Whether this is the service that the build was about. It gives its place to one of the apps, unless it runs one: a
/// folder can hold several programs. And one that lies elsewhere was set up by somebody.
fn gives_way(service: &ServiceRow, choice: &DeploymentChoice) -> bool {
    service.name == choice.service_name && service.root == "." && !choice.apps.iter().any(|app| runs(service, app))
}

/// The apps that no service runs, and whose names are free: they can follow later.
pub fn not_running(choice: DeploymentChoice, services: &[ServiceRow]) -> Vec<FoundApp> {
    let is_free = |app: &FoundApp| {
        !services.iter().any(|service| runs(service, app) || (service.name == app.name && !gives_way(service, &choice)))
    };
    choice.apps.iter().filter(|app| is_free(app)).cloned().collect()
}

/// Makes a service of each of these apps, before the deployment that begins with them. The one that the build was about
/// becomes the first of them where the project has it already.
pub async fn settle(conn: &mut PgConnection, audit: &AuditCtx, env: &EnvRow, names: &[String]) -> AppResult<()> {
    repo::projects::lock(&mut *conn, env.project_id).await?.ok_or_else(AppError::not_found)?;
    let unknown = || AppError::field("apps", "invalid_value");
    let choice = repo::compute::newest_choice(&mut *conn, env.project_id).await?.ok_or_else(unknown)?;
    let mut chosen = Vec::new();
    for name in names {
        let app = choice.apps.iter().find(|app| app.name == *name).ok_or_else(unknown)?;
        if !chosen.contains(&app) {
            chosen.push(app);
        }
    }
    let services = repo::compute::services_of_project(&mut *conn, env.project_id).await?;
    chosen.retain(|app| !services.iter().any(|service| service.name == app.name && runs(service, app)));

    let first = services.iter().find(|service| gives_way(service, &choice));
    if let Some(service) = first.filter(|service| service.config_keys_from_file.is_empty())
        && !chosen.is_empty()
    {
        let at = chosen.iter().position(|app| app.name == service.name).unwrap_or(0);
        let app = chosen.remove(at);
        let mut config = ServiceConfig::from_stored(&service.config);
        set_up(&mut config, app);
        repo::compute::update_service(&mut *conn, service.id, &app.root, &config.to_stored(), &[]).await?;
        let event = audit
            .event(Some(env.workspace_id), "service.updated")
            .resource(Resource::new("service", service.id, &service.name))
            .project(env.project_id)
            .meta(json!({ "keys": ["build"], "root_changed": true }));
        repo::audit::insert(&mut *conn, &event).await?;
    }

    let (there, most) = repo::compute::service_room(&mut *conn, env.project_id).await?;
    if there.saturating_add(i64::try_from(chosen.len()).unwrap_or(i64::MAX)) > most {
        return Err(crate::service::compute::too_many_services(most));
    }
    let new: Vec<&str> = chosen.iter().map(|app| app.name.as_str()).collect();
    if services.iter().any(|service| new.contains(&service.name.as_str())) {
        return Err(crate::service::compute::name_taken());
    }
    if !new.is_empty()
        && let Some(name) = repo::addons::have_name(&mut *conn, env.project_id, &new).await?
    {
        return Err(crate::service::compute::an_addon_has(&name));
    }
    for app in chosen {
        let mut config = ServiceConfig::default();
        set_up(&mut config, app);
        let row = repo::compute::insert_service(
            &mut *conn,
            &repo::compute::NewService {
                id: Uuid::now_v7(),
                project_id: env.project_id,
                workspace_id: env.workspace_id,
                name: &app.name,
                kind: app.kind,
                root: &app.root,
                config: &config.to_stored(),
                keys_from_file: &[],
            },
        )
        .await?;
        let event = audit
            .event(Some(env.workspace_id), "service.created")
            .resource(Resource::new("service", row.id, &row.name))
            .project(env.project_id)
            .meta(json!({ "kind": app.kind, "from": "build" }));
        repo::audit::insert(&mut *conn, &event).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_build_offers_is_checked() {
        let app = |name: &str, root: &str| json!({ "name": name, "kind": "web", "root": root, "builder": "node" });
        let said = |apps: Vec<Value>| of(&json!({ "choice": { "service": "web", "apps": apps } }));
        let mut named = app("api", "server");
        named["build"] = json!("go build -o server ./cmd/api");
        named["framework"] = json!("Gin");
        named["kind"] = json!("worker");
        let choice = said(vec![app("web", "apps/web"), named.clone(), app("web", "apps/other")]).unwrap();
        assert_eq!((choice.service_name.as_str(), choice.apps.len()), ("web", 2));
        let (web, api) = (&choice.apps[0], &choice.apps[1]);
        assert_eq!((web.root.as_str(), web.framework.as_deref(), &web.build), ("apps/web", Some("node"), &None));
        assert_eq!((api.kind, api.framework.as_deref()), (ServiceKind::Worker, Some("Gin")));
        assert_eq!(api.build.as_deref(), Some("go build -o server ./cmd/api"));

        named["build"] = json!("go build\nrm -rf /");
        for wrong in [
            app("Web", "apps/web"),
            app("web", "../elsewhere"),
            app("web", "/etc"),
            json!({ "name": "web", "kind": "cron", "root": "apps/web" }),
            json!({ "name": "web", "root": "apps/web" }),
            json!("web"),
            named,
        ] {
            assert!(said(vec![wrong.clone()]).is_none(), "{wrong}");
        }
        let many = (0..30).map(|n| app(&format!("app-{n}"), &format!("apps/{n}"))).collect();
        assert_eq!(said(many).unwrap().apps.len(), MAX_APPS);
        for nothing in [json!({}), json!({ "choice": null }), json!({ "choice": { "apps": [app("web", "a")] } })] {
            assert!(of(&nothing).is_none(), "{nothing}");
        }
    }

    #[test]
    fn a_compose_file_beside_the_apps() {
        let services = json!([
            { "name": "vote", "built": true, "image": null, "started": true },
            { "name": "redis", "built": false, "image": "redis:alpine", "started": true },
            { "name": "seed", "built": true, "started": false },
            { "name": "", "built": true },
            { "built": true },
        ]);
        let report = |compose: Value| json!({ "choice": { "service": "web", "apps": [], "compose": compose } });
        let whole = report(json!({ "file": "docker-compose.yml", "wanted": false, "services": services }));
        let choice = of(&whole).unwrap();
        assert!(choice.apps.is_empty());
        let compose = choice.compose.unwrap();
        assert_eq!((compose.file.as_str(), compose.services.len()), ("docker-compose.yml", 3));
        let [vote, redis, seed] = compose.services.as_slice() else { panic!("{compose:?}") };
        assert!(vote.built && vote.image.is_none() && vote.started && !seed.started);
        assert_eq!((redis.built, redis.image.as_deref()), (false, Some("redis:alpine")));
        assert_eq!(wanted(&whole), None);
        assert_eq!(wanted(&report(json!({ "file": "a/compose.yaml", "wanted": true }))), Some("a/compose.yaml"));
        for wrong in [
            json!(null),
            json!({ "file": "../compose.yaml", "wanted": true, "services": services }),
            json!({ "wanted": true, "services": services }),
            json!({ "file": "compose.yaml", "services": [] }),
        ] {
            let report = report(wrong);
            assert!(of(&report).is_none() && wanted(&report).is_none(), "{report}");
        }
    }
}
