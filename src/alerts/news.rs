//! What is no fault and still worth a message (contract insights.md "News"): a deployment of
//! production went live, somebody waits for a yes. Each is taken once, whether a channel wants it
//! or not, so nobody who turns it on hears of last week.

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::message::{Approval, Commit, Deployment, Fact, Kind, Named, Workspace, first_line};
use super::tell::{About, News, link};
use crate::compute::hostnames;
use crate::config::Config;
use crate::domain::ApprovalAction;

/// So many of each kind in one pass; the next one takes the others.
const BATCH: i64 = 200;

/// Where it happened: the columns that both queries share.
#[derive(sqlx::FromRow)]
struct Place {
    workspace_id: Uuid,
    workspace_slug: String,
    workspace_name: String,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    environment_id: Option<Uuid>,
    environment_name: Option<String>,
}

impl Place {
    fn fact(self, kind: Kind, text: String, url: String) -> Fact {
        Fact {
            kind,
            created_at: OffsetDateTime::now_utc(),
            text,
            url,
            workspace: Workspace { id: self.workspace_id, slug: self.workspace_slug, name: self.workspace_name },
            project: Named::of(self.project_id, self.project_name),
            environment: Named::of(self.environment_id, self.environment_name),
            alert: None,
            deployment: None,
            approval: None,
        }
    }
}

/// What is new since the last pass, as part of its transaction.
pub async fn take(conn: &mut PgConnection, config: &Config) -> Result<Vec<News>, sqlx::Error> {
    // Not kept prepared, as the statements of the rules.
    let live: Vec<Live> = sqlx::query_as(DEPLOYMENTS).bind(BATCH).persistent(false).fetch_all(&mut *conn).await?;
    let waiting: Vec<Waiting> = sqlx::query_as(APPROVALS).bind(BATCH).persistent(false).fetch_all(conn).await?;
    let live = live.into_iter().map(|d| News { fact: d.fact(config), about: About::Deployment });
    let waiting = waiting.into_iter().map(|a| News { fact: a.fact(config), about: About::Approval });
    Ok(live.chain(waiting).collect())
}

// ------------------------------------------------------------------ deployments

/// Those that went live. A restart changes nothing, and one that ended more than an hour ago is no
/// news any more (the console was off).
const DEPLOYMENTS: &str = "\
WITH fresh AS (
    SELECT id FROM deployments WHERE status = 'ready' AND NOT told ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED
), told AS (
    UPDATE deployments d SET told = true FROM fresh f WHERE d.id = f.id
    RETURNING d.id, d.number, d.environment_id, d.source_kind, d.source_deployment_id, d.trigger, d.git,
              d.created_by_name, d.created_at, d.finished_at, d.approval_id
)
SELECT w.id AS workspace_id, w.slug AS workspace_slug, w.name AS workspace_name,
       p.id AS project_id, p.name AS project_name, e.id AS environment_id, e.name AS environment_name,
       t.id, t.number, coalesce(t.source_kind, 'deploy') AS kind, s.number AS source_number, n.name AS source_name,
       ARRAY(SELECT x.service_name FROM deployment_services x WHERE x.deployment_id = t.id ORDER BY x.service_name)
         AS services,
       t.git->>'sha' AS sha, t.git->>'branch' AS branch, t.git->>'message' AS message,
       coalesce(CASE WHEN t.trigger <> 'api' THEN t.git->>'author' END, t.created_by_name) AS started_by,
       CASE WHEN t.approval_id IS NULL THEN extract(epoch FROM t.finished_at - t.created_at)::bigint END AS took_s,
       a.label, a.domain
  FROM told t
  JOIN environments e ON e.id = t.environment_id AND e.kind = 'production'
  JOIN projects p ON p.id = e.project_id AND p.addon_of IS NULL
  JOIN workspaces w ON w.id = p.workspace_id
  LEFT JOIN deployments s ON s.id = t.source_deployment_id
  LEFT JOIN environments n ON n.id = s.environment_id
  LEFT JOIN LATERAL (
       SELECT r.label, (SELECT m.hostname FROM domains m
                         WHERE m.service_id = r.service_id AND m.environment_id = r.environment_id
                           AND m.status = 'active' AND m.redirect_to IS NULL
                         ORDER BY m.created_at, m.id LIMIT 1) AS domain
         FROM service_runtimes r JOIN services v ON v.id = r.service_id
        WHERE r.environment_id = e.id AND r.public AND v.kind NOT IN ('worker', 'cron')
        ORDER BY v.kind = 'web' DESC, v.name LIMIT 1) a ON true
 WHERE t.finished_at > now() - interval '1 hour' AND t.source_kind IS DISTINCT FROM 'restart'
 ORDER BY t.id";

#[derive(sqlx::FromRow)]
struct Live {
    #[sqlx(flatten)]
    place: Place,
    id: Uuid,
    number: i32,
    /// `deploy`, `promote` or `rollback`.
    kind: String,
    source_number: Option<i32>,
    source_name: Option<String>,
    services: Vec<String>,
    sha: Option<String>,
    branch: Option<String>,
    message: Option<String>,
    started_by: String,
    took_s: Option<i64>,
    /// Of the service whose address is told, when one is public.
    label: Option<String>,
    domain: Option<String>,
}

impl Live {
    fn fact(self, config: &Config) -> Fact {
        let project = self.place.project_name.clone().unwrap_or_default();
        let text = sentence(&self.kind, self.number, &project, self.source_number, self.source_name.as_deref());
        let page = match (self.place.project_id, &self.place.environment_name) {
            (Some(project), Some(environment)) => format!("/p/{project}/env/{environment}/compute/deployments"),
            _ => String::new(),
        };
        let url = link(config, &self.place.workspace_slug, &page);
        let given = self.label.as_deref().zip(config.compute.apps_domain.as_deref());
        let host = self.domain.or_else(|| given.map(|(label, domain)| hostnames::hostname(label, domain)));
        let commit = (self.sha.is_some() || self.message.is_some()).then(|| Commit {
            sha: self.sha,
            branch: self.branch,
            message: first_line(self.message.as_deref().unwrap_or_default()),
        });
        let deployment = Deployment {
            id: self.id,
            number: self.number,
            kind: self.kind,
            services: self.services,
            commit,
            started_by: self.started_by,
            took_s: self.took_s,
            address: host.map(|host| config.edge_url(&host)),
        };
        Fact { deployment: Some(deployment), ..self.place.fact(Kind::Live, text, url) }
    }
}

fn sentence(kind: &str, number: i32, project: &str, source: Option<i32>, from: Option<&str>) -> String {
    match (kind, source, from) {
        ("rollback", Some(source), _) => format!("{project} went back to deployment #{source}"),
        ("rollback", None, _) => format!("{project} went back to an earlier deployment"),
        ("promote", _, Some(from)) => format!("Deployment #{number} of {project} is live, promoted from {from}"),
        _ => format!("Deployment #{number} of {project} is live"),
    }
}

// ------------------------------------------------------------------ approvals

const APPROVALS: &str = "\
WITH fresh AS (
    SELECT id FROM approvals WHERE status = 'pending' AND NOT told ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED
), told AS (
    UPDATE approvals a SET told = true FROM fresh f WHERE a.id = f.id
    RETURNING a.id, a.workspace_id, a.project_id, a.environment_id, a.action, a.key, a.replaces_existing,
              a.database_ref, a.service_id, a.deployment_id, a.requested_by_name, a.expires_at
)
SELECT w.id AS workspace_id, w.slug AS workspace_slug, w.name AS workspace_name,
       coalesce(q.id, p.id) AS project_id, coalesce(q.name, p.name) AS project_name,
       coalesce(o.id, e.id) AS environment_id, coalesce(o.name, e.name) AS environment_name,
       t.id, t.action, t.key, t.replaces_existing, t.database_ref, s.name AS service_name, d.number AS deployment_number,
       CASE WHEN o.id IS NOT NULL THEN p.name END AS addon_name, t.requested_by_name AS requested_by, t.expires_at
  FROM told t
  JOIN workspaces w ON w.id = t.workspace_id
  LEFT JOIN projects p ON p.id = t.project_id
  LEFT JOIN environments e ON e.id = t.environment_id
  LEFT JOIN environments o ON o.id = p.addon_of
  LEFT JOIN projects q ON q.id = o.project_id
  LEFT JOIN services s ON s.id = t.service_id
  LEFT JOIN deployments d ON d.id = t.deployment_id
 WHERE t.expires_at > now()
 ORDER BY t.id";

#[derive(sqlx::FromRow)]
struct Waiting {
    #[sqlx(flatten)]
    place: Place,
    id: Uuid,
    #[sqlx(try_from = "String")]
    action: ApprovalAction,
    key: Option<String>,
    replaces_existing: bool,
    database_ref: Option<String>,
    service_name: Option<String>,
    deployment_number: Option<i32>,
    /// The add-on that it is about.
    addon_name: Option<String>,
    requested_by: String,
    expires_at: OffsetDateTime,
}

impl Waiting {
    fn fact(self, config: &Config) -> Fact {
        let asked = self.asked();
        let place = self.place.project_name.as_ref().map(|p| format!(" in {p}")).unwrap_or_default();
        let text = format!("{} asks to {asked}{place}", self.requested_by);
        let url = link(config, &self.place.workspace_slug, "/approvals");
        let approval = Approval {
            id: self.id,
            action: self.action.as_str().to_owned(),
            requested_by: self.requested_by,
            expires_at: self.expires_at,
        };
        Fact { approval: Some(approval), ..self.place.fact(Kind::Waiting, text, url) }
    }

    /// What is asked, and which one is meant. Not the approval's `detail` and `reason`: they are
    /// written for the console and may say more than a chat should know.
    fn asked(&self) -> String {
        let named =
            |what: &str, name: Option<&str>| name.map_or_else(|| what.to_owned(), |name| format!("{what} {name}"));
        let database = || named("the database", self.database_ref.as_deref());
        let service = || named("the service", self.service_name.as_deref());
        let variable = || named("the variable", self.key.as_deref());
        let addon = || named("the add-on", self.addon_name.as_deref());
        match self.action {
            ApprovalAction::DeploymentRelease if self.addon_name.is_some() => format!("update {}", addon()),
            ApprovalAction::VariableSet if self.replaces_existing => format!("change {}", variable()),
            ApprovalAction::VariableSet => format!("set {}", variable()),
            ApprovalAction::VariableDelete => format!("delete {}", variable()),
            ApprovalAction::DatabaseCreate => "create a database".into(),
            ApprovalAction::DatabaseBackup => format!("back up {}", database()),
            ApprovalAction::DatabaseRestore => format!("restore {} from a backup", database()),
            ApprovalAction::DatabaseCredentialsRotate => format!("change a password of {}", database()),
            ApprovalAction::DatabaseExtensionAdd => format!("add an extension to {}", database()),
            ApprovalAction::DatabaseExtensionRemove => format!("remove an extension from {}", database()),
            ApprovalAction::DatabaseSession => format!("open a session on {}", database()),
            ApprovalAction::DatabaseQuery => format!("run a query on {}", database()),
            ApprovalAction::DatabaseMigration => format!("migrate {}", database()),
            ApprovalAction::DeploymentRelease => match self.deployment_number {
                Some(number) => format!("release deployment #{number}"),
                None => "release a deployment".into(),
            },
            ApprovalAction::ServiceUpdate => format!("change {}", service()),
            ApprovalAction::ServiceRemove => format!("remove {}", service()),
            ApprovalAction::ServiceRun => format!("run {} now", service()),
            ApprovalAction::ServiceExec => format!("run a command in {}", service()),
            ApprovalAction::UserBan => "ban a user".into(),
            ApprovalAction::UserUnban => "lift a user's ban".into(),
            ApprovalAction::BillingConnection => "change a payment connection".into(),
            ApprovalAction::BillingProduct => "change a product".into(),
            ApprovalAction::BillingEntitlement => "change what a customer may use".into(),
            ApprovalAction::LedgerAdjust => "adjust a ledger".into(),
            ApprovalAction::MigrationCutover => "switch over to the imported database".into(),
            ApprovalAction::AuthPasskeys => "change the passkeys of its users".into(),
            ApprovalAction::DataApiUpdate => "change the Data API".into(),
            ApprovalAction::AppBackup if self.addon_name.is_some() => format!("back up the disks of {}", addon()),
            ApprovalAction::AppBackup => "back up the app's disks".into(),
            ApprovalAction::AppRestore if self.addon_name.is_some() => {
                format!("bring the disks of {} back from a backup", addon())
            }
            ApprovalAction::AppRestore => "bring the app's disks back from a backup".into(),
            ApprovalAction::AppBackupSettings if self.addon_name.is_some() => {
                format!("change how {} is backed up", addon())
            }
            ApprovalAction::AppBackupSettings => "change how the app is backed up".into(),
            ApprovalAction::AddonAdd => "add an add-on".into(),
            ApprovalAction::AddonChange => format!("change {}", addon()),
            ApprovalAction::AddonRemove => format!("remove {}", addon()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deployments_say_what_happened() {
        assert_eq!(sentence("deploy", 42, "Storefront", None, None), "Deployment #42 of Storefront is live");
        assert_eq!(
            sentence("promote", 42, "Storefront", Some(7), Some("pr-7")),
            "Deployment #42 of Storefront is live, promoted from pr-7"
        );
        let back = |source| sentence("rollback", 43, "Storefront", source, Some("production"));
        assert_eq!(back(Some(40)), "Storefront went back to deployment #40");
        assert_eq!(back(None), "Storefront went back to an earlier deployment");
    }

    #[test]
    fn approvals_say_what_is_asked() {
        let place = || Place {
            workspace_id: Uuid::nil(),
            workspace_slug: "acme".into(),
            workspace_name: "Acme".into(),
            project_id: None,
            project_name: Some("Storefront".into()),
            environment_id: None,
            environment_name: None,
        };
        let about = |action: ApprovalAction, named: bool, addon: Option<&str>| {
            Waiting {
                place: place(),
                id: Uuid::nil(),
                action,
                key: named.then(|| "API_KEY".into()),
                replaces_existing: false,
                database_ref: named.then(|| "db1".into()),
                service_name: named.then(|| "web".into()),
                deployment_number: named.then_some(42),
                addon_name: addon.map(Into::into),
                requested_by: "claude".into(),
                expires_at: OffsetDateTime::UNIX_EPOCH,
            }
            .asked()
        };
        let asked = |action: ApprovalAction, named: bool| about(action, named, None);
        assert_eq!(asked(ApprovalAction::VariableSet, true), "set the variable API_KEY");
        assert_eq!(asked(ApprovalAction::DeploymentRelease, true), "release deployment #42");
        assert_eq!(asked(ApprovalAction::ServiceRun, true), "run the service web now");
        assert_eq!(asked(ApprovalAction::DatabaseQuery, true), "run a query on the database db1");
        let of_redis = |action| about(action, true, Some("redis"));
        assert_eq!(of_redis(ApprovalAction::DeploymentRelease), "update the add-on redis");
        assert_eq!(of_redis(ApprovalAction::AppBackupSettings), "change how the add-on redis is backed up");
        assert_eq!(of_redis(ApprovalAction::AddonRemove), "remove the add-on redis");
        assert_eq!(of_redis(ApprovalAction::ServiceRun), "run the service web now");
        // What it is about may be gone by now.
        for action in ApprovalAction::ALL {
            let said = asked(*action, false);
            assert!(!said.is_empty() && !said.contains("  ") && !said.ends_with(' '), "{action}: {said}");
        }
    }
}
