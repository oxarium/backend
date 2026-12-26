//! Who hears of what (contract insights.md "Alerts"): what has happened, put into words and written
//! into the queue of every channel that wants it, in the transaction that has found it.

use sqlx::PgConnection;
use time::OffsetDateTime;
use uuid::Uuid;

use super::message::{Alert, AlertTarget, Fact, Kind, Message, Named, Workspace};
use super::{Audience, Change, queue};
use crate::config::Config;

/// More than so many at once are one message, but for a program that reads them one by one.
const SINGLE: usize = 5;

/// Something to tell, and what decides who hears of it.
pub struct News {
    pub fact: Fact,
    pub about: About,
}

pub enum About {
    /// `by_news`: a deployment that is told as well has ended it.
    Alert {
        rule: String,
        to: Audience,
        by_news: bool,
    },
    Deployment,
    Approval,
}

/// A channel that takes messages.
#[derive(Clone, Debug, sqlx::FromRow)]
struct Listener {
    id: Uuid,
    workspace_id: Uuid,
    #[sqlx(rename = "type")]
    kind: String,
    rules: Option<Vec<String>>,
    project_ids: Option<Vec<Uuid>>,
    deployments: bool,
    approvals: bool,
}

impl Listener {
    /// What belongs to no project goes to every channel.
    fn covers(&self, project: Option<Uuid>) -> bool {
        self.project_ids.as_ref().zip(project).is_none_or(|(ids, project)| ids.contains(&project))
    }

    fn wants(&self, rule: &str) -> bool {
        self.rules.as_ref().is_none_or(|rules| rules.iter().any(|r| r == rule))
    }

    fn hears(&self, news: &News) -> bool {
        let project = news.fact.project.as_ref().map(|p| p.id);
        self.workspace_id == news.fact.workspace.id
            && self.covers(project)
            && match &news.about {
                About::Alert { rule, to, by_news } => {
                    self.wants(rule)
                        && !(*by_news && self.deployments)
                        && match to {
                            Audience::Everyone => true,
                            Audience::Without(other) => !self.wants(other),
                            Audience::Only(other) => self.wants(other),
                        }
                }
                About::Deployment => self.deployments,
                About::Approval => self.approvals,
            }
    }

    /// `facts` as this channel gets them; `home`: the workspace's first page in the console.
    fn messages(&self, facts: Vec<Fact>, home: impl Fn(&Workspace) -> String) -> Vec<Message> {
        if self.kind == "webhook" || facts.len() <= SINGLE {
            return facts.into_iter().map(Message::one).collect();
        }
        let Some(first) = facts.first() else { return Vec::new() };
        // Where all of them are listed.
        let url = if facts.iter().all(|f| f.url == first.url) {
            first.url.clone()
        } else if let Some(alert) = facts.iter().find(|f| f.alert.is_some()) {
            alert.url.clone()
        } else {
            home(&first.workspace)
        };
        vec![Message::together(facts, url)]
    }
}

/// A page of a workspace in the console.
pub fn link(config: &Config, slug: &str, page: &str) -> String {
    format!("{}/w/{slug}{page}", config.public_dashboard_url.trim_end_matches('/'))
}

/// Writes down what the channels hear of `changes` and `others`; how many messages that makes. The
/// caller's transaction decides whether it is true, and wakes the queue when it is over.
pub async fn tell(
    conn: &mut PgConnection,
    config: &Config,
    changes: &[Change],
    others: Vec<News>,
) -> Result<usize, sqlx::Error> {
    let mut news = alerts(conn, config, changes).await?;
    news.extend(others);
    if news.is_empty() {
        return Ok(0);
    }
    let mut workspaces: Vec<Uuid> = news.iter().map(|n| n.fact.workspace.id).collect();
    workspaces.sort_unstable();
    workspaces.dedup();
    let listeners: Vec<Listener> = sqlx::query_as(
        "SELECT id, workspace_id, type, rules, project_ids, deployments, approvals FROM alert_channels \
          WHERE workspace_id = ANY($1) AND enabled AND status <> 'pending' ORDER BY id",
    )
    .bind(&workspaces)
    .fetch_all(&mut *conn)
    .await?;
    let home = |workspace: &Workspace| link(config, &workspace.slug, "");
    let mut messages = Vec::new();
    for listener in &listeners {
        let facts: Vec<Fact> = news.iter().filter(|n| listener.hears(n)).map(|n| n.fact.clone()).collect();
        messages.extend(listener.messages(facts, home).into_iter().map(|m| (listener.id, m)));
    }
    queue::put(conn, &messages).await?;
    Ok(messages.len())
}

#[derive(sqlx::FromRow)]
struct AlertRow {
    id: Uuid,
    rule: String,
    target_type: String,
    target_id: String,
    target_name: String,
    summary: String,
    started_at: OffsetDateTime,
    resolved_at: Option<OffsetDateTime>,
    workspace_id: Uuid,
    workspace_slug: String,
    workspace_name: String,
    project_id: Option<Uuid>,
    project_name: Option<String>,
    environment_id: Option<Uuid>,
    environment_name: Option<String>,
    by_news: bool,
}

const ALERTS: &str = "\
SELECT a.id, a.rule, a.target_type, a.target_id, a.target_name, a.summary, a.started_at, a.resolved_at,
       w.id AS workspace_id, w.slug AS workspace_slug, w.name AS workspace_name,
       p.id AS project_id, p.name AS project_name, e.id AS environment_id, e.name AS environment_name,
       CASE WHEN a.rule = 'deploy_failed' AND a.resolved_at IS NOT NULL
            THEN coalesce((SELECT d.status = 'ready' AND d.source_kind IS DISTINCT FROM 'restart'
                                  AND d.finished_at > now() - interval '1 hour'
                             FROM deployments d
                            WHERE d.environment_id = a.environment_id AND d.status IN ('ready', 'failed')
                            ORDER BY d.id DESC LIMIT 1), false)
            ELSE false END AS by_news
  FROM alerts a
  JOIN workspaces w ON w.id = a.workspace_id
  LEFT JOIN projects p ON p.id = a.project_id
  LEFT JOIN environments e ON e.id = a.environment_id
 WHERE a.id = ANY($1)";

/// The alerts of `changes`, in their order: what the row holds, never a secret, a variable or a log
/// line.
async fn alerts(conn: &mut PgConnection, config: &Config, changes: &[Change]) -> Result<Vec<News>, sqlx::Error> {
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = changes.iter().map(|c| c.alert_id).collect();
    let rows: Vec<AlertRow> = sqlx::query_as(ALERTS).bind(&ids).fetch_all(conn).await?;
    let now = OffsetDateTime::now_utc();
    let news = |change: &Change| {
        let a = rows.iter().find(|a| a.id == change.alert_id)?;
        let target = AlertTarget { kind: a.target_type.clone(), id: a.target_id.clone(), name: a.target_name.clone() };
        let alert =
            Alert { id: a.id, rule: a.rule.clone(), target, started_at: a.started_at, resolved_at: a.resolved_at };
        let fact = Fact {
            kind: if a.resolved_at.is_some() { Kind::Resolved } else { Kind::Firing },
            created_at: now,
            text: a.summary.clone(),
            url: link(config, &a.workspace_slug, "/alerts"),
            workspace: Workspace { id: a.workspace_id, slug: a.workspace_slug.clone(), name: a.workspace_name.clone() },
            project: Named::of(a.project_id, a.project_name.clone()),
            environment: Named::of(a.environment_id, a.environment_name.clone()),
            alert: Some(alert),
            deployment: None,
            approval: None,
        };
        Some(News { fact, about: About::Alert { rule: a.rule.clone(), to: change.to, by_news: a.by_news } })
    };
    Ok(changes.iter().filter_map(news).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(kind: &str) -> Listener {
        Listener {
            id: Uuid::nil(),
            workspace_id: Uuid::nil(),
            kind: kind.into(),
            rules: None,
            project_ids: None,
            deployments: false,
            approvals: false,
        }
    }

    fn news(rule: &str, to: Audience, project: Option<Uuid>) -> News {
        let fact = Fact {
            kind: Kind::Firing,
            created_at: OffsetDateTime::UNIX_EPOCH,
            text: rule.into(),
            url: "https://console.example.com/w/acme/alerts".into(),
            workspace: Workspace { id: Uuid::nil(), slug: "acme".into(), name: "Acme".into() },
            project: project.map(|id| Named { id, name: "Storefront".into() }),
            environment: None,
            alert: None,
            deployment: None,
            approval: None,
        };
        News { fact, about: About::Alert { rule: rule.into(), to, by_news: false } }
    }

    #[test]
    fn channels_choose_rules_and_projects() {
        let ours = Uuid::now_v7();
        let mut l = listener("email");
        let hears = |l: &Listener, rule: &str, project| l.hears(&news(rule, Audience::Everyone, project));
        assert!(hears(&l, "deploy_failed", Some(ours)));
        l.rules = Some(vec!["crash_loop".into()]);
        assert!(!hears(&l, "deploy_failed", Some(ours)) && hears(&l, "crash_loop", Some(ours)));
        l.rules = None;
        l.project_ids = Some(vec![Uuid::now_v7()]);
        assert!(!hears(&l, "deploy_failed", Some(ours)));
        assert!(hears(&l, "ledger_integrity_failed", None), "it belongs to no project");
        l.project_ids = Some(vec![ours]);
        assert!(hears(&l, "deploy_failed", Some(ours)));
        l.workspace_id = ours;
        assert!(!hears(&l, "deploy_failed", Some(ours)), "another workspace's");

        // One fault that fires two rules.
        let without = news("database_failed", Audience::Without("sign_in_unavailable"), None);
        let only = news("database_failed", Audience::Only("sign_in_unavailable"), None);
        let mut l = listener("email");
        assert!(!l.hears(&without) && l.hears(&only));
        l.rules = Some(vec!["database_failed".into()]);
        assert!(l.hears(&without) && !l.hears(&only));
    }

    /// News comes to those who asked for it, whatever rules they chose, and ends the alert before it.
    #[test]
    fn news_is_for_those_who_asked() {
        let ours = Uuid::now_v7();
        let of = |about: About| News { about, ..news("", Audience::Everyone, Some(ours)) };
        let mut l = listener("discord");
        l.rules = Some(Vec::new());
        assert!(!l.hears(&of(About::Deployment)) && !l.hears(&of(About::Approval)));
        l.deployments = true;
        assert!(l.hears(&of(About::Deployment)) && !l.hears(&of(About::Approval)));
        l.approvals = true;
        assert!(l.hears(&of(About::Approval)));
        l.project_ids = Some(vec![Uuid::now_v7()]);
        assert!(!l.hears(&of(About::Deployment)) && !l.hears(&of(About::Approval)));

        let over = || About::Alert { rule: "deploy_failed".into(), to: Audience::Everyone, by_news: true };
        let mut l = listener("discord");
        assert!(l.hears(&of(over())));
        l.deployments = true;
        assert!(!l.hears(&of(over())), "the deployment says it");
    }

    /// A program gets one after the other, everybody else one message when there are many.
    #[test]
    fn many_are_one_message_for_people() {
        let messages = |kind: &str, n: usize| {
            let facts = vec![news("crash_loop", Audience::Everyone, None).fact; n];
            listener(kind).messages(facts, |w| w.slug.clone()).len()
        };
        assert_eq!([messages("slack", 5), messages("slack", 6)], [5, 1]);
        assert_eq!([messages("webhook", 0), messages("webhook", 40)], [0, 40]);
    }
}
