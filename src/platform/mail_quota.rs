//! Auth mail through the instance's sender, per workspace and hour (prd.md "Cloud plans";
//! auth.md "Email"). With platform billing on, a workspace without its own SMTP may send
//! `INSTANCE_MAIL_PER_HOUR` sign-in and verification emails an hour through Oxarium's
//! sender (`free,paid`, 30 and 300 by default; `0` is no limit; enterprise has none). Over
//! it, the email is not sent: the request answers `429 mail_quota_exceeded`, and the
//! workspace's owners get one email per hour telling them to add their own SMTP.
//!
//! The count is in Postgres (`instance_mail_hours`), so it holds across replicas. It only
//! counts emails allowed; refusals are counted apart.

use serde_json::json;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::lang::pick;
use crate::mailer::{Mail, Priority};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Emails an hour through the instance's sender; `0`: no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailQuota {
    pub free: u32,
    pub paid: u32,
}

impl Default for MailQuota {
    fn default() -> Self {
        Self { free: 30, paid: 300 }
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> MailQuota {
    let Some(raw) = get("INSTANCE_MAIL_PER_HOUR").map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) else {
        return MailQuota::default();
    };
    let parsed = raw.split_once(',').and_then(|(f, p)| Some((f.trim().parse().ok()?, p.trim().parse().ok()?)));
    match parsed {
        Some((free, paid)) if free <= 100_000 && paid <= 100_000 => MailQuota { free, paid },
        _ => {
            errors.push("INSTANCE_MAIL_PER_HOUR must be two whole numbers, free,paid (0: no limit)".into());
            MailQuota::default()
        }
    }
}

/// The hourly limit of `plan`; `None`: no limit.
fn limit_of(quota: MailQuota, plan: &str, paid: bool) -> Option<u32> {
    let n = match (plan, paid) {
        ("enterprise", _) => 0,
        (_, true) => quota.paid,
        (_, false) => quota.free,
    };
    (n > 0).then_some(n)
}

fn refused_text(limit: u32) -> String {
    pick(
        format!(
            "This app has sent its {limit} sign-in emails for this hour through the shared sender, so no email was sent. Try again later; the app's owner can add their own SMTP to lift this limit."
        ),
        format!(
            "Aplikasi ini sudah mengirim {limit} email masuk dalam satu jam ini lewat pengirim bersama, jadi email tidak dikirim. Coba lagi nanti; pemilik aplikasi bisa memasang SMTP sendiri agar batas ini tidak berlaku."
        ),
    )
}

/// Counts one auth email of `workspace_id` through the instance's sender, or refuses it
/// (`429 mail_quota_exceeded`) when the hour's limit is reached. Call it only when the
/// instance's sender is the one used.
pub async fn take(state: &AppState, workspace_id: Uuid) -> AppResult<()> {
    if !state.config.platform.enabled {
        return Ok(());
    }
    let limits = crate::platform::limits::of(state, &state.db, workspace_id).await?;
    // The platform's own workspace is not limited (`None`).
    let Some(limit) = limits.and_then(|l| limit_of(state.config.instance_mail, &l.plan, l.paid)) else {
        return Ok(());
    };
    let counted: Option<i32> = sqlx::query_scalar(
        "INSERT INTO instance_mail_hours (workspace_id, hour, sent) VALUES ($1, date_trunc('hour', now()), 1) \
         ON CONFLICT (workspace_id, hour) DO UPDATE SET sent = instance_mail_hours.sent + 1 \
           WHERE instance_mail_hours.sent < $2 \
         RETURNING sent",
    )
    .bind(workspace_id)
    .bind(i32::try_from(limit).unwrap_or(i32::MAX))
    .fetch_optional(&state.db)
    .await?;
    if counted.is_some() {
        return Ok(());
    }
    let first: Option<bool> = sqlx::query_scalar(
        "UPDATE instance_mail_hours SET refused = refused + 1, alerted_at = COALESCE(alerted_at, now()) \
          WHERE workspace_id = $1 AND hour = date_trunc('hour', now()) \
         RETURNING alerted_at = now()",
    )
    .bind(workspace_id)
    .fetch_optional(&state.db)
    .await?;
    if first == Some(true) {
        tracing::warn!(%workspace_id, limit, "instance mail quota reached");
        let state = state.clone();
        tokio::spawn(async move { alert_owners(&state, workspace_id, limit).await });
    }
    Err(AppError::mail_quota(refused_text(limit)))
}

/// Once an hour: an audit event and an email to the workspace's owners.
async fn alert_owners(state: &AppState, workspace_id: Uuid, limit: u32) {
    let ctx = AuditCtx::system();
    let event = ctx.event(Some(workspace_id), "auth.mail_quota_reached").meta(json!({ "limit_per_hour": limit }));
    if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
        tracing::warn!(%workspace_id, error = %err, "auth.mail_quota_reached not recorded");
    }
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let found: Result<(String, Vec<String>), sqlx::Error> = async {
        let name: String = sqlx::query_scalar("SELECT name FROM workspaces WHERE id = $1")
            .bind(workspace_id)
            .fetch_one(&state.db)
            .await?;
        let owners = crate::repo::databases::workspace_owner_emails(&state.db, workspace_id).await?;
        Ok((name, owners))
    }
    .await;
    let (name, owners) = match found {
        Ok(found) => found,
        Err(err) => {
            tracing::warn!(%workspace_id, error = %err, "mail quota alert: owners not found");
            return;
        }
    };
    let (subject, paragraphs) = alert_text(&name, limit, &state.config.public_dashboard_url);
    for to in owners {
        let mail = Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to,
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: format!(
                "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
                paragraphs.iter().map(|p| format!("<p>{}</p>", escape(p))).collect::<String>()
            ),
        };
        if state.mailer.send(mail, Priority::Notice).is_err() {
            tracing::warn!(%workspace_id, "mail quota alert not queued");
        }
    }
}

/// The owners' alert, in English then Indonesian (the owner's language is not known here).
pub fn alert_text(workspace: &str, limit: u32, console: &str) -> (String, Vec<String>) {
    (
        format!("{workspace}: sign-in emails paused for this hour / email masuk dijeda"),
        vec![
            format!(
                "Your workspace {workspace} has sent {limit} sign-in emails this hour through Oxarium's shared sender, \
                 the most its plan allows. Further sign-in emails are not sent until the next hour, so some of your \
                 users cannot sign in by email right now."
            ),
            format!(
                "Add your own SMTP (Authentication settings in the console, {console}) to send without this limit, \
                 or upgrade to Pro for a higher one."
            ),
            format!(
                "Workspace {workspace} sudah mengirim {limit} email masuk dalam satu jam ini lewat pengirim bersama \
                 Oxarium, batas maksimal paketnya. Email masuk berikutnya tidak dikirim sampai jam berikutnya. \
                 Pasang SMTP sendiri (pengaturan Authentication di console) agar tidak dibatasi, atau tingkatkan ke Pro."
            ),
        ],
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Old hours (kept two days for support questions).
pub async fn cleanup(db: &crate::pool::Db) -> Result<u64, sqlx::Error> {
    let done =
        sqlx::query("DELETE FROM instance_mail_hours WHERE hour < now() - interval '2 days'").execute(db).await?;
    Ok(done.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_by_plan() {
        let q = MailQuota::default();
        assert_eq!(limit_of(q, "free", false), Some(30));
        assert_eq!(limit_of(q, "pro", true), Some(300));
        assert_eq!(limit_of(q, "enterprise", true), None);
        assert_eq!(limit_of(MailQuota { free: 0, paid: 300 }, "free", false), None, "0: no limit");
    }

    #[test]
    fn the_setting_is_free_comma_paid() {
        let get = |v: &'static str| move |k: &str| (k == "INSTANCE_MAIL_PER_HOUR").then(|| v.to_owned());
        let mut errors = Vec::new();
        assert_eq!(parse(&get("5, 50"), &mut errors), MailQuota { free: 5, paid: 50 });
        assert_eq!(parse(&get("5"), &mut errors), MailQuota::default());
        assert_eq!(errors.len(), 1);
    }
}
