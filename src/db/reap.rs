//! Unused free databases are archived (YouTube #44, database.md
//! "Lifecycle"). Free project databases only, never paid tiers or a
//! Workspace DB, and only with backup storage (an archive is restored from
//! it).
//!
//! From the maintenance job: a database nobody used (no client connection
//! for `DB_REAP_UNUSED_DAYS` since it was created, or none for
//! `DB_REAP_IDLE_DAYS`) gets a warning first: `reap_at` = now + grace, an
//! audit event and an email to the workspace owners. A client connection
//! before `reap_at` clears it. At `reap_at` the controller's `archive`
//! operation takes a final backup, stops the instance cleanly and removes
//! it; the database is `archived` until someone unarchives it.

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::AppResult;
use crate::mailer::{Mail, Priority};
use crate::repo;
use crate::repo::audit::Resource;
use crate::service::AuditCtx;
use crate::state::AppState;

/// Databases warned, archived or cleared per maintenance pass.
const BATCH: i64 = 20;

pub async fn run(state: &AppState) -> AppResult<()> {
    let mut reap = state.config.databases.reap;
    // Cloud: Free databases pause (archive) after the free tier's idle days, warned the
    // notice days before (prd.md "Cloud plans"); `DB_REAP_*` are self-host settings.
    if state.config.platform.enabled {
        match crate::platform::free::reap_days(&state.config.platform.free) {
            Some((unused, idle, grace)) => {
                reap.unused_days = unused;
                reap.idle_days = idle;
                reap.grace_days = grace;
            }
            None => return Ok(()),
        }
    }
    if reap.unused_days == 0 || state.config.databases.backup.is_none() {
        return Ok(());
    }
    let grace = i32::try_from(reap.grace_days).unwrap_or(7);
    let audit = AuditCtx::system();
    let mut started = false;
    for due in repo::databases::reap_due(&state.db, grace, BATCH).await? {
        let mut tx = state.db.begin().await?;
        let Some(row) = repo::databases::lock_one(&mut tx, due.id).await? else { continue };
        if row.status != "ready" || row.op.is_some() || row.reap_at.is_none() {
            continue;
        }
        let event = |action: &'static str| {
            let mut event =
                audit.event(due.workspace_id, action).resource(Resource::new("database", due.id, &due.db_ref));
            if let Some(project_id) = due.project_id {
                event = event.project(project_id);
            }
            event
        };
        if due.used {
            repo::databases::clear_reap(&mut *tx, due.id).await?;
            repo::audit::insert(
                &mut *tx,
                &event("database.reap_canceled").meta(json!({ "reap_at": rfc3339(due.reap_at) })),
            )
            .await?;
        } else {
            repo::databases::set_op(&mut *tx, due.id, "ready", Some("archive"), Some(&json!({ "phase": "backup" })))
                .await?;
            repo::fleet::notify_scheduler(&mut tx).await?;
            started = true;
        }
        tx.commit().await?;
    }
    if started {
        state.fleet.kick_scheduler();
    }

    let unused = i32::try_from(reap.unused_days).unwrap_or(14);
    let idle = i32::try_from(reap.idle_days).unwrap_or(60);
    for c in repo::databases::reap_candidates(&state.db, unused, idle, BATCH).await? {
        let reap_at = OffsetDateTime::now_utc() + time::Duration::days(i64::from(reap.grace_days));
        let reason = if c.last_client_at.is_some() { "idle" } else { "never_used" };
        let mut tx = state.db.begin().await?;
        if !repo::databases::set_reap_at(&mut *tx, c.id, reap_at).await? {
            continue;
        }
        let mut event = audit
            .event(c.workspace_id, "database.reap_warning")
            .resource(Resource::new("database", c.id, &c.db_ref))
            .meta(json!({ "reason": reason, "reap_at": rfc3339(reap_at), "last_client_at": c.last_client_at.map(rfc3339) }));
        if let Some(project_id) = c.project_id {
            event = event.project(project_id);
        }
        repo::audit::insert(&mut *tx, &event).await?;
        let owners = match c.workspace_id {
            Some(ws) => repo::databases::workspace_owner_emails(&mut *tx, ws).await?,
            None => Vec::new(),
        };
        tx.commit().await?;
        warn_owners(state, &owners, &c.db_ref, reason, reap_at, c.id);
    }
    Ok(())
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

/// The warning email, from the instance's sender; without one the audit
/// event is the only notice.
fn warn_owners(state: &AppState, owners: &[String], db_ref: &str, reason: &str, reap_at: OffsetDateTime, id: Uuid) {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let date = rfc3339(reap_at);
    let (subject, paragraphs) = warning_text(db_ref, reason, &date);
    for to in owners {
        let mail = Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to: to.clone(),
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: format!(
                "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
                paragraphs.iter().map(|p| format!("<p>{}</p>", escape(p))).collect::<String>()
            ),
        };
        if state.mailer.send(mail, Priority::Notice).is_err() {
            tracing::warn!(database_id = %id, "archive warning not queued");
        }
    }
}

pub fn warning_text(db_ref: &str, reason: &str, date: &str) -> (String, Vec<String>) {
    let why = if reason == "never_used" {
        "No client has connected to it since it was created."
    } else {
        "No client has connected to it for a long time."
    };
    (
        format!("Your free database {db_ref} will be archived"),
        vec![
            format!("Your free database {db_ref} will be archived on {date} (UTC). {why}"),
            "Archiving takes a final backup and frees its server. Its name, roles and passwords stay, \
             and you can bring it back from the console at any time (unarchive), which restores the backup."
                .to_owned(),
            "To keep it running, connect to it once before that date.".to_owned(),
        ],
    )
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_warning_names_the_database_the_date_and_the_way_out() {
        let (subject, body) = warning_text("k3x9p2m7q4r8tz", "never_used", "2026-12-20T10:00:00Z");
        assert_eq!(subject, "Your free database k3x9p2m7q4r8tz will be archived");
        assert!(body[0].contains("2026-12-20T10:00:00Z") && body[0].contains("since it was created"));
        assert!(body.iter().any(|p| p.contains("unarchive")));
        assert!(warning_text("x", "idle", "d").1[0].contains("for a long time"));
        assert_eq!(escape("<a & \"b\">"), "&lt;a &amp; &quot;b&quot;&gt;");
    }
}
