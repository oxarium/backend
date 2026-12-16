//! Digests (contract insights.md "Digests"): a project's main numbers, daily or weekly, by
//! email to the members it names and, optionally, to a Telegram chat.
//!
//! - **When:** from 08:00 in the project's time zone, the day after (daily) or on Monday for
//!   the ISO week before (weekly). `analytics_digest_runs (project_id, period)` makes it once.
//! - **Mail:** the workspace's own SMTP when it has one, else the instance's sender, counted
//!   against `INSTANCE_MAIL_PER_HOUR`. Over the quota, or with the shard down, the run waits an
//!   hour; after 24 h it is skipped.

use std::time::Duration;

use hyper::body::Bytes;
use serde_json::{Value, json};
use time::{Date, Weekday};
use uuid::Uuid;

use crate::analytics::forward;
use crate::error::{AppError, AppResult};
use crate::principal::{AccountPrincipal, Caller};
use crate::state::AppState;

const TIMEOUT: Duration = Duration::from_secs(30);

/// Queues due runs, then sends pending ones (the minute job).
pub async fn tick(state: &AppState) {
    if state.analytics.forwarder(state.config.analytics_v2.as_ref()).is_none() {
        return;
    }
    let queued = sqlx::query(
        "INSERT INTO analytics_digest_runs (project_id, period) \
         SELECT project_id, CASE WHEN digest_schedule = 'daily' \
                    THEN to_char((now() AT TIME ZONE time_zone)::date - 1, 'YYYY-MM-DD') \
                    ELSE to_char((now() AT TIME ZONE time_zone)::date - 7, 'IYYY-\"W\"IW') END \
           FROM analytics_settings \
          WHERE enabled AND digest_schedule <> 'off' AND extract(hour FROM now() AT TIME ZONE time_zone) >= 8 \
            AND (digest_schedule = 'daily' OR extract(isodow FROM now() AT TIME ZONE time_zone) = 1) \
         ON CONFLICT DO NOTHING",
    )
    .execute(&state.db)
    .await;
    if let Err(err) = queued {
        return tracing::warn!(error = %err, "analytics digests not queued");
    }
    let _ = sqlx::query(
        "UPDATE analytics_digest_runs SET status = 'skipped' WHERE status = 'pending' AND created_at < now() - interval '24 hours'",
    )
    .execute(&state.db)
    .await;
    let due: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT project_id, period FROM analytics_digest_runs WHERE status = 'pending' \
          AND created_at + make_interval(hours => tries) <= now() ORDER BY created_at LIMIT 20",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for (project_id, period) in due {
        let result = send(state, project_id, &period, None).await;
        let (status, error) = match &result {
            Ok(()) => ("sent", None),
            Err(err) => ("pending", Some(err.to_string())),
        };
        if let Some(e) = &error {
            tracing::warn!(project = %project_id, period, error = %e, "analytics digest waits an hour");
        }
        let _ = sqlx::query(
            "UPDATE analytics_digest_runs SET status = $3, tries = tries + 1, last_error = left($4, 500), \
                    sent_at = CASE WHEN $3 = 'sent' THEN now() END WHERE project_id = $1 AND period = $2",
        )
        .bind(project_id)
        .bind(&period)
        .bind(status)
        .bind(error)
        .execute(&state.db)
        .await;
    }
}

/// `2026-12-14` or `2026-W51` → the first and last day.
pub fn period_days(period: &str) -> Option<(Date, Date)> {
    if let Some((y, w)) = period.split_once("-W") {
        let monday = Date::from_iso_week_date(y.parse().ok()?, w.parse().ok()?, Weekday::Monday).ok()?;
        return Some((monday, monday + time::Duration::days(6)));
    }
    let day = Date::parse(period, time::macros::format_description!("[year]-[month]-[day]")).ok()?;
    Some((day, day))
}

/// `POST /v1/projects/{id}/analytics/v2/settings/digest/test`: yesterday's digest, now, to the
/// caller only.
pub async fn test(state: &AppState, caller: &Caller, account: &AccountPrincipal, project_id: Uuid) -> AppResult<Value> {
    crate::service::analytics::ensure_enabled(state)?;
    let (project, access) = crate::service::projects::project_access(state, caller, project_id).await?;
    access.require_in_project(crate::policy::Action::AnalyticsDelivery, project.id)?;
    let yesterday = (time::OffsetDateTime::now_utc().date() - time::Duration::days(1)).to_string();
    send(state, project.id, &yesterday, Some(&account.email)).await?;
    Ok(json!({ "sent_to": account.email, "period": yesterday }))
}

#[derive(sqlx::FromRow)]
struct Project {
    workspace_id: Uuid,
    name: String,
    time_zone: String,
    #[sqlx(rename = "digest_member_ids")]
    members: Vec<Uuid>,
    #[sqlx(rename = "digest_telegram_chat_id")]
    chat: Option<String>,
    #[sqlx(rename = "digest_telegram_key_id")]
    key_id: Option<String>,
    #[sqlx(rename = "digest_telegram_sealed")]
    sealed: Option<Vec<u8>>,
}

async fn ask(state: &AppState, environment_id: Uuid, kind: &str, body: Value) -> AppResult<Value> {
    let forward = state
        .analytics
        .forwarder(state.config.analytics_v2.as_ref())
        .ok_or_else(|| AppError::not_supported("analytics v2"))?;
    let shard = forward
        .map
        .resolve(&state.db, &state.keyring, environment_id)
        .await?
        .ok_or_else(|| AppError::analytics_unavailable(60))?;
    let body = Bytes::from(body.to_string());
    let got =
        forward::call(&shard, &format!("/internal/v1/query/{kind}"), "application/json", None, Some(body), TIMEOUT)
            .await
            .map_err(|_| AppError::analytics_unavailable(60))?;
    if !got.status.is_success() {
        return Err(AppError::analytics_unavailable(60));
    }
    serde_json::from_slice(&got.body).map_err(AppError::internal)
}

fn number(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

/// `1234 (+12%)`.
fn with_change(now: &Value, before: &Value) -> String {
    let (n, b) = (number(now), number(before));
    let shown = if n.fract() == 0.0 { format!("{n}") } else { format!("{n:.2}") };
    if b == 0.0 {
        return shown;
    }
    let pct = (n - b) / b * 100.0;
    format!("{shown} ({}{pct:.0}%)", if pct >= 0.0 { "+" } else { "" })
}

/// The digest's text: one block per production environment.
async fn content(state: &AppState, project_id: Uuid, p: &Project, from: Date, to: Date) -> AppResult<Vec<String>> {
    let envs: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, name FROM environments WHERE project_id = $1 AND kind = 'production' ORDER BY created_at",
    )
    .bind(project_id)
    .fetch_all(&state.db)
    .await?;
    let period = if from == to { from.to_string() } else { format!("{from} to {to}") };
    let mut lines = vec![format!("{}: analytics for {period}.", p.name)];
    for (env, name) in envs {
        let range = json!({ "from": from.to_string(), "to": to.to_string() });
        let base =
            json!({ "environment_id": env, "time_zone": p.time_zone, "range": range, "compare": "previous_period" });
        let o = ask(state, env, "overview", base.clone()).await?;
        let (t, c) = (&o["totals"], &o["compare"]["totals"]);
        let mut block = vec![format!("{name}:")];
        for (key, label) in [
            ("visitors", "Visitors"),
            ("sessions", "Sessions"),
            ("pageviews", "Page views"),
            ("bounce_rate", "Bounce rate"),
        ] {
            block.push(format!("{label}: {}", with_change(&t[key], &c[key])));
        }
        let mut money = base.clone();
        money["metrics"] = json!(["purchases", "revenue"]);
        money["dimensions"] = json!(["currency"]);
        let m = ask(state, env, "query", money).await?;
        for row in m["rows"].as_array().into_iter().flatten().filter(|r| r["currency"].is_string()) {
            block.push(format!(
                "Purchases in {}: {}, revenue {} (minor units)",
                row["currency"].as_str().unwrap_or_default(),
                number(&row["purchases"]),
                number(&row["revenue"])
            ));
        }
        for row in o["events"].as_array().into_iter().flatten().take(5) {
            block.push(format!("Goal {}: {}", row["goal"].as_str().unwrap_or("?"), number(&row["events"])));
        }
        for (key, dim, label) in [
            ("pages", "path", "Top pages"),
            ("sources", "referrer_source", "Top sources"),
            ("campaigns", "utm_campaign", "Top campaigns"),
        ] {
            let top: Vec<String> = o[key]
                .as_array()
                .into_iter()
                .flatten()
                .take(5)
                .map(|r| format!("{} ({})", r[dim].as_str().unwrap_or("(none)"), number(&r["visitors"])))
                .collect();
            if !top.is_empty() {
                block.push(format!("{label}: {}", top.join(", ")));
            }
        }
        let mut vitals = base;
        vitals["metrics"] = json!(["lcp_p75", "inp_p75", "cls_p75"]);
        let v = ask(state, env, "query", vitals).await?;
        for (key, label) in [("lcp_p75", "LCP"), ("inp_p75", "INP"), ("cls_p75", "CLS")] {
            let (n, b) = (number(&v["totals"][key]), number(&v["compare"]["totals"][key]));
            if b > 0.0 && n > b * 1.1 {
                block.push(format!(
                    "{label} p75 got worse: {} (was {b})",
                    with_change(&v["totals"][key], &v["compare"]["totals"][key])
                ));
            }
        }
        lines.push(block.join("\n"));
    }
    Ok(lines)
}

async fn project(state: &AppState, project_id: Uuid) -> AppResult<Project> {
    let row: Option<Project> = sqlx::query_as(
        "SELECT p.workspace_id, p.name, s.time_zone, s.digest_member_ids, s.digest_telegram_chat_id, \
                s.digest_telegram_key_id, s.digest_telegram_sealed \
           FROM projects p JOIN analytics_settings s ON s.project_id = p.id WHERE p.id = $1",
    )
    .bind(project_id)
    .fetch_optional(&state.db)
    .await?;
    row.ok_or_else(AppError::not_found)
}

/// Builds and sends one digest; `only`: to this address alone (the test), no Telegram.
async fn send(state: &AppState, project_id: Uuid, period: &str, only: Option<&str>) -> AppResult<()> {
    let p = project(state, project_id).await?;
    let (from, to) = period_days(period).ok_or_else(|| AppError::internal("a digest period"))?;
    let lines = content(state, project_id, &p, from, to).await?;
    let subject = format!(
        "{}: analytics for {}",
        p.name,
        if from == to { from.to_string() } else { format!("the week of {from}") }
    );
    let to_list: Vec<String> = match only {
        Some(addr) => vec![addr.to_owned()],
        None => {
            sqlx::query_scalar(
                "SELECT a.email FROM accounts a JOIN memberships m ON m.account_id = a.id \
              WHERE m.workspace_id = $1 AND a.id = ANY($2) AND a.deleted_at IS NULL ORDER BY a.email",
            )
            .bind(p.workspace_id)
            .bind(&p.members)
            .fetch_all(&state.db)
            .await?
        }
    };
    let settings = crate::repo::enduser::settings(&state.db, p.workspace_id).await?;
    if !to_list.is_empty() {
        let sender = crate::enduser::mail::sender_for(state, p.workspace_id, settings.as_ref())
            .ok_or_else(|| AppError::not_supported("email"))?;
        let paragraphs: Vec<&str> = lines.iter().map(String::as_str).collect();
        for to in &to_list {
            // The instance's sender counts against the workspace's hourly quota.
            if sender.instance {
                crate::platform::mail_quota::take(state, p.workspace_id).await?;
            }
            let mail = crate::enduser::mail::plain_mail(&sender, to, subject.clone(), &paragraphs, None);
            if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
                return Err(AppError::internal("the mail queue is full"));
            }
        }
    }
    if only.is_none()
        && let (Some(chat), Some(key_id), Some(sealed)) = (&p.chat, &p.key_id, &p.sealed)
    {
        let token = crate::service::analytics_delivery::telegram_of(state, project_id)(key_id, sealed)?;
        let api_url =
            state.config.telegram.as_ref().map_or_else(|| "https://api.telegram.org".to_owned(), |t| t.api_url.clone());
        let cfg =
            crate::alerts::telegram::TelegramConfig { token, username: String::new(), api_url, webhook_secret: None };
        let chat_id: i64 = chat.parse().map_err(AppError::internal)?;
        let text = format!("{subject}\n\n{}", lines[1..].join("\n\n"));
        crate::alerts::telegram::send_message(state, &cfg, chat_id, &text)
            .await
            .map_err(|e| AppError::internal(format!("telegram: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn periods() {
        let d = |s: &str| Date::parse(s, time::macros::format_description!("[year]-[month]-[day]")).ok();
        assert_eq!(period_days("2026-12-14"), d("2026-12-14").zip(d("2026-12-14")));
        assert_eq!(period_days("2026-W51"), d("2026-12-14").zip(d("2026-12-20")));
        assert_eq!(period_days("nope"), None);
        assert_eq!(with_change(&json!(110), &json!(100)), "110 (+10%)");
        assert_eq!(with_change(&json!(5), &json!(0)), "5");
    }
}
