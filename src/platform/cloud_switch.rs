//! `oxarium-backend cloud-switch [--dry-run]` (cloud-operations.md section 6): checks the
//! settings the cloud edition needs and names what is missing, then, once per installation,
//! puts every workspace made with platform billing off on `enterprise` before the restart.

use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::config::{Config, Edition};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// Blocks the switch.
    Missing,
    /// Allowed; read it.
    Note,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Note => "note",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub status: Status,
    pub check: &'static str,
    pub text: String,
}

fn line(status: Status, check: &'static str, text: impl Into<String>) -> Line {
    Line { status, check, text: text.into() }
}

pub fn blocked(lines: &[Line]) -> bool {
    lines.iter().any(|l| l.status == Status::Missing)
}

/// The settings checks, from the same variables the backend reads at start. `None` when the
/// backend would refuse them: its own messages are the lines then.
pub fn settings(lookup: &dyn Fn(&str) -> Option<String>) -> (Option<Config>, Vec<Line>) {
    let get = |name: &str| lookup(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let config = match Config::from_lookup(lookup) {
        Ok(config) => config,
        Err(err) => {
            let lines = err.0.into_iter().map(|e| line(Status::Missing, "Settings", e)).collect();
            return (None, lines);
        }
    };
    let mut lines = vec![line(Status::Ok, "Settings", "the backend accepts these settings")];
    lines.push(match config.console.edition {
        Edition::Cloud => line(Status::Ok, "OXARIUM_EDITION", "cloud"),
        Edition::SelfHost => line(Status::Missing, "OXARIUM_EDITION", "set OXARIUM_EDITION=cloud"),
    });
    lines.push(if config.platform.enabled {
        line(Status::Ok, "PLATFORM_BILLING", "on")
    } else {
        line(Status::Missing, "PLATFORM_BILLING", "set PLATFORM_BILLING=on")
    });
    lines.push(match (get("MAIL_SMTP_URL"), &config.auth.mail_from) {
        (Some(_), Some(from)) => line(Status::Ok, "Mail sender", format!("SMTP, from {from}")),
        (None, _) if config.auth.mail_dir.is_some() => line(
            Status::Missing,
            "Mail sender",
            "only MAIL_DIR is set: mail is written to files, nobody receives it. Set MAIL_SMTP_URL and MAIL_FROM",
        ),
        _ => line(
            Status::Missing,
            "Mail sender",
            "set MAIL_SMTP_URL and MAIL_FROM: without them there are no sign-in links, invitations or receipts",
        ),
    });
    lines.push(if !config.public_dashboard_url.starts_with("https://") {
        line(Status::Missing, "Console address", "PUBLIC_DASHBOARD_URL must start with https://")
    } else if !config.cookie_secure {
        line(Status::Missing, "Console address", "set COOKIE_SECURE=true")
    } else {
        line(Status::Ok, "Console address", config.public_dashboard_url.clone())
    });
    lines.push(match &config.databases.backup {
        None => line(
            Status::Missing,
            "Object storage",
            "set the BACKUP_S3_* settings: transfer proofs, backups and exports are kept there",
        ),
        Some(s3) if !s3.endpoint.starts_with("https://") => {
            line(Status::Missing, "Object storage", "BACKUP_S3_ENDPOINT must start with https://")
        }
        Some(s3) => line(Status::Ok, "Object storage", format!("bucket {}", s3.bucket)),
    });
    lines.push(if config.operator_telegram.is_some() {
        line(Status::Ok, "Operator Telegram", "bot and chat set")
    } else {
        line(
            Status::Missing,
            "Operator Telegram",
            "set TELEGRAM_BOT_TOKEN_FILE (or TELEGRAM_BOT_TOKEN) and TELEGRAM_CHAT_ID: transfers waiting for review are announced there",
        )
    });
    let seller = &config.platform.seller;
    lines.push(match (get("PLATFORM_LEGAL_NAME"), &seller.address) {
        (Some(_), Some(_)) => line(Status::Ok, "Seller", seller.name.clone()),
        (None, _) => line(Status::Missing, "Seller", "set PLATFORM_LEGAL_NAME: the seller on every invoice"),
        (Some(_), None) => line(Status::Missing, "Seller", "set PLATFORM_LEGAL_ADDRESS: invoices show it"),
    });
    if seller.tax_id.is_none() {
        lines.push(line(Status::Note, "Seller", "PLATFORM_TAX_ID is not set: invoices show no tax number"));
    }
    let mut ways = vec!["email links"];
    if config.console.github.is_some() {
        ways.push("GitHub");
    }
    if config.console.google.is_some() {
        ways.push("Google");
    }
    lines.push(line(Status::Note, "Sign-in", format!("console sign-in with {}", ways.join(", "))));
    lines.push(if config.console.open_signups {
        line(
            Status::Note,
            "Sign-ups",
            "CONSOLE_SIGNUPS=open: anyone may sign up. Keep invite_only until a test payment has gone through",
        )
    } else {
        line(Status::Ok, "Sign-ups", "invite_only")
    });
    (Some(config), lines)
}

/// The checks that read the control-plane database: billing projects and plan prices.
pub async fn database(db: &crate::pool::Db, config: &Config) -> Result<Vec<Line>, sqlx::Error> {
    let mut lines = Vec::new();
    let mut priced = Vec::new();
    for (currency, setting, named) in [
        ("IDR", "PLATFORM_BILLING_PROJECT", config.platform.billing_project.as_deref()),
        ("USD", "PLATFORM_BILLING_PROJECT_USD", config.platform.billing_project_usd.as_deref()),
    ] {
        let check = if currency == "IDR" { "Rupiah billing project" } else { "Dollar billing project" };
        let Some(named) = named else {
            lines.push(if currency == "IDR" {
                line(Status::Missing, check, format!("set {setting}=<workspace slug>/<project slug> (section 2)"))
            } else {
                line(Status::Note, check, format!("{setting} is not set: workspaces paying in US dollars can't pay"))
            });
            continue;
        };
        lines.push(billing_project(db, check, setting, named, currency).await?);
        priced.push(currency);
    }
    let prices: Option<(i64, i64)> =
        sqlx::query_as("SELECT price_idr, price_usd FROM platform_plans WHERE plan = 'pro'").fetch_optional(db).await?;
    let (idr, usd) = prices.unwrap_or((0, 0));
    let free: Vec<&str> = priced
        .iter()
        .copied()
        .filter(|c| match *c {
            "USD" => usd == 0,
            _ => idr == 0,
        })
        .collect();
    lines.push(if free.is_empty() {
        line(Status::Ok, "Plan prices", format!("Pro costs {idr} IDR and {usd} USD cents a month"))
    } else {
        line(
            Status::Missing,
            "Plan prices",
            format!("Pro costs 0 in {}: set its price on the admin console's Plans page", free.join(" and ")),
        )
    });
    Ok(lines)
}

async fn billing_project(
    db: &crate::pool::Db,
    check: &'static str,
    setting: &str,
    named: &str,
    currency: &str,
) -> Result<Line, sqlx::Error> {
    let found: Option<(Uuid, Uuid)> = match Uuid::parse_str(named) {
        Ok(id) => {
            sqlx::query_as("SELECT id, workspace_id FROM projects WHERE id = $1").bind(id).fetch_optional(db).await?
        }
        Err(_) => {
            let (workspace, project) = named.split_once('/').unwrap_or((named, ""));
            sqlx::query_as(
                "SELECT p.id, p.workspace_id FROM projects p JOIN workspaces w ON w.id = p.workspace_id \
                 WHERE w.slug = $1 AND p.slug = $2",
            )
            .bind(workspace)
            .bind(project)
            .fetch_optional(db)
            .await?
        }
    };
    let Some((project_id, workspace_id)) = found else {
        return Ok(line(Status::Missing, check, format!("{setting}={named} names no project")));
    };
    let settings: Option<(String, bool)> =
        sqlx::query_as("SELECT currency, allow_test_in_production FROM billing_settings WHERE project_id = $1")
            .bind(project_id)
            .fetch_optional(db)
            .await?;
    let (billed_in, allow_test) = settings.unwrap_or_else(|| ("IDR".to_owned(), false));
    if billed_in != currency {
        return Ok(line(
            Status::Missing,
            check,
            format!("{named} bills in {billed_in}: set its billing currency to {currency} (Billing → Settings)"),
        ));
    }
    // The project's own connection, or the workspace's default.
    let modes: Vec<String> = sqlx::query_scalar(
        "SELECT mode FROM billing_connections \
          WHERE (project_id = $1 OR (project_id IS NULL AND workspace_id = $2)) \
            AND provider = 'manual' AND enabled AND 'manual_transfer' = ANY (methods) \
            AND bank_name IS NOT NULL AND bank_account_number IS NOT NULL AND bank_account_holder IS NOT NULL",
    )
    .bind(project_id)
    .bind(workspace_id)
    .fetch_all(db)
    .await?;
    Ok(if modes.iter().any(|m| m == "live") {
        line(Status::Ok, check, format!("{named}: bank transfer, live, bank details set"))
    } else if modes.is_empty() {
        line(
            Status::Missing,
            check,
            format!(
                "{named} has no enabled bank-transfer connection with a bank name, account number and holder \
                 (Billing → Provider → Bank transfer)"
            ),
        )
    } else if allow_test {
        line(Status::Note, check, format!("{named}: bank transfer in test mode (test payments allowed in production)"))
    } else {
        line(
            Status::Missing,
            check,
            format!(
                "{named}: the bank transfer is in test mode, and the project doesn't allow test payments in \
                 production. Switch it to live, or allow test payments (Billing → Settings)"
            ),
        )
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Switched {
    /// A run before this one switched.
    Already(OffsetDateTime),
    Now {
        /// Slugs put on `enterprise`.
        enterprise: Vec<String>,
        /// Slugs left alone, with why.
        kept: Vec<(String, String)>,
    },
}

/// Whether this database has the switch's column (the backend runs migrations at its start).
pub async fn migrated(db: &crate::pool::Db) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
          WHERE table_name = 'platform_meter_state' AND column_name = 'cloud_switched_at')",
    )
    .fetch_one(db)
    .await
}

/// Once per installation: every workspace without a plan (made with platform billing off) gets
/// `enterprise` from now, as an operator's change would (`admin_set_plan`). Nothing is moved:
/// the plan sweep aligns the tiers after the restart.
pub async fn switch(db: &crate::pool::Db) -> Result<Switched, sqlx::Error> {
    let now = OffsetDateTime::now_utc();
    let mut tx = db.begin().await?;
    let done: Option<OffsetDateTime> =
        sqlx::query_scalar("SELECT cloud_switched_at FROM platform_meter_state FOR UPDATE").fetch_one(&mut *tx).await?;
    if let Some(at) = done {
        return Ok(Switched::Already(at));
    }
    let rows: Vec<(Uuid, String, String, Option<String>)> = sqlx::query_as(
        "SELECT w.id, w.slug, w.status, \
                (SELECT wp.plan FROM workspace_plans wp WHERE wp.workspace_id = w.id \
                  ORDER BY wp.starts_at DESC LIMIT 1) \
           FROM workspaces w ORDER BY w.created_at, w.id FOR UPDATE OF w",
    )
    .fetch_all(&mut *tx)
    .await?;
    let audit = AuditCtx::system();
    let (mut enterprise, mut kept) = (Vec::new(), Vec::new());
    for (id, slug, status, plan) in rows {
        if let Some(plan) = plan {
            kept.push((slug, format!("has plan {plan} already")));
            continue;
        }
        if status == "pending_deletion" {
            kept.push((slug, "waits for deletion".to_owned()));
            continue;
        }
        super::service::start_plan_at(&mut tx, id, "enterprise", now).await?;
        sqlx::query(
            "UPDATE workspaces SET status = 'active', pending_until = NULL, pending_plan = NULL, period_start = NULL, \
                 period_end = NULL, renewal_notice = NULL, updated_at = now() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        repo::audit::insert(
            &mut *tx,
            &audit
                .event(Some(id), "workspace.plan_changed")
                .resource(Resource::new("workspace", id, &slug))
                .meta(json!({ "from": "self_host", "to": "enterprise", "by_operator": true, "via": "cloud-switch" })),
        )
        .await?;
        enterprise.push(slug);
    }
    sqlx::query("UPDATE platform_meter_state SET cloud_switched_at = $1").bind(now).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(Switched::Now { enterprise, kept })
}
