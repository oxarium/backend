//! Operator notices on Telegram (platform-billing.md "Operator notifications").
//!
//! Events write a row to the `operator_notices` outbox, in the event's own transaction
//! when it has one, so a Telegram outage never blocks or fails billing. A worker on every
//! replica sends due rows (`FOR UPDATE SKIP LOCKED`, leased) and retries with backoff,
//! honouring Telegram's `429 retry_after`. The bot token is never logged: the Bot API
//! client keeps it out of every message (`alerts::telegram`).
//!
//! Messages link to the admin console (`PUBLIC_DASHBOARD_URL` + a path). A payment waiting
//! for review also gets Approve and Reject buttons; they only open the review page with the
//! choice filled in. Nothing is approved without a signed-in operator, so the buttons
//! carry no signature or token.

use std::fmt;
use std::time::Duration;

use sqlx::{PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::alerts::telegram::{self, SendError, TelegramConfig};
use crate::billing::payments::PaymentRow;
use crate::error::AppResult;
use crate::state::AppState;

/// `TELEGRAM_BOT_TOKEN` (or `TELEGRAM_BOT_TOKEN_FILE`) with `TELEGRAM_CHAT_ID`.
#[derive(Clone)]
pub struct OperatorTelegram {
    pub bot: TelegramConfig,
    /// The operators' chat (a group's id is negative).
    pub chat_id: i64,
}

impl fmt::Debug for OperatorTelegram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperatorTelegram")
            .field("token", &"<redacted>")
            .field("api_url", &self.bot.api_url)
            .field("chat_id", &self.chat_id)
            .finish()
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<OperatorTelegram> {
    let chat = get("TELEGRAM_CHAT_ID").map(|c| c.trim().to_owned()).filter(|c| !c.is_empty());
    // The token's own problems are reported once, by the alerts bot's parse.
    let token = telegram::bot_token(get, &mut Vec::new());
    match (token, chat) {
        (_, None) => None,
        (None, Some(_)) => {
            errors.push("TELEGRAM_CHAT_ID needs TELEGRAM_BOT_TOKEN (or TELEGRAM_BOT_TOKEN_FILE)".into());
            None
        }
        (Some(token), Some(chat)) => match chat.parse::<i64>() {
            Ok(chat_id) => Some(OperatorTelegram {
                bot: TelegramConfig {
                    token,
                    username: String::new(),
                    api_url: telegram::api_url(get, &mut Vec::new()),
                    webhook_secret: None,
                },
                chat_id,
            }),
            Err(_) => {
                errors.push("TELEGRAM_CHAT_ID must be a chat id (a number; negative for a group)".into());
                None
            }
        },
    }
}

/// One message for the operators.
#[derive(Debug)]
pub struct Notice {
    pub kind: &'static str,
    /// At most one notice per key.
    pub dedupe_key: Option<String>,
    pub text: String,
    /// A path of the admin console (`/admin/…`).
    pub link: Option<String>,
    /// Approve and Reject buttons (a payment waiting for review).
    pub review: bool,
}

/// Queues `notice` (in the caller's transaction when it passes one). `false`: its key was
/// already queued.
pub async fn enqueue(db: impl PgExecutor<'_>, notice: &Notice) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO operator_notices (id, kind, dedupe_key, text, link, review) VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (dedupe_key) DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(notice.kind)
    .bind(notice.dedupe_key.as_deref())
    .bind(&notice.text)
    .bind(notice.link.as_deref())
    .bind(notice.review)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The same, off the caller's path: a failure is logged, never returned.
pub async fn enqueue_logged(state: &AppState, notice: Notice) {
    if let Err(err) = enqueue(&state.db, &notice).await {
        tracing::warn!(kind = notice.kind, error = %err, "operator notice not queued");
    }
}

// ------------------------------------------------------------------- events

/// What happened to a platform payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentEvent {
    /// The payer chose a manual transfer: it has its unique code and waits for the money.
    Pending,
    /// The payer uploaded a transfer proof: an operator checks it.
    AwaitingReview,
    Approved,
    Rejected,
}

/// purpose, plan, workspace name and slug of a platform payment.
type Facts = (String, Option<String>, String, String);

/// A billing payment's event, when the payment is a platform payment (a workspace's plan,
/// add-on or credit); any other project's payments are left alone. After the billing
/// commit, best effort.
pub async fn payment(state: &AppState, row: &PaymentRow, event: PaymentEvent) {
    let found: Result<Option<Facts>, sqlx::Error> = sqlx::query_as(
        "SELECT pp.purpose, pp.plan, w.name, w.slug FROM platform_payments pp \
           JOIN workspaces w ON w.id = pp.workspace_id WHERE pp.payment_id = $1",
    )
    .bind(row.id)
    .fetch_optional(&state.db)
    .await;
    let (purpose, plan, name, slug) = match found {
        Ok(Some(found)) => found,
        Ok(None) => return,
        Err(err) => {
            tracing::warn!(payment_id = %row.id, error = %err, "operator notice: payment not looked up");
            return;
        }
    };
    let notice = payment_notice(
        row,
        event,
        &PaymentFacts { purpose: &purpose, plan: plan.as_deref(), name: &name, slug: &slug },
    );
    enqueue_logged(state, notice).await;
}

struct PaymentFacts<'a> {
    purpose: &'a str,
    plan: Option<&'a str>,
    name: &'a str,
    slug: &'a str,
}

fn payment_notice(row: &PaymentRow, event: PaymentEvent, f: &PaymentFacts<'_>) -> Notice {
    let (title, kind) = match event {
        PaymentEvent::Pending => ("New pending payment (manual transfer)", "payment_pending"),
        PaymentEvent::AwaitingReview => ("Payment waiting for review: a transfer proof was uploaded", "payment_review"),
        PaymentEvent::Approved => ("Payment approved", "payment_approved"),
        PaymentEvent::Rejected => ("Payment rejected", "payment_rejected"),
    };
    let what = match f.plan {
        Some(plan) => format!("{} ({plan})", f.purpose),
        None => f.purpose.to_owned(),
    };
    let mut lines = vec![
        title.to_owned(),
        format!("Workspace: {} ({})", f.name, f.slug),
        format!("For: {what}"),
        format!("Amount: {}", money(row.amount, &row.currency)),
    ];
    if let Some(code) = row.unique_code {
        lines.push(format!(
            "Transfer: {} (unique code {code})",
            money(row.amount.saturating_add(i64::from(code)), &row.currency)
        ));
    }
    // No payer email: Telegram is a third party, and the console page shows it (claude4-22 S5).
    lines.push(format!("Reference: {}", row.reference));
    Notice {
        kind,
        dedupe_key: Some(format!("{kind}:{}", row.id)),
        text: lines.join("\n"),
        link: Some(format!("/admin/payments/{}", row.id)),
        review: event == PaymentEvent::AwaitingReview,
    }
}

/// `Rp60.000`, `US$20.00` (minor units: IDR has none, USD cents).
pub fn money(amount: i64, currency: &str) -> String {
    let grouped = |n: i64, sep: char| {
        let digits = n.unsigned_abs().to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
                out.push(sep);
            }
            out.push(c);
        }
        if n < 0 { format!("-{out}") } else { out }
    };
    match currency {
        "IDR" => format!("Rp{}", grouped(amount, '.')),
        "USD" => format!("US${}.{:02}", grouped(amount / 100, ','), (amount % 100).abs()),
        other => format!("{amount} {other}"),
    }
}

/// A workspace suspended for non-payment (prepaid "grace" ran out), in the caller's
/// transaction.
pub async fn workspace_suspended(conn: &mut PgConnection, workspace_id: Uuid) -> Result<(), sqlx::Error> {
    let (name, slug): (String, String) = sqlx::query_as("SELECT name, slug FROM workspaces WHERE id = $1")
        .bind(workspace_id)
        .fetch_one(&mut *conn)
        .await?;
    let notice = Notice {
        kind: "workspace_suspended",
        dedupe_key: Some(format!("workspace_suspended:{workspace_id}:{}", OffsetDateTime::now_utc().date())),
        text: format!(
            "Workspace suspended for non-payment: {name} ({slug}).\nIts apps stop serving until it pays; data is kept."
        ),
        link: Some(format!("/admin/workspaces/{workspace_id}")),
        review: false,
    };
    enqueue(&mut *conn, &notice).await.map(|_| ())
}

/// A node went down, or came back (at most one notice per node and direction in 10
/// minutes, so a flapping node does not flood the chat).
pub async fn node_health(
    conn: &mut PgConnection,
    node_id: Uuid,
    hostname: &str,
    down: bool,
) -> Result<(), sqlx::Error> {
    let window = OffsetDateTime::now_utc().unix_timestamp() / 600;
    let (word, text) = if down {
        ("down", format!("Node down: {hostname}.\nIts instances are being rescheduled."))
    } else {
        ("up", format!("Node back: {hostname} reports again."))
    };
    let notice = Notice {
        kind: if down { "node_down" } else { "node_up" },
        dedupe_key: Some(format!("node_{word}:{node_id}:{window}")),
        text,
        link: Some(format!("/admin/compute?node={node_id}")),
        review: false,
    };
    enqueue(&mut *conn, &notice).await.map(|_| ())
}

/// The capacity guard refused a Free resource (at most once per pool and hour).
pub async fn capacity_tripped(state: &AppState, pool: &str, free_percent: f64) {
    let hour = OffsetDateTime::now_utc().unix_timestamp() / 3600;
    enqueue_logged(
        state,
        Notice {
            kind: "capacity",
            dedupe_key: Some(format!("capacity:{pool}:{hour}")),
            text: format!(
                "Free tier at capacity: pool {pool} has {free_percent:.0}% free.\nNew Free databases and services answer 503 capacity until a node is added or load drops."
            ),
            link: Some("/admin/compute".to_owned()),
            review: false,
        },
    )
    .await;
}

// ----------------------------------------------------------------- sending

/// Attempts before a notice is given up (about a day and a half of backoff).
const MAX_ATTEMPTS: i32 = 10;

/// The wait after the `attempts`th failed try.
fn backoff(attempts: i32) -> Duration {
    const STEPS: [u64; 9] = [30, 120, 600, 1800, 3600, 7200, 14_400, 28_800, 43_200];
    let i = usize::try_from(attempts.max(1) - 1).unwrap_or(0).min(STEPS.len() - 1);
    Duration::from_secs(STEPS[i])
}

#[derive(sqlx::FromRow)]
struct Due {
    id: Uuid,
    text: String,
    link: Option<String>,
    review: bool,
    attempts: i32,
}

/// Sends the due notices (one pass); how many were sent. Without `TELEGRAM_CHAT_ID`
/// nothing is sent and old rows are cleared by [`cleanup`].
pub async fn send_due(state: &AppState) -> AppResult<usize> {
    let Some(tg) = state.config.operator_telegram.as_ref() else { return Ok(0) };
    // Leased: a send cut off by a restart is tried again after two minutes.
    let due: Vec<Due> = sqlx::query_as(
        "UPDATE operator_notices SET next_at = now() + interval '2 minutes', attempts = attempts + 1 \
          WHERE id IN (SELECT id FROM operator_notices WHERE sent_at IS NULL AND failed_at IS NULL AND next_at <= now() \
                        ORDER BY next_at, id LIMIT 20 FOR UPDATE SKIP LOCKED) \
         RETURNING id, text, link, review, attempts",
    )
    .fetch_all(&state.db)
    .await?;
    let base = state.config.public_dashboard_url.trim_end_matches('/');
    let mut sent = 0;
    let mut due = due.into_iter();
    while let Some(d) = due.next() {
        let url = d.link.as_deref().map(|path| format!("{base}{path}"));
        let mut text = d.text.clone();
        if let Some(url) = &url {
            text.push_str("\n\n");
            text.push_str(url);
        }
        let links: Vec<(String, String)> = match (&url, d.review) {
            (Some(url), true) => vec![
                ("Approve…".to_owned(), format!("{url}?review=approve")),
                ("Reject…".to_owned(), format!("{url}?review=reject")),
            ],
            _ => Vec::new(),
        };
        let mut result = telegram::send_with_links(state, &tg.bot, tg.chat_id, &text, &links).await;
        // Telegram refuses buttons whose URL it does not accept (a console without
        // https, say): the message goes without them.
        if matches!(result, Err(SendError::Gone(_))) && !links.is_empty() {
            result = telegram::send_with_links(state, &tg.bot, tg.chat_id, &text, &[]).await;
        }
        match result {
            Ok(()) => {
                sqlx::query("UPDATE operator_notices SET sent_at = now(), last_error = NULL WHERE id = $1")
                    .bind(d.id)
                    .execute(&state.db)
                    .await?;
                sent += 1;
            }
            Err(SendError::RateLimited(secs)) => {
                // Not this notice's fault: it and the rest of the batch wait, uncounted.
                let wait = i32::try_from(secs).unwrap_or(60);
                let ids: Vec<Uuid> = std::iter::once(d.id).chain(due.by_ref().map(|d| d.id)).collect();
                sqlx::query(
                    "UPDATE operator_notices SET attempts = attempts - 1, \
                            next_at = now() + $2 * interval '1 second' WHERE id = ANY($1)",
                )
                .bind(&ids)
                .bind(wait)
                .execute(&state.db)
                .await?;
                tracing::warn!(wait_s = secs, "Telegram rate limit: operator notices wait");
                break;
            }
            Err(err @ (SendError::Gone(_) | SendError::Failed(_))) => {
                let why: String = err.to_string().chars().take(300).collect();
                if d.attempts >= MAX_ATTEMPTS {
                    tracing::error!(notice_id = %d.id, error = %why, "operator notice given up");
                    sqlx::query("UPDATE operator_notices SET failed_at = now(), last_error = $2 WHERE id = $1")
                        .bind(d.id)
                        .bind(&why)
                        .execute(&state.db)
                        .await?;
                } else {
                    tracing::warn!(notice_id = %d.id, attempt = d.attempts, error = %why, "operator notice not sent");
                    let wait = i32::try_from(backoff(d.attempts).as_secs()).unwrap_or(60);
                    sqlx::query(
                        "UPDATE operator_notices SET last_error = $2, next_at = now() + $3 * interval '1 second' \
                          WHERE id = $1",
                    )
                    .bind(d.id)
                    .bind(&why)
                    .bind(wait)
                    .execute(&state.db)
                    .await?;
                }
            }
        }
    }
    Ok(sent)
}

/// Clears old notices: sent or given up after 30 days, never sent (no chat configured)
/// after 7.
pub async fn cleanup(db: &sqlx::PgPool) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM operator_notices WHERE created_at < now() - interval '30 days' \
            OR (sent_at IS NULL AND failed_at IS NULL AND created_at < now() - interval '7 days')",
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}

/// Sends due notices every 5 s; the caller aborts the task on shutdown.
pub fn spawn_worker(state: &AppState) -> tokio::task::JoinHandle<()> {
    let state = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(5));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(err) = send_due(&state).await {
                tracing::warn!(error = %err, "operator notices not sent");
            }
        }
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn money_in_minor_units() {
        assert_eq!(money(60_000, "IDR"), "Rp60.000");
        assert_eq!(money(1_250_123, "IDR"), "Rp1.250.123");
        assert_eq!(money(2000, "USD"), "US$20.00");
        assert_eq!(money(1_234_567, "USD"), "US$12,345.67");
        assert_eq!(money(999, "IDR"), "Rp999");
    }

    #[test]
    fn backoff_grows_and_stops_growing() {
        assert_eq!(backoff(1), Duration::from_secs(30));
        assert_eq!(backoff(2), Duration::from_secs(120));
        assert_eq!(backoff(50), Duration::from_secs(43_200));
    }

    #[test]
    fn the_operator_chat_needs_the_token_and_a_number() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        let mut errors = Vec::new();
        assert!(parse(&env(&[]), &mut errors).is_none());
        assert!(parse(&env(&[("TELEGRAM_BOT_TOKEN", "1:x")]), &mut errors).is_none(), "the alerts bot alone");
        assert!(errors.is_empty());
        let t = parse(&env(&[("TELEGRAM_BOT_TOKEN", "1:secret"), ("TELEGRAM_CHAT_ID", "-100123")]), &mut errors);
        let t = t.expect("configured");
        assert_eq!(t.chat_id, -100_123);
        assert!(!format!("{t:?}").contains("secret"), "the token is redacted");
        assert!(parse(&env(&[("TELEGRAM_CHAT_ID", "-1")]), &mut errors).is_none());
        assert!(parse(&env(&[("TELEGRAM_BOT_TOKEN", "1:x"), ("TELEGRAM_CHAT_ID", "ops")]), &mut errors).is_none());
        assert_eq!(errors.len(), 2, "{errors:?}");
    }

    fn row(currency: &str, amount: i64, code: Option<i32>) -> PaymentRow {
        serde_json::from_value(serde_json::json!({
            "id": "0190a000-0000-7000-8000-000000000001",
            "project_id": "0190a000-0000-7000-8000-000000000002",
            "environment_id": "0190a000-0000-7000-8000-000000000003",
            "reference": "pay_ABC123",
            "status": "awaiting_review",
            "mode": "live",
            "amount": amount,
            "unique_code": code,
            "refunded_amount": 0,
            "currency": currency,
            "product_id": "0190a000-0000-7000-8000-000000000004",
            "product_key": "pro",
            "product_name": "Pro",
            "kind": "one_time",
            "price_version": 1,
            "customer_email": "payer@example.test",
            "created_at": "2026-12-15T07:00:00Z",
            "expires_at": "2026-12-16T07:00:00Z",
        }))
        .expect("a payment row")
    }

    #[test]
    fn a_payment_notice_has_what_the_operator_checks() {
        let facts = PaymentFacts { purpose: "upgrade", plan: Some("pro"), name: "Toko Biome", slug: "biome" };
        let n = payment_notice(&row("IDR", 60_000, Some(417)), PaymentEvent::AwaitingReview, &facts);
        assert_eq!(n.kind, "payment_review");
        assert!(n.review, "Approve and Reject only while it waits for review");
        assert!(!n.text.contains("payer@example.test"), "no personal data beyond the owner's list");
        assert_eq!(n.link.as_deref(), Some("/admin/payments/0190a000-0000-7000-8000-000000000001"));
        assert_eq!(n.dedupe_key.as_deref(), Some("payment_review:0190a000-0000-7000-8000-000000000001"));
        assert_eq!(
            n.text,
            "Payment waiting for review: a transfer proof was uploaded\n\
             Workspace: Toko Biome (biome)\n\
             For: upgrade (pro)\n\
             Amount: Rp60.000\n\
             Transfer: Rp60.417 (unique code 417)\n\
             Reference: pay_ABC123"
        );

        let usd = PaymentFacts { purpose: "credit", plan: None, ..facts };
        let n = payment_notice(&row("USD", 2_000, Some(37)), PaymentEvent::Approved, &usd);
        assert!(!n.review);
        assert!(n.text.starts_with("Payment approved\n"), "{}", n.text);
        assert!(
            n.text.contains("For: credit\n") && n.text.contains("Transfer: US$20.37 (unique code 37)"),
            "{}",
            n.text
        );
        let n = payment_notice(&row("USD", 2_000, None), PaymentEvent::Rejected, &usd);
        assert!(!n.text.contains("Transfer:") && n.text.contains("Amount: US$20.00"), "{}", n.text);
    }
}
