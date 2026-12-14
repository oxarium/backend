//! Linking channels: a Telegram chat by a `/start <code>` message to the
//! bot, an email address by the link sent to it.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Notify;
use uuid::Uuid;

use super::telegram::{self, TelegramConfig};
use crate::state::AppState;

/// How long a Telegram link code is valid.
pub const LINK_TTL: Duration = Duration::from_secs(600);

static LINKING: LazyLock<Notify> = LazyLock::new(Notify::new);

/// A link code was handed out: poll for its message (without a webhook).
pub fn linking() {
    LINKING.notify_one();
}

/// Without a webhook: polls `getUpdates`, and only while a code is pending.
pub async fn poll(state: AppState, cfg: TelegramConfig) {
    let mut offset = 0_i64;
    loop {
        let pending: Result<bool, _> = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM alert_channels WHERE link_code IS NOT NULL AND link_expires_at > now())",
        )
        .fetch_one(&state.db)
        .await;
        if !pending.unwrap_or(false) {
            tokio::select! {
                () = LINKING.notified() => {}
                () = tokio::time::sleep(Duration::from_secs(300)) => {}
            }
            continue;
        }
        let asked = Instant::now();
        match telegram::get_updates(&state, &cfg, offset, 20).await {
            Ok(updates) => {
                for update in &updates {
                    if let Some(id) = update["update_id"].as_i64() {
                        offset = offset.max(id + 1);
                    }
                    handle_update(&state, &cfg, update).await;
                }
                // A server that answers at once (no long poll): not a busy loop.
                if updates.is_empty() && asked.elapsed() < Duration::from_secs(1) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "telegram updates not read");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

/// One update from Telegram (webhook or poll).
pub async fn handle_update(state: &AppState, cfg: &TelegramConfig, update: &Value) {
    // The bot was removed from a chat: its channel stops working.
    let member = &update["my_chat_member"];
    if let (Some(chat), Some(status)) = (member["chat"]["id"].as_i64(), member["new_chat_member"]["status"].as_str())
        && matches!(status, "kicked" | "left")
    {
        let gone = sqlx::query(
            "UPDATE alert_channels SET status = 'failing' WHERE type = 'telegram' AND telegram_chat_id = $1",
        )
        .bind(chat)
        .execute(&state.db)
        .await;
        if let Err(e) = gone {
            tracing::warn!(error = %e, "telegram chat removal not recorded");
        }
        return;
    }
    let message = &update["message"];
    let (Some(chat), Some(text)) = (message["chat"]["id"].as_i64(), message["text"].as_str()) else { return };
    let Some(code) = telegram::start_code(text) else { return };
    let title = telegram::chat_title(&message["chat"]);
    let linked: Result<Option<String>, _> = sqlx::query_scalar(
        "UPDATE alert_channels c SET status = 'active', telegram_chat_id = $2, chat_title = $3, link_code = NULL, \
                link_expires_at = NULL, failures = 0 \
          WHERE link_code = $1 AND link_expires_at > now() AND type = 'telegram' \
         RETURNING (SELECT name FROM workspaces w WHERE w.id = c.workspace_id)",
    )
    .bind(code)
    .bind(chat)
    .bind(&title)
    .fetch_optional(&state.db)
    .await;
    let reply = match linked {
        Ok(Some(workspace)) => format!("This chat now receives Oxarium alerts of the workspace “{workspace}”."),
        Ok(None) => "This link has expired or was already used. Ask for a new one in the Oxarium dashboard.".to_owned(),
        Err(e) => {
            tracing::warn!(error = %e, "telegram link not recorded");
            return;
        }
    };
    if let Err(e) = telegram::send_message(state, cfg, chat, &reply).await {
        tracing::warn!(error = %e, "telegram link answer not sent");
    }
}

/// The workspace name of a listed address's channel, when the token is valid;
/// changes nothing (the link's page: mail scanners open links).
pub async fn address_workspace(state: &AppState, token: &str) -> Result<Option<String>, sqlx::Error> {
    if !crate::crypto::looks_like_opaque_token(token) {
        return Ok(None);
    }
    let hash = crate::crypto::sha256(token.as_bytes());
    sqlx::query_scalar(
        "SELECT w.name FROM alert_channel_addresses a JOIN alert_channels c ON c.id = a.channel_id \
           JOIN workspaces w ON w.id = c.workspace_id WHERE a.token_hash = $1",
    )
    .bind(&hash[..])
    .fetch_optional(&state.db)
    .await
}

/// Confirms a listed address; the channel's workspace name when it was valid.
pub async fn confirm_address(state: &AppState, token: &str) -> Result<Option<String>, sqlx::Error> {
    if !crate::crypto::looks_like_opaque_token(token) {
        return Ok(None);
    }
    let hash = crate::crypto::sha256(token.as_bytes());
    let channel: Option<Uuid> = sqlx::query_scalar(
        "UPDATE alert_channel_addresses SET confirmed_at = coalesce(confirmed_at, now()) WHERE token_hash = $1 \
         RETURNING channel_id",
    )
    .bind(&hash[..])
    .fetch_optional(&state.db)
    .await?;
    let Some(channel) = channel else { return Ok(None) };
    sqlx::query_scalar(
        "UPDATE alert_channels c SET status = CASE WHEN status = 'pending' THEN 'active' ELSE status END \
          WHERE id = $1 RETURNING (SELECT name FROM workspaces w WHERE w.id = c.workspace_id)",
    )
    .bind(channel)
    .fetch_optional(&state.db)
    .await
}
