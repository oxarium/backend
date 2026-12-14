//! The installation's Telegram bot (contract insights.md "Alerts"): link a
//! chat with a single-use code, send alert messages to linked chats.
//!
//! Updates arrive at `POST /webhooks/telegram` (checked by
//! `X-Telegram-Bot-Api-Secret-Token`) when the operator set
//! `TELEGRAM_WEBHOOK_SECRET`; otherwise the control plane polls `getUpdates`,
//! and only while a link code is pending.

use std::fmt;
use std::time::Duration;

use hyper::body::Bytes;
use serde_json::{Value, json};

use crate::outbound::{self, Request};
use crate::state::AppState;

/// `TELEGRAM_*` (self-host.md).
#[derive(Clone)]
pub struct TelegramConfig {
    pub token: String,
    /// The bot's username, for `https://t.me/<bot>?start=<code>`.
    pub username: String,
    /// `TELEGRAM_API_URL` (tests): `https://api.telegram.org` by default.
    pub api_url: String,
    /// Updates come to the webhook, checked with this secret; `None`: poll.
    pub webhook_secret: Option<String>,
}

impl fmt::Debug for TelegramConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramConfig")
            .field("token", &"<redacted>")
            .field("username", &self.username)
            .field("api_url", &self.api_url)
            .field("webhook_secret", &self.webhook_secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Option<TelegramConfig> {
    let token = get("TELEGRAM_BOT_TOKEN").filter(|t| !t.is_empty());
    let username = get("TELEGRAM_BOT_USERNAME").map(|u| u.trim_start_matches('@').to_owned());
    let api_url = match get("TELEGRAM_API_URL") {
        None => "https://api.telegram.org".to_owned(),
        Some(raw) => {
            let url: Option<url::Url> = raw.parse().ok();
            if !url.is_some_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some()) {
                errors.push("TELEGRAM_API_URL must be a base URL such as https://api.telegram.org".into());
            }
            raw.trim_end_matches('/').to_owned()
        }
    };
    let webhook_secret = get("TELEGRAM_WEBHOOK_SECRET").filter(|s| !s.is_empty());
    if let Some(secret) = &webhook_secret
        && (!(16..=256).contains(&secret.len())
            || !secret.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
    {
        errors.push("TELEGRAM_WEBHOOK_SECRET must be 16-256 characters A-Z, a-z, 0-9, _ or -".into());
    }
    match (token, username) {
        (None, None) => None,
        (Some(token), Some(username))
            if !username.is_empty() && username.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            Some(TelegramConfig { token, username, api_url, webhook_secret })
        }
        _ => {
            errors.push("TELEGRAM_BOT_TOKEN and TELEGRAM_BOT_USERNAME (the bot's @name) go together".into());
            None
        }
    }
}

/// Why a send did not arrive.
#[derive(Debug)]
pub enum SendError {
    /// The chat is gone for the bot (removed from the group, blocked): the
    /// channel needs a new link.
    Gone(String),
    /// Anything else: try again later.
    Failed(String),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gone(why) | Self::Failed(why) => f.write_str(why),
        }
    }
}

/// Calls a Bot API method; the answer's `result`.
async fn call(
    state: &AppState,
    cfg: &TelegramConfig,
    method: &str,
    body: Value,
    wait: Duration,
) -> Result<Value, SendError> {
    let url = format!("{}/bot{}/{method}", cfg.api_url, cfg.token);
    let request = Request {
        max_bytes: 1 << 20,
        timeout: wait + Duration::from_secs(10),
        ..Request::post(&url, "application/json", Bytes::from(body.to_string()))
    };
    // The token is in the URL: never log the URL or the transport error's text.
    let response = outbound::fetch(state, request).await.map_err(|e| match e {
        outbound::FetchError::Timeout => SendError::Failed("Telegram did not answer in time".into()),
        _ => SendError::Failed("Telegram could not be reached".into()),
    })?;
    let answer = response.json().unwrap_or(Value::Null);
    if answer["ok"] == true {
        return Ok(answer["result"].clone());
    }
    let why = answer["description"].as_str().unwrap_or("Telegram refused the request").chars().take(200).collect();
    match response.status.as_u16() {
        400 | 403 if method == "sendMessage" => Err(SendError::Gone(why)),
        _ => Err(SendError::Failed(why)),
    }
}

pub async fn send_message(state: &AppState, cfg: &TelegramConfig, chat_id: i64, text: &str) -> Result<(), SendError> {
    let body = json!({ "chat_id": chat_id, "text": text, "link_preview_options": { "is_disabled": true } });
    call(state, cfg, "sendMessage", body, Duration::ZERO).await.map(|_| ())
}

/// Long-polls the updates after `offset` (`timeout_s` 0 answers at once).
pub async fn get_updates(
    state: &AppState,
    cfg: &TelegramConfig,
    offset: i64,
    timeout_s: u64,
) -> Result<Vec<Value>, SendError> {
    let body = json!({ "offset": offset, "timeout": timeout_s, "allowed_updates": ["message", "my_chat_member"] });
    let result = call(state, cfg, "getUpdates", body, Duration::from_secs(timeout_s)).await?;
    Ok(result.as_array().cloned().unwrap_or_default())
}

/// Points the bot's webhook at this control plane (once, at start).
pub async fn set_webhook(state: &AppState, cfg: &TelegramConfig, url: &str, secret: &str) -> Result<(), SendError> {
    let body = json!({ "url": url, "secret_token": secret, "allowed_updates": ["message", "my_chat_member"] });
    call(state, cfg, "setWebhook", body, Duration::ZERO).await.map(|_| ())
}

/// The code of a `/start <code>` (or `/start@bot <code>`) message.
pub fn start_code(text: &str) -> Option<&str> {
    let mut words = text.split_whitespace();
    let command = words.next()?;
    let bare = command.split('@').next()?;
    if bare != "/start" {
        return None;
    }
    let code = words.next()?;
    (code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')).then_some(code)
}

/// The name a chat shows: a group's title, else the person's name.
pub fn chat_title(chat: &Value) -> String {
    let name = chat["title"]
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            let first = chat["first_name"].as_str()?;
            Some(match chat["last_name"].as_str() {
                Some(last) => format!("{first} {last}"),
                None => first.to_owned(),
            })
        })
        .or_else(|| chat["username"].as_str().map(|u| format!("@{u}")))
        .unwrap_or_else(|| "Telegram chat".to_owned());
    name.chars().filter(|c| !c.is_control()).take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_codes_in_private_chats_and_groups() {
        assert_eq!(start_code("/start abc_DEF-1"), Some("abc_DEF-1"));
        assert_eq!(start_code("/start@oxarium_bot abc"), Some("abc"));
        assert_eq!(start_code("/start"), None);
        assert_eq!(start_code("/help abc"), None);
        assert_eq!(start_code("/start a/b"), None);
    }

    #[test]
    fn config_needs_both_token_and_username() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
        };
        let mut errors = Vec::new();
        assert!(parse(&env(&[]), &mut errors).is_none());
        assert!(errors.is_empty());
        let cfg = parse(&env(&[("TELEGRAM_BOT_TOKEN", "1:x"), ("TELEGRAM_BOT_USERNAME", "@oxa_bot")]), &mut errors);
        assert_eq!(cfg.map(|c| c.username), Some("oxa_bot".to_owned()));
        assert!(parse(&env(&[("TELEGRAM_BOT_TOKEN", "1:x")]), &mut errors).is_none());
        assert_eq!(errors.len(), 1);
    }
}
