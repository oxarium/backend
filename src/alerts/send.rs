//! One message on its way to one channel (contract insights.md "Alerts", "Sending"): through
//! `outbound`, which calls public addresses only and follows no redirect. Of an answer its status
//! and `Retry-After` count; what else it says is neither read nor kept.

use std::time::Duration;

use data_encoding::BASE64;
use hyper::body::Bytes;
use time::OffsetDateTime;
use uuid::Uuid;

use super::message::Message;
use super::telegram::{self, SendError};
use crate::crypto::{Aad, derive};
use crate::mailer::{Mail, Priority};
use crate::outbound::{self, FetchError, Request};
use crate::state::AppState;

/// A try ends after this.
const TRY: Duration = Duration::from_secs(10);
/// Nobody makes a message wait longer.
const WAIT_MAX: f64 = 60.0;

/// Why a message has not arrived, as the channel shows it (`last_error.code`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// The address or the chat does not exist any more.
    Gone,
    Refused,
    /// Later, or something is wrong over there.
    Busy,
    NoAnswer,
    /// Its name leads to a private address.
    NotPublic,
    /// This installation has no mail sender, or no bot.
    NoSender,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gone => "gone",
            Self::Refused => "refused",
            Self::Busy => "busy",
            Self::NoAnswer => "no_answer",
            Self::NotPublic => "not_public",
            Self::NoSender => "no_sender",
        }
    }

    /// For the person who asked for a test.
    pub fn sentence(self) -> &'static str {
        match self {
            Self::Gone => "The address or the chat does not exist any more.",
            Self::Refused => "The message was refused.",
            Self::Busy => "The other side takes no message now.",
            Self::NoAnswer => "There was no answer.",
            Self::NotPublic => "The address leads into a private network.",
            Self::NoSender => "This installation has no working sender for it.",
        }
    }

    /// Whether it may be over in a moment.
    pub fn passes(self) -> bool {
        matches!(self, Self::Busy | Self::NoAnswer)
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Failure {
    pub code: Code,
    /// The HTTP status, if there was an answer.
    pub status: Option<u16>,
    /// When the other side wants to be asked again.
    pub after: Option<Duration>,
}

impl From<Code> for Failure {
    fn from(code: Code) -> Self {
        Self { code, status: None, after: None }
    }
}

/// How a channel is reached.
#[derive(sqlx::FromRow)]
pub struct Way {
    pub channel_id: Uuid,
    #[sqlx(rename = "type")]
    pub kind: String,
    telegram_chat_id: Option<i64>,
    /// email: its confirmed addresses, or the workspace's owners and admins.
    recipients: Option<Vec<String>>,
    url_key_id: Option<String>,
    pub url_sealed: Option<Vec<u8>>,
    secret_key_id: Option<String>,
    secret_sealed: Option<Vec<u8>>,
}

/// The columns of a [`Way`], in a query that calls `alert_channels` `c`.
pub const WAY: &str = "\
c.id AS channel_id, c.type, c.telegram_chat_id, c.url_key_id, c.url_sealed, c.secret_key_id, c.secret_sealed,
CASE WHEN c.type = 'email' AND c.addresses IS NULL
     THEN ARRAY(SELECT a.email::text FROM memberships m JOIN accounts a ON a.id = m.account_id
                 WHERE m.workspace_id = c.workspace_id AND m.role::text IN ('owner', 'admin') ORDER BY a.email)
     WHEN c.type = 'email'
     THEN ARRAY(SELECT x.address::text FROM alert_channel_addresses x
                 WHERE x.channel_id = c.id AND x.confirmed_at IS NOT NULL ORDER BY x.address)
END AS recipients";

impl Way {
    /// What is sealed under `name`. Only another encryption key leaves nothing to read: then it has
    /// to be set anew, as when the address is gone.
    fn open(&self, state: &AppState, name: &str) -> Result<String, Failure> {
        let sealed = match name {
            "url" => self.url_key_id.as_ref().zip(self.url_sealed.as_ref()),
            _ => self.secret_key_id.as_ref().zip(self.secret_sealed.as_ref()),
        };
        let aad = Aad::AlertChannel { channel_id: self.channel_id, name };
        let opened = sealed.map(|(key_id, blob)| state.keyring.open(key_id, blob, aad));
        match opened {
            Some(Ok(plain)) => String::from_utf8(plain).map_err(|_| Code::Gone.into()),
            other => {
                if let Some(Err(e)) = other {
                    tracing::error!(error = %e, channel_id = %self.channel_id, name, "an alert channel cannot be read");
                }
                Err(Code::Gone.into())
            }
        }
    }
}

/// One try. `id` is the message's, the same at every try; `missed`: how many before it are lost.
pub async fn send(state: &AppState, way: &Way, id: Uuid, message: &Message, missed: i32) -> Result<(), Failure> {
    match way.kind.as_str() {
        "telegram" => {
            let bot = state.config.telegram.as_ref().ok_or(Code::NoSender)?;
            let chat = way.telegram_chat_id.ok_or(Code::Gone)?;
            telegram::send_message(state, bot, chat, &message.telegram(missed)).await.map_err(by_telegram)
        }
        "discord" => {
            let url = way.open(state, "url")?;
            post(state, &way.kind, &url, message.discord(missed).to_string(), Vec::new()).await
        }
        "slack" => {
            let url = way.open(state, "url")?;
            post(state, &way.kind, &url, message.slack(missed).to_string(), Vec::new()).await
        }
        "webhook" => {
            let (url, key) = (way.open(state, "url")?, way.open(state, "secret")?);
            let body = message.webhook(id, missed).map_err(|_| Code::Refused)?;
            let now = OffsetDateTime::now_utc().unix_timestamp();
            let headers = vec![
                ("webhook-id", id.to_string()),
                ("webhook-timestamp", now.to_string()),
                ("webhook-signature", signature(&key, id, now, &body).ok_or(Code::Gone)?),
            ];
            post(state, &way.kind, &url, body, headers).await
        }
        _ => mail(state, way, message, missed),
    }
}

/// The start of a key for signatures.
const KEY: &str = "whsec_";

/// The key a receiver checks the signatures of its messages with (Standard Webhooks).
pub fn new_key() -> crate::error::AppResult<String> {
    Ok(format!("{KEY}{}", BASE64.encode(&crate::crypto::random_array::<32>()?)))
}

fn signature(key: &str, id: Uuid, at: i64, body: &str) -> Option<String> {
    let key = BASE64.decode(key.strip_prefix(KEY)?.as_bytes()).ok()?;
    Some(format!("v1,{}", BASE64.encode(&derive(&key, format!("{id}.{at}.{body}").as_bytes()))))
}

async fn post(
    state: &AppState,
    kind: &str,
    url: &str,
    body: String,
    headers: Vec<(&'static str, String)>,
) -> Result<(), Failure> {
    let mut request = Request::post(url, "application/json", Bytes::from(body));
    request.headers.extend(headers);
    request.timeout = TRY;
    request.max_bytes = 0;
    // The text of an error may name the address: it is not looked at.
    match outbound::fetch(state, request).await {
        Ok(answer) => outcome(kind, answer.status.as_u16(), answer.header("retry-after")),
        Err(FetchError::Blocked | FetchError::Url(_)) => Err(Code::NotPublic.into()),
        Err(FetchError::Timeout | FetchError::TooLarge | FetchError::Io(_)) => Err(Code::NoAnswer.into()),
    }
}

/// What an answer means. `after`: its `Retry-After`; as a date it is not read.
fn outcome(kind: &str, status: u16, after: Option<&str>) -> Result<(), Failure> {
    let code = match (kind, status) {
        (_, 200..=299) => return Ok(()),
        ("discord", 401 | 403 | 404) | ("slack", 403 | 404 | 410) => Code::Gone,
        (_, 429 | 500..=599) => Code::Busy,
        _ => Code::Refused,
    };
    let seconds = after.and_then(|a| a.trim().parse::<f64>().ok()).filter(|s| *s >= 0.0);
    let after = seconds.map(|s| Duration::from_secs_f64(s.min(WAIT_MAX)));
    Err(Failure { code, status: Some(status), after })
}

fn by_telegram(e: SendError) -> Failure {
    match e {
        SendError::Gone(_) => Code::Gone.into(),
        SendError::RateLimited(seconds) => {
            Failure { code: Code::Busy, status: Some(429), after: Some(Duration::from_secs(seconds)) }
        }
        SendError::Failed { status: None, .. } => Code::NoAnswer.into(),
        SendError::Failed { status, .. } => {
            // Telegram does not know the bot's token.
            let code = match status {
                Some(401 | 404) => Code::NoSender,
                Some(500..=599) => Code::Busy,
                _ => Code::Refused,
            };
            Failure { code, status, after: None }
        }
    }
}

/// An email has arrived, as far as this can say, when the sender has taken it.
fn mail(state: &AppState, way: &Way, message: &Message, missed: i32) -> Result<(), Failure> {
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else {
        return Err(Code::NoSender.into());
    };
    let to = way.recipients.as_deref().unwrap_or_default();
    if to.is_empty() {
        return Err(Code::Gone.into());
    }
    let (subject, text) = (message.subject(), message.email(missed));
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        text.lines().map(|l| format!("<p>{}</p>", escape(l))).collect::<String>()
    );
    for address in to {
        let mail = Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to: address.clone(),
            subject: subject.clone(),
            text: text.clone(),
            html: html.clone(),
        };
        state.mailer.send(mail, Priority::Notice).map_err(|_| Code::Busy)?;
    }
    Ok(())
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_an_answer_means() {
        let of = |kind: &str, status: u16| outcome(kind, status, None).map_err(|f| f.code);
        assert_eq!([of("discord", 204), of("slack", 200), of("webhook", 202)], [Ok(()); 3]);
        assert_eq!([401, 403, 404].map(|s| of("discord", s)), [Err(Code::Gone); 3]);
        assert_eq!([403, 404, 410].map(|s| of("slack", s)), [Err(Code::Gone); 3]);
        assert_eq!([429, 500, 503].map(|s| of("webhook", s)), [Err(Code::Busy); 3]);
        // A redirect is not followed, and a path that is not there yet may come.
        assert_eq!([301, 400, 404, 410].map(|s| of("webhook", s)), [Err(Code::Refused); 4]);

        let after = |raw: &str| outcome("discord", 429, Some(raw)).unwrap_err().after.map(|a| a.as_millis());
        assert_eq!(after("0.75"), Some(750));
        assert_eq!(after("3600"), Some(60_000), "nobody makes a message wait for an hour");
        assert_eq!([after("Sun, 27 Dec 2026 03:00:00 GMT"), after("-1"), after("NaN"), after("")], [None; 4]);
    }

    /// The example of Standard Webhooks: any of its libraries checks our signatures.
    #[test]
    fn a_signature_is_that_of_standard_webhooks() {
        let key = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        let signed = "msg_p5jXN8AQM9LWM0D4loKWxJek.1614265330.{\"test\": 2432232314}";
        let raw = BASE64.decode(key.strip_prefix(KEY).unwrap().as_bytes()).unwrap();
        assert_eq!(BASE64.encode(&derive(&raw, signed.as_bytes())), "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");

        let (key, id) = (new_key().unwrap(), Uuid::from_u128(7));
        assert_eq!(key.len(), KEY.len() + 44);
        let raw = BASE64.decode(key.strip_prefix(KEY).unwrap().as_bytes()).unwrap();
        let ours = BASE64.encode(&derive(&raw, format!("{id}.5.{{}}").as_bytes()));
        assert_eq!(signature(&key, id, 5, "{}"), Some(format!("v1,{ours}")));
        assert_eq!(signature("no key", id, 5, "{}"), None);
    }
}
