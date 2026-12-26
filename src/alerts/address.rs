//! The address of a channel (contract insights.md "Alerts"): what may be one, and the little that is
//! shown of it. Whoever has it can write there, so it is a secret like any other: it stands in no
//! answer, no log line, no audit event and no error text.

use url::{Position, Url};

use crate::outbound::{self, FetchError};
use crate::state::AppState;

/// The types of channel that have an address.
pub const TYPES: [&str; 3] = ["discord", "slack", "webhook"];

const LENGTH_MAX: usize = 2_048;
const DISCORD: [&str; 4] = ["discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"];
/// So many of its last characters are shown, when there are three times as many.
const SHOWN: usize = 4;

/// One that may be called.
#[derive(Debug, PartialEq, Eq)]
pub struct Address {
    pub url: String,
    /// All that is ever shown of it: its host and its last characters.
    pub hint: String,
    pub host: String,
}

/// `raw` as the address of a `kind` of channel, or the `errors[].code` for it.
pub async fn check(state: &AppState, kind: &str, raw: &str) -> Result<Address, &'static str> {
    let address = parse(kind, raw, |host, port| outbound::exempt(state, host, port))?;
    match outbound::check(state, &address.url).await {
        Err(FetchError::Blocked) => Err("private_address"),
        Err(FetchError::Url(_)) => Err("invalid_format"),
        // A name that nothing answers now is looked up again for every message.
        Ok(()) | Err(_) => Ok(address),
    }
}

/// `exempt`: whether the operator lets this host be called on their own network, also without TLS.
fn parse(kind: &str, raw: &str, exempt: impl Fn(&str, u16) -> bool) -> Result<Address, &'static str> {
    const REFUSED: &str = "invalid_format";
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("required");
    }
    if raw.len() > LENGTH_MAX || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(REFUSED);
    }
    let mut url = Url::parse(raw).map_err(|_| REFUSED)?;
    let (Some(host), Some(port)) = (url.host_str().map(str::to_owned), url.port_or_known_default()) else {
        return Err(REFUSED);
    };
    let exempt = exempt(&host, port);
    if !(url.scheme() == "https" || (url.scheme() == "http" && exempt))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(REFUSED);
    }
    if kind == "discord" {
        if !(exempt || DISCORD.contains(&host.as_str())) || !is_discord_path(url.path()) {
            return Err(REFUSED);
        }
        // The thread stays; anything else there would change the answer or the message.
        let thread = url.query_pairs().find(|(name, id)| name == "thread_id" && is_number(id)).map(|(_, id)| id);
        let query = thread.map(|id| format!("thread_id={id}"));
        url.set_query(query.as_deref());
    }
    let path = url[Position::BeforePath..].trim_end_matches('/');
    let end = if path.len() < 3 * SHOWN { "" } else { &path[path.len() - SHOWN..] };
    let place = &url[Position::BeforeHost..Position::AfterPort];
    let hint = if end.is_empty() { place.to_owned() } else { format!("{place}/…{end}") };
    Ok(Address { hint, host, url: url.into() })
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// `/api/webhooks/<id>/<token>`, also with a version of the API.
fn is_discord_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/") else { return false };
    let rest = match rest.split_once('/') {
        Some((version, rest)) if version.strip_prefix('v').is_some_and(is_number) => rest,
        _ => rest,
    };
    let is_token = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    match rest.split('/').collect::<Vec<_>>().as_slice() {
        ["webhooks", id, token] => is_number(id) && is_token(token),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(kind: &str, raw: &str) -> Result<Address, &'static str> {
        parse(kind, raw, |host, port| (host, port) == ("chat.lan", 8065))
    }

    #[test]
    fn an_address_is_https_and_shown_by_its_end() {
        let hint = |kind: &str, raw: &str| read(kind, raw).map(|a| a.hint);
        let slack = "https://hooks.slack.com/services/T0/B0/abcdefGHIJ";
        assert_eq!(hint("slack", slack), Ok("hooks.slack.com/…GHIJ".into()));
        assert_eq!(hint("webhook", "https://example.com:8443/in?key=0123456789"), Ok("example.com:8443/…6789".into()));
        assert_eq!(
            hint("webhook", "https://example.com/in/a1b2"),
            Ok("example.com".into()),
            "too short to show any of it"
        );
        assert_eq!(hint("webhook", " https://example.com "), Ok("example.com".into()));
        assert_eq!(read("slack", slack).map(|a| a.host), Ok("hooks.slack.com".into()));
        for (raw, code) in [
            ("", "required"),
            ("example.com/in", "invalid_format"),
            ("http://example.com/in", "invalid_format"),
            ("ftp://example.com/in", "invalid_format"),
            ("https://user:pw@example.com/in", "invalid_format"),
            ("https://example.com/in#part", "invalid_format"),
            ("https://example.com/a b", "invalid_format"),
        ] {
            assert_eq!(read("webhook", raw), Err(code), "{raw}");
        }
        assert_eq!(read("webhook", &format!("https://example.com/{}", "a".repeat(LENGTH_MAX))), Err("invalid_format"));
        // A chat server on the operator's own network.
        assert_eq!(hint("slack", "http://chat.lan:8065/hooks/0123456789"), Ok("chat.lan:8065/…6789".into()));
        assert_eq!(read("slack", "http://chat.lan/hooks/0123456789"), Err("invalid_format"));
    }

    #[test]
    fn a_discord_webhook_is_one_of_discord() {
        let url = |raw: &str| read("discord", raw).map(|a| a.url);
        let plain = "https://discord.com/api/webhooks/123/AbC-d_9";
        assert_eq!(url(plain), Ok(plain.into()));
        assert_eq!(url(&format!("{plain}?wait=true&thread_id=77&x=1")), Ok(format!("{plain}?thread_id=77")));
        for good in [
            "https://discordapp.com/api/webhooks/123/token",
            "https://ptb.discord.com/api/v10/webhooks/123/token",
            "https://canary.discord.com/api/webhooks/123/token",
        ] {
            assert_eq!(url(good), Ok(good.into()));
        }
        for bad in [
            "https://discord.com/api/webhooks/123",
            "https://discord.com/api/webhooks/123/token/slack",
            "https://discord.com/api/webhooks/abc/token",
            "https://discord.com/channels/123/456",
            "https://discord.com.example.com/api/webhooks/123/token",
            "https://example.com/api/webhooks/123/token",
        ] {
            assert_eq!(url(bad), Err("invalid_format"), "{bad}");
        }
    }
}
