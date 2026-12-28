//! What comes over HTTP: the handshake that opens a socket, and the messages of those who have none.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::Body as HttpBody;
use hyper::header::{HeaderMap, HeaderValue};
use hyper::http::request::Parts;
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Response, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{Map, Value, json};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};

use super::changes::Viewer;
use super::frame::{MESSAGE_MAX, accept, is_key};
use super::message::{self, App, Body, NAME_MAX, Version, object, text, wrapped};
use super::policies::{self, BROADCAST, Silent};
use super::room::Name;
use super::socket::{ONLY_PRIVATE, PREFIX, Session, serve};
use super::{Admitted, Database, Realtime, WAIT, Wire};
use crate::budget::{BodyError, Charge, Patience, Room, Timed, read_body};
use crate::revocations::rfc3339;
use crate::server::{Answer, allow_any_origin, json_answer, percent_decode, unix_now};
use crate::snapshot::Served;
use crate::token::{Caller, Presented, Refused, resolve};

/// So long somebody may take to send a message.
const BODY_WITHIN: Duration = Duration::from_secs(10);
/// So long it may take until a connection is a socket.
const OPENS_WITHIN: Duration = Duration::from_secs(10);

/// Answers what is asked below `/realtime/v1`: `rest` is what the address has after that.
pub(crate) async fn answer<B>(
    realtime: &Arc<Realtime>,
    (served, db): (&Arc<Served>, &Arc<dyn Database>),
    rest: &str,
    (parts, upgrade): (&Parts, Option<OnUpgrade>),
    body: B,
) -> Answer
where
    B: HttpBody<Data = Bytes>,
{
    let door = Door { realtime, served, db, headers: &parts.headers };
    let (get, post) = (parts.method == Method::GET, parts.method == Method::POST);
    let answer = match (rest, one(rest)) {
        ("/websocket", _) if get => return door.open(&parts.uri, upgrade).unwrap_or_else(|refused| refused),
        ("/api/broadcast", _) if post => door.batch(body).await,
        (_, Some((topic, event))) if post => {
            let private = asked(&parts.uri, "private").as_deref() == Some("true");
            door.message(&topic, &event, private, body).await
        }
        _ => Err(unsent(StatusCode::NOT_FOUND, "There is nothing at this address")),
    };
    let mut answer = answer.unwrap_or_else(|refused| refused);
    allow_any_origin(answer.headers_mut());
    answer
}

/// Why no socket is opened, or this kind of message is not taken.
fn refused(status: StatusCode, why: &str) -> Answer {
    json_answer(status, &json!({ "error": why }))
}

/// Why a message is not sent.
fn unsent(status: StatusCode, why: &str) -> Answer {
    json_answer(status, &json!({ "message": why }))
}

/// The same request may do later.
fn later(mut answer: Answer) -> Answer {
    answer.headers_mut().insert("retry-after", HeaderValue::from(1u32));
    answer
}

/// What is wrong with a message, by its fields.
fn invalid(errors: Value) -> Answer {
    json_answer(StatusCode::UNPROCESSABLE_ENTITY, &json!({ "errors": errors }))
}

/// It is sent to all who listen, however many they are.
fn accepted() -> Answer {
    let mut answer = Response::new(Bytes::new().into());
    *answer.status_mut() = StatusCode::ACCEPTED;
    answer
}

/// A field of the query.
fn asked(uri: &Uri, name: &str) -> Option<String> {
    let pairs = uri.query()?.split('&').map(|pair| pair.split_once('=').unwrap_or((pair, "")));
    pairs.filter(|(key, _)| *key == name).find_map(|(_, value)| crate::parse::decode(value).ok())
}

/// The topic and the event of `/api/broadcast/<topic>/events/<event>`.
fn one(rest: &str) -> Option<(String, String)> {
    let (topic, event) = rest.strip_prefix("/api/broadcast/")?.split_once("/events/")?;
    let word = |part: &str| {
        let word = Some(part).filter(|part| !part.is_empty() && !part.contains('/')).and_then(percent_decode);
        word.and_then(|word| String::from_utf8(word).ok())
    };
    Some((word(topic)?, word(event)?))
}

/// Whom the HTTP router speaks for. It says whom it saw last; if that is a proxy which it trusts, it names before that
/// whom the proxy saw. Of an IPv6 address the network is what counts: a client has all of it.
fn address(headers: &HeaderMap) -> Option<IpAddr> {
    let said = headers.get("x-forwarded-for")?.to_str().ok()?;
    let mut seen = said.rsplit(',').map(str::trim);
    let last = seen.next();
    match seen.next().or(last)?.parse().ok()? {
        IpAddr::V6(address) => {
            let [a, b, c, d, ..] = address.segments();
            Some(IpAddr::from([a, b, c, d, 0, 0, 0, 0]))
        }
        address => Some(address),
    }
}

/// Serves a socket as soon as the connection is one.
async fn begins(upgrade: OnUpgrade, mut session: Box<Session>, admitted: Admitted) {
    let Ok(Ok(upgraded)) = timeout(OPENS_WITHIN, upgrade).await else { return };
    let Ok(parts) = upgraded.downcast::<TokioIo<Timed<TcpStream>>>() else { return };
    session.begins_with(&parts.read_buf);
    // A task of its own: this one is larger, and it would stay so.
    tokio::spawn(serve(session, parts.io.into_inner().into_inner(), admitted));
}

#[derive(Deserialize)]
struct Batch<'a> {
    #[serde(borrow, default)]
    messages: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct Entry<'a> {
    #[serde(borrow)]
    topic: Option<&'a RawValue>,
    #[serde(borrow)]
    event: Option<&'a RawValue>,
    #[serde(borrow)]
    payload: Option<&'a RawValue>,
    private: bool,
}

/// One message of a batch.
struct Entered<'a> {
    topic: String,
    event: String,
    payload: &'a str,
    private: bool,
}

/// A message as it has to be, or what is wrong with it.
fn entered<'a>(entry: &Entry<'a>) -> Result<Entered<'a>, Value> {
    let mut errors = Map::new();
    let mut word = |field: &str, value: Option<&RawValue>| {
        let word = value.map(|json| serde_json::from_str::<String>(json.get()));
        let why = match word {
            Some(Ok(word)) if !word.trim().is_empty() => return word,
            Some(Err(_)) => "is invalid",
            _ => "can't be blank",
        };
        errors.insert(field.to_owned(), json!([why]));
        String::new()
    };
    let (topic, event) = (word("topic", entry.topic), word("event", entry.event));
    let payload = entry.payload.map(RawValue::get);
    if !payload.is_some_and(|json| json.starts_with('{')) {
        errors.insert("payload".to_owned(), json!([if payload.is_some() { "is invalid" } else { "can't be blank" }]));
    }
    match payload {
        Some(payload) if errors.is_empty() => Ok(Entered { topic, event, payload, private: entry.private }),
        _ => Err(errors.into()),
    }
}

/// What somebody sends over HTTP.
struct Sent {
    who: Caller,
    /// The project's share of the budget.
    share: Arc<Semaphore>,
    body: Bytes,
    _charge: Charge,
}

struct Door<'a> {
    realtime: &'a Arc<Realtime>,
    served: &'a Arc<Served>,
    db: &'a Arc<dyn Database>,
    headers: &'a HeaderMap,
}

impl Door<'_> {
    fn says(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    /// Whether it is a page that asks.
    fn is_page(&self) -> bool {
        self.headers.contains_key("origin") || self.headers.contains_key("sec-fetch-site")
    }

    /// Who speaks with these, or why nobody does.
    fn who(&self, apikey: Option<&str>, authorization: Option<&str>) -> Result<Caller, (StatusCode, &'static str)> {
        let revocations = self.realtime.revocations.read().unwrap_or_else(PoisonError::into_inner);
        if revocations.seq.is_none() {
            // Which sessions have ended is not known yet.
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Realtime is starting"));
        }
        let (now, db) = (unix_now(), &self.served.db);
        let presented = Presented { apikey, authorization, from_browser: self.is_page() };
        let ended = |claims: &_| revocations.revoked(&db.project_id, !db.path.is_empty(), claims);
        resolve(self.served, &presented, now, &rfc3339(now), ended).map_err(|refused| {
            if let Refused::SecretFromBrowser { sha256 } = &refused {
                self.realtime.report.exposed(&db.db_ref, sha256, &rfc3339(now));
            }
            (StatusCode::UNAUTHORIZED, "Invalid API key or token")
        })
    }

    /// Opens a socket.
    fn open(&self, uri: &Uri, upgrade: Option<OnUpgrade>) -> Result<Answer, Answer> {
        let websocket = self.says("upgrade").is_some_and(|to| to.eq_ignore_ascii_case("websocket"));
        let nonce = self.says("sec-websocket-key").filter(|nonce| is_key(nonce));
        let (Some(upgrade), Some(nonce)) = (upgrade.filter(|_| websocket), nonce) else {
            return Err(refused(StatusCode::BAD_REQUEST, "This address is for WebSockets"));
        };
        if self.says("sec-websocket-version") != Some("13") {
            let mut answer = refused(StatusCode::UPGRADE_REQUIRED, "WebSockets are spoken here in version 13");
            answer.headers_mut().insert("sec-websocket-version", HeaderValue::from_static("13"));
            return Err(answer);
        }
        let Some(version) = Version::of(asked(uri, "vsn").as_deref()) else {
            return Err(refused(StatusCode::FORBIDDEN, "This version of the protocol is not known here"));
        };
        // A browser cannot send a header with it.
        let key = self.says("x-api-key").or_else(|| self.says("apikey")).map(str::to_owned);
        let Some(key) = key.or_else(|| asked(uri, "apikey")).filter(|key| !key.is_empty()) else {
            return Err(refused(StatusCode::UNAUTHORIZED, "API key is missing"));
        };
        let own = self.who(Some(&key), None).map_err(|(status, why)| {
            let answer = refused(status, why);
            if status == StatusCode::SERVICE_UNAVAILABLE { later(answer) } else { answer }
        })?;
        let wire = Arc::new(Wire::new(self.realtime, version, address(self.headers)));
        let Some(admitted) = self.realtime.admit(self.served, self.db, &wire) else {
            return Err(later(refused(StatusCode::TOO_MANY_REQUESTS, "Too many connected users")));
        };
        let session = Session::new(&admitted, wire, &key, self.is_page(), own);
        tokio::spawn(begins(upgrade, session, admitted));
        let mut answer = Response::new(Bytes::new().into());
        *answer.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let headers = answer.headers_mut();
        headers.insert("connection", HeaderValue::from_static("upgrade"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        if let Ok(accept) = HeaderValue::from_str(&accept(nonce)) {
            headers.insert("sec-websocket-accept", accept);
        }
        Ok(answer)
    }

    /// Whether whoever sends a message over HTTP may do that, and what they send.
    async fn sends<B: HttpBody<Data = Bytes>>(&self, body: B) -> Result<Sent, Answer> {
        let who = self.who(self.says("apikey"), self.says("authorization")).map_err(|(status, why)| {
            let answer = unsent(status, why);
            if status == StatusCode::SERVICE_UNAVAILABLE { later(answer) } else { answer }
        })?;
        let budget = &self.realtime.common.budget;
        let share = self.realtime.place(self.served).map_or_else(|| budget.project(), |place| place.share.clone());
        let mut room = Patience::new(budget, &share, WAIT);
        let read = read_body(&mut room, body, MESSAGE_MAX, Instant::now() + BODY_WITHIN).await;
        let (body, _charge) = read.map_err(|why| match why {
            BodyError::NoRoom => later(unsent(StatusCode::SERVICE_UNAVAILABLE, "Too much is being sent at once")),
            BodyError::TooLarge => {
                let most = MESSAGE_MAX >> 10;
                unsent(StatusCode::PAYLOAD_TOO_LARGE, &format!("One request has at most {most} KiB"))
            }
            BodyError::Late => unsent(StatusCode::REQUEST_TIMEOUT, "The message did not arrive in time"),
            BodyError::Broken => unsent(StatusCode::BAD_REQUEST, "The message broke off"),
        })?;
        Ok(Sent { who, share, body, _charge })
    }

    /// Whether the policies let `sent` go to the private channel `topic`. Whoever has the secret key is not asked for.
    async fn may_send(&self, sent: &Sent, topic: &str) -> Result<bool, Silent> {
        if matches!(sent.who, Caller::Service) {
            return Ok(true);
        }
        let by = Instant::now() + BODY_WITHIN;
        let budget = &self.realtime.common.budget;
        let room = Room { budget, project: &sent.share, wait: WAIT, by, max: policies::ANSWER_MAX };
        let viewer = Viewer::of(&sent.who, None);
        let rights = policies::asks(&**self.db, room, &viewer, topic, (&[], &[BROADCAST])).await?;
        Ok(rights.write(BROADCAST))
    }

    /// Whether a public message goes nowhere here.
    fn only_private(&self) -> bool {
        self.served.db.settings.realtime_private_only
    }

    /// `{"messages": [{"topic", "event", "payload"}]}`: all of them, or none if one is not as it has to be.
    async fn batch<B: HttpBody<Data = Bytes>>(&self, body: B) -> Result<Answer, Answer> {
        let sent = self.sends(body).await?;
        let Some(batch) = std::str::from_utf8(&sent.body).ok().and_then(object::<Batch<'_>>) else {
            return Err(unsent(StatusCode::BAD_REQUEST, "The body is no JSON object"));
        };
        let blank = || invalid(json!({ "messages": ["can't be blank"] }));
        let entries: Option<Vec<&RawValue>> = serde_json::from_str(batch.messages.ok_or_else(blank)?.get()).ok();
        let entries = entries.and_then(|all| all.iter().map(|one| object(one.get())).collect::<Option<Vec<_>>>());
        let entries: Vec<Entry<'_>> = entries.ok_or_else(|| invalid(json!({ "messages": ["is invalid"] })))?;
        if entries.is_empty() {
            return Err(blank());
        }
        let entered: Vec<_> = entries.iter().map(entered).collect();
        if entered.iter().any(Result::is_err) {
            let errors: Vec<_> = entered.into_iter().map(|one| one.err().unwrap_or_else(|| json!({}))).collect();
            return Err(invalid(json!({ "messages": errors })));
        }
        let entered: Vec<_> = entered.into_iter().flatten().collect();
        if self.only_private() && entered.iter().any(|one| !one.private) {
            return Err(unsent(StatusCode::FORBIDDEN, ONLY_PRIVATE));
        }
        let Some(place) = self.realtime.place(self.served) else { return Ok(accepted()) };
        // What may not go to a private channel is left out, and the answer does not say so: nor does the original's.
        let mut may: HashMap<&str, bool> = HashMap::new();
        for one in &entered {
            let topic = format!("{PREFIX}{}", one.topic);
            let name = Name { topic: &topic, private: one.private };
            if !place.is_met(name) {
                continue;
            }
            if one.private && !may.contains_key(&*one.topic) {
                may.insert(&one.topic, self.may_send(&sent, &one.topic).await == Ok(true));
            }
            if one.private && may.get(&*one.topic) != Some(&true) {
                continue;
            }
            let form = |version| {
                let payload = wrapped(&one.event, one.payload, "");
                Some(text(version, (None, None), &topic, "broadcast", &payload))
            };
            place.broadcast(name, None, form).await.map_err(|_| too_many())?;
        }
        Ok(accepted())
    }

    /// One message, the body as it is: any JSON, or bytes.
    async fn message<B>(&self, to: &str, event: &str, private: bool, body: B) -> Result<Answer, Answer>
    where
        B: HttpBody<Data = Bytes>,
    {
        let kind = self.says("content-type").unwrap_or_default();
        let kind = kind.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        let json = kind == "application/json";
        if !json && kind != "application/octet-stream" {
            let why = "Unsupported Media Type. Use application/json or application/octet-stream";
            return Err(refused(StatusCode::UNSUPPORTED_MEDIA_TYPE, why));
        }
        let sent = self.sends(body).await?;
        if !private && self.only_private() {
            return Err(unsent(StatusCode::FORBIDDEN, ONLY_PRIVATE));
        }
        let topic = format!("{PREFIX}{to}");
        for (field, name) in [("topic", topic.as_str()), ("event", event)] {
            if name.len() > NAME_MAX {
                return Err(invalid(json!({ field: [format!("should be at most {NAME_MAX} byte(s)")] })));
            }
        }
        let body = if json {
            let value = serde_json::from_slice::<&RawValue>(&sent.body);
            Body::Json(value.map_err(|_| unsent(StatusCode::BAD_REQUEST, "The body is not JSON"))?.get())
        } else {
            Body::Bytes(&sent.body)
        };
        if private {
            let unprocessable = |why| unsent(StatusCode::UNPROCESSABLE_ENTITY, why);
            match self.may_send(&sent, to).await {
                Ok(true) => {}
                Ok(false) => return Err(unsent(StatusCode::FORBIDDEN, "Unauthorized")),
                Err(Silent::Broken) => return Err(unprocessable("RLS policy error")),
                Err(Silent::Slow) => return Err(unprocessable("Query canceled")),
                Err(Silent::Away) => return Err(unprocessable("Tenant database unavailable")),
            }
        }
        let app = App { event, body };
        if let Some(place) = self.realtime.place(self.served) {
            let form = |version| message::broadcast(version, &topic, app, "");
            place.broadcast(Name { topic: &topic, private }, None, form).await.map_err(|_| too_many())?;
        }
        Ok(accepted())
    }
}

fn too_many() -> Answer {
    later(unsent(StatusCode::TOO_MANY_REQUESTS, "Too many messages at once"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn addresses_of_messages() {
        let one = |rest: &str| one(rest).map(|(topic, event)| format!("{topic} {event}"));
        assert_eq!(one("/api/broadcast/room%2F1/events/a+b%20c").as_deref(), Some("room/1 a+b c"));
        for wrong in
            ["/api/broadcast", "/api/broadcast//events/a", "/api/broadcast/a/events/", "/api/broadcast/a/b/events/c"]
        {
            assert_eq!(one(wrong), None, "{wrong}");
        }
        let uri: Uri = "/realtime/v1/websocket?apikey=a%2Bb&vsn=2.0.0&eventsPerSecond".parse().unwrap();
        assert_eq!(asked(&uri, "apikey").as_deref(), Some("a+b"));
        assert_eq!(asked(&uri, "eventsPerSecond").as_deref(), Some(""));
        assert_eq!(asked(&uri, "key"), None);
    }

    #[test]
    fn whose_address_counts() {
        let address = |said: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", said.parse().unwrap());
            address(&headers).map(|address| address.to_string())
        };
        assert_eq!(address("203.0.113.9").as_deref(), Some("203.0.113.9"));
        // The client has written the first one itself.
        assert_eq!(address("10.0.0.1, 203.0.113.9, 198.51.100.7").as_deref(), Some("203.0.113.9"));
        assert_eq!(address("2001:db8:1:2:3:4:5:6").as_deref(), Some("2001:db8:1:2::"));
        assert_eq!(address("unknown"), None);
    }

    #[test]
    fn what_is_wrong_with_a_message() {
        let checked = |json: &str| {
            let entry: Entry<'_> = serde_json::from_str(json).unwrap();
            entered(&entry).map(|one| format!("{} {} {}", one.topic, one.event, one.payload)).map_err(|e| e.to_string())
        };
        let good = checked(r#"{"topic":"room","event":"moved","payload":{"x": 1}}"#);
        assert_eq!(good.as_deref(), Ok(r#"room moved {"x": 1}"#));
        let bad = checked(r#"{"topic":" ","event":7,"payload":[1]}"#);
        let why = r#"{"event":["is invalid"],"payload":["is invalid"],"topic":["can't be blank"]}"#;
        assert_eq!(bad.unwrap_err(), why);
    }
}
