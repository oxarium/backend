//! What is said over a socket: the messages of Phoenix's channels, in the two texts that its clients know, and the binary
//! form in which `realtime-js` sends what an app broadcasts.
//!
//! Payloads are passed on as they were written. What a client sends is read as far as its own five fields; a payload is
//! known to be JSON, and nothing more.

use std::borrow::Cow;

use serde::Deserialize;
use serde_json::value::RawValue;

use super::frame::{Draft, Frame, Kind};

/// The longest topic, with `realtime:` before its name, and the longest name of an app's own event: a byte says how long
/// they are in the binary form.
pub const NAME_MAX: usize = 255;
/// The longest `ref` that is answered to.
const REF_MAX: usize = 64;

/// The form that a socket speaks, by the `vsn` of its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// `1.0.0`: a message is an object.
    One,
    /// `2.0.0`: it is an array, and there are binary ones.
    Two,
}

impl Version {
    /// `None`: a form that nobody speaks here. An address without `vsn` means the first, as in Phoenix.
    pub fn of(vsn: Option<&str>) -> Option<Self> {
        match vsn {
            None => Some(Self::One),
            Some(vsn) if vsn.starts_with("1.0.") => Some(Self::One),
            Some(vsn) if vsn.starts_with("2.0.") => Some(Self::Two),
            Some(_) => None,
        }
    }
}

/// A `join_ref` and a `ref`, each as the JSON that a client wrote: a text with its quotes, or a number. Its answer has
/// them again.
pub type Refs<'a> = (Option<&'a str>, Option<&'a str>);

/// A message of a client.
#[derive(Debug, PartialEq, Eq)]
pub struct Said<'a> {
    pub join_ref: Option<Cow<'a, str>>,
    pub reference: Option<Cow<'a, str>>,
    pub topic: Cow<'a, str>,
    pub event: Cow<'a, str>,
    pub payload: Payload<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Payload<'a> {
    /// Any JSON.
    Json(&'a str),
    /// What an app broadcasts, in the binary form.
    App(App<'a>),
}

/// The app's own event of a broadcast and what comes with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App<'a> {
    pub event: &'a str,
    pub body: Body<'a>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    Json(&'a str),
    Bytes(&'a [u8]),
}

impl Body<'_> {
    pub fn size(&self) -> usize {
        match self {
            Self::Json(json) => json.len(),
            Self::Bytes(bytes) => bytes.len(),
        }
    }
}

/// `ref` and `join_ref` as they come: clients count in texts, and Phoenix gives back whatever it was.
fn reference(raw: Option<&RawValue>) -> Option<Option<Cow<'_, str>>> {
    let Some(raw) = raw.map(RawValue::get) else { return Some(None) };
    (raw.len() <= REF_MAX && !raw.starts_with(['{', '['])).then(|| Some(raw.into()))
}

/// A JSON object. A list with the same values in their order is none.
pub fn object<'a, T: Deserialize<'a>>(json: &'a str) -> Option<T> {
    json.trim_ascii_start().starts_with('{').then(|| serde_json::from_str(json).ok()).flatten()
}

/// A message, or `None` for what is none: that is passed over, and the socket stays.
pub fn read(version: Version, kind: Kind, message: &[u8]) -> Option<Said<'_>> {
    match (version, kind) {
        (Version::One, Kind::Text) => {
            #[derive(Deserialize)]
            struct Object<'a> {
                #[serde(borrow, default)]
                join_ref: Option<&'a RawValue>,
                #[serde(borrow, default, rename = "ref")]
                reference: Option<&'a RawValue>,
                #[serde(borrow)]
                topic: Cow<'a, str>,
                #[serde(borrow)]
                event: Cow<'a, str>,
                #[serde(borrow)]
                payload: &'a RawValue,
            }
            let m: Object<'_> = object(std::str::from_utf8(message).ok()?)?;
            Some(Said {
                join_ref: reference(m.join_ref)?,
                reference: reference(m.reference)?,
                topic: m.topic,
                event: m.event,
                payload: Payload::Json(m.payload.get()),
            })
        }
        (Version::Two, Kind::Text) => {
            #[derive(Deserialize)]
            struct Array<'a>(
                #[serde(borrow)] Option<&'a RawValue>,
                #[serde(borrow)] Option<&'a RawValue>,
                #[serde(borrow)] Cow<'a, str>,
                #[serde(borrow)] Cow<'a, str>,
                #[serde(borrow)] &'a RawValue,
            );
            let m: Array<'_> = serde_json::from_slice(message).ok()?;
            Some(Said {
                join_ref: reference(m.0)?,
                reference: reference(m.1)?,
                topic: m.2,
                event: m.3,
                payload: Payload::Json(m.4.get()),
            })
        }
        (Version::One, Kind::Binary) => None,
        (Version::Two, Kind::Binary) => binary(message),
    }
}

/// A broadcast of an app from a client.
const PUSH: u8 = 3;
/// One to a client.
const BROADCAST: u8 = 4;

/// Seven bytes say what it is, how long five texts are and whether the body is JSON; then the texts and the body.
/// The fifth text is the client's own note (`metadata`), which goes no further.
fn binary(message: &[u8]) -> Option<Said<'_>> {
    let (&[PUSH, join_ref, reference, topic, event, metadata, json], rest) = message.split_first_chunk::<7>()? else {
        return None;
    };
    let mut rest = rest;
    let mut text = |len: u8| {
        let (now, later) = rest.split_at_checked(usize::from(len))?;
        rest = later;
        std::str::from_utf8(now).ok()
    };
    let (join_ref, reference) = (text(join_ref)?, text(reference)?);
    let (topic, event) = (text(topic)?, text(event)?);
    text(metadata)?;
    let body = if json == 0 {
        Body::Bytes(rest)
    } else {
        // Whoever gets it reads it as JSON, and would stumble over anything else.
        let raw: &RawValue = serde_json::from_slice(rest).ok()?;
        Body::Json(raw.get())
    };
    let payload = Payload::App(App { event, body });
    let (join_ref, reference) = (plain(join_ref)?, plain(reference)?);
    Some(Said { join_ref, reference, topic: topic.into(), event: "broadcast".into(), payload })
}

/// The binary form has no quotes around a `ref`. One that needs more than quotes is nobody's.
fn plain(text: &str) -> Option<Option<Cow<'_, str>>> {
    let known = text.len() <= REF_MAX && text.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
    known.then(|| (!text.is_empty()).then(|| format!("\"{text}\"").into()))
}

/// A message to a client. `payload` is JSON.
pub fn text(version: Version, refs: Refs<'_>, topic: &str, event: &str, payload: &str) -> Frame {
    let (join_ref, reference) = (refs.0.unwrap_or("null").as_bytes(), refs.1.unwrap_or("null").as_bytes());
    let mut to = Draft::with_room(64 + topic.len() + event.len() + payload.len());
    match version {
        // This form has no `join_ref`.
        Version::One => {
            to.put(br#"{"topic":"#).put_json(topic).put(br#","event":"#).put_json(event);
            to.put(br#","payload":"#).put(payload.as_bytes()).put(br#","ref":"#).put(reference).put(b"}")
        }
        Version::Two => {
            to.put(b"[").put(join_ref).put(b",").put(reference).put(b",").put_json(topic).put(b",").put_json(event);
            to.put(b",").put(payload.as_bytes()).put(b"]")
        }
    };
    to.message(Kind::Text)
}

/// The answer to a message with these `refs`. `response` is JSON.
pub fn reply(version: Version, refs: Refs<'_>, topic: &str, ok: bool, response: &str) -> Frame {
    let status = if ok { "ok" } else { "error" };
    text(version, refs, topic, "phx_reply", &format!(r#"{{"status":"{status}","response":{response}}}"#))
}

/// What an app broadcast, for those who speak `version`; `None`: this form has no words for it. `meta`: a JSON object
/// that says more of it, or nothing.
pub fn broadcast(version: Version, topic: &str, app: App<'_>, meta: &str) -> Option<Frame> {
    let short = if version == Version::Two { in_bytes(topic, app, meta) } else { None };
    // Where a name is too long for the one form it is said in the other.
    short.or_else(|| {
        let Body::Json(payload) = app.body else { return None };
        Some(text(version, (None, None), topic, "broadcast", &wrapped(app.event, payload, meta)))
    })
}

fn in_bytes(topic: &str, app: App<'_>, meta: &str) -> Option<Frame> {
    let (json, body) = match app.body {
        Body::Json(payload) => (1, payload.as_bytes()),
        Body::Bytes(bytes) => (0, bytes),
    };
    let len = |text: &str| u8::try_from(text.len()).ok();
    let head = [BROADCAST, len(topic)?, len(app.event)?, len(meta)?, json];
    let mut to = Draft::with_room(head.len() + topic.len() + app.event.len() + meta.len() + body.len());
    to.put(&head).put(topic.as_bytes()).put(app.event.as_bytes()).put(meta.as_bytes()).put(body);
    Some(to.message(Kind::Binary))
}

/// An app's event in the payload of a `broadcast`.
pub fn wrapped(event: &str, payload: &str, meta: &str) -> String {
    let event = serde_json::Value::from(event);
    let (name, meta) = if meta.is_empty() { ("", "") } else { (r#","meta":"#, meta) };
    format!(r#"{{"type":"broadcast","event":{event},"payload":{payload}{name}{meta}}}"#)
}

#[cfg(test)]
pub mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::super::frame::tests::masked;
    use super::super::frame::{Event, MESSAGE_MAX, Reader};
    use super::*;

    pub fn text_of(frame: &Frame) -> Value {
        let bytes = frame.bytes();
        assert_eq!(bytes[0], 0x81);
        let from = if bytes[1] < 126 { 2 } else { 4 };
        serde_json::from_slice(&bytes[from..]).unwrap()
    }

    #[test]
    fn both_forms_say_the_same() {
        let one = br#"{"topic":"realtime:a","event":"phx_join","payload":{"config":{}},"ref":"1","join_ref":"1"}"#;
        let two = br#"["1","1","realtime:a","phx_join",{"config":{}}]"#;
        let expected = Said {
            join_ref: Some("\"1\"".into()),
            reference: Some("\"1\"".into()),
            topic: "realtime:a".into(),
            event: "phx_join".into(),
            payload: Payload::Json(r#"{"config":{}}"#),
        };
        assert_eq!(read(Version::One, Kind::Text, one).unwrap(), expected);
        assert_eq!(read(Version::Two, Kind::Text, two).unwrap(), expected);
        // Without a `join_ref`, with a number, and a topic that is not written plainly.
        let said = read(Version::Two, Kind::Text, br#"[null,7,"real\u0074ime:\u00e9","heartbeat",{}]"#).unwrap();
        assert_eq!((said.join_ref, said.reference.as_deref(), &*said.topic), (None, Some("7"), "realtime:é"));
        let said = read(Version::One, Kind::Text, br#"{"topic":"phoenix","event":"heartbeat","payload":{}}"#).unwrap();
        assert_eq!((said.join_ref, said.reference), (None, None));
    }

    #[test]
    fn what_is_no_message_is_none() {
        let long = format!(r#"[null,"{}","t","e",{{}}]"#, "1".repeat(REF_MAX));
        for text in ["", "{}", "[]", "null", r#"["1","1","t","e"]"#, r#"["1","1",2,"e",{}]"#, r#"["1",{},"t","e",{}]"#]
            .into_iter()
            .chain([long.as_str(), r#"["1","1","t","e",{]"#])
        {
            assert_eq!(read(Version::Two, Kind::Text, text.as_bytes()), None, "{text}");
        }
        assert_eq!(read(Version::Two, Kind::Text, b"[null,null,\"t\",\"e\",\"\xff\"]"), None, "not UTF-8");
        assert_eq!(read(Version::One, Kind::Text, br#"["1","1","t","e",{}]"#), None);
        assert_eq!(read(Version::One, Kind::Binary, &[3, 0, 0, 0, 0, 0, 0]), None);
    }

    /// Whatever a stranger sends, in whatever pieces: it is read, or it ends the socket. Nothing else becomes of it,
    /// and a message that is read can be said again.
    #[test]
    fn noise_is_read_or_refused() {
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        let texts = [
            br#"["1","2","realtime:a","phx_join",{"config":{"presence":{"key":"\u00e9"}}}]"#.to_vec(),
            br#"{"topic":"realtime:a","event":"heartbeat","payload":{},"ref":"1","join_ref":null}"#.to_vec(),
            push(true, "{}", br#"{"a":1}"#),
            push(false, "", &[0, 255, 1, 2, 3]),
        ];
        let (mut read_well, mut refused) = (0, 0);
        for _ in 0..40_000 {
            let mut bytes = Vec::new();
            for _ in 0..=random(3) {
                let opcode = [1, 2, 1, 2, 0, 8, 9, 10, 3][random(9)];
                let text = &texts[random(texts.len())];
                let len = if random(3) > 0 { text.len() } else { random(text.len()) };
                bytes.extend(masked(opcode, random(5) > 0, &text[..len]));
            }
            for _ in 0..random(4) {
                let at = random(bytes.len());
                bytes[at] = random(256) as u8;
            }
            let mut reader = Reader::default();
            'socket: for mut piece in bytes.chunks(1 + random(bytes.len())) {
                loop {
                    match reader.next(&mut piece) {
                        Ok(None) => break,
                        Ok(Some(Event::Message(kind, message))) => {
                            for version in [Version::One, Version::Two] {
                                let Some(said) = read(version, kind, &message) else { continue };
                                read_well += 1;
                                if let Payload::App(app) = said.payload {
                                    assert!(broadcast(Version::Two, &said.topic, app, "").is_some());
                                    let _ = broadcast(Version::One, &said.topic, app, "");
                                }
                            }
                        }
                        Ok(Some(_)) => {}
                        Err(_) => {
                            refused += 1;
                            break 'socket;
                        }
                    }
                }
                assert!(piece.is_empty());
                assert!(reader.holds() <= MESSAGE_MAX + 125);
            }
        }
        assert!(read_well > 1000 && refused > 1000, "{read_well} read, {refused} refused");
    }

    /// The bytes that `realtime-js` makes of `channel.send({ type: 'broadcast', event: 'typing', payload: … })`.
    fn push(json: bool, metadata: &str, body: &[u8]) -> Vec<u8> {
        let texts = ["1", "2", "realtime:a", "typing", metadata];
        let mut message = vec![PUSH];
        message.extend(texts.iter().map(|t| t.len() as u8));
        message.push(json.into());
        message.extend(texts.concat().bytes());
        message.extend_from_slice(body);
        message
    }

    #[test]
    fn a_binary_broadcast_goes_on_in_the_form_of_who_gets_it() {
        let sent = push(true, r#"{"a":1}"#, br#"{"who":"Ada"}"#);
        let said = read(Version::Two, Kind::Binary, &sent).unwrap();
        // The refs are texts again, as they were before the client made bytes of them.
        let refs = (said.join_ref.as_deref(), said.reference.as_deref());
        assert_eq!((refs, &*said.topic, &*said.event), ((Some("\"1\""), Some("\"2\"")), "realtime:a", "broadcast"));
        let Payload::App(app) = said.payload else { panic!("{said:?}") };
        assert_eq!(app, App { event: "typing", body: Body::Json(r#"{"who":"Ada"}"#) });
        let whole = |body: &[u8], json| {
            let message = [&[4, 10, 6, 0, json][..], b"realtime:atyping", body].concat();
            [&[0x82, message.len() as u8][..], &message].concat()
        };
        let frame = broadcast(Version::Two, &said.topic, app, "").unwrap();
        assert_eq!(frame.bytes(), whole(br#"{"who":"Ada"}"#, 1));
        let expected = json!({
            "topic": "realtime:a", "event": "broadcast", "ref": null,
            "payload": { "type": "broadcast", "event": "typing", "payload": { "who": "Ada" } }
        });
        assert_eq!(text_of(&broadcast(Version::One, "realtime:a", app, "").unwrap()), expected);
        assert_eq!(
            text_of(&reply(Version::Two, refs, "realtime:a", true, "{}")),
            json!(["1", "2", "realtime:a", "phx_reply", { "status": "ok", "response": {} }])
        );

        let sent = push(false, "", &[0, 159, 146, 150]);
        let Payload::App(app) = read(Version::Two, Kind::Binary, &sent).unwrap().payload else { panic!() };
        assert_eq!(app.body, Body::Bytes(&[0, 159, 146, 150]));
        assert_eq!(broadcast(Version::Two, "realtime:a", app, "").unwrap().bytes(), whole(&[0, 159, 146, 150], 0));
        assert_eq!(broadcast(Version::One, "realtime:a", app, ""), None);
    }

    #[test]
    fn a_message_from_the_database_says_its_id() {
        let meta = r#"{"id":"0b7c"}"#;
        let app = App { event: "moved", body: Body::Json("[1]") };
        let frame = broadcast(Version::Two, "realtime:a", app, meta).unwrap();
        let texts = [&[4, 10, 5, 13, 1][..], b"realtime:amoved", meta.as_bytes(), b"[1]"].concat();
        assert_eq!(frame.bytes(), [&[0x82, texts.len() as u8][..], &texts].concat());
        let wrapped = json!({ "type": "broadcast", "event": "moved", "payload": [1], "meta": { "id": "0b7c" } });
        assert_eq!(text_of(&broadcast(Version::One, "realtime:a", app, meta).unwrap())["payload"], wrapped);
        // Its name is too long for the one form.
        let app = App { event: &"e".repeat(256), ..app };
        let said = text_of(&broadcast(Version::Two, "realtime:a", app, meta).unwrap());
        assert_eq!((&said[3], &said[4]["meta"]["id"]), (&json!("broadcast"), &json!("0b7c")));
        let app = App { body: Body::Bytes(b"[1]"), ..app };
        assert_eq!(broadcast(Version::Two, "realtime:a", app, meta), None, "bytes have only that one");
    }

    #[test]
    fn a_binary_message_that_is_not_whole_is_none() {
        let whole = push(true, "", b"{}");
        assert!(read(Version::Two, Kind::Binary, &whole).is_some());
        let mut other = whole.clone();
        other[0] = 0;
        let mut quote = whole.clone();
        quote[7] = b'"';
        for (what, bytes) in [
            ("nothing", &[][..]),
            ("only its first bytes", &whole[..7]),
            ("a text that is cut", &whole[..12]),
            ("no body", &whole[..whole.len() - 2]),
            ("half a body", &whole[..whole.len() - 1]),
            ("another kind", &other),
            ("a ref with a quote", &quote),
            ("a body that is no JSON", &push(true, "", b"{} {}")),
        ] {
            assert_eq!(read(Version::Two, Kind::Binary, bytes), None, "{what}");
        }
    }

    #[test]
    fn a_message_to_a_client() {
        let refs = (Some("\"3\""), Some("4"));
        let payload = r#"{"a":[1,2]}"#;
        assert_eq!(
            text_of(&text(Version::Two, refs, "realtime:\"a\"", "system", payload)),
            json!(["3", 4, "realtime:\"a\"", "system", { "a": [1, 2] }])
        );
        assert_eq!(
            text_of(&text(Version::One, refs, "realtime:a", "system", payload)),
            json!({ "topic": "realtime:a", "event": "system", "payload": { "a": [1, 2] }, "ref": 4 })
        );
        let long = format!("\"{}\"", "x".repeat(200));
        assert_eq!(text_of(&text(Version::Two, (None, None), "t", "e", &long))[4], "x".repeat(200));
        for (vsn, version) in [
            (None, Some(Version::One)),
            (Some("1.0.0"), Some(Version::One)),
            (Some("2.0.0"), Some(Version::Two)),
            (Some("3.0.0"), None),
            (Some(""), None),
        ] {
            assert_eq!(Version::of(vsn), version, "{vsn:?}");
        }
    }
}
