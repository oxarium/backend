//! One socket: what its client says is done here, one thing after the other, and what waits for the client is written.
//!
//! Both halves are one task. The reading half ends with the way in which the socket is to end, and has left all rooms
//! then. The writing half ends it, once the client had a moment to take what was said last. Most sockets do nothing at
//! most times: one that waits holds no buffer.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io::{ErrorKind, IoSlice};
use std::net::Shutdown;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use bytes::{Buf, Bytes};
use ring::digest::{SHA256, digest};
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use tokio::net::TcpStream;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval_at, sleep, sleep_until, timeout};

use super::changes::{self, Listening, Viewer};
use super::frame::{Close, Event, Frame, Reader, pong};
use super::message::{self, NAME_MAX, Payload, Refs, Said, Version, object, reply, text};
use super::messages::Waiting;
use super::outbox::{End, Message, Outbox};
use super::policies::{May, Silent};
use super::room::{Full, Name, PERSON_MAX, Seat};
use super::wanted::numbered;
use super::{Admitted, Pace, Place, Realtime, Wire, is_revoked, lock, uuid};
use crate::budget::Charge;
use crate::revocations::{Revocations, rfc3339};
use crate::server::unix_now;
use crate::snapshot::Served;
use crate::token::{AUDIENCE, Caller, Presented, Refused, resolve};

/// A client says something every 25 s. One that is silent for so long is gone.
const SILENCE: Duration = Duration::from_secs(60);
/// So long a socket may be open without a channel.
const EMPTY: Duration = Duration::from_secs(600);
/// How often a socket looks whether its client is there, and whether its key and its tokens are good. It looks at once
/// when its project changes or a session of it ends.
const TICK: Duration = Duration::from_secs(15);
/// So many seconds a token is good after its end: its client is about to send the next one.
const GRACE: i64 = 30;
/// Channels of one socket.
const CHANNELS: usize = 100;
/// The most parameters of one channel for changes of tables, and their bytes together.
const PARAMETERS: usize = 100;
const PARAMETERS_MAX: usize = 64 << 10;
/// What one message of a client counts for, and how much of that it may be ahead of the clock: a hundred messages a
/// second, and two hundred at once. It waits for its turn, however long that is.
const EACH: Duration = Duration::from_millis(10);
const AHEAD: Duration = Duration::from_secs(2);
const ANY: Duration = Duration::from_secs(3600);
/// A refused channel counts for so many messages: whoever comes with a bad token again and again has to wait.
const REFUSED: u32 = 50;
/// Nothing more is read from a client while more messages than this wait for it, for a second at most.
const ANSWERS: usize = 32;
const PAUSE: Duration = Duration::from_millis(20);
const PAUSES: u32 = 50;
/// A client that takes nothing for this long loses its socket.
const PATIENCE: Duration = Duration::from_secs(10);
/// So long it has once the socket is to end, to go on taking and then to take what is said last.
const LAST_WORDS: Duration = Duration::from_secs(2);
/// Messages that are written at once.
const BATCH: usize = 16;
/// What is read at once.
const READ: usize = 8 << 10;
/// The longest key by which somebody is known in a channel.
const KEY_MAX: usize = 1 << 10;

/// What every topic begins with.
pub const PREFIX: &str = "realtime:";
/// What Phoenix answers about a topic that nobody has joined.
const UNMATCHED: &str = r#"{"reason":"unmatched topic"}"#;
pub const ONLY_PRIVATE: &str = "This project only allows private channels";
const NO_DATABASE: &str = "Realtime was unable to connect to the project database";

pub struct Session {
    realtime: Arc<Realtime>,
    place: Arc<Place>,
    wire: Arc<Wire>,
    /// What opened the socket. It has to be good for as long as that is open.
    key: Box<str>,
    from_browser: bool,
    /// Who speaks by the key alone.
    own: Arc<Caller>,
    /// The last token that was good, by its hash: clients send the same one for each of their channels.
    last: Option<([u8; 32], Arc<Caller>)>,
    channels: Vec<Channel>,
    reader: Reader,
    /// What was read and not looked at yet.
    rest: Bytes,
    /// The room of the message under way.
    charge: Charge,
    pace: Pace,
    /// When the client said something last.
    heard: Instant,
    /// Since when it has no channel.
    alone: Instant,
}

/// A channel that the client has joined.
struct Channel {
    seat: Seat,
    who: Arc<Caller>,
    /// What the policies let them do, if they are asked. Else nothing is forbidden.
    may: Option<Box<May>>,
    /// Whether it wants to know who is there.
    watches: bool,
    /// Whether it wants to know that a broadcast was sent, and whether it wants to have its own ones.
    ack: bool,
    own: bool,
    /// By what others know who is there.
    key: Arc<str>,
    /// It wants to hear of changes of tables.
    changes: Option<Listening>,
    /// The database may have something to say here.
    _waiting: Waiting,
}

impl Channel {
    fn name(&self) -> &str {
        name(&self.seat.topic)
    }

    /// Whether they hear what is sent, and whether they are told who is there.
    fn reads(&self) -> (bool, bool) {
        reads(self.may.as_deref(), self.watches)
    }
}

fn reads(may: Option<&May>, watches: bool) -> (bool, bool) {
    may.map_or((true, watches), |may| (may.hears, watches && may.watches == Some(true)))
}

/// The topic as the client calls it.
pub fn name(topic: &str) -> &str {
    topic.strip_prefix(PREFIX).unwrap_or(topic)
}

/// Why somebody may not speak: a code of the original server, and what it says.
struct Why(&'static str, Cow<'static, str>);

/// Serves a socket until it ends. It is open for as long as `_admitted` is held.
pub async fn serve(session: Box<Session>, stream: TcpStream, _admitted: Admitted) {
    let wire = session.wire.clone();
    let reads = async {
        let end = session.read(&stream).await;
        wire.out.end(end);
        std::future::pending::<()>().await;
    };
    tokio::select! {
        biased;
        () = write(&stream, &wire.out) => {}
        () = reads => {}
    }
}

// ------------------------------------------------------------------ what waits for the client

/// Writes what comes into the outbox until the socket ends.
async fn write(stream: &TcpStream, out: &Outbox) {
    // What is being written, and how much of its first message the client has already.
    let (mut batch, mut from) = (Vec::new(), 0);
    let mut moved = Instant::now();
    let end = loop {
        if batch.is_empty() {
            batch = out.take(BATCH);
            moved = Instant::now();
        }
        match (out.ended(), batch.is_empty()) {
            (Some(End::Gone), _) => return,
            (Some(end), true) => break end,
            (None, true) => {
                out.news().await;
                continue;
            }
            (_, false) => {}
        }
        match write_some(stream, out.version, &mut batch, &mut from) {
            Ok(bytes) => {
                out.taken(bytes);
                moved = Instant::now();
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                let patience = if out.ended().is_some() { LAST_WORDS } else { PATIENCE };
                tokio::select! {
                    ready = stream.writable() => if ready.is_err() { return },
                    () = out.news() => {}
                    () = sleep_until(moved + patience) => return,
                }
            }
            Err(_) => return,
        }
    };
    // Every socket would hold room for it.
    Box::pin(timeout(LAST_WORDS, last_words(stream, end))).await.ok();
}

/// Writes as much of `batch` as the client takes now, and lets go of what it has.
fn write_some(
    stream: &TcpStream,
    version: Version,
    batch: &mut Vec<Arc<Message>>,
    from: &mut usize,
) -> std::io::Result<usize> {
    let mut slices = [IoSlice::new(&[]); BATCH];
    let mut skip = *from;
    let mut many = 0;
    for (slice, message) in slices.iter_mut().zip(batch.iter()) {
        *slice = IoSlice::new(message.frame(version).map_or(&[][..], |frame| &frame.bytes()[skip..]));
        skip = 0;
        many += 1;
    }
    let wrote = stream.try_write_vectored(&slices[..many])?;
    if wrote == 0 {
        return Err(ErrorKind::WriteZero.into());
    }
    let (mut left, mut whole) = (*from + wrote, 0);
    for message in batch.iter() {
        let len = message.frame(version).map_or(0, |frame| frame.bytes().len());
        if left < len {
            break;
        }
        left -= len;
        whole += 1;
    }
    batch.drain(..whole);
    *from = left;
    Ok(wrote)
}

/// Says why the socket ends, and waits until the client ends it too: if something of the client were still unread when
/// it is closed, the client would lose what was said to it.
async fn last_words(stream: &TcpStream, end: End) {
    let frame = end.frame();
    let mut bytes = frame.as_ref().map_or(&[][..], Frame::bytes);
    while !bytes.is_empty() {
        match stream.try_write(bytes) {
            Ok(some) => bytes = &bytes[some..],
            Err(e) if e.kind() == ErrorKind::WouldBlock && stream.writable().await.is_ok() => {}
            Err(_) => return,
        }
    }
    if socket2::SockRef::from(stream).shutdown(Shutdown::Write).is_err() {
        return;
    }
    loop {
        match some(stream) {
            Ok(bytes) if bytes.is_empty() => return,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock && stream.readable().await.is_ok() => {}
            Err(_) => return,
        }
    }
}

// ------------------------------------------------------------------ what the client says

thread_local! {
    /// What sockets read into. A thread reads from one at a time.
    static READS: RefCell<[u8; READ]> = const { RefCell::new([0; READ]) };
}

/// What there is to read now; nothing at all: the other side has closed.
fn some(stream: &TcpStream) -> std::io::Result<Bytes> {
    READS.with_borrow_mut(|room| {
        let bytes = stream.try_read(&mut room[..])?;
        Ok(Bytes::copy_from_slice(&room[..bytes]))
    })
}

/// The fields of a JSON object; what is no object, or has a field of the wrong kind, has none.
fn fields<'a, T: Deserialize<'a> + Default>(json: Option<&'a RawValue>) -> T {
    json.and_then(|json| object(json.get())).unwrap_or_default()
}

/// A text, or a number or a boolean as a text.
fn word(json: Option<&RawValue>) -> Option<String> {
    let json = json?.get();
    match json.as_bytes().first()? {
        b'"' => serde_json::from_str(json).ok(),
        b'{' | b'[' | b'n' => None,
        _ => Some(json.to_owned()),
    }
}

/// `true`, also as a text.
fn yes(json: Option<&RawValue>) -> bool {
    json.is_some_and(|json| matches!(json.get(), "true" | r#""true""# | r#""1""#))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Join<'a> {
    #[serde(borrow)]
    config: Option<&'a RawValue>,
    #[serde(borrow)]
    access_token: Option<&'a RawValue>,
    #[serde(borrow)]
    user_token: Option<&'a RawValue>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Config<'a> {
    #[serde(borrow)]
    broadcast: Option<&'a RawValue>,
    #[serde(borrow)]
    presence: Option<&'a RawValue>,
    #[serde(borrow)]
    postgres_changes: Option<&'a RawValue>,
    #[serde(borrow)]
    private: Option<&'a RawValue>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Broadcasts<'a> {
    #[serde(borrow)]
    ack: Option<&'a RawValue>,
    #[serde(borrow, rename = "self")]
    own: Option<&'a RawValue>,
}

/// Also what is said of somebody who is there.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Presence<'a> {
    #[serde(borrow)]
    enabled: Option<&'a RawValue>,
    #[serde(borrow)]
    key: Option<&'a RawValue>,
    #[serde(borrow)]
    event: Option<&'a RawValue>,
    #[serde(borrow)]
    payload: Option<&'a RawValue>,
}

impl Session {
    /// The session of a socket that was opened with `key`, by which `own` speaks.
    pub fn new(admitted: &Admitted, wire: Arc<Wire>, key: &str, from_browser: bool, own: Caller) -> Box<Self> {
        let now = Instant::now();
        Box::new(Self {
            realtime: admitted.realtime.clone(),
            place: admitted.place.clone(),
            wire,
            key: key.into(),
            from_browser,
            own: Arc::new(own),
            last: None,
            channels: Vec::new(),
            reader: Reader::default(),
            rest: Bytes::new(),
            charge: Charge::default(),
            pace: Pace::new(),
            heard: now,
            alone: now,
        })
    }

    /// What came with the handshake already.
    pub fn begins_with(&mut self, bytes: &[u8]) {
        self.rest = Bytes::copy_from_slice(bytes);
    }

    /// Does what the client says for as long as the socket is open, and says how it is to end.
    async fn read(mut self: Box<Self>, stream: &TcpStream) -> End {
        let mut tick = interval_at(Instant::now() + TICK, TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            if let Err(end) = self.next(stream, &mut tick).await {
                return end;
            }
        }
    }

    /// Does what was read, reads more, or waits until there is something to do.
    async fn next(&mut self, stream: &TcpStream, tick: &mut Interval) -> Result<(), End> {
        while !self.rest.is_empty() {
            let mut input = &self.rest[..];
            let event = self.reader.next(&mut input).map_err(End::Said)?;
            let took = self.rest.len() - input.len();
            self.rest.advance(took);
            if let Some(event) = event {
                self.happens(event).await?;
            }
        }
        // It is empty, and held what was read until now.
        self.rest = Bytes::new();
        for _ in 0..PAUSES {
            if self.wire.out.waiting() <= ANSWERS {
                break;
            }
            sleep(PAUSE).await;
        }
        match some(stream) {
            Ok(bytes) if bytes.is_empty() => return Err(End::Gone),
            Ok(bytes) => {
                self.rest = bytes;
                self.heard = Instant::now();
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => return Err(End::Gone),
        }
        tokio::select! {
            ready = stream.readable() => ready.map_err(|_| End::Gone),
            () = self.wire.look.notified() => self.look(),
            _ = tick.tick() => self.look(),
        }
    }

    /// Waits for the client's turn.
    async fn turn(&mut self) {
        let now = Instant::now();
        if let Some(from) = self.pace.take(now, EACH, AHEAD, ANY).filter(|from| *from > now) {
            sleep_until(from).await;
        }
    }

    async fn happens(&mut self, event: Event) -> Result<(), End> {
        match event {
            Event::Needs(bytes) => {
                let more = bytes.saturating_sub(self.charge.bytes());
                self.charge.merge(self.place.soon(more).await.ok_or(End::Said(Close::Later))?);
            }
            Event::Ping(said) => {
                self.turn().await;
                self.wire.out.say(pong(&said));
            }
            Event::Close(code) => return Err(End::Theirs(code)),
            Event::Message(kind, bytes) => {
                let _charge = std::mem::take(&mut self.charge);
                self.turn().await;
                // What is no message is passed over.
                if let Some(said) = message::read(self.wire.out.version, kind, &bytes) {
                    self.does(&said).await;
                }
            }
        }
        Ok(())
    }

    fn say(&self, refs: Refs<'_>, topic: &str, event: &str, payload: &str) {
        self.wire.out.say(text(self.wire.out.version, refs, topic, event, payload));
    }

    fn answer(&self, refs: Refs<'_>, topic: &str, ok: bool, response: &str) {
        self.wire.out.say(reply(self.wire.out.version, refs, topic, ok, response));
    }

    async fn does(&mut self, said: &Said<'_>) {
        let (topic, reference) = (&*said.topic, said.reference.as_deref());
        if topic == "phoenix" && said.event == "heartbeat" {
            return self.answer((None, reference), topic, true, "{}");
        }
        // What waits for the database is seldom, and every socket would hold room for it.
        if said.event == "phx_join" {
            return Box::pin(self.join(said)).await;
        }
        let Some(at) = self.channels.iter().position(|channel| *channel.seat.topic == *topic) else {
            return if said.event == "phx_leave" {
                self.answer((said.join_ref.as_deref(), reference), topic, true, "{}");
            } else {
                self.answer((None, reference), topic, false, UNMATCHED);
            };
        };
        if said.join_ref.is_some() && said.join_ref.as_deref() != self.channels[at].seat.join_ref.as_deref() {
            // It means the channel that this one has taken the place of, and has heard of its end.
            return;
        }
        match &*said.event {
            "phx_leave" => {
                let channel = self.leave(at);
                let join_ref = channel.seat.join_ref.as_deref();
                self.answer((join_ref, reference), topic, true, "{}");
                self.closed(topic, join_ref);
            }
            "broadcast" => self.broadcast(at, reference, &said.payload).await,
            "presence" => self.presence(at, reference, &said.payload).await,
            "access_token" => Box::pin(self.renewed(at, &said.payload)).await,
            _ => {}
        }
    }

    // -------------------------------------------------------------- channels

    async fn join(&mut self, said: &Said<'_>) {
        let (topic, reference) = (&*said.topic, said.reference.as_deref());
        let Some(name) = topic.strip_prefix(PREFIX) else {
            return self.answer((None, reference), topic, false, UNMATCHED);
        };
        // Who joins again means the new one.
        let before = self.channels.iter().position(|channel| *channel.seat.topic == *topic);
        let before = before.map(|at| self.leave(at).seat.join_ref.take());
        if let Err(Why(code, what)) = self.enter(name, said).await {
            let _ = self.pace.take(Instant::now(), EACH * REFUSED, AHEAD, ANY);
            let reason = json!({ "reason": format!("{code}: {what}") }).to_string();
            self.answer((said.join_ref.as_deref(), reference), topic, false, &reason);
        }
        if let Some(join_ref) = before {
            self.closed(topic, join_ref.as_deref());
        }
    }

    /// Joins the channel `name`. The answer is the first that the client hears of it.
    async fn enter(&mut self, name: &str, said: &Said<'_>) -> Result<(), Why> {
        let join: Join<'_> = match said.payload {
            Payload::Json(json) => object(json).unwrap_or_default(),
            Payload::App(_) => Join::default(),
        };
        let config: Config<'_> = fields(join.config);
        if name.is_empty() {
            return Err(Why("TopicNameRequired", "You must provide a topic name".into()));
        }
        if said.topic.len() > NAME_MAX {
            let most = NAME_MAX - PREFIX.len();
            return Err(Why("TopicNameTooLong", format!("A topic name has at most {most} bytes").into()));
        }
        let presence: Presence<'_> = fields(config.presence);
        let key = word(presence.key).filter(|key| !key.is_empty()).unwrap_or_else(uuid);
        if key.len() > KEY_MAX {
            let what = format!("Presence key is {} bytes, the maximum is {KEY_MAX} bytes", key.len());
            return Err(Why("PresenceKeyTooLarge", what.into()));
        }
        let private = yes(config.private);
        if !private && self.place.served().is_some_and(|served| served.db.settings.realtime_private_only) {
            return Err(Why("PrivateOnly", ONLY_PRIVATE.into()));
        }
        if self.channels.len() >= CHANNELS {
            return Err(Why("ChannelRateLimitReached", "Too many channels".into()));
        }
        let token = [join.access_token, join.user_token].into_iter().find_map(word).filter(|token| !token.is_empty());
        let who = self.who(token.as_deref())?;
        let wanted = parameters(config.postgres_changes)?;
        let watches = yes(presence.enabled);
        let may = if private { self.asks(&who, token.as_deref(), (name, watches)).await? } else { None };
        let waiting = self.place.waits(&self.realtime).await;
        let broadcasts: Broadcasts<'_> = fields(config.broadcast);
        let refs = (said.join_ref.as_deref(), said.reference.as_deref());
        // The client knows what it hears by the numbers that its parameters get here.
        let with_numbers: Vec<_> = wanted.iter().map(|raw| numbered(raw)).collect();
        let response = format!(r#"{{"postgres_changes":[{}]}}"#, with_numbers.join(","));
        let welcome = reply(self.wire.out.version, refs, &said.topic, true, &response);
        let of = (Name { topic: &said.topic, private }, refs.0);
        let seat = self.place.enter(of, &self.wire, reads(may.as_deref(), watches), welcome).map_err(|_| no_room())?;
        self.channels.push(Channel {
            changes: if wanted.is_empty() { None } else { self.listens(&seat, &who, token.as_deref(), &wanted) },
            seat,
            who,
            may,
            watches,
            ack: yes(broadcasts.ack),
            own: yes(broadcasts.own),
            key: key.into(),
            _waiting: waiting,
        });
        self.known();
        // Their session may have ended meanwhile.
        self.wire.look.notify_one();
        Ok(())
    }

    /// Asks the policies what `who` may read in the private channel `name`. `None`: they are not asked for who has the
    /// secret key.
    async fn asks(
        &self,
        who: &Arc<Caller>,
        token: Option<&str>,
        (name, watches): (&str, bool),
    ) -> Result<Option<Box<May>>, Why> {
        if matches!(**who, Caller::Service) {
            return Ok(None);
        }
        let viewer = self.viewer(who, token);
        let known = Arc::strong_count(&viewer) > 1;
        let weight = size_of::<May>() + if known { 0 } else { viewer.claims.len() };
        let charge = self.place.now(weight).ok_or_else(no_room)?;
        let may = May::read(&self.place, (viewer, charge), name, watches).await;
        let may = may.map_err(|why| match why {
            Silent::Away => Why("UnableToConnectToProject", NO_DATABASE.into()),
            Silent::Slow => Why(CANCELLED, "The policies of realtime.messages took too long".into()),
            Silent::Broken => not_allowed(name),
        })?;
        if reads(Some(&may), watches) == (false, false) {
            return Err(not_allowed(name));
        }
        Ok(Some(Box::new(may)))
    }

    /// Has the client told of changes of tables. If that cannot be it hears why, and has the channel all the same.
    fn listens(&self, seat: &Seat, who: &Arc<Caller>, token: Option<&str>, wanted: &[&str]) -> Option<Listening> {
        let refs = (&*seat.topic, seat.join_ref.as_deref());
        let listening = changes::read(wanted).and_then(|wanted| {
            let listening = self.place.listen(&self.realtime, refs, &self.wire, self.viewer(who, token), wanted);
            listening.map_err(|_| "There is no room for it now".to_owned())
        });
        listening.map_err(|why| changes::says(&self.wire, refs, false, &why)).ok()
    }

    /// `who` as the database hears of them. Channels with the same token share it.
    fn viewer(&self, who: &Arc<Caller>, token: Option<&str>) -> Arc<Viewer> {
        let mut same = self.channels.iter().filter(|channel| Arc::ptr_eq(&channel.who, who));
        let known = same.find_map(|channel| match (&channel.may, &channel.changes) {
            (Some(may), _) => Some(may.viewer.clone()),
            (None, changes) => changes.as_ref().map(Listening::viewer),
        });
        known.unwrap_or_else(|| Arc::new(Viewer::of(who, token)))
    }

    /// Takes a channel out. The client is not told by this.
    fn leave(&mut self, at: usize) -> Channel {
        let channel = self.channels.swap_remove(at);
        if self.channels.is_empty() {
            self.alone = Instant::now();
        }
        self.known();
        channel
    }

    /// Tells the client that a channel has ended.
    fn closed(&self, topic: &str, join_ref: Option<&str>) {
        self.say((join_ref, join_ref), topic, "phx_close", "{}");
    }

    /// Ends a channel, and says why.
    fn end(&mut self, at: usize, why: &str) {
        let channel = self.leave(at);
        let (topic, join_ref) = (&*channel.seat.topic, channel.seat.join_ref.as_deref());
        let told = json!({ "extension": "system", "status": "error", "message": why, "channel": channel.name() });
        self.say((join_ref, None), topic, "system", &told.to_string());
        self.closed(topic, join_ref);
    }

    /// Whether they may send something in this channel, or why not.
    async fn may_send(&mut self, at: usize) -> Result<(), &'static str> {
        let Channel { seat, may: Some(may), .. } = &mut self.channels[at] else { return Ok(()) };
        let sends = match may.sends {
            Some(sends) => Ok(sends),
            None => Box::pin(may.send(&self.place, name(&seat.topic))).await,
        };
        match sends {
            Ok(true) => Ok(()),
            Ok(false) => Err("unauthorized"),
            Err(Silent::Away) => Err("unable_to_connect_to_project"),
            Err(Silent::Slow) => Err("query_canceled"),
            Err(Silent::Broken) => Err("rls_policy_error"),
        }
    }

    async fn broadcast(&mut self, at: usize, reference: Option<&str>, payload: &Payload<'_>) {
        let may = self.may_send(at).await;
        let channel = &self.channels[at];
        let topic = &*channel.seat.topic;
        let refs = (channel.seat.join_ref.as_deref(), reference);
        if let Err(why) = may {
            if channel.ack {
                self.answer(refs, topic, false, &json!({ "error": why }).to_string());
            }
            return;
        }
        let (name, except) = (channel.seat.name(), (!channel.own).then_some(&*self.wire));
        let sent = match *payload {
            Payload::App(app) => self.place.broadcast(name, except, |v| message::broadcast(v, topic, app, "")).await,
            // As it was written.
            Payload::Json(json) if json.starts_with('{') => {
                let form = |version| Some(text(version, (None, None), topic, "broadcast", json));
                self.place.broadcast(name, except, form).await
            }
            Payload::Json(_) => return,
        };
        if channel.ack {
            self.answer(refs, topic, sent.is_ok(), if sent.is_ok() { "{}" } else { r#"{"error":"overloaded"}"# });
        }
    }

    /// Whether they may say in this channel that they are there. Who does wants to know who else is.
    async fn may_track(&mut self, at: usize) -> bool {
        let Channel { seat, may, watches, .. } = &mut self.channels[at];
        let tracks = match may {
            None => true,
            Some(may) => match may.tracks {
                Some(tracks) => tracks,
                None => Box::pin(may.track(&self.place, name(&seat.topic))).await == Ok(true),
            },
        };
        *watches |= tracks;
        tracks
    }

    async fn presence(&mut self, at: usize, reference: Option<&str>, payload: &Payload<'_>) {
        let Payload::Json(json) = *payload else { return };
        let said: Presence<'_> = object(json).unwrap_or_default();
        let event = word(said.event).map(|event| event.to_ascii_lowercase());
        let may = event.as_deref() != Some("track") || self.may_track(at).await;
        let channel = &self.channels[at];
        let (topic, refs) = (&*channel.seat.topic, (channel.seat.join_ref.as_deref(), reference));
        let done = reply(self.wire.out.version, refs, topic, true, "{}");
        let why = match event.as_deref() {
            _ if !may => return self.answer(refs, topic, false, "{}"),
            None => return self.wire.out.say(done),
            Some("untrack") => return self.place.untrack(&channel.seat, done),
            Some("track") => {
                let says = said.payload.map_or("{}", RawValue::get);
                if !says.starts_with('{') {
                    "Presence track payload must be a map"
                } else if says.len() > PERSON_MAX {
                    "Track message size exceeded"
                } else {
                    match self.place.track(&channel.seat, (&channel.key, says), channel.reads().1, done) {
                        Ok(()) => return,
                        Err(Full::Room) => "Too many are present in this channel",
                        Err(_) => "There is no room for it now",
                    }
                }
            }
            Some(_) => return self.answer(refs, topic, false, "{}"),
        };
        self.answer(refs, topic, false, &json!({ "reason": why }).to_string());
    }

    // -------------------------------------------------------------- who speaks

    /// The client has another token for a channel.
    async fn renewed(&mut self, at: usize, payload: &Payload<'_>) {
        let Payload::Json(json) = *payload else { return };
        let said: Join<'_> = object(json).unwrap_or_default();
        let Some(token) = word(said.access_token).filter(|token| !token.is_empty()) else { return };
        let who = match self.who(Some(&token)) {
            Ok(who) if Arc::ptr_eq(&who, &self.channels[at].who) => return,
            Ok(who) => who,
            Err(Why(_, what)) => return self.end(at, &what),
        };
        if let Err(why) = self.asks_again(at, &who, &token).await {
            return self.end(at, &why);
        }
        let channel = &self.channels[at];
        if let Some(changes) = &channel.changes {
            let known = channel.may.as_ref().map(|may| may.viewer.clone());
            changes.renewed(known.unwrap_or_else(|| self.viewer(&who, Some(&token))));
        }
        self.channels[at].who = who;
        self.known();
        self.wire.look.notify_one();
    }

    /// Asks the policies of a private channel again, for somebody with another token: who may not read any more what they
    /// could until now has to go. What they may write is asked when they do.
    async fn asks_again(&mut self, at: usize, who: &Arc<Caller>, token: &str) -> Result<(), Cow<'static, str>> {
        let channel = &self.channels[at];
        if !channel.seat.private {
            return Ok(());
        }
        let may = self.asks(who, Some(token), (channel.name(), channel.watches)).await;
        let may = may.map_err(|Why(code, what)| match code {
            CANCELLED => "Query was cancelled, please try again".into(),
            _ => what,
        })?;
        let (before, now) = (channel.reads(), reads(may.as_deref(), channel.watches));
        if before.0 && !now.0 || before.1 && !now.1 {
            let name = channel.name();
            return Err(format!("You no longer have permission to read from this Channel topic: {name}").into());
        }
        self.place.may(&channel.seat, now).map_err(|_| "There is no room for it now")?;
        self.channels[at].may = may;
        Ok(())
    }

    /// Who speaks with `token`; without one it is who the key says.
    fn who(&mut self, token: Option<&str>) -> Result<Arc<Caller>, Why> {
        let Some(token) = token else { return Ok(self.own.clone()) };
        let gone = || Why("Unauthorized", "This project is not served here any more".into());
        let served = self.place.served().ok_or_else(gone)?;
        let revocations = self.realtime.revocations.read().unwrap_or_else(PoisonError::into_inner);
        let (now, hash) = (unix_now(), digest(&SHA256, token.as_bytes()));
        if let Some((known, who)) = &self.last
            && known[..] == *hash.as_ref()
            && over(who, &served, &revocations, now, 0).is_none()
        {
            return Ok(who.clone());
        }
        let authorization = format!("Bearer {token}");
        let presented =
            Presented { apikey: Some(&self.key), authorization: Some(&authorization), from_browser: self.from_browser };
        let (project, preview) = (served.db.project_id.as_str(), !served.db.path.is_empty());
        let who =
            resolve(&served, &presented, now, &rfc3339(now), |claims| revocations.revoked(project, preview, claims));
        let mut who = match who {
            Ok(who) => who,
            Err(Refused::Unauthorized) => return Err(why_not(&served, token, now)),
            Err(Refused::SecretFromBrowser { sha256 }) => {
                self.realtime.report.exposed(&served.db.db_ref, &sha256, &rfc3339(now));
                return Err(Why("Unauthorized", "A secret key does not belong into a browser".into()));
            }
        };
        if let Caller::User { claims } = &mut who {
            // That is for SQL, and it is long.
            claims.json = String::new();
        }
        let who = Arc::new(who);
        let mut known = [0; 32];
        known.copy_from_slice(hash.as_ref());
        self.last = Some((known, who.clone()));
        Ok(who)
    }

    /// Lets others know who speaks here: they tell the socket when a session ends.
    fn known(&self) {
        let mut callers: Vec<Arc<Caller>> = Vec::new();
        for Channel { who, .. } in &self.channels {
            if matches!(**who, Caller::User { .. }) && !callers.iter().any(|other| Arc::ptr_eq(other, who)) {
                callers.push(who.clone());
            }
        }
        *lock(&self.wire.callers) = callers;
    }

    /// Looks whether all that the socket relies on is still so.
    fn look(&mut self) -> Result<(), End> {
        let now = Instant::now();
        let silent = now.duration_since(self.heard) > SILENCE;
        let empty = self.channels.is_empty() && now.duration_since(self.alone) > EMPTY;
        let served = self.place.served().filter(|_| !silent && !empty);
        let served = served.ok_or(End::Said(Close::Away))?;
        let now = unix_now();
        let presented = Presented { apikey: Some(&self.key), authorization: None, from_browser: self.from_browser };
        if resolve(&served, &presented, now, &rfc3339(now), |_| false).is_err() {
            return Err(End::Said(Close::Refused));
        }
        let ended: Vec<_> = {
            let revocations = self.realtime.revocations.read().unwrap_or_else(PoisonError::into_inner);
            let only_private = served.db.settings.realtime_private_only;
            let ends = |c: &Channel| {
                let public = only_private && !c.seat.private;
                if public { Some(ONLY_PRIVATE.to_owned()) } else { over(&c.who, &served, &revocations, now, GRACE) }
            };
            self.channels.iter().enumerate().filter_map(|(at, c)| Some((at, ends(c)?))).collect()
        };
        // From the last: another one takes the place of each that goes.
        for (at, why) in ended.into_iter().rev() {
            self.end(at, &why);
        }
        Ok(())
    }
}

/// The code of a question to the database that took too long.
const CANCELLED: &str = "QueryCanceled";

fn no_room() -> Why {
    Why("RealtimeOverloaded", "There is no room for one more channel now".into())
}

fn not_allowed(name: &str) -> Why {
    Why("Unauthorized", format!("You do not have permissions to read from this Channel topic: {name}").into())
}

/// What a join wants to hear of changes of tables, as it was written.
fn parameters(asked: Option<&RawValue>) -> Result<Vec<&str>, Why> {
    let wrong = |what: String| Why("InvalidJoinPayload", what.into());
    let Some(asked) = asked.map(RawValue::get).filter(|asked| *asked != "null") else { return Ok(Vec::new()) };
    let each: Vec<&RawValue> =
        serde_json::from_str(asked).map_err(|_| wrong("postgres_changes has to be a list".to_owned()))?;
    if each.len() > PARAMETERS || asked.len() > PARAMETERS_MAX {
        let most = PARAMETERS_MAX >> 10;
        return Err(wrong(format!("postgres_changes has at most {PARAMETERS} entries and {most} KiB")));
    }
    let each: Vec<&str> = each.into_iter().map(RawValue::get).collect();
    if each.iter().any(|raw| !raw.starts_with('{')) {
        return Err(wrong("each entry of postgres_changes has to be an object".to_owned()));
    }
    Ok(each)
}

/// Why `who` may not speak any more: the session has ended, or the token more than `grace` seconds ago.
fn over(who: &Caller, served: &Served, revocations: &Revocations, now: i64, grace: i64) -> Option<String> {
    let Caller::User { claims } = who else { return None };
    if is_revoked(revocations, served, who) {
        return Some("The session of this token has ended".to_owned());
    }
    let past = now - claims.exp.unwrap_or(i64::MIN / 2);
    (past >= grace).then(|| format!("Token has expired {past} seconds ago"))
}

/// Why a token is refused.
fn why_not(served: &Served, token: &str, now: i64) -> Why {
    let Some(claims) = crate::jws::verify(token, |kid| served.key(kid)) else {
        return if token.split('.').filter(|part| !part.is_empty()).count() == 3 {
            Why("JwtSignatureError", "Failed to validate JWT signature".into())
        } else {
            Why("MalformedJWT", "The token provided is not a valid JWT".into())
        };
    };
    if !crate::jws::claims_valid(&claims, &served.db.issuer, Some(AUDIENCE), now, false) {
        return Why("InvalidJWTToken", "The token is not for this project".into());
    }
    match claims.exp {
        Some(exp) if exp > now => Why("Unauthorized", "The session of this token has ended".into()),
        exp => {
            let past = now - exp.unwrap_or(0);
            Why("InvalidJWTToken", format!("Token has expired {past} seconds ago").into())
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tokio::net::{TcpListener, TcpStream};

    use super::super::tests::{admitted, realtime};
    use super::*;

    /// Thousands of sockets are open and say nothing. What the runtime keeps for one is the size of this.
    #[tokio::test]
    async fn a_socket_that_waits_is_small() {
        let realtime = realtime(1 << 20, 10);
        let wire = Arc::new(Wire::new(&realtime, Version::Two, None));
        let admitted = admitted(&realtime, &wire).unwrap();
        let session = Session::new(&admitted, wire, "key", false, Caller::Anon);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let size = size_of::<Session>() + size_of_val(&serve(session, stream, admitted));
        assert!(size <= 2048, "{size} bytes, {} of them for the session", size_of::<Session>());
    }
}
