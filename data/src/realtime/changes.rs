//! Changes of tables (`postgres_changes`): who wants to hear of which, and the way to the project's database.
//!
//! In the database a trigger notes the keys of rows that change while somebody listens (the node agent's `changes.sql`).
//! One task per project ([`super::reader`]) takes the notes, reads the rows in the names of those who want to hear of
//! them, and tells them. It is there for as long as somebody listens.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use ring::digest::{SHA256, digest};
use serde_json::json;
use tokio::sync::Notify;
use tokio::time::Instant;

use super::message::text;
use super::room::Full;
use super::socket::PREFIX;
use super::tables;
use super::wanted::{Wanted, number};
use super::{Place, Realtime, Wire, lock};
use crate::budget::{Charge, Room};
use crate::conn::Reads;
use crate::pipeline::{Read, Settings};
use crate::token::Caller;
use crate::wire::ServerError;

pub type Later<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The database of a project, as realtime asks it.
pub trait Database: Send + Sync {
    /// Another one has another number.
    fn id(&self) -> usize;
    /// Goes up when the schema may have changed.
    fn mark(&self) -> u64;
    /// The value that a function answers: one for the service itself, which may change something and is sent once, or
    /// one that a visitor calls with these settings, of which nothing stays.
    fn call<'a>(
        &'a self,
        visitor: Option<Settings<'a>>,
        sql: &'static str,
        types: &'static [u32],
        params: &'a [&'a str],
        room: Room<'a>,
    ) -> Later<'a, Result<Option<(Bytes, Charge)>, Failed>>;
    /// Reads in the names of visitors, or all of them with the rights of the project's server.
    fn reads<'a>(
        &'a self,
        server: bool,
        reads: &'a [Read<'a>],
        room: Room<'a>,
        by: Instant,
    ) -> Later<'a, Result<Reads, Failed>>;
}

/// Why the database did not answer.
#[derive(Debug)]
pub enum Failed {
    /// It is not there: nothing was done.
    Away,
    /// Nobody knows whether it was done.
    Lost,
    /// It took too long, and was given up: nothing was done.
    Slow,
    /// It was done, and there is no room for what it answered.
    TooLarge,
    Refused(Box<ServerError>),
}

impl Failed {
    /// What the log says of it: a code, and nothing that the project's own code may have said.
    pub fn code(&self) -> &str {
        match self {
            Self::Away => "away",
            Self::Lost => "lost",
            Self::Slow => "slow",
            Self::TooLarge => "too large",
            Self::Refused(why) => &why.code,
        }
    }
}

/// Somebody in whose name rows are read.
pub struct Viewer {
    pub role: &'static str,
    pub claims: String,
    pub sub: String,
    /// The same for two of whom the database hears the same.
    pub hash: [u8; 32],
}

impl Viewer {
    /// `token`: what `who` has shown, if they signed in and their claims are not known as a text any more.
    pub fn of(who: &Caller, token: Option<&str>) -> Self {
        let role = who.role();
        let signed = match who {
            Caller::User { claims } if !claims.json.is_empty() => Some(claims.json.clone()),
            Caller::User { .. } => token.and_then(crate::jws::payload),
            _ => None,
        };
        let sub = match who {
            Caller::User { claims } => claims.sub.clone().unwrap_or_default(),
            _ => String::new(),
        };
        let claims = signed.unwrap_or_else(|| format!(r#"{{"role":"{role}"}}"#));
        let mut hash = [0; 32];
        hash.copy_from_slice(digest(&SHA256, format!("{role}\n{sub}\n{claims}").as_bytes()).as_ref());
        Self { role, claims, sub, hash }
    }

    /// The project's own server.
    pub fn server() -> Self {
        Self::of(&Caller::Service, None)
    }

    /// What is asked in their name is asked with this. `within`: in milliseconds.
    pub fn settings<'a>(&'a self, within: u64, search_path: &'a str, read_only: bool) -> Settings<'a> {
        Settings {
            role: self.role,
            claims: &self.claims,
            sub: &self.sub,
            method: "GET",
            path: "/realtime/v1",
            headers: "{}",
            cookies: "{}",
            statement_timeout_ms: within,
            search_path,
            work_mem: "4MB",
            read_only,
        }
    }

    pub fn bit(&self) -> u8 {
        tables::bit(self.role)
    }
}

/// A channel that wants to hear of changes.
pub struct Listener {
    pub id: u64,
    pub wire: Arc<Wire>,
    pub topic: Box<str>,
    pub join_ref: Option<Box<str>>,
    viewer: Mutex<Arc<Viewer>>,
    /// Its parameters, each with its number.
    pub wanted: Vec<(u32, Wanted)>,
    _charge: Charge,
}

impl Listener {
    pub fn viewer(&self) -> Arc<Viewer> {
        lock(&self.viewer).clone()
    }

    /// Tells them how it stands with the changes that they want to hear of.
    pub fn says(&self, ok: bool, what: &str) {
        says(&self.wire, (&self.topic, self.join_ref.as_deref()), ok, what);
    }
}

/// Tells whoever is in a channel how it stands with the changes that they want to hear of.
pub fn says(wire: &Wire, (topic, join_ref): (&str, Option<&str>), ok: bool, what: &str) {
    let name = topic.strip_prefix(PREFIX).unwrap_or(topic);
    let status = if ok { "ok" } else { "error" };
    let told = json!({ "extension": "postgres_changes", "status": status, "message": what, "channel": name });
    wire.out.say(text(wire.out.version, (join_ref, None), topic, "system", &told.to_string()));
}

/// Who listens in a project.
#[derive(Default)]
pub struct Changes {
    state: Mutex<State>,
    /// Somebody came, went or is somebody else now.
    pub news: Notify,
}

#[derive(Default)]
struct State {
    listeners: BTreeMap<u64, Arc<Listener>>,
    turn: u64,
    /// The task is there.
    read: bool,
}

impl Changes {
    /// Whoever listens now, if that is not as it was at `turn`; and the turn now.
    pub fn since(&self, turn: u64) -> Option<(u64, Vec<Arc<Listener>>)> {
        let state = lock(&self.state);
        (state.turn != turn).then(|| (state.turn, state.listeners.values().cloned().collect()))
    }

    /// Whether the task is there.
    pub fn is_read(&self) -> bool {
        lock(&self.state).read
    }

    /// Ends the task, if nobody listens or if it `has_to` end. Whoever comes from then on begins another one.
    pub fn rests(&self, has_to: bool) -> bool {
        let mut state = lock(&self.state);
        if state.listeners.is_empty() || has_to {
            state.read = false;
        }
        !state.read
    }
}

/// A place among those who listen, until it is dropped.
pub struct Listening {
    place: Arc<Place>,
    listener: Arc<Listener>,
}

impl Listening {
    pub fn viewer(&self) -> Arc<Viewer> {
        self.listener.viewer()
    }

    /// Whoever listens has another token.
    pub fn renewed(&self, viewer: Arc<Viewer>) {
        *lock(&self.listener.viewer) = viewer;
        lock(&self.place.changes.state).turn += 1;
        self.place.changes.news.notify_one();
    }
}

impl Drop for Listening {
    fn drop(&mut self) {
        let mut state = lock(&self.place.changes.state);
        state.listeners.remove(&self.listener.id);
        state.turn += 1;
        drop(state);
        self.place.changes.news.notify_one();
    }
}

/// Reads the parameters of a join. The first that is none is what is wrong with all of them.
pub fn read(raw: &[&str]) -> Result<Vec<(u32, Wanted)>, String> {
    let mut wanted: Vec<(u32, Wanted)> = Vec::with_capacity(raw.len());
    for raw in raw {
        let number = number(raw);
        if !wanted.iter().any(|(other, _)| *other == number) {
            wanted.push((number, Wanted::read(raw)?));
        }
    }
    Ok(wanted)
}

impl Place {
    /// Somebody in `topic` wants to hear of changes. The task tells them whether they will.
    pub fn listen(
        self: &Arc<Self>,
        realtime: &Arc<Realtime>,
        (topic, join_ref): (&str, Option<&str>),
        wire: &Arc<Wire>,
        viewer: Arc<Viewer>,
        wanted: Vec<(u32, Wanted)>,
    ) -> Result<Listening, Full> {
        let weight = 512 + viewer.claims.len() + wanted.iter().map(|(_, wanted)| 2 * wanted.weight()).sum::<usize>();
        let charge = self.now(weight).ok_or(Full::Memory)?;
        let listener = Arc::new(Listener {
            id: self.common.id(),
            wire: wire.clone(),
            topic: topic.into(),
            join_ref: join_ref.map(Into::into),
            viewer: Mutex::new(viewer),
            wanted,
            _charge: charge,
        });
        let mut state = lock(&self.changes.state);
        state.listeners.insert(listener.id, listener.clone());
        state.turn += 1;
        if !state.read {
            state.read = true;
            tokio::spawn(super::reader::follow(realtime.clone(), self.clone()));
        }
        drop(state);
        self.changes.news.notify_one();
        Ok(Listening { place: self.clone(), listener })
    }

    /// The database now.
    pub fn database(&self) -> Arc<dyn Database> {
        lock(&self.db).clone()
    }

    /// The database is this one from now on.
    pub fn moves(&self, db: Arc<dyn Database>) {
        let mut now = lock(&self.db);
        if now.id() != db.id() {
            *now = db;
        }
    }
}
