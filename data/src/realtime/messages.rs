//! Messages from the database: what `realtime.send` and `realtime.broadcast_changes` have put into the outbox there (the
//! node agent's `messages.sql`) goes to everybody in the channel that it is for.
//!
//! One task per project looks into the outbox for as long as somebody is in a channel, and lets the database know that
//! somebody is: it keeps no message for nobody. The task is not the one that reads changes ([`super::reader`]). What
//! takes long there holds up no message.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::BASE64;
use serde::Deserialize;
use serde_json::value::RawValue;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout};

use super::changes::Failed;
use super::message::{self, App, Body};
use super::room::Name;
use super::socket::PREFIX;
use super::{Place, Realtime, lock};

const CLEAR: &str = "SELECT _platform.messages_clear()";
const LISTEN: &str = "SELECT _platform.messages_listen($1, $2, $3)";
const TAKE: &str = "SELECT _platform.messages_take($1, $2)";
/// The numbers of `int4`, `int8` and `bool`.
const NUMBER: u32 = 23;
const LONG: u32 = 20;
const TRUTH: u32 = 16;

/// So many seconds the database keeps messages after it was told to, and how often it is told again.
const LISTEN_FOR: &str = "30";
const RENEWS: Duration = Duration::from_secs(10);
/// From one look to the next: when something came lately, and when nothing did.
const SOON: Duration = Duration::from_millis(100);
const LATER: Duration = Duration::from_millis(250);
const QUIET: Duration = Duration::from_secs(30);
/// A look that takes long is followed by a pause so many times as long, up to this.
const TIMES: u32 = 10;
const SELDOM: Duration = Duration::from_secs(1);
/// Whoever loads a page again is back within this time.
const LINGER: Duration = Duration::from_secs(5);
/// So long whoever comes first waits until the database knows of them.
const MEETS: Duration = Duration::from_millis(500);
/// How long a database that does not answer is left alone, in seconds: each time twice as long, up to this.
const AGAIN: u64 = 5;
/// The same for one that has no outbox: the project has a schema `realtime` of its own.
const NO_OUTBOX: Duration = Duration::from_secs(30);
/// Messages that are taken at once, and their bytes: the largest that there may be fits.
const MOST: &str = "1000";
const ROOM: &str = "262144";
const ANSWER_MAX: usize = 300 << 10;
const WITHIN: Duration = Duration::from_secs(10);
/// So long it may take to pass on what was taken at once, and how long one waits that has no room now.
const TELLS: Duration = Duration::from_secs(10);
const PAUSE: Duration = Duration::from_millis(100);
/// So long clients that are behind are waited for, all together. After it they lose their sockets.
const PATIENCE: Duration = Duration::from_millis(250);

/// Who waits for messages of a project's database, and how it stands with them.
pub struct Messages {
    state: Mutex<State>,
    stage: watch::Sender<Stage>,
}

#[derive(Default)]
struct State {
    waiting: usize,
    /// The task is there.
    read: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// The database does not know yet that somebody waits.
    Begins,
    /// It keeps what it is given to send.
    Comes,
    /// It cannot be asked now, or has no outbox.
    Fails,
}

impl Default for Messages {
    fn default() -> Self {
        Self { state: Mutex::default(), stage: watch::Sender::new(Stage::Begins) }
    }
}

impl Messages {
    /// Whether the task is there.
    pub fn is_read(&self) -> bool {
        lock(&self.state).read
    }

    fn is(&self, now: Stage) {
        self.stage.send_if_modified(|stage| std::mem::replace(stage, now) != now);
    }

    /// The database is about to be told that nobody waits, if so: whoever comes from now on waits for it to know again.
    fn closes(&self) -> bool {
        let state = lock(&self.state);
        let nobody = state.waiting == 0;
        if nobody {
            self.is(Stage::Begins);
        }
        nobody
    }

    /// Ends the task, if nobody waits or if it `has_to` end. Whoever comes from then on begins another one.
    fn rests(&self, has_to: bool) -> bool {
        let mut state = lock(&self.state);
        if state.waiting == 0 || has_to {
            state.read = false;
        }
        !state.read
    }
}

/// A place among those who wait, until it is dropped.
pub struct Waiting(Arc<Place>);

impl Drop for Waiting {
    fn drop(&mut self) {
        lock(&self.0.messages.state).waiting -= 1;
    }
}

impl Place {
    /// Somebody comes into a channel. What the database sends as soon as they are there reaches them: the first one waits
    /// a moment until it knows of them.
    pub async fn waits(self: &Arc<Self>, realtime: &Arc<Realtime>) -> Waiting {
        {
            let mut state = lock(&self.messages.state);
            state.waiting += 1;
            if !state.read {
                state.read = true;
                self.messages.is(Stage::Begins);
                tokio::spawn(follow(realtime.clone(), self.clone()));
            }
        }
        let waiting = Waiting(self.clone());
        let mut stage = self.messages.stage.subscribe();
        let _ = timeout(MEETS, stage.wait_for(|stage| *stage != Stage::Begins)).await;
        waiting
    }
}

/// What was in the outbox.
#[derive(Deserialize)]
struct Taken<'a> {
    /// What it counts for there.
    units: i64,
    /// There is more.
    more: bool,
    #[serde(borrow)]
    messages: Vec<Sent<'a>>,
}

/// Its topic, its event, whether it is private, by what it is known, and its payload or else its bytes.
#[derive(Deserialize)]
struct Sent<'a>(
    #[serde(borrow)] Cow<'a, str>,
    #[serde(borrow)] Cow<'a, str>,
    bool,
    #[serde(borrow)] &'a RawValue,
    #[serde(borrow)] Option<&'a RawValue>,
    #[serde(borrow)] Option<&'a str>,
);

/// The task: takes messages and passes them on for as long as somebody waits.
async fn follow(realtime: Arc<Realtime>, place: Arc<Place>) {
    let mut reader = Reader { place: place.clone(), told: None, cleared: false };
    let (mut came, mut alone, mut failed) = (None::<Instant>, None::<Instant>, 0_u32);
    loop {
        if realtime.leaving() {
            place.messages.rests(true);
            return;
        }
        let nobody = lock(&place.messages.state).waiting == 0;
        let since = *alone.get_or_insert_with(Instant::now);
        if !nobody {
            alone = None;
        } else if since.elapsed() >= LINGER && place.messages.closes() {
            reader.quits().await;
            if place.messages.rests(false) {
                break;
            }
        }
        let began = Instant::now();
        let pause = match reader.looks().await {
            Ok(look) => {
                failed = 0;
                if look != Look::Nothing {
                    came = Some(Instant::now());
                }
                let lately = came.is_some_and(|came| came.elapsed() < QUIET);
                match look {
                    Look::Part => Duration::ZERO,
                    _ => (if lately { SOON } else { LATER }).max((began.elapsed() * TIMES).min(SELDOM)),
                }
            }
            Err(why) => {
                place.messages.is(Stage::Fails);
                let none = matches!(why.code(), "42883" | "3F000");
                if failed == 0 && !none {
                    tracing::warn!(db = &*place.db_ref, why = why.code(), "messages of a database cannot be read now");
                }
                failed += 1;
                reader.told = None;
                if none { NO_OUTBOX } else { Duration::from_secs(AGAIN.min(1 << (failed - 1).min(3))) }
            }
        };
        sleep(pause).await;
    }
    realtime.vacates(&place);
}

/// What a look has found.
#[derive(PartialEq, Eq)]
enum Look {
    Nothing,
    All,
    /// There is more.
    Part,
}

struct Reader {
    place: Arc<Place>,
    /// When the database was told last that somebody waits.
    told: Option<Instant>,
    /// What had been in the outbox before anybody waited is gone.
    cleared: bool,
}

impl Reader {
    /// One look at the outbox, and all that follows from it.
    async fn looks(&mut self) -> Result<Look, Failed> {
        if self.told.is_none() {
            let first = !self.cleared;
            if first {
                self.call(CLEAR, &[], &[]).await?;
                self.cleared = true;
            }
            self.listens(LISTEN_FOR, 0, !first).await?;
            self.place.messages.is(Stage::Comes);
        }
        let Some((json, _charge)) = self.call(TAKE, &[NUMBER, NUMBER], &[MOST, ROOM]).await? else {
            if self.told.is_none_or(|told| told.elapsed() >= RENEWS) {
                self.listens(LISTEN_FOR, 0, false).await?;
            }
            return Ok(Look::Nothing);
        };
        // The columns are the project's to change. What they hold then is no message.
        let taken: Option<Taken<'_>> = serde_json::from_slice(&json).ok();
        let (by, mut patience) = (Instant::now() + TELLS, PATIENCE);
        let (units, more) = taken.as_ref().map_or((0, false), |taken| (taken.units, taken.more));
        for sent in taken.iter().flat_map(|taken| &taken.messages) {
            self.tells(sent, by, &mut patience).await;
        }
        self.listens(LISTEN_FOR, units, more).await?;
        Ok(if more { Look::Part } else { Look::All })
    }

    /// Passes a message on to everybody in its channel. If more is on its way there than goes out now it waits a while.
    async fn tells(&self, sent: &Sent<'_>, by: Instant, patience: &mut Duration) {
        let Sent(topic, event, private, id, payload, bytes) = sent;
        let topic = format!("{PREFIX}{topic}");
        let bytes = bytes.map(|text| BASE64.decode(text.as_bytes()).unwrap_or_default());
        let body = match &bytes {
            Some(bytes) => Body::Bytes(bytes),
            None => Body::Json(payload.map_or("null", RawValue::get)),
        };
        let (app, meta) = (App { event, body }, format!(r#"{{"id":{id}}}"#));
        let name = Name { topic: &topic, private: *private };
        let len = topic.len() + event.len() + meta.len() + app.body.size() + 64;
        for wire in self.place.behind(name, len) {
            wire.out.takes_more(len, patience).await;
        }
        while self.place.broadcast(name, None, |v| message::broadcast(v, &topic, app, &meta)).await.is_err() {
            if Instant::now() >= by {
                return;
            }
            sleep(PAUSE).await;
        }
    }

    /// Nobody waits any longer.
    async fn quits(&mut self) {
        if self.told.take().is_some() {
            // If it is not told it finds out by itself.
            let _ = self.listens("0", 0, false).await;
            self.told = None;
        }
    }

    /// Tells the database that somebody waits for so many seconds more, and what was taken.
    async fn listens(&mut self, seconds: &str, took: i64, more: bool) -> Result<(), Failed> {
        let more = if more { "true" } else { "false" };
        self.call(LISTEN, &[NUMBER, LONG, TRUTH], &[seconds, &took.to_string(), more]).await?;
        self.told = Some(Instant::now());
        Ok(())
    }

    async fn call(
        &self,
        sql: &'static str,
        types: &'static [u32],
        params: &[&str],
    ) -> Result<Option<(bytes::Bytes, crate::budget::Charge)>, Failed> {
        let room = self.place.room(Instant::now() + WITHIN, ANSWER_MAX);
        self.place.database().call(None, sql, types, params, room).await
    }
}
