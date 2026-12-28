//! The task that tells a project's listeners of changes ([`super::changes`]).
//!
//! Ten times a second it takes the notes that the database has made: the keys of the rows that changed. It finds out
//! which filters hold for these rows, asks for the rows in the name of each person who wants to hear of them, and tells
//! them what came back, in the order of the changes. A row that they do not see is not told, nor one that is gone.
//!
//! What cannot be told (more at once than the database notes, or while it was away) is left out. Whoever listens hears
//! that something was, as soon as the table shows it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use ring::digest::{Context, SHA256};
use serde::Deserialize;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use serde_json::json;
use serde_json::value::RawValue;
use tokio::time::{Instant, sleep, sleep_until};

use super::changes::{Database, Failed, Listener, Viewer};
use super::message::{Version, text};
use super::outbox::{Message, Outbox};
use super::tables::{PATTERNS, SERVER, Statement, Table};
use super::wanted::{Condition, Event, Test, Wanted};
use super::{Pace, Place, Realtime, WAIT, lock};
use crate::budget::{Charge, Room};
use crate::conn::{Answer, Reads};
use crate::pipeline::{Read, Settings};
use crate::revocations::rfc3339;
use crate::server::search_path;
use crate::wire::{ServerError, data_row};

const TABLES: &str = "SELECT _platform.changes_tables()";
const LISTEN: &str = "SELECT _platform.changes_listen($1, $2)";
const WRITERS: &str = "SELECT _platform.changes_writers($1)";
const TAKE: &str = "SELECT _platform.changes_take($1, $2)";
/// The numbers of `int8[]`, `int4` and `text[]`.
const NUMBERS: u32 = 1016;
const NUMBER: u32 = 23;
const TEXTS: u32 = 1009;

/// So many seconds the database notes what changes after it was asked to, and how often it is asked again.
const LISTEN_FOR: &str = "30";
const RENEWS: Duration = Duration::from_secs(10);
/// From one look to the next: as long as changes come, and when none came for a while. A look that takes long is
/// followed by a longer pause.
const SOON: Duration = Duration::from_millis(100);
const LATER: Duration = Duration::from_millis(250);
const SELDOM: Duration = Duration::from_secs(1);
const QUIET: Duration = Duration::from_secs(30);
/// Those who come at about the same time are met together.
const TOGETHER: Duration = Duration::from_millis(10);
/// Whoever loads a page again is back within this time, and finds everything as it was.
const LINGER: Duration = Duration::from_secs(5);
/// So long whoever comes waits for a transaction that was writing already, before they hear that they are told.
const BEFORE: Duration = Duration::from_secs(5);
/// How often somebody hears that something was left out.
const OWNS_UP: Duration = Duration::from_secs(5);
/// How long a database that does not answer is left alone, in seconds: each time twice as long, up to this.
const AGAIN: u64 = 5;
/// After so many times in a row whoever waits hears of it.
const PATIENT: u32 = 3;
/// Notes that are taken at once: at most, and at least when they are large.
const MOST: usize = 1000;
const LEAST: usize = 50;
/// Notes that are told together: as many as a mask has bits.
const SLICE: usize = 128;
/// Questions that go out together, how long one of them may take (in milliseconds), and all of them.
const PACKET: usize = 256;
const ONE: u64 = 3000;
const ALL: Duration = Duration::from_secs(10);
/// The most bytes that come back at once.
const ANSWER_MAX: usize = 1 << 20;
const TABLES_MAX: usize = 2 << 20;
/// What a question in somebody's name counts for: at most ten thousand of them are asked in a second.
const EACH: Duration = Duration::from_micros(100);
const AHEAD: Duration = Duration::from_millis(100);
const ANY: Duration = Duration::from_secs(3600);
/// Values that rows are compared with in one question.
const VALUES: usize = 390;
/// Patterns can take very long. Questions with some go out by themselves: so many together, and each may take so long
/// (in milliseconds). Those that take longer are looked for among the others for this long, and given up.
const PATTERNS_AT_ONCE: usize = 16;
const PATTERN: u64 = 500;
const SEARCHES: Duration = Duration::from_secs(5);
/// So long it may take to tell what came at once. What is left then is left out.
const TELLS: Duration = Duration::from_secs(30);
/// So long clients that are behind are waited for, all of a slice together.
const PATIENCE: Duration = Duration::from_millis(250);
/// `query_canceled`
const CANCELLED: &str = "57014";
/// Messages are kept for the next who hears the same, up to so many bytes.
const KEPT: usize = 512 << 10;
/// What a parameter takes for each table that it means.
const MEANING: usize = 256;

// ------------------------------------------------------------------ what the database says

/// A row that changed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Note {
    rel: i64,
    event: Event,
    key: Vec<String>,
    /// The key that it had before, if that was another one.
    was: Option<Vec<String>>,
    /// In milliseconds since 1970.
    at: i64,
}

#[derive(Deserialize)]
struct Taken {
    changes: Vec<Note>,
    /// Tables of which not everything was noted, and the transactions that were writing to them then.
    over: Vec<(i64, BTreeSet<String>)>,
}

#[derive(Deserialize)]
struct Listened {
    listened: Vec<i64>,
    /// Of these nothing was noted before, and the transactions that were writing to them already.
    fresh: Vec<(i64, BTreeSet<String>)>,
}

fn parsed<T: DeserializeOwned>(json: &[u8]) -> Result<T, Failed> {
    serde_json::from_slice(json).map_err(|error| {
        tracing::warn!(%error, "the database's own functions for realtime answer something else");
        Failed::Lost
    })
}

/// A row is told as it is now. So of each kind of change the last one counts, and none that came before its end.
fn coalesced(mut notes: Vec<Note>) -> Vec<Note> {
    let mut keep = vec![false; notes.len()];
    let mut later: HashMap<(i64, &[String]), (bool, bool, bool)> = HashMap::new();
    for (note, keep) in notes.iter().zip(&mut keep).rev() {
        let (inserted, updated, deleted) = later.entry((note.rel, &note.key)).or_default();
        if *deleted {
            continue;
        }
        let known = match note.event {
            Event::Insert => std::mem::replace(inserted, true),
            Event::Update => std::mem::replace(updated, true),
            Event::Delete => std::mem::replace(deleted, true),
        };
        *keep = !known || note.was.is_some();
    }
    let mut keep = keep.into_iter();
    notes.retain(|_| keep.next().unwrap_or(false));
    notes
}

/// Values as Postgres reads a list of them.
fn list<T: AsRef<str>>(values: impl IntoIterator<Item = T>) -> String {
    let mut to = String::from("{");
    for value in values {
        to.push_str(if to.len() > 1 { ",\"" } else { "\"" });
        for c in value.as_ref().chars() {
            if matches!(c, '"' | '\\') {
                to.push('\\');
            }
            to.push(c);
        }
        to.push('"');
    }
    to.push('}');
    to
}

fn numbers<'a>(numbers: impl IntoIterator<Item = &'a i64>) -> String {
    let numbers: Vec<_> = numbers.into_iter().map(i64::to_string).collect();
    format!("{{{}}}", numbers.join(","))
}

/// The bits of a mask that are set, by their numbers.
fn bits(mut mask: u128) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let at = mask.trailing_zeros() as usize;
        mask &= mask.checked_sub(1)?;
        Some(at)
    })
}

/// The first half of the bits of `of`, and all below them; `None`: there is only one.
fn half(of: u128) -> Option<u128> {
    let many = of.count_ones() as usize;
    let at = bits(of).nth(many / 2).filter(|_| many > 1)?;
    Some((1 << at) - 1)
}

// ------------------------------------------------------------------ who listens to what

/// A table that is told of, and the statements that read it.
struct Known {
    table: Table,
    /// What its rows are read with, as below `/rest/v1`.
    path: String,
    questions: [OnceLock<Statement>; 3],
    keys: OnceLock<Statement>,
}

impl Known {
    fn new(table: Table) -> Self {
        let path = search_path(&table.schema);
        Self { table, path, questions: Default::default(), keys: OnceLock::new() }
    }

    fn question(&self, role: u8) -> &Statement {
        let at = usize::from(role / 2).min(2);
        self.questions[at].get_or_init(|| self.table.question(role))
    }

    /// The keys of `notes` as lists, one for each column.
    fn lists<'a>(&self, keys: impl Iterator<Item = &'a Vec<String>> + Clone) -> Vec<String> {
        (0..self.table.key_len()).map(|at| list(keys.clone().filter_map(|key| key.get(at)))).collect()
    }
}

/// What a parameter means for a role, in the tables as they are.
struct Meaning {
    event: Option<Event>,
    select: Option<Vec<String>>,
    tables: BTreeMap<i64, Want>,
    _charge: Charge,
}

/// The same for a new one; or why it means nothing.
type Meant = Result<BTreeMap<i64, Want>, String>;

/// What messages say of a table's columns to a role that has chosen some, or none.
type Columns = HashMap<(i64, u8, Option<Vec<String>>), Arc<str>>;

/// What each meaning hears of, table by table. It is known by its address.
type Hears<'a> = HashMap<usize, (&'a Meaning, Vec<(i64, u128)>)>;

struct Want {
    conditions: Vec<(String, Condition)>,
    /// What messages say of the columns.
    columns: Arc<str>,
}

impl Meaning {
    /// The changes among `parts` that it means, as far as they are known to be of a table and a kind.
    fn hears(&self, part: &Part) -> u128 {
        match self.event {
            None => part.inserts | part.updates | part.deletes,
            Some(Event::Insert) => part.inserts,
            Some(Event::Update) => part.updates,
            Some(Event::Delete) => part.deletes,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// It does not know yet whether it is told.
    Waits,
    Told,
    /// Its parameters mean nothing in the tables as they are.
    Refused,
}

/// What they hear once they are told of changes, and again when that goes on in the name of another token.
const SUBSCRIBED: &str = "Subscribed to PostgreSQL";

/// Somebody who listens.
struct Person {
    listener: Arc<Listener>,
    viewer: Arc<Viewer>,
    stage: Stage,
    /// What each of the listener's parameters means; `None`: that has to be looked up.
    meanings: Option<Vec<Arc<Meaning>>>,
    /// Tables of which something was left out that they have not heard of, and when they heard of some.
    owes: BTreeSet<i64>,
    owned_up: Option<Instant>,
}

impl Person {
    fn meanings(&self) -> &[Arc<Meaning>] {
        self.meanings.as_deref().unwrap_or_default()
    }

    fn hears_of(&self, rel: i64) -> bool {
        self.meanings().iter().any(|meaning| meaning.tables.contains_key(&rel))
    }
}

/// A table whose changes the database notes.
struct Heard {
    since: Instant,
    /// Transactions that were writing already when that began: what they had changed by then was not noted.
    before: BTreeSet<String>,
    /// Something was left out, while these were writing. When they are done, the table shows it.
    lost: Option<BTreeSet<String>>,
    /// The same, since then.
    again: Option<BTreeSet<String>>,
}

impl Heard {
    fn loses(&mut self, writers: BTreeSet<String>) {
        let to = if self.lost.is_some() { &mut self.again } else { &mut self.lost };
        to.get_or_insert_default().extend(writers);
    }

    fn writers(&self) -> impl Iterator<Item = &String> {
        self.before.iter().chain(self.lost.iter().flatten())
    }
}

// ------------------------------------------------------------------ what is told together

/// What changed in one table, by the numbers of the notes.
struct Part {
    known: Arc<Known>,
    inserts: u128,
    updates: u128,
    deletes: u128,
}

impl Part {
    /// Those whose rows are still there.
    fn rows(&self) -> u128 {
        self.inserts | self.updates
    }
}

/// Changes that are told together.
struct Slice<'a> {
    notes: &'a [Note],
    parts: BTreeMap<i64, Part>,
    /// The keys that rows had before, as JSON objects.
    before: HashMap<usize, Bytes>,
}

/// A row as somebody sees it: all that they may read of it, or its small values if it is too large.
struct Content {
    json: Bytes,
    whole: bool,
}

type Contents = HashMap<usize, Content>;

/// A column, how it is compared, and whether that is turned around.
type Tested<'a> = (i64, &'a str, Test, bool);

/// Values that a column is compared with.
#[derive(Default)]
struct Values<'a> {
    at: HashMap<&'a str, usize>,
    /// Each with the notes for which it holds, and what is wrong with it.
    all: Vec<(&'a str, u128, Option<String>)>,
}

impl<'a> Values<'a> {
    fn add(&mut self, value: &'a str) {
        self.at.entry(value).or_insert_with(|| {
            self.all.push((value, 0, None));
            self.all.len() - 1
        });
    }

    fn holds(&self, value: &str) -> u128 {
        self.at.get(value).map_or(0, |at| self.all[*at].1)
    }

    fn wrong(&self, value: &str) -> Option<&str> {
        self.at.get(value).and_then(|at| self.all[*at].2.as_deref())
    }
}

type Trials<'a> = HashMap<Tested<'a>, Values<'a>>;

/// What the values of a test are compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum With {
    Rows,
    /// The keys of rows that are gone.
    Keys,
    /// Nothing: whether they are patterns at all.
    Nothing,
}

/// Those in whose names the same is asked.
struct Hearer<'a> {
    viewer: &'a Viewer,
    /// They, and what each of them hears of.
    people: Vec<(usize, Vec<Heeds<'a>>)>,
    /// The rows that they need, by table: those that everybody with their role sees alike, and the others.
    shared: BTreeMap<i64, u128>,
    own: BTreeMap<i64, u128>,
}

/// What somebody hears of by one of their parameters.
struct Heeds<'a> {
    id: u32,
    rel: i64,
    want: &'a Want,
    select: Option<&'a [String]>,
    mask: u128,
}

impl Hearer<'_> {
    fn is_server(&self) -> bool {
        self.viewer.bit() == SERVER
    }
}

/// What the delivery of a slice keeps.
struct Made {
    /// Messages that others may hear too.
    messages: HashMap<[u8; 32], Arc<Message>>,
    bytes: usize,
    /// So long clients are still waited for.
    patience: Duration,
}

/// A question, with all that it is made of.
struct Asked<'a> {
    viewer: &'a Viewer,
    path: &'a str,
    statement: &'a Statement,
    params: Vec<String>,
    /// How long it may take, in milliseconds.
    within: u64,
}

/// What did not go as it should while something was told.
#[derive(Default)]
struct Rest {
    /// People who miss something of a table.
    owes: Vec<(usize, i64)>,
    /// People with a parameter that cannot be followed, and why.
    wrong: Vec<(usize, String)>,
}

impl Rest {
    /// These people did not hear of the notes in `mask`: of one table, or of all.
    fn misses(&mut self, hearer: &Hearer<'_>, rel: Option<i64>, mask: u128) {
        for (at, heeds) in &hearer.people {
            let missed = heeds.iter().filter(|one| one.mask & mask != 0 && rel.is_none_or(|rel| rel == one.rel));
            self.owes.extend(missed.map(|one| (*at, one.rel)));
        }
    }
}

impl<'a> Slice<'a> {
    fn new(notes: &'a [Note], tables: &BTreeMap<i64, Arc<Known>>) -> Self {
        let mut parts = BTreeMap::new();
        for (at, note) in notes.iter().enumerate() {
            let fits = |known: &&Arc<Known>| {
                let columns = known.table.key_len();
                note.key.len() == columns && note.was.as_ref().is_none_or(|was| was.len() == columns)
            };
            let Some(known) = tables.get(&note.rel).filter(fits) else { continue };
            let part = parts.entry(note.rel).or_insert_with(|| Part {
                known: known.clone(),
                inserts: 0,
                updates: 0,
                deletes: 0,
            });
            let mask = match note.event {
                Event::Insert => &mut part.inserts,
                Event::Update => &mut part.updates,
                Event::Delete => &mut part.deletes,
            };
            *mask |= 1 << at;
        }
        Self { notes, parts, before: HashMap::new() }
    }

    /// The question of `viewer` for the rows of a table that `mask` means.
    fn question<'b>(&'b self, rel: i64, mask: u128, viewer: &'b Viewer) -> Option<Asked<'b>> {
        let known = &self.parts.get(&rel)?.known;
        let statement = known.question(viewer.bit());
        Some(Asked { viewer, path: &known.path, statement, params: known.lists(self.keys(mask)), within: ONE })
    }

    fn keys(&self, mask: u128) -> impl Iterator<Item = &'a Vec<String>> + Clone {
        let notes = self.notes;
        let at: Vec<usize> = bits(mask).collect();
        at.into_iter().map(move |at| &notes[at].key)
    }
}

/// The notes of `part` for which all of these conditions hold.
fn holds(rel: i64, part: &Part, conditions: &[(String, Condition)], trials: &Trials<'_>) -> u128 {
    conditions.iter().fold(u128::MAX, |mask, (column, condition)| {
        let values = trials.get(&(rel, column.as_str(), condition.test, condition.not));
        let each = condition.values.iter().map(|value| values.map_or(0, |values| values.holds(value)));
        // Of a row that is gone only the key is known.
        let all = if part.known.table.in_key(column).is_some() { u128::MAX } else { !part.deletes };
        mask & if condition.any { each.fold(0, |a, b| a | b) } else { each.fold(all, |a, b| a & b) }
    })
}

/// What is wrong with a value of these conditions.
fn wrong<'a>(rel: i64, conditions: &'a [(String, Condition)], trials: &'a Trials<'_>) -> Option<&'a str> {
    let mut each = conditions.iter().flat_map(|(column, c)| c.values.iter().map(move |value| (column, c, value)));
    each.find_map(|(column, c, value)| trials.get(&(rel, column.as_str(), c.test, c.not))?.wrong(value))
}

/// Adds the rows of an answer to `to`. They have the numbers of the bits of `mask`.
fn contents(rows: &[Bytes], mask: u128, to: &mut Contents) {
    let at: Vec<usize> = bits(mask).collect();
    for row in rows {
        let Ok(values) = data_row(row) else { continue };
        let [Some(n), whole, small] = &values[..] else { continue };
        let n =
            std::str::from_utf8(n).ok().and_then(|n| n.parse::<usize>().ok()).and_then(|n| at.get(n.checked_sub(1)?));
        if let (Some(n), Some(json)) = (n, whole.as_ref().or(small.as_ref())) {
            to.insert(*n, Content { json: json.clone(), whole: whole.is_some() });
        }
    }
}

/// The fields of an object, as they were written.
struct Fields<'a>(Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for Fields<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct Reads<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for Reads<'a> {
            type Value = Fields<'a>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut fields = Vec::with_capacity(map.size_hint().unwrap_or(0));
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Fields(fields))
            }
        }
        from.deserialize_map(Reads(std::marker::PhantomData))
    }
}

/// An object with only those fields that somebody has chosen.
fn chosen(json: &str, keeps: impl Fn(&str) -> bool) -> Option<String> {
    let Fields(fields) = serde_json::from_str(json).ok()?;
    let mut to = String::from("{");
    for (name, value) in fields.iter().filter(|(name, _)| keeps(name)) {
        let between = if to.len() > 1 { "," } else { "" };
        // Writing to a text does not fail.
        let _ = write!(to, "{between}{}:{value}", json!(name));
    }
    to.push('}');
    Some(to)
}

/// When something changed, as the original writes it.
fn time(at: i64) -> String {
    let seconds = rfc3339(at.div_euclid(1000));
    format!("{}.{:03}Z", seconds.trim_end_matches('Z'), at.rem_euclid(1000))
}

// ------------------------------------------------------------------ the task

struct Reader {
    realtime: Arc<Realtime>,
    place: Arc<Place>,
    db: Arc<dyn Database>,
    /// Asks what is told to nobody.
    server: Viewer,
    /// [`Database::id`] and [`Database::mark`] when the tables were read.
    seen: Option<(usize, u64)>,
    tables: BTreeMap<i64, Arc<Known>>,
    /// What they hold in the budget.
    charge: Charge,
    columns: Columns,
    /// What the parameters of those who listen mean for their roles.
    meanings: HashMap<(Wanted, u8), Arc<Meaning>>,
    /// The turn of [`super::changes::Changes`] at which these were there.
    turn: u64,
    people: Vec<Person>,
    heard: BTreeMap<i64, Heard>,
    /// When the database has to be asked again to note what changes.
    renews: Instant,
    /// Notes that are taken at once.
    most: usize,
    /// Questions that go out together: fewer where each takes long.
    packet: AtomicUsize,
    pace: Mutex<Pace>,
}

/// Follows the changes of a project's tables until nobody listens any more.
pub async fn follow(realtime: Arc<Realtime>, place: Arc<Place>) {
    let mut reader = Reader::new(realtime, place);
    let (mut next, mut came) = (Instant::now(), Instant::now());
    let (mut alone, mut failed) = (None, 0_u32);
    loop {
        tokio::select! {
            () = sleep_until(next) => {}
            () = reader.place.changes.news.notified(), if failed == 0 => {
                sleep_until(next.min(Instant::now() + TOGETHER)).await;
            }
        }
        if reader.realtime.leaving() {
            // The next process goes on with what the database has noted by then.
            reader.place.changes.rests(true);
            return;
        }
        reader.meets();
        if reader.people.is_empty() {
            let since: Instant = *alone.get_or_insert_with(Instant::now);
            next = since + LINGER;
            if next > Instant::now() {
                continue;
            }
            reader.quits().await;
            if reader.place.changes.rests(false) {
                break;
            }
            continue;
        }
        alone = None;
        let began = Instant::now();
        let pause = match reader.looks().await {
            Ok(many) => {
                failed = 0;
                let (least, times) = if many > 0 {
                    came = Instant::now();
                    (SOON, 1)
                } else if came.elapsed() < QUIET {
                    (SOON, 10)
                } else {
                    (LATER, 20)
                };
                least.max((began.elapsed() * times).min(SELDOM))
            }
            Err(why) => {
                if failed == 0 {
                    tracing::warn!(db = &*reader.place.db_ref, ?why, "changes of tables cannot be read now");
                }
                failed += 1;
                reader.starts_over();
                if failed >= PATIENT {
                    reader.puts_off();
                }
                Duration::from_secs(AGAIN.min(1 << (failed - 1).min(3)))
            }
        };
        next = Instant::now() + pause;
    }
    reader.realtime.vacates(&reader.place);
}

impl Reader {
    fn new(realtime: Arc<Realtime>, place: Arc<Place>) -> Self {
        Self {
            db: place.database(),
            realtime,
            place,
            server: Viewer::server(),
            seen: None,
            tables: BTreeMap::new(),
            charge: Charge::default(),
            columns: HashMap::new(),
            meanings: HashMap::new(),
            turn: 0,
            people: Vec::new(),
            heard: BTreeMap::new(),
            renews: Instant::now(),
            most: MOST,
            packet: AtomicUsize::new(PACKET),
            pace: Mutex::new(Pace::new()),
        }
    }

    /// Takes note of who listens now.
    fn meets(&mut self) {
        let Some((turn, listeners)) = self.place.changes.since(self.turn) else { return };
        self.turn = turn;
        let mut known: HashMap<u64, Person> = self.people.drain(..).map(|p| (p.listener.id, p)).collect();
        let person = |listener: Arc<Listener>| {
            let viewer = listener.viewer();
            match known.remove(&listener.id) {
                Some(person) if person.viewer.role == viewer.role => {
                    if person.stage == Stage::Told && person.viewer.hash != viewer.hash {
                        listener.says(true, SUBSCRIBED);
                    }
                    Person { viewer, ..person }
                }
                _ => Person {
                    listener,
                    viewer,
                    stage: Stage::Waits,
                    meanings: None,
                    owes: BTreeSet::new(),
                    owned_up: None,
                },
            }
        };
        self.people = listeners.into_iter().map(person).collect();
        self.meanings.retain(|_, meaning| Arc::strong_count(meaning) > 1);
    }

    /// One look at the database, and all that follows from it. Returns how much had changed.
    async fn looks(&mut self) -> Result<usize, Failed> {
        self.db = self.place.database();
        self.learns().await?;
        self.listens().await?;
        let (notes, _charge) = self.takes().await?;
        let many = notes.len();
        self.tells(&coalesced(notes)).await?;
        self.settles().await?;
        self.owns_up();
        Ok(many)
    }

    /// The database was away: nothing that was known of it has to be so any more.
    fn starts_over(&mut self) {
        self.seen = None;
        self.renews = Instant::now();
    }

    /// Whoever has come meanwhile hears that it is not possible now. They hear it, too, when it is.
    fn puts_off(&mut self) {
        for person in self.people.iter_mut().filter(|person| person.stage == Stage::Waits) {
            person.refuses("Unable to subscribe to changes: the database cannot tell them now. It is tried again.");
        }
    }

    async fn call(
        &self,
        sql: &'static str,
        types: &'static [u32],
        params: &[&str],
        max: usize,
    ) -> Result<Option<(Bytes, Charge)>, Failed> {
        self.db.call(sql, types, params, self.room(max)).await
    }

    fn room(&self, max: usize) -> Room<'_> {
        let budget = &self.realtime.common.budget;
        Room { budget, project: &self.place.share, wait: WAIT, by: Instant::now() + ALL, max }
    }

    /// Asks all of these at once: with the rights of the project's server, or each in the name of a visitor.
    async fn ask(&self, server: bool, asked: &[Asked<'_>]) -> Result<Reads, Failed> {
        if !server {
            let takes = EACH * u32::try_from(asked.len()).unwrap_or(u32::MAX);
            let from = lock(&self.pace).take(Instant::now(), takes, AHEAD, ANY);
            sleep_until(from.unwrap_or_else(Instant::now)).await;
        }
        let params: Vec<Vec<&str>> = asked.iter().map(|one| one.params.iter().map(String::as_str).collect()).collect();
        let reads: Vec<Read<'_>> = asked
            .iter()
            .zip(&params)
            .map(|(one, params)| Read {
                settings: Settings {
                    role: one.viewer.role,
                    claims: &one.viewer.claims,
                    sub: &one.viewer.sub,
                    method: "GET",
                    path: "/realtime/v1",
                    headers: "{}",
                    cookies: "{}",
                    statement_timeout_ms: one.within,
                    search_path: one.path,
                    work_mem: "4MB",
                    read_only: true,
                },
                sql: &one.statement.sql,
                types: &one.statement.types,
                params,
            })
            .collect();
        let room = self.room(ANSWER_MAX);
        self.db.reads(server, &reads, room, room.by).await
    }

    // -------------------------------------------------------------- who hears of what

    /// Reads the tables again if they may have changed, and finds out what the parameters mean of those who are new.
    async fn learns(&mut self) -> Result<(), Failed> {
        let seen = (self.db.id(), self.db.mark());
        if self.seen != Some(seen) {
            let tables: Vec<Table> = match self.call(TABLES, &[], &[], TABLES_MAX).await {
                Ok(answer) => {
                    let (json, charge) = answer.ok_or(Failed::Lost)?;
                    self.charge = charge;
                    parsed(&json)?
                }
                Err(Failed::TooLarge) => {
                    tracing::warn!(db = &*self.place.db_ref, "too many tables in the publication supabase_realtime");
                    Vec::new()
                }
                Err(failed) => return Err(failed),
            };
            self.tables = tables.into_iter().map(|table| (table.rel, Arc::new(Known::new(table)))).collect();
            self.columns.clear();
            self.meanings.clear();
            self.people.iter_mut().for_each(|person| person.meanings = None);
            self.seen = Some(seen);
        }
        if self.people.iter().all(|person| person.meanings.is_some()) {
            return Ok(());
        }
        let mut new = HashMap::new();
        for person in self.people.iter().filter(|person| person.meanings.is_none()) {
            for (_, wanted) in &person.listener.wanted {
                let key = (wanted.clone(), person.viewer.bit());
                if !self.meanings.contains_key(&key) && !new.contains_key(&key) {
                    let meaning = means(&self.tables, &mut self.columns, &key);
                    new.insert(key, meaning);
                }
            }
        }
        self.checks(&mut new).await?;
        let mut wrong = HashMap::new();
        for (key, tables) in new {
            let tables = tables.and_then(|tables| {
                let charge = self.place.now(MEANING * tables.len());
                Ok((tables, charge.ok_or("There is no room for it now")?))
            });
            match tables {
                Ok((tables, charge)) => {
                    let (event, select) = (key.0.event, key.0.select.clone());
                    self.meanings.insert(key, Arc::new(Meaning { event, select, tables, _charge: charge }));
                }
                Err(why) => _ = wrong.insert(key, why),
            }
        }
        for person in self.people.iter_mut().filter(|person| person.meanings.is_none()) {
            let role = person.viewer.bit();
            let each = person.listener.wanted.iter().map(|(_, wanted)| {
                let key = (wanted.clone(), role);
                self.meanings.get(&key).cloned().ok_or_else(|| wrong.get(&key).cloned().unwrap_or_default())
            });
            match each.collect::<Result<Vec<_>, String>>() {
                Ok(meanings) => {
                    if person.stage == Stage::Refused {
                        person.stage = Stage::Waits;
                    }
                    person.meanings = Some(meanings);
                }
                Err(why) => person.refuses(&why),
            }
        }
        self.meanings.retain(|_, meaning| Arc::strong_count(meaning) > 1);
        Ok(())
    }

    /// Whether the values of these filters are any of their columns' types. A table where one is not is not meant.
    async fn checks(&self, new: &mut HashMap<(Wanted, u8), Meant>) -> Result<(), Failed> {
        let mut trials = Trials::new();
        for (rel, want) in new.values().flatten().flatten() {
            for (column, condition) in &want.conditions {
                if !matches!(condition.test, Test::Is(_)) {
                    let values = trials.entry((*rel, column.as_str(), condition.test, condition.not)).or_default();
                    condition.values.iter().for_each(|value| values.add(value));
                }
            }
        }
        if trials.is_empty() {
            return Ok(());
        }
        self.tries(&mut trials, None).await?;
        let mut not_meant = Vec::new();
        for (key, tables) in new.iter() {
            for (rel, want) in tables.iter().flatten() {
                if let Some(why) = wrong(*rel, &want.conditions, &trials) {
                    not_meant.push((key.clone(), *rel, why.to_owned()));
                }
            }
        }
        for (key, rel, why) in not_meant {
            let Some(Ok(tables)) = new.get_mut(&key) else { continue };
            tables.remove(&rel);
            if tables.is_empty() {
                let why = key.0.wrong(&why);
                new.insert(key, Err(why));
            }
        }
        Ok(())
    }

    /// Finds out for which rows of `slice` these values hold; without one, whether they are any. What is wrong with a
    /// value is said of it alone.
    async fn tries(&self, trials: &mut Trials<'_>, slice: Option<&Slice<'_>>) -> Result<(), Failed> {
        let mut left = Vec::new();
        for (tested, values) in trials.iter() {
            let (rel, column, test, not) = *tested;
            let Some(known) = self.tables.get(&rel) else { continue };
            let with = match slice.map(|slice| slice.parts.get(&rel)) {
                None => [Some(With::Rows), matches!(test, Test::Pattern("~" | "~*")).then_some(With::Nothing)],
                Some(part) => [
                    part.filter(|part| part.rows() != 0).map(|_| With::Rows),
                    part.filter(|part| part.deletes != 0).map(|_| With::Keys),
                ],
            };
            for with in with.into_iter().flatten() {
                let statement = match with {
                    With::Nothing => Some(Statement { sql: PATTERNS.to_owned(), types: vec![TEXTS] }),
                    _ => known.table.test(column, test, not, with == With::Keys),
                };
                let Some(statement) = statement.map(Arc::new) else { continue };
                let all = values.all.len();
                let parts = (0..all).step_by(VALUES).map(|from| from..all.min(from + VALUES));
                left.extend(parts.map(|values| Try {
                    tested: *tested,
                    known,
                    with,
                    statement: statement.clone(),
                    values,
                }));
            }
        }
        // From the last on. The patterns are first.
        left.sort_by_key(|one| !one.is_pattern());
        let until = Instant::now() + SEARCHES;
        while let Some(pattern) = left.last().map(Try::is_pattern) {
            let most = if pattern { PATTERNS_AT_ONCE } else { PACKET };
            let many = left.iter().rev().take(most).take_while(|one| one.is_pattern() == pattern).count();
            let tries = left.split_off(left.len() - many);
            let asked: Vec<Asked<'_>> = tries
                .iter()
                .map(|one| {
                    let mut params = match (one.with, slice) {
                        (With::Nothing, _) => Vec::new(),
                        (_, None) => one.known.lists(std::iter::empty()),
                        (_, Some(slice)) => one.known.lists(slice.keys(one.mask(slice))),
                    };
                    if !matches!(one.tested.2, Test::Is(_)) {
                        let values = trials.get(&one.tested).map(|values| &values.all[one.values.clone()]);
                        params.push(list(values.into_iter().flatten().map(|value| value.0)));
                    }
                    let within = if pattern { PATTERN } else { ONE };
                    Asked { viewer: &self.server, path: &one.known.path, statement: &one.statement, params, within }
                })
                .collect();
            let came = self.ask(true, &asked).await?;
            drop(asked);
            for (one, answer) in tries.into_iter().zip(came.answers) {
                let Some(values) = trials.get_mut(&one.tested) else { continue };
                match answer {
                    Answer::Rows(rows) => {
                        let at: Vec<usize> = slice.map(|slice| bits(one.mask(slice)).collect()).unwrap_or_default();
                        for (value, keys) in rows.iter().filter_map(matches) {
                            let mask =
                                keys.iter().filter_map(|n| at.get(n.checked_sub(1)?)).fold(0, |m, at| m | 1 << at);
                            if let Some(value) = values.all.get_mut(one.values.start + value) {
                                value.1 |= mask;
                            }
                        }
                    }
                    Answer::Refused(why) if passes(&why) => return Err(Failed::Refused(why)),
                    Answer::Refused(why) if why.code == CANCELLED && !pattern => return Err(Failed::Slow),
                    Answer::Refused(why) if why.code == CANCELLED => {
                        if one.values.len() > 1 && Instant::now() < until {
                            let half = one.values.start + one.values.len() / 2;
                            left.push(Try { values: one.values.start..half, ..one.clone() });
                            left.push(Try { values: half..one.values.end, ..one });
                        } else {
                            for value in &mut values.all[one.values] {
                                value.2.get_or_insert_with(|| "it takes too long to look for this pattern".to_owned());
                            }
                        }
                    }
                    Answer::Refused(_) if one.values.len() > 1 => {
                        left.extend(one.values.clone().map(|at| Try { values: at..at + 1, ..one.clone() }));
                    }
                    Answer::Refused(why) => {
                        let why = match (one.with, one.tested.2) {
                            (With::Nothing, Test::Pattern("~")) => {
                                format!("invalid regular expression for match filter: {}", why.message)
                            }
                            (With::Nothing, _) => {
                                format!("invalid regular expression for imatch filter: {}", why.message)
                            }
                            _ => why.message,
                        };
                        values.all[one.values.start].2.get_or_insert(why);
                    }
                    Answer::Dropped => return Err(Failed::TooLarge),
                }
            }
        }
        Ok(())
    }
}

/// Some values of a test that go out in one question.
#[derive(Clone)]
struct Try<'t, 'k> {
    tested: Tested<'t>,
    known: &'k Arc<Known>,
    with: With,
    statement: Arc<Statement>,
    values: Range<usize>,
}

impl Try<'_, '_> {
    fn is_pattern(&self) -> bool {
        matches!(self.tested.2, Test::Pattern(_))
    }

    /// The notes of `slice` that the values are compared with.
    fn mask(&self, slice: &Slice<'_>) -> u128 {
        let part = slice.parts.get(&self.tested.0);
        part.map_or(0, |part| if self.with == With::Keys { part.deletes } else { part.rows() })
    }
}

/// A value and the keys for which it holds: their numbers, the value's from 0 and theirs from 1.
fn matches(row: &Bytes) -> Option<(usize, Vec<usize>)> {
    let values = data_row(row).ok()?;
    let [Some(value), Some(keys)] = &values[..] else { return None };
    let (value, keys) = (std::str::from_utf8(value).ok()?, std::str::from_utf8(keys).ok()?);
    let keys = keys.trim_matches(['{', '}']).split(',').filter_map(|n| n.parse().ok()).collect();
    Some((value.parse::<usize>().ok()?.checked_sub(1)?, keys))
}

/// Whether an error says something of the database as it is now, and nothing of what it was asked.
fn passes(why: &ServerError) -> bool {
    matches!(why.code.get(..2), Some("08" | "25" | "40" | "53" | "55" | "58" | "XX")) || why.code.starts_with("57P")
}

/// What `wanted` means for a role, table by table; or why it means nothing.
fn means(tables: &BTreeMap<i64, Arc<Known>>, columns: &mut Columns, (wanted, role): &(Wanted, u8)) -> Meant {
    let (mut meant, mut why) = (BTreeMap::new(), None);
    for (rel, Known { table, .. }) in tables.iter().map(|(rel, known)| (rel, &**known)) {
        if !wanted.means(&table.schema, &table.table) {
            continue;
        }
        match table.read(wanted, *role) {
            Ok(conditions) => {
                let told = columns.entry((*rel, *role, wanted.select.clone()));
                let columns = told.or_insert_with(|| table.told(*role, wanted.select.as_deref()).into()).clone();
                meant.insert(*rel, Want { conditions, columns });
            }
            Err(what) => why = why.or(Some(what)),
        }
    }
    if meant.is_empty() { Err(why.map_or_else(|| wanted.unknown(), |why| wanted.wrong(&why))) } else { Ok(meant) }
}

impl Person {
    /// Their parameters mean nothing here, and they hear why, once.
    fn refuses(&mut self, why: &str) {
        if self.stage != Stage::Refused {
            self.stage = Stage::Refused;
            self.listener.says(false, why);
        }
        self.meanings = Some(Vec::new());
    }
}

/// How the rows of a slice are seen.
struct Seen<'a> {
    slice: &'a Slice<'a>,
    /// By everybody with this role, and by one person besides.
    alike: &'a Contents,
    own: &'a Contents,
}

/// What a message says.
struct Told<'a> {
    ids: &'a [u32],
    note: &'a Note,
    table: &'a Table,
    columns: &'a str,
    record: Option<&'a str>,
    before: Option<&'a str>,
    whole: bool,
}

impl Told<'_> {
    fn payload(&self) -> String {
        let Self { note, table, columns, .. } = self;
        let len = 256 + columns.len() + self.record.map_or(0, str::len) + self.before.map_or(0, str::len);
        let mut to = String::with_capacity(len);
        let (ids, schema, name) = (json!(self.ids), json!(table.schema), json!(table.table));
        let (kind, at) = (note.event.name(), time(note.at));
        // Writing to a text does not fail.
        let _ = write!(
            to,
            r#"{{"ids":{ids},"data":{{"schema":{schema},"table":{name},"commit_timestamp":"{at}","type":"{kind}","columns":{columns}"#
        );
        if let Some(record) = self.record {
            let _ = write!(to, r#","record":{record}"#);
        }
        if let Some(before) = self.before {
            let _ = write!(to, r#","old_record":{before}"#);
        }
        to.push_str(if self.whole { r#","errors":null}}"# } else { r#","errors":["Error 413: Payload Too Large"]}}"# });
        to
    }
}

/// Waits a moment for a client that takes what was sent to it before. One that is slow is not waited for.
async fn takes_more(out: &Outbox, len: usize, patience: &mut Duration) -> bool {
    const STEP: Duration = Duration::from_millis(5);
    while !out.has_room(len) {
        if out.is_slow(Instant::now()) || patience.is_zero() {
            return false;
        }
        *patience = patience.saturating_sub(STEP);
        sleep(STEP).await;
    }
    true
}

impl Reader {
    // -------------------------------------------------------------- what has changed

    /// Has the database note the changes of these tables, and no longer those of others.
    async fn listens(&mut self) -> Result<(), Failed> {
        let meant: BTreeSet<i64> = self.meanings.values().flat_map(|meaning| meaning.tables.keys().copied()).collect();
        let over: Vec<i64> = self.heard.keys().copied().filter(|rel| !meant.contains(rel)).collect();
        if !over.is_empty() {
            self.call(LISTEN, &[NUMBERS, NUMBER], &[&numbers(&over), "0"], ANSWER_MAX).await?;
            self.heard.retain(|rel, _| meant.contains(rel));
        }
        let now = Instant::now();
        let renews = now >= self.renews;
        let asked: Vec<i64> = meant.into_iter().filter(|rel| renews || !self.heard.contains_key(rel)).collect();
        if asked.is_empty() {
            return Ok(());
        }
        let answer = self.call(LISTEN, &[NUMBERS, NUMBER], &[&numbers(&asked), LISTEN_FOR], ANSWER_MAX).await?;
        let (json, _charge) = answer.ok_or(Failed::Lost)?;
        let Listened { listened, fresh } = parsed(&json)?;
        let mut fresh: HashMap<i64, BTreeSet<String>> = fresh.into_iter().collect();
        for rel in listened {
            let writers = fresh.remove(&rel);
            match self.heard.get_mut(&rel) {
                // It noted nothing for a while.
                Some(heard) => writers.into_iter().for_each(|writers| heard.loses(writers)),
                None => {
                    let before = writers.unwrap_or_default();
                    self.heard.insert(rel, Heard { since: now, before, lost: None, again: None });
                }
            }
        }
        if renews {
            self.renews = now + RENEWS;
        }
        Ok(())
    }

    /// Has the database note nothing more.
    async fn quits(&mut self) {
        if !self.heard.is_empty() {
            // It ends by itself soon if this does not arrive.
            let rels = numbers(self.heard.keys());
            let _ = self.call(LISTEN, &[NUMBERS, NUMBER], &[&rels, "0"], ANSWER_MAX).await;
            self.heard.clear();
        }
    }

    /// Takes what the database has noted.
    async fn takes(&mut self) -> Result<(Vec<Note>, Charge), Failed> {
        if self.heard.is_empty() {
            // Nobody can be told of anything yet. That the tables have changed is only heard with an answer.
            self.call(WRITERS, &[TEXTS], &["{}"], ANSWER_MAX).await?;
            return Ok(<_>::default());
        }
        let (rels, most) = (numbers(self.heard.keys()), self.most.to_string());
        match self.call(TAKE, &[NUMBERS, NUMBER], &[&rels, &most], ANSWER_MAX).await {
            Ok(None) => Ok(<_>::default()),
            Ok(Some((json, charge))) => {
                let Taken { changes, over } = parsed(&json)?;
                self.most = MOST.min(2 * self.most);
                for (rel, writers) in over {
                    self.heard.entry(rel).and_modify(|heard| heard.loses(writers));
                }
                Ok((changes, charge))
            }
            // They are taken, and are not here: the transactions that made them are done.
            Err(why @ (Failed::TooLarge | Failed::Lost)) => {
                self.heard.values_mut().for_each(|heard| heard.loses(BTreeSet::new()));
                self.most = LEAST.max(self.most / 4);
                if matches!(why, Failed::TooLarge) { Ok(<_>::default()) } else { Err(why) }
            }
            Err(why) => Err(why),
        }
    }

    /// Looks who is done writing: whoever is new hears that they are told from now on, and what was left out is owed.
    async fn settles(&mut self) -> Result<(), Failed> {
        let writers: BTreeSet<&String> = self.heard.values().flat_map(Heard::writers).collect();
        if !writers.is_empty() {
            let answer = self.call(WRITERS, &[TEXTS], &[&list(writers)], ANSWER_MAX).await?;
            let (json, _charge) = answer.ok_or(Failed::Lost)?;
            let still: BTreeSet<String> = parsed(&json)?;
            for heard in self.heard.values_mut() {
                heard.before.retain(|writer| still.contains(writer));
                heard.lost.iter_mut().for_each(|lost| lost.retain(|writer| still.contains(writer)));
            }
        }
        for (rel, heard) in &mut self.heard {
            if !heard.before.is_empty() && heard.since.elapsed() > BEFORE {
                // What that changed is owed when it is done.
                let before = std::mem::take(&mut heard.before);
                heard.loses(before);
            }
            if heard.lost.as_ref().is_some_and(BTreeSet::is_empty) {
                heard.lost = heard.again.take();
                for person in self.people.iter_mut().filter(|person| person.hears_of(*rel)) {
                    person.owes.insert(*rel);
                }
            }
        }
        for person in self.people.iter_mut().filter(|person| person.stage == Stage::Waits) {
            let mut rels = person.meanings().iter().flat_map(|meaning| meaning.tables.keys());
            if rels.all(|rel| self.heard.get(rel).is_some_and(|heard| heard.before.is_empty())) {
                person.stage = Stage::Told;
                person.listener.says(true, SUBSCRIBED);
            }
        }
        Ok(())
    }

    /// Says to those who miss something that they do.
    fn owns_up(&mut self) {
        for person in &mut self.people {
            let rests = person.owned_up.is_some_and(|at| at.elapsed() < OWNS_UP);
            if person.owes.is_empty() || person.stage != Stage::Told || rests || !person.listener.wire.out.has_room(0) {
                continue;
            }
            let owed = std::mem::take(&mut person.owes);
            let names: Vec<_> = owed.iter().filter_map(|rel| Some(self.tables.get(rel)?.table.name())).collect();
            let tables = if names.len() > 3 { format!("{} tables", names.len()) } else { names.join(" and ") };
            if !names.is_empty() {
                person
                    .listener
                    .says(false, &format!("Some changes of {tables} were left out. Read what you show of it again."));
                person.owned_up = Some(Instant::now());
            }
        }
    }

    // -------------------------------------------------------------- telling

    /// Tells everybody of these changes.
    async fn tells(&mut self, notes: &[Note]) -> Result<(), Failed> {
        let until = Instant::now() + TELLS;
        let mut left: Vec<&[Note]> = notes.chunks(SLICE).rev().collect();
        while let Some(notes) = left.pop() {
            let in_time = Instant::now() < until;
            let told = if in_time { self.tells_some(notes, until).await } else { Err(Failed::Slow) };
            match told {
                Ok(rest) => {
                    for (at, rel) in rest.owes {
                        self.people[at].owes.insert(rel);
                    }
                    for (at, why) in rest.wrong {
                        self.people[at].refuses(&why);
                    }
                }
                Err(Failed::TooLarge | Failed::Slow) if in_time && notes.len() > 1 => {
                    let (first, second) = notes.split_at(notes.len() / 2);
                    left.extend([second, first]);
                }
                Err(why) => {
                    let goes_on = matches!(why, Failed::TooLarge | Failed::Slow);
                    let lost = if goes_on { Vec::new() } else { std::mem::take(&mut left) };
                    let rels: BTreeSet<i64> = lost.into_iter().chain([notes]).flatten().map(|note| note.rel).collect();
                    for person in &mut self.people {
                        let missed: Vec<i64> = rels.iter().copied().filter(|rel| person.hears_of(*rel)).collect();
                        person.owes.extend(missed);
                    }
                    if !goes_on {
                        return Err(why);
                    }
                }
            }
        }
        Ok(())
    }

    /// The same for as many as a mask has bits. [`Failed::TooLarge`] and [`Failed::Slow`]: nobody was told, and they may
    /// be with fewer at once.
    async fn tells_some(&self, notes: &[Note], until: Instant) -> Result<Rest, Failed> {
        let mut slice = Slice::new(notes, &self.tables);
        let mut rest = Rest::default();
        self.reads_keys(&mut slice).await?;
        let slice = slice;

        // Many people have the same parameters. What these hear of is found out once.
        let mut meanings: Hears<'_> = HashMap::new();
        for meaning in self.people.iter().flat_map(Person::meanings) {
            meanings.entry(Arc::as_ptr(meaning) as usize).or_insert((meaning, Vec::new()));
        }
        let mut trials = Trials::new();
        for (meaning, _) in meanings.values() {
            for (rel, _) in slice.parts.iter().filter(|(_, part)| meaning.hears(part) != 0) {
                for (column, condition) in meaning.tables.get(rel).into_iter().flat_map(|want| &want.conditions) {
                    let values = trials.entry((*rel, column.as_str(), condition.test, condition.not)).or_default();
                    condition.values.iter().for_each(|value| values.add(value));
                }
            }
        }
        self.tries(&mut trials, Some(&slice)).await?;
        for (meaning, hears) in meanings.values_mut() {
            hears.extend(slice.parts.iter().filter_map(|(rel, part)| {
                let mask = meaning.hears(part) & holds(*rel, part, &meaning.tables.get(rel)?.conditions, &trials);
                (mask != 0).then_some((*rel, mask))
            }));
        }
        if trials.values().any(|values| values.all.iter().any(|value| value.2.is_some())) {
            for (at, person) in self.people.iter().enumerate() {
                let each = person.meanings().iter().zip(&person.listener.wanted);
                let why = each.into_iter().find_map(|(meaning, (_, wanted))| {
                    let mut tables = meaning.tables.iter();
                    tables.find_map(|(rel, want)| wrong(*rel, &want.conditions, &trials)).map(|why| wanted.wrong(why))
                });
                rest.wrong.extend(why.map(|why| (at, why)));
            }
        }

        let hearers = self.hearers(&slice, &meanings);
        let (alike, _charge) = self.reads_alike(&slice, &hearers, &mut rest).await?;
        self.reads_own(&slice, &hearers, &alike, (&mut rest, until)).await?;
        Ok(rest)
    }

    /// Groups those who hear of something by whose name they are asked for in.
    fn hearers<'a>(&'a self, slice: &Slice<'_>, meanings: &Hears<'a>) -> Vec<Hearer<'a>> {
        let mut hearers: Vec<Hearer<'a>> = Vec::new();
        let mut known: HashMap<[u8; 32], usize> = HashMap::new();
        for (at, person) in self.people.iter().enumerate() {
            let mut heeds = Vec::new();
            for (meaning, (id, _)) in person.meanings().iter().zip(&person.listener.wanted) {
                let Some((meaning, hears)) = meanings.get(&(Arc::as_ptr(meaning) as usize)) else { continue };
                heeds.extend(hears.iter().filter_map(|(rel, mask)| {
                    let (want, select) = (meaning.tables.get(rel)?, meaning.select.as_deref());
                    Some(Heeds { id: *id, rel: *rel, want, select, mask: *mask })
                }));
            }
            if heeds.is_empty() {
                continue;
            }
            let place = *known.entry(person.viewer.hash).or_insert_with(|| {
                let viewer = &*person.viewer;
                hearers.push(Hearer { viewer, people: Vec::new(), shared: BTreeMap::new(), own: BTreeMap::new() });
                hearers.len() - 1
            });
            let Hearer { viewer, people, shared, own } = &mut hearers[place];
            for one in &heeds {
                let Some(part) = slice.parts.get(&one.rel).filter(|part| one.mask & part.rows() != 0) else { continue };
                // All visitors without an account ask in one name in any case, and so does the server.
                let alike = viewer.role == "authenticated" && part.known.table.alike & viewer.bit() != 0;
                *(if alike { &mut *shared } else { &mut *own }).entry(one.rel).or_default() |= one.mask & part.rows();
            }
            people.push((at, heeds));
        }
        hearers
    }

    /// Reads the keys that updated and deleted rows had before.
    async fn reads_keys(&self, slice: &mut Slice<'_>) -> Result<(), Failed> {
        let notes = slice.notes;
        let parts: Vec<(&Part, u128)> =
            slice.parts.values().map(|p| (p, p.updates | p.deletes)).filter(|(_, mask)| *mask != 0).collect();
        if parts.is_empty() {
            return Ok(());
        }
        let asked: Vec<Asked<'_>> = parts
            .iter()
            .map(|(part, mask)| {
                let at: Vec<usize> = bits(*mask).collect();
                let keys = at.iter().map(|at| notes[*at].was.as_ref().unwrap_or(&notes[*at].key));
                let statement = part.known.keys.get_or_init(|| part.known.table.key_objects());
                let params = part.known.lists(keys);
                Asked { viewer: &self.server, path: &part.known.path, statement, params, within: ONE }
            })
            .collect();
        let came = self.ask(true, &asked).await?;
        drop(asked);
        let mut before = HashMap::new();
        for ((_, mask), answer) in parts.iter().zip(&came.answers) {
            let rows = match answer {
                Answer::Rows(rows) => rows,
                Answer::Refused(why) => return Err(Failed::Refused(why.clone())),
                Answer::Dropped => return Err(Failed::TooLarge),
            };
            let at: Vec<usize> = bits(*mask).collect();
            for row in rows {
                let Ok(values) = data_row(row) else { continue };
                let [Some(n), Some(json)] = &values[..] else { continue };
                let n =
                    std::str::from_utf8(n).ok().and_then(|n| n.parse::<usize>().ok()).and_then(|n| n.checked_sub(1));
                if let Some(at) = n.and_then(|n| at.get(n)) {
                    before.insert(*at, json.clone());
                }
            }
        }
        slice.before = before;
        Ok(())
    }

    /// Reads the rows that everybody who signed in sees alike.
    async fn reads_alike(
        &self,
        slice: &Slice<'_>,
        hearers: &[Hearer<'_>],
        rest: &mut Rest,
    ) -> Result<(Contents, Charge), Failed> {
        let mut shared: BTreeMap<i64, (&Viewer, u128)> = BTreeMap::new();
        for hearer in hearers {
            for (rel, mask) in &hearer.shared {
                shared.entry(*rel).or_insert((hearer.viewer, 0)).1 |= mask;
            }
        }
        let mut alike = Contents::new();
        if shared.is_empty() {
            return Ok((alike, Charge::default()));
        }
        let asked: Vec<Asked<'_>> =
            shared.iter().filter_map(|(rel, (viewer, mask))| slice.question(*rel, *mask, viewer)).collect();
        let came = self.ask(false, &asked).await?;
        for ((rel, (_, mask)), answer) in shared.iter().zip(&came.answers) {
            match answer {
                Answer::Rows(rows) => contents(rows, *mask, &mut alike),
                Answer::Refused(_) => {
                    let miss = hearers.iter().filter(|hearer| hearer.shared.contains_key(rel));
                    miss.for_each(|hearer| rest.misses(hearer, Some(*rel), *mask));
                }
                Answer::Dropped => return Err(Failed::TooLarge),
            }
        }
        Ok((alike, came.charge))
    }

    /// Takes those of `left` whose questions go out together: one login asks them.
    fn packs(&self, hearers: &[Hearer<'_>], left: &mut Vec<(usize, u128)>) -> Vec<(usize, u128)> {
        let most = self.packet.load(Ordering::Relaxed);
        let (mut some, mut many): (Vec<(usize, u128)>, usize) = (Vec::new(), 0);
        while let Some(&(at, mask)) = left.last() {
            many += hearers[at].own.values().filter(|rows| **rows & mask != 0).count();
            if let Some((first, _)) = some.first()
                && (many > most || some.len() == PACKET || hearers[*first].is_server() != hearers[at].is_server())
            {
                break;
            }
            some.extend(left.pop());
        }
        some
    }

    /// Reads the other rows in the name of each hearer, and tells them.
    async fn reads_own(
        &self,
        slice: &Slice<'_>,
        hearers: &[Hearer<'_>],
        alike: &Contents,
        (rest, until): (&mut Rest, Instant),
    ) -> Result<(), Failed> {
        let mut made = Made { messages: HashMap::new(), bytes: 0, patience: PATIENCE };
        // The first is on top: a hearer, and the notes that they have not heard of.
        let mut left: Vec<(usize, u128)> = (0..hearers.len()).rev().map(|at| (at, u128::MAX)).collect();
        while !left.is_empty() {
            let began = Instant::now();
            if began >= until {
                left.iter().for_each(|(at, mask)| rest.misses(&hearers[*at], None, *mask));
                return Ok(());
            }
            let some = self.packs(hearers, &mut left);
            let (mut asked, mut of) = (Vec::new(), Vec::new());
            for (n, (at, mask)) in some.iter().enumerate() {
                for (rel, rows) in hearers[*at].own.iter().map(|(rel, rows)| (*rel, rows & mask)) {
                    let question = slice.question(rel, rows, hearers[*at].viewer);
                    if let Some(question) = question.filter(|_| rows != 0) {
                        asked.push(question);
                        of.push((n, rel, rows));
                    }
                }
            }
            let (answers, _charge) = if asked.is_empty() {
                (Vec::new(), Charge::default())
            } else {
                match self.ask(hearers[some[0].0].is_server(), &asked).await {
                    Ok(came) => (came.answers, came.charge),
                    Err(Failed::Slow) if some.len() > 1 => {
                        self.packet.store((asked.len() / 4).max(1), Ordering::Relaxed);
                        left.extend(some.into_iter().rev());
                        continue;
                    }
                    Err(Failed::Slow) => {
                        rest.misses(&hearers[some[0].0], None, some[0].1);
                        continue;
                    }
                    Err(why) => return Err(why),
                }
            };
            if began.elapsed() < Duration::from_secs(1) {
                let more = (2 * self.packet.load(Ordering::Relaxed)).min(PACKET);
                self.packet.store(more, Ordering::Relaxed);
            }
            let mut own: Vec<(Contents, bool)> = some.iter().map(|_| (Contents::new(), true)).collect();
            for ((n, rel, rows), answer) in of.into_iter().zip(answers) {
                match answer {
                    Answer::Rows(came) => contents(&came, rows, &mut own[n].0),
                    Answer::Refused(_) => rest.misses(&hearers[some[n].0], Some(rel), rows),
                    Answer::Dropped => own[n].1 = false,
                }
            }
            let mut again: Vec<(usize, u128)> = Vec::new();
            for (n, ((at, mask), (own, came))) in some.into_iter().zip(own).enumerate() {
                let hearer = &hearers[at];
                if again.iter().any(|(other, _)| *other == at) || !came && n > 0 {
                    // Everybody hears of what changed in its order.
                    again.push((at, mask));
                } else if came {
                    let seen = Seen { slice, alike, own: &own };
                    self.tells_hearer(hearer, mask, &seen, &mut made, rest).await;
                } else if let Some(below) = half(hearer.own.values().fold(0, |all, rows| all | rows) & mask) {
                    again.extend([(at, mask & below), (at, mask & !below)]);
                } else {
                    // It had all the room there is.
                    rest.misses(hearer, None, mask);
                }
            }
            left.extend(again.into_iter().rev());
        }
        Ok(())
    }

    /// Tells those in whose name rows were read what each of them wants to hear, of the notes in `mask`.
    async fn tells_hearer(&self, hearer: &Hearer<'_>, mask: u128, seen: &Seen<'_>, made: &mut Made, rest: &mut Rest) {
        for (at, heeds) in &hearer.people {
            let person = &self.people[*at];
            let hears = heeds.iter().fold(0, |all, one| all | one.mask) & mask;
            for note in bits(hears) {
                if !self.tells_person(person, heeds, note, seen, made).await {
                    // The client does not take more now, or there is no room for more: that is so for the rest too.
                    let missed = heeds.iter().filter(|one| one.mask & mask & (u128::MAX << note) != 0);
                    rest.owes.extend(missed.map(|one| (*at, one.rel)));
                    break;
                }
            }
            // The sockets write in between.
            tokio::task::yield_now().await;
        }
    }

    /// Tells one person of one change. `false`: that was not possible.
    async fn tells_person(
        &self,
        person: &Person,
        heeds: &[Heeds<'_>],
        at: usize,
        seen: &Seen<'_>,
        made: &mut Made,
    ) -> bool {
        let note = &seen.slice.notes[at];
        let Some(part) = seen.slice.parts.get(&note.rel) else { return true };
        let row = if note.event == Event::Delete { None } else { seen.alike.get(&at).or_else(|| seen.own.get(&at)) };
        if row.is_none() && note.event != Event::Delete {
            return true;
        }
        let record = row.map(|row| std::str::from_utf8(&row.json).unwrap_or("null"));
        let before = seen.slice.before.get(&at).and_then(|before| std::str::from_utf8(before).ok());
        // Those of one table who have chosen the same columns are told by one message.
        let mut groups: Vec<(&Heeds<'_>, Vec<u32>)> = Vec::new();
        for one in heeds.iter().filter(|one| one.mask & (1 << at) != 0) {
            match groups.iter_mut().find(|(other, _)| Arc::ptr_eq(&other.want.columns, &one.want.columns)) {
                Some((_, ids)) => ids.push(one.id),
                None => groups.push((one, vec![one.id])),
            }
        }
        let (table, out) = (&part.known.table, &person.listener.wire.out);
        for (one, ids) in groups {
            let cut = one.select.and_then(|names| chosen(record?, |column| table.keeps(names, column)));
            let told = Told {
                ids: &ids,
                note,
                table,
                columns: &one.want.columns,
                record: cut.as_deref().or(record),
                before: before.filter(|_| note.event != Event::Insert),
                whole: row.is_none_or(|row| row.whole),
            };
            let message = self.message(out.version, &person.listener.topic, &told.payload(), made).await;
            let Some(message) = message else { return false };
            let len = message.len(out.version);
            if !takes_more(out, len, &mut made.patience).await || self.place.pace(1).await.is_err() {
                return false;
            }
            out.push(&message);
        }
        true
    }

    /// A message, or the one that somebody else has heard the same by.
    async fn message(&self, version: Version, topic: &str, payload: &str, made: &mut Made) -> Option<Arc<Message>> {
        let mut context = Context::new(&SHA256);
        for part in [if version == Version::One { "1" } else { "2" }, topic, "\n", payload] {
            context.update(part.as_bytes());
        }
        let mut hash = [0; 32];
        hash.copy_from_slice(context.finish().as_ref());
        if let Some(message) = made.messages.get(&hash) {
            return Some(message.clone());
        }
        let frame = text(version, (None, None), topic, "postgres_changes", payload);
        let (one, two) = if version == Version::One { (Some(frame), None) } else { (None, Some(frame)) };
        let weight = Message::weight(&one, &two);
        if made.bytes + weight > KEPT {
            made.messages.clear();
            made.bytes = 0;
        }
        let message = Message::new(one, two, self.place.soon(weight).await?);
        made.bytes += weight;
        made.messages.insert(hash, message.clone());
        Some(message)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn note(rel: i64, kind: char, key: &str, was: Option<&str>) -> Note {
        parsed(json!([rel, kind, [key], was.map(|was| [was]), 1_798_000_000_123_i64]).to_string().as_bytes()).unwrap()
    }

    /// A row is read once for all that happened to it, and what it is gone from is not told.
    #[test]
    fn what_happened_to_a_row_is_told_once() {
        let notes = [
            note(1, 'I', "a", None),
            note(1, 'U', "a", None),
            note(1, 'I', "b", None),
            note(2, 'U', "a", None),
            note(1, 'U', "a", None),
            note(1, 'D', "b", None),
            note(1, 'U', "c", Some("x")),
            note(1, 'U', "c", None),
            note(1, 'I', "b", None),
            note(1, 'D', "d", None),
        ];
        let kept = coalesced(notes.to_vec());
        let left: Vec<&Note> = [0, 3, 4, 5, 6, 7, 8, 9].into_iter().map(|at| &notes[at]).collect();
        assert_eq!(kept.iter().collect::<Vec<_>>(), left);
        assert_eq!(coalesced(Vec::new()), []);
    }

    #[test]
    fn masks_have_halves() {
        assert_eq!(bits(0).count(), 0);
        assert_eq!(bits(1 << 127 | 0b1011).collect::<Vec<_>>(), [0, 1, 3, 127]);
        assert_eq!(bits(u128::MAX).count(), 128);
        for of in [0b11, 0b1011, 1 << 127 | 1, u128::MAX, 0b111 << 60] {
            let below = half(of).unwrap();
            let (first, second) = (of & below, of & !below);
            assert!(first != 0 && second != 0 && first | second == of && first < second, "{of:b}");
        }
        assert_eq!((half(0), half(1 << 127)), (None, None));
    }

    #[test]
    fn lists_are_read_back_by_postgres() {
        assert_eq!(list(["a", "", "b,\"c\\", "{}", "NULL"]), r#"{"a","","b,\"c\\","{}","NULL"}"#);
        assert_eq!((list([""; 0]), numbers(&[1, -2])), ("{}".to_owned(), "{1,-2}".to_owned()));
    }

    /// The fields that somebody has chosen stay as Postgres wrote them.
    #[test]
    fn a_row_has_the_chosen_columns() {
        let row = r#"{"id":1, "n\"m":1.500,"doc":{"a":[1,  2]},"other":"é"}"#;
        let keeps = |names: &'static [&str]| move |column: &str| names.contains(&column);
        let some = chosen(row, keeps(&["n\"m", "doc", "nothing"])).unwrap();
        assert_eq!(some, r#"{"n\"m":1.500,"doc":{"a":[1,  2]}}"#);
        assert_eq!(chosen(row, keeps(&[])).unwrap(), "{}");
        assert_eq!(chosen("[]", keeps(&[])), None);
    }

    #[test]
    fn times_are_written_as_the_original_does() {
        assert_eq!(time(1_798_000_000_007), "2026-12-23T04:26:40.007Z");
        assert_eq!(time(0), "1970-01-01T00:00:00.000Z");
    }

    /// While something is left out, more may be. It is owed once those who wrote then are done.
    #[test]
    fn who_was_writing_when_something_was_lost() {
        let writers = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<BTreeSet<_>>();
        let mut heard = Heard { since: Instant::now(), before: writers(&["1/1"]), lost: None, again: None };
        heard.loses(writers(&[]));
        assert_eq!(heard.lost, Some(writers(&[])));
        heard.loses(writers(&["2/1"]));
        heard.loses(writers(&["2/2", "2/1"]));
        assert_eq!((&heard.lost, &heard.again), (&Some(writers(&[])), &Some(writers(&["2/1", "2/2"]))));
        assert_eq!(heard.writers().collect::<Vec<_>>(), ["1/1"]);
    }
}
