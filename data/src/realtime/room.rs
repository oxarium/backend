//! Who is in a channel, what they send each other, and what they know of each other.
//!
//! Everything about a room happens under one lock of its project, and nobody waits there: whoever hears something gets
//! it into their outbox. So all of them hear the same things in the same order, whoever comes meanwhile knows
//! everything that was said before of who is there, and nothing of it twice.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use super::frame::Frame;
use super::message::{Version, text};
use super::outbox::Message;
use super::{Place, Wire};
use crate::budget::Charge;

/// People in one room, and what all of them say of themselves: whoever comes gets it in one message.
const PEOPLE: usize = 1000;
const SAID: usize = 512 << 10;
/// What one of them may say.
pub const PERSON_MAX: usize = 4 << 10;
/// What a member is charged beside the topic, and somebody who is there beside what they say.
const MEMBER: usize = 512;
const PERSON: usize = 192;
/// Changes of who is there are told together: the first at once, the next after this, and after a little more for each
/// that hears of it. A room of a thousand hears seven times a second of who moves.
const TOGETHER: Duration = Duration::from_millis(50);
const FOR_EACH: Duration = Duration::from_micros(100);

/// Why something was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// There is no room in the budget now.
    Memory,
    /// More messages are on their way than the server sends in a while.
    Pace,
    /// Nobody more fits in this room.
    Room,
}

/// By what a room is known. A private channel is another one than the public one of the same topic.
#[derive(Debug, Clone, Copy)]
pub struct Name<'a> {
    pub topic: &'a str,
    pub private: bool,
}

/// The rooms of a project by topic: the public ones, and the private ones.
#[derive(Default)]
pub struct Rooms(Mutex<[HashMap<Box<str>, Room>; 2]>);

impl Rooms {
    fn lock(&self) -> MutexGuard<'_, [HashMap<Box<str>, Room>; 2]> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Room {
    members: Vec<Member>,
    /// Who is there, as the members know it: by key, and in the order in which they came.
    known: BTreeMap<(Arc<str>, u64), Arc<Person>>,
    /// What they do not know yet.
    came: Vec<Arc<Person>>,
    left: Vec<Arc<Person>>,
    /// They are not told before.
    next: Instant,
    /// Whether somebody tells them then.
    awaited: bool,
    /// Those who are there now, and what they say.
    people: usize,
    said: usize,
}

struct Member {
    wire: Arc<Wire>,
    /// Whether it may hear what is sent there. In a private channel somebody may be who only sees who is there.
    hears: bool,
    /// Whether it wants to know who is there, and may.
    watches: bool,
    person: Option<Arc<Person>>,
}

/// Somebody who is there, as they said it last.
struct Person {
    key: Arc<str>,
    /// `phx_ref`: tells apart who has the same key.
    id: u64,
    /// The one that this one takes the place of, if the others know it.
    before: Option<u64>,
    /// A JSON object.
    says: Box<str>,
    _charge: Charge,
}

/// A place in a room: whoever lets go of it leaves.
pub struct Seat {
    place: Arc<Place>,
    pub topic: Box<str>,
    pub private: bool,
    /// By what the client knows this channel from the ones of the same name before it.
    pub join_ref: Option<Box<str>>,
    wire: Arc<Wire>,
    _charge: Charge,
}

impl Seat {
    pub fn name(&self) -> Name<'_> {
        Name { topic: &self.topic, private: self.private }
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.place.leave(self.name(), &self.wire);
    }
}

impl Room {
    fn new() -> Self {
        Self {
            members: Vec::new(),
            known: BTreeMap::new(),
            came: Vec::new(),
            left: Vec::new(),
            next: Instant::now(),
            awaited: false,
            people: 0,
            said: 0,
        }
    }

    fn member(&mut self, wire: &Wire) -> Option<&mut Member> {
        self.members.iter_mut().find(|m| m.wire.id == wire.id)
    }

    /// `person` is not there any more. Who of them the others know: they never hear of somebody who came and left
    /// since they were told last.
    fn without(&mut self, person: Arc<Person>) -> Option<u64> {
        self.people -= 1;
        self.said -= person.says.len();
        if let Some(at) = self.came.iter().position(|p| p.id == person.id) {
            self.came.swap_remove(at);
            return person.before;
        }
        let id = person.id;
        self.left.push(person);
        Some(id)
    }

    /// Which forms those speak who `hear`.
    fn forms(&self, hear: impl Fn(&Member) -> bool) -> (bool, bool) {
        self.members.iter().filter(|m| hear(m)).fold((false, false), |(one, two), m| match m.wire.out.version {
            Version::One => (true, two),
            Version::Two => (one, true),
        })
    }

    fn pause(&self) -> Duration {
        TOGETHER + FOR_EACH * u32::try_from(self.members.len()).unwrap_or(u32::MAX)
    }
}

impl Person {
    /// What they say, with `phx_ref` at its end: of two fields with one name a client takes the last, so nobody says
    /// that they are somebody else.
    fn write(&self, to: &mut String, run: &str) {
        let fields = self.says.trim_end().strip_suffix('}').unwrap_or("{").trim_end();
        to.push_str(fields);
        if fields.len() > 1 {
            to.push(',');
        }
        // Writing to a text does not fail.
        let _ = write!(to, r#""phx_ref":"{run}{:x}""#, self.id);
        if let Some(before) = self.before {
            let _ = write!(to, r#","phx_ref_prev":"{run}{before:x}""#);
        }
        to.push('}');
    }
}

/// `{"<key>":{"metas":[…]},…}`. Those of one key follow each other in `people`.
fn by_key<'a>(to: &mut String, people: impl Iterator<Item = &'a Arc<Person>>, run: &str) {
    let mut key: Option<&str> = None;
    to.push('{');
    for person in people {
        if key == Some(&*person.key) {
            to.push(',');
        } else {
            let name = serde_json::Value::from(&*person.key);
            let _ = write!(to, r#"{}{name}:{{"metas":["#, if key.is_some() { "]}," } else { "" });
            key = Some(&*person.key);
        }
        person.write(to, run);
    }
    to.push_str(if key.is_some() { "]}}" } else { "}" });
}

impl Place {
    /// Lets a socket into a room, where it `hears` what is sent. The first that it hears there is `welcome`, and then who
    /// is there, if it `watches`.
    pub fn enter(
        self: &Arc<Self>,
        (Name { topic, private }, join_ref): (Name<'_>, Option<&str>),
        wire: &Arc<Wire>,
        (hears, watches): (bool, bool),
        welcome: Frame,
    ) -> Result<Seat, Full> {
        let charge = self.now(MEMBER + topic.len()).ok_or(Full::Memory)?;
        let rooms = &mut self.rooms.lock()[usize::from(private)];
        // Nobody is known in a room that is not there yet.
        let state = match rooms.get(topic).filter(|_| watches) {
            Some(room) => Some(self.state((join_ref, topic), room, wire.out.version)?),
            None if watches => Some(self.state((join_ref, topic), &Room::new(), wire.out.version)?),
            None => None,
        };
        wire.out.say(welcome);
        if let Some(state) = state {
            wire.out.push(&state);
        }
        let room = rooms.entry(topic.into()).or_insert_with(Room::new);
        room.members.push(Member { wire: wire.clone(), hears, watches, person: None });
        let join_ref = join_ref.map(Into::into);
        Ok(Seat { place: self.clone(), topic: topic.into(), private, join_ref, wire: wire.clone(), _charge: charge })
    }

    /// Whoever sits there may do other things than before. If they may see now who is there, and want to, they are told.
    pub fn may(&self, seat: &Seat, (hears, watches): (bool, bool)) -> Result<(), Full> {
        let rooms = &mut self.rooms.lock()[usize::from(seat.private)];
        let Some(room) = rooms.get_mut(&seat.topic) else { return Ok(()) };
        let Some(before) = room.member(&seat.wire).map(|member| member.watches) else { return Ok(()) };
        if watches && !before {
            let of = (seat.join_ref.as_deref(), &*seat.topic);
            seat.wire.out.push(&self.state(of, room, seat.wire.out.version)?);
        }
        if let Some(member) = room.member(&seat.wire) {
            (member.hears, member.watches) = (hears, watches);
        }
        Ok(())
    }

    fn leave(self: &Arc<Self>, name: Name<'_>, wire: &Wire) {
        let topic = name.topic;
        let rooms = &mut self.rooms.lock()[usize::from(name.private)];
        let Some(room) = rooms.get_mut(topic) else { return };
        let Some(at) = room.members.iter().position(|m| m.wire.id == wire.id) else { return };
        let member = room.members.swap_remove(at);
        if room.members.is_empty() {
            rooms.remove(topic);
        } else if let Some(person) = member.person {
            room.without(person);
            self.changed(name, room);
        }
    }

    /// Whoever sits there says that they are there, or says something else than before. From then on they know who else
    /// is, if they may.
    pub fn track(
        self: &Arc<Self>,
        seat: &Seat,
        (key, says): (&Arc<str>, &str),
        may_watch: bool,
        done: Frame,
    ) -> Result<(), Full> {
        let (topic, out) = (&*seat.topic, &seat.wire.out);
        let rooms = &mut self.rooms.lock()[usize::from(seat.private)];
        let Some(room) = rooms.get_mut(topic) else { return Ok(()) };
        let (people, said) = (room.people, room.said);
        let Some(member) = room.member(&seat.wire) else { return Ok(()) };
        let old = member.person.as_ref().map(|p| p.says.len());
        if member.person.as_ref().is_some_and(|p| *p.says == *says) {
            out.say(done);
            return Ok(());
        }
        let watched = member.watches;
        if people - usize::from(old.is_some()) >= PEOPLE || said - old.unwrap_or(0) + says.len() > SAID {
            return Err(Full::Room);
        }
        let charge = self.now(PERSON + key.len() + says.len()).ok_or(Full::Memory)?;
        // Whoever says that they are there wants to know who else is.
        let of = (seat.join_ref.as_deref(), topic);
        let state = if watched || !may_watch { None } else { Some(self.state(of, room, out.version)?) };
        out.say(done);
        if let Some(state) = state {
            out.push(&state);
        }
        let old = room.member(&seat.wire).and_then(|member| {
            member.watches |= may_watch;
            member.person.take()
        });
        let before = old.and_then(|old| room.without(old));
        let id = self.common.id();
        let person = Arc::new(Person { key: key.clone(), id, before, says: says.into(), _charge: charge });
        room.people += 1;
        room.said += says.len();
        room.came.push(person.clone());
        if let Some(member) = room.member(&seat.wire) {
            member.person = Some(person);
        }
        self.changed(seat.name(), room);
        Ok(())
    }

    /// Whoever sits there does not want to be seen any more.
    pub fn untrack(self: &Arc<Self>, seat: &Seat, done: Frame) {
        let rooms = &mut self.rooms.lock()[usize::from(seat.private)];
        seat.wire.out.say(done);
        let Some(room) = rooms.get_mut(&seat.topic) else { return };
        if let Some(person) = room.member(&seat.wire).and_then(|member| member.person.take()) {
            room.without(person);
            self.changed(seat.name(), room);
        }
    }

    /// Who is there, for somebody who comes.
    fn state(
        &self,
        (join_ref, topic): (Option<&str>, &str),
        room: &Room,
        version: Version,
    ) -> Result<Arc<Message>, Full> {
        let mut state = String::new();
        by_key(&mut state, room.known.values(), &self.common.run);
        let frame = Some(text(version, (join_ref, None), topic, "presence_state", &state));
        let (one, two) = if version == Version::One { (frame, None) } else { (None, frame) };
        self.message(one, two).ok_or(Full::Memory)
    }

    /// It is known now that something changed in `room`: its members hear of it at once, or together with what changes
    /// next.
    fn changed(self: &Arc<Self>, Name { topic, private }: Name<'_>, room: &mut Room) {
        if room.awaited {
            return;
        }
        let now = Instant::now();
        if room.next <= now {
            room.next = now + room.pause();
            if self.tell(topic, room) {
                return;
            }
        }
        // Without a runtime the process ends, and with it whoever would be told.
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        room.awaited = true;
        let (place, topic, mut at) = (self.clone(), Box::<str>::from(topic), room.next);
        runtime.spawn(async move {
            loop {
                tokio::time::sleep_until(at).await;
                let rooms = &mut place.rooms.lock()[usize::from(private)];
                let Some(room) = rooms.get_mut(&topic) else { return };
                at = Instant::now() + room.pause();
                if place.tell(&topic, room) {
                    (room.next, room.awaited) = (at, false);
                    return;
                }
            }
        });
    }

    /// Tells the members who came and who left; `false`: there is no room for the message now.
    fn tell(&self, topic: &str, room: &mut Room) -> bool {
        if room.came.is_empty() && room.left.is_empty() {
            return true;
        }
        let (one, two) = room.forms(|member| member.watches);
        if one || two {
            let mut diff = String::from(r#"{"joins":"#);
            for (people, then) in [(&mut room.came, r#","leaves":"#), (&mut room.left, "}")] {
                people.sort_by(|a, b| (&a.key, a.id).cmp(&(&b.key, b.id)));
                by_key(&mut diff, people.iter(), &self.common.run);
                diff.push_str(then);
            }
            let form = |version| text(version, (None, None), topic, "presence_diff", &diff);
            let message = self.message(one.then(|| form(Version::One)), two.then(|| form(Version::Two)));
            let Some(message) = message else { return false };
            for member in room.members.iter().filter(|member| member.watches) {
                member.wire.out.push(&message);
            }
        }
        for person in room.left.drain(..) {
            room.known.remove(&(person.key.clone(), person.id));
        }
        for person in room.came.drain(..) {
            room.known.insert((person.key.clone(), person.id), person);
        }
        true
    }

    /// Whether anybody is in this room.
    pub fn is_met(&self, name: Name<'_>) -> bool {
        self.rooms.lock()[usize::from(name.private)].contains_key(name.topic)
    }

    /// Those who hear what is sent in a room, and have no room for `len` bytes more now.
    pub fn behind(&self, name: Name<'_>, len: usize) -> Vec<Arc<Wire>> {
        let rooms = &self.rooms.lock()[usize::from(name.private)];
        let members = rooms.get(name.topic).into_iter().flat_map(|room| &room.members);
        members.filter(|m| m.hears && !m.wire.out.has_room(len)).map(|m| m.wire.clone()).collect()
    }

    /// Sends something to everybody in a room who may hear it, but not to `except`. `form` makes it for those who speak a
    /// version; `None`: it has no words for it.
    pub async fn broadcast(
        &self,
        Name { topic, private }: Name<'_>,
        except: Option<&Wire>,
        form: impl Fn(Version) -> Option<Frame>,
    ) -> Result<(), Full> {
        let hears = |member: &Member| member.hears && except.is_none_or(|wire| wire.id != member.wire.id);
        let (members, (one, two)) = match self.rooms.lock()[usize::from(private)].get(topic) {
            Some(room) => (room.members.len(), room.forms(hears)),
            None => return Ok(()),
        };
        let one = if one { form(Version::One) } else { None };
        let two = if two { form(Version::Two) } else { None };
        if one.is_none() && two.is_none() {
            return Ok(());
        }
        self.pace(members).await?;
        let charge = self.soon(Message::weight(&one, &two)).await.ok_or(Full::Memory)?;
        let message = Message::new(one, two, charge);
        if let Some(room) = self.rooms.lock()[usize::from(private)].get(topic) {
            for member in room.members.iter().filter(|member| hears(member)) {
                member.wire.out.push(&message);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::{Value, json};

    use super::super::message::reply;
    use super::super::message::tests::text_of;
    use super::super::tests::{admitted, realtime};
    use super::super::{Admitted, Realtime};
    use super::*;

    /// A socket that nobody writes for, and its seat in room `t`.
    struct Guest {
        seat: Seat,
        admitted: Admitted,
    }

    impl Guest {
        fn comes(realtime: &Arc<Realtime>, watches: bool) -> Self {
            let wire = Arc::new(Wire::new(realtime, Version::Two, None));
            let admitted = admitted(realtime, &wire).unwrap();
            let name = Name { topic: "t", private: false };
            let seat = admitted.place.enter((name, None), &wire, (true, watches), Self::done()).unwrap();
            Self { seat, admitted }
        }

        fn done() -> Frame {
            reply(Version::Two, (None, None), "t", true, "{}")
        }

        fn tracks(&self, key: &str, says: &str) -> Result<(), Full> {
            self.admitted.place.track(&self.seat, (&key.into(), says), true, Self::done())
        }

        fn untracks(&self) {
            self.admitted.place.untrack(&self.seat, Self::done());
        }

        /// The events that wait for it, with their payloads.
        fn hears(&self) -> Vec<(String, Value)> {
            let messages = self.seat.wire.out.take(1000);
            let frames: Vec<_> = messages.iter().filter_map(|message| message.frame(Version::Two)).collect();
            self.seat.wire.out.taken(frames.iter().map(|frame| frame.bytes().len()).sum());
            let texts = frames.into_iter().map(text_of);
            texts.map(|text| (text[3].as_str().unwrap().to_owned(), text[4].clone())).collect()
        }
    }

    /// Without what tells people apart.
    fn plain(mut people: Value) -> Value {
        for metas in people.as_object_mut().unwrap().values_mut() {
            for meta in metas["metas"].as_array_mut().unwrap() {
                meta.as_object_mut().unwrap().retain(|name, _| !name.starts_with("phx_ref"));
            }
        }
        people
    }

    #[tokio::test(start_paused = true)]
    async fn changes_are_told_together_and_what_was_undone_is_not() {
        let realtime = realtime(1 << 20, 100);
        let [a, b, c] = [(); 3].map(|()| Guest::comes(&realtime, true));
        for guest in [&a, &b, &c] {
            assert_eq!(guest.hears()[1], ("presence_state".to_owned(), json!({})));
        }
        a.tracks("k", r#"{"n":1}"#).unwrap();
        let first = c.hears();
        assert_eq!((first.len(), &*first[0].0), (1, "presence_diff"), "the first change is told at once");
        b.tracks("k", r#"{"n":2}"#).unwrap();
        a.tracks("k", r#"{"n":3}"#).unwrap();
        c.tracks("c", "{}").unwrap();
        c.untracks();
        assert!(c.hears().iter().all(|(event, _)| event == "phx_reply"), "the next ones wait for each other");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let told = c.hears();
        assert_eq!(told.len(), 1, "{told:?}");
        let (joins, leaves) = (&told[0].1["joins"], &told[0].1["leaves"]);
        assert_eq!(plain(joins.clone()), json!({ "k": { "metas": [{ "n": 2 }, { "n": 3 }] } }), "nobody hears of c");
        assert_eq!(leaves, &first[0].1["joins"]);
        assert_eq!(joins["k"]["metas"][1]["phx_ref_prev"], leaves["k"]["metas"][0]["phx_ref"]);

        // Whoever comes now knows all of them, and one that is told again hears nothing more.
        let d = Guest::comes(&realtime, true);
        assert_eq!(&d.hears()[1].1, joins);
        drop(b);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(plain(d.hears()[0].1["leaves"].clone()), json!({ "k": { "metas": [{ "n": 2 }] } }));
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_says_that_they_are_somebody_else() {
        let realtime = realtime(1 << 20, 100);
        let (a, b) = (Guest::comes(&realtime, false), Guest::comes(&realtime, false));
        a.tracks("a \"quoted\" key", r#"{"phx_ref":"mine","x":{"phx_ref":1}}"#).unwrap();
        b.tracks("b", "{ }").unwrap();
        // Whoever says that they are there is told who else is.
        let state = &b.hears()[2].1;
        let meta = &state["a \"quoted\" key"]["metas"][0];
        assert_eq!(meta["x"], json!({ "phx_ref": 1 }));
        assert_ne!(meta["phx_ref"], "mine");
    }

    #[tokio::test(start_paused = true)]
    async fn a_room_holds_so_many() {
        let realtime = realtime(8 << 20, 10_000);
        let free = realtime.bytes_free();
        let mut all: Vec<_> = (0..=PEOPLE).map(|_| Guest::comes(&realtime, false)).collect();
        let last = all.pop().unwrap();
        for guest in &all {
            guest.tracks("k", "{}").unwrap();
        }
        assert_eq!(last.tracks("k", "{}"), Err(Full::Room), "people");
        all.truncate(PEOPLE / 2);
        last.tracks("k", "{}").unwrap();
        let long = format!(r#"{{"x":"{}"}}"#, "x".repeat(PERSON_MAX - 8));
        let fit = all.iter().take_while(|guest| guest.tracks("k", &long).is_ok()).count();
        assert_eq!(fit, SAID / PERSON_MAX - 1, "and what they say of themselves");
        drop((all, last));
        assert_eq!((realtime.open(), realtime.bytes_free()), (0, free));
    }

    #[tokio::test(start_paused = true)]
    async fn without_room_nothing_happens() {
        let realtime = realtime(64 << 10, 100);
        let guests = [(); 3].map(|()| Guest::comes(&realtime, true));
        let long = format!(r#"{{"x":"{}"}}"#, "x".repeat(PERSON_MAX - 8));
        let mut outcomes = Vec::new();
        for guest in guests.iter().cycle().take(20) {
            outcomes.push(guest.tracks("k", &long));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(outcomes.contains(&Ok(())) && !outcomes.contains(&Err(Full::Room)), "{outcomes:?}");
        drop(guests);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!((realtime.open(), realtime.bytes_free()), (0, 64 << 10));
    }
}
