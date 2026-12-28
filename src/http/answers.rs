//! Large answers that their client has not taken yet (contract README "Load shedding").
//!
//! An answer is made in memory, and its data stay there until the kernel has the last of them, however long its client
//! takes. Above [`UNCOUNTED_MAX`] they are counted here for so long: at most [`BYTES_MAX`] on the console's listener,
//! and [`PERSON_MAX`] of one person. Where there is no room for an answer `503 overloaded` goes out instead, if the
//! request can be sent again without doing its work twice ([`crate::http::inflight::limit`]). What a database answers to
//! the SQL console is counted from its first rows on, while it is read ([`Place::grow`]) and written ([`JsonText`]).
//!
//! The long bodies of people who are signed in take of the same room ([`crate::http::uploads`]).
//!
//! Not here: what the kernel holds of an answer, each connection has a limit for that ([`crate::server`]); what is the
//! same for everybody (the dashboard's files and all else outside `/v1/`); files that are passed on ([`InPieces`]).

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use axum::body::{Body, Bytes, HttpBody};
use axum::response::{IntoResponse, Response};
use http::header::CONTENT_TYPE;
use hyper::body::{Frame, SizeHint};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::error::AppError;
use crate::http::inflight::note_shed;

/// Bytes of the answers that are counted, on the listener.
pub const BYTES_MAX: usize = 48 * 1024 * 1024;
/// And of one person's, with every session and API token of theirs.
pub const PERSON_MAX: usize = BYTES_MAX / 3;
/// The last of [`BYTES_MAX`]: only for answers to people who have [`STEP`] at most, so that the console's pages go on
/// while there is no room for one long result more, or while long bodies come slowly.
pub const FOR_SHORT: usize = 4 * 1024 * 1024;
/// An answer is not counted up to this.
pub const UNCOUNTED_MAX: usize = 16 * 1024;
/// What an answer's place grows by at least.
const STEP: usize = 256 * 1024;

/// On an answer that is made while it is sent, however long it is (a response extension).
#[derive(Clone, Copy, Debug)]
pub struct InPieces;

/// How much there is for the answers of one listener.
#[derive(Clone, Copy, Debug)]
struct Room {
    all: usize,
    /// For one person.
    person: usize,
    for_short: usize,
}

impl Room {
    /// Whether an answer that has `own` bytes may take `more`, for somebody whose answers have `mine`, while `used` of
    /// it is in use. A first answer needs nothing but room, and with nobody else's beside it, it may be longer than all
    /// of it: a database's schema is one answer, however large it is. More of them go up to what one person may have,
    /// and only into three quarters of the room: a few who do not take theirs leave the rest for the first ones of
    /// everybody else, and those leave what is for short ones.
    fn may_take(&self, used: usize, mine: usize, own: usize, more: usize) -> bool {
        let first = mine == own;
        let room = if mine + more <= STEP {
            self.all
        } else if first {
            self.all - self.for_short
        } else {
            self.all / 4 * 3
        };
        used == own || (used + more <= room && (first || mine + more <= self.person))
    }
}

/// What one person has of it.
#[derive(Debug, Default)]
struct Mine {
    answers: usize,
    /// Of the long bodies they send.
    bodies: usize,
}

impl Mine {
    fn of(&mut self, body: bool) -> &mut usize {
        if body { &mut self.bodies } else { &mut self.answers }
    }

    /// What counts when an answer that has `own` bytes takes more, or when a body takes its own. Somebody's first
    /// answer is the first one whatever they send meanwhile.
    fn beside(&self, own: usize, body: bool) -> usize {
        if !body && self.answers == own { own } else { self.answers + self.bodies }
    }

    fn is_nothing(&self) -> bool {
        self.answers + self.bodies == 0
    }
}

#[derive(Debug, Default)]
struct Counts {
    bytes: usize,
    /// By account; all who are not signed in are one.
    people: HashMap<Option<Uuid>, Mine>,
    /// The bodies that wait for room, of everybody, in the order in which they came.
    waiting: Vec<Waiting>,
    /// How many have waited so far.
    waited: u64,
}

/// A body that waits for room.
#[derive(Debug)]
struct Waiting {
    number: u64,
    person: Option<Uuid>,
    bytes: usize,
    turn: oneshot::Sender<Place>,
}

impl Counts {
    /// Whether there is room for `more` of what has `own` bytes of it.
    fn has(&self, room: Room, person: Option<Uuid>, body: bool, own: usize, more: usize) -> bool {
        let mine = self.people.get(&person).map_or(0, |mine| mine.beside(own, body));
        let leaves = !body || self.bytes + more <= room.all - room.for_short;
        leaves && room.may_take(self.bytes, mine, own, more)
    }

    fn add(&mut self, person: Option<Uuid>, body: bool, bytes: usize) {
        self.bytes += bytes;
        *self.people.entry(person).or_default().of(body) += bytes;
    }
}

/// The large answers under way on one listener.
#[derive(Clone, Debug)]
pub struct Answers {
    room: Room,
    counts: Arc<Mutex<Counts>>,
}

impl Default for Answers {
    /// The console's.
    fn default() -> Self {
        Self { room: Room { all: BYTES_MAX, person: PERSON_MAX, for_short: FOR_SHORT }, counts: Arc::default() }
    }
}

#[derive(Debug)]
struct Held {
    answers: Answers,
    person: Option<Uuid>,
    /// Of a body, not of an answer.
    body: bool,
    /// Changed only while the counts are locked.
    bytes: AtomicUsize,
}

impl Held {
    fn give_back(&self) {
        let mut counts = self.answers.counts();
        let bytes = self.bytes.swap(0, Ordering::Relaxed);
        counts.bytes = counts.bytes.saturating_sub(bytes);
        if let Some(mine) = counts.people.get_mut(&self.person) {
            let of = mine.of(self.body);
            *of = of.saturating_sub(bytes);
            if mine.is_nothing() {
                counts.people.remove(&self.person);
            }
        }
        let next = self.answers.next(&mut counts);
        drop(counts);
        for (turn, place) in next {
            // Whoever has gone meanwhile gives it back by this, to the one after them.
            let _ = turn.send(place);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.give_back();
    }
}

/// A body that waits for room, and has its turn as long as this is there.
pub(super) struct Waits {
    answers: Answers,
    number: u64,
    /// Comes once it is its turn.
    pub(super) place: oneshot::Receiver<Place>,
}

impl Drop for Waits {
    fn drop(&mut self) {
        let mut counts = self.answers.counts();
        let at = counts.waiting.iter().position(|one| one.number == self.number);
        let gone = at.map(|at| counts.waiting.remove(at));
        drop(counts);
        drop(gone);
    }
}

/// The bytes of an answer or of a long body, given back when its last copy is dropped.
#[derive(Clone, Debug)]
pub struct Place {
    held: Arc<Held>,
}

impl Place {
    /// Room for `bytes` in all, while the answer is still being read. `false`: there is none, and it keeps what it has.
    pub fn grow(&self, bytes: usize) -> bool {
        bytes <= self.room() || self.hold(bytes.next_multiple_of(STEP), false)
    }

    /// What it has room for now.
    pub fn room(&self) -> usize {
        self.held.bytes.load(Ordering::Relaxed).max(UNCOUNTED_MAX)
    }

    /// Gives back what it has, once whoever reads the answer has let go of it: of two that grow side by side one gets to
    /// its end.
    pub fn leave(&self) {
        self.held.give_back();
    }

    /// `anyway`: whether there is room or not.
    fn hold(&self, bytes: usize, anyway: bool) -> bool {
        let Held { answers, person, body, bytes: held } = &*self.held;
        let mut counts = answers.counts();
        let own = held.load(Ordering::Relaxed);
        let more = bytes.saturating_sub(own);
        if !anyway && !counts.has(answers.room, *person, *body, own, more) {
            return false;
        }
        counts.add(*person, *body, more);
        held.store(own + more, Ordering::Relaxed);
        true
    }
}

/// The body of an answer that has a place: its data keep it until the last of them is written.
struct Counted {
    inner: Body,
    place: Place,
}

/// Data of such an answer.
struct Kept {
    data: Bytes,
    _place: Place,
}

impl AsRef<[u8]> for Kept {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl HttpBody for Counted {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        let kept = |data| Bytes::from_owner(Kept { data, _place: self.place.clone() });
        Poll::Ready(frame.map(|frame| frame.map(|frame| frame.map_data(kept))))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// An answer's text while it is written, in pieces of [`STEP`]. As one it would be copied whenever it has outgrown its
/// room, and be there twice meanwhile.
#[derive(Debug, Default)]
pub struct JsonText {
    /// What goes out ahead of all that is written.
    pub before: Vec<u8>,
    /// Pieces of [`STEP`], and the one that is not full yet.
    full: Vec<Vec<u8>>,
    last: Vec<u8>,
}

impl JsonText {
    /// Without what goes before it.
    pub fn length(&self) -> usize {
        self.full.len() * STEP + self.last.len()
    }

    /// Takes back all that was written after the first `length` bytes.
    pub fn truncate(&mut self, length: usize) {
        if length < self.full.len() * STEP {
            self.full.truncate(length / STEP + 1);
            self.last = self.full.pop().unwrap_or_default();
        }
        self.last.truncate(length - self.full.len() * STEP);
    }
}

impl Write for JsonText {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.last.len() == STEP {
            self.full.push(std::mem::replace(&mut self.last, Vec::with_capacity(STEP)));
        }
        let taken = &bytes[..bytes.len().min(STEP - self.last.len())];
        let (length, has) = (self.last.len() + taken.len(), self.last.capacity());
        if length > has && 2 * has > STEP {
            // The first piece grows by doubling, but to no more than is counted for it.
            self.last.reserve_exact(STEP - self.last.len());
        }
        self.last.extend_from_slice(taken);
        Ok(taken.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl IntoResponse for JsonText {
    fn into_response(self) -> Response {
        let pieces: Vec<_> = [self.before].into_iter().chain(self.full).chain([self.last]).collect();
        ([(CONTENT_TYPE, "application/json")], Body::new(Pieces(pieces.into_iter()))).into_response()
    }
}

/// The body of an answer that is there in pieces: each is let go of when it is written.
struct Pieces(std::vec::IntoIter<Vec<u8>>);

impl HttpBody for Pieces {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.next().map(|piece| Ok(Frame::data(piece.into()))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.as_slice().is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.as_slice().iter().map(|piece| piece.len() as u64).sum())
    }
}

/// The answer where there is no room for one.
pub fn no_room() -> AppError {
    note_shed("answers");
    AppError::overloaded()
}

impl Answers {
    /// For another listener, whose answers have `all` together. Everybody has the same part of it as at the console.
    pub fn of(all: usize) -> Self {
        let room = Room { all, person: all / (BYTES_MAX / PERSON_MAX), for_short: all / (BYTES_MAX / FOR_SHORT) };
        Self { room, counts: Arc::default() }
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn place(&self, person: Option<Uuid>, body: bool) -> Place {
        Place { held: Arc::new(Held { answers: self.clone(), person, body, bytes: AtomicUsize::new(0) }) }
    }

    /// A place without bytes, for an answer that is counted while it is read ([`Place::grow`]) and then goes out in any
    /// case: it goes with the answer as an extension.
    pub fn begin(&self, person: Option<Uuid>) -> Place {
        self.place(person, false)
    }

    /// A place for a body of `bytes` that `person` sends, or `None` when there is no room.
    pub(super) fn take_body(&self, person: Uuid, bytes: usize) -> Option<Place> {
        let place = self.place(Some(person), true);
        place.hold(bytes, false).then_some(place)
    }

    /// One more body of `person` waits for room for its `bytes`, or `None` when `most` do so already, or a quarter of
    /// them are theirs.
    pub(super) fn waits(&self, person: Uuid, bytes: usize, most: usize) -> Option<Waits> {
        let person = Some(person);
        let mut counts = self.counts();
        let theirs = counts.waiting.iter().filter(|one| one.person == person).count();
        if counts.waiting.len() >= most || theirs >= most / 4 {
            return None;
        }
        counts.waited += 1;
        let number = counts.waited;
        let (turn, place) = oneshot::channel();
        counts.waiting.push(Waiting { number, person, bytes, turn });
        Some(Waits { answers: self.clone(), number, place })
    }

    /// Room for the bodies that wait, as far as there is some, in their order. It is theirs before anybody else can
    /// take it; whoever it is too little for, or not of their share, keeps their turn.
    fn next(&self, counts: &mut Counts) -> Vec<(oneshot::Sender<Place>, Place)> {
        let mut next = Vec::new();
        let mut at = 0;
        while let Some(&Waiting { person, bytes, .. }) = counts.waiting.get(at) {
            if !counts.has(self.room, person, true, 0, bytes) {
                at += 1;
                continue;
            }
            counts.add(person, true, bytes);
            let held = Held { answers: self.clone(), person, body: true, bytes: AtomicUsize::new(bytes) };
            next.push((counts.waiting.remove(at).turn, Place { held: Arc::new(held) }));
        }
        next
    }

    /// A place for `bytes` of an answer to `person`, or `None` when there is no room. `anyway`: it goes out whether
    /// there is room or not.
    fn take(&self, person: Option<Uuid>, bytes: usize, anyway: bool) -> Option<Place> {
        let place = self.begin(person);
        place.hold(bytes, anyway).then_some(place)
    }

    /// The answer to a request of `person` as it goes out, a large one with its place. `again`: the request may be sent
    /// once more, and is asked to be where there is no room.
    pub fn keep(&self, mut answer: Response, person: Option<Uuid>, again: bool) -> Response {
        let length = answer.body().size_hint().exact().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
        if length <= UNCOUNTED_MAX || answer.extensions().get::<InPieces>().is_some() {
            return answer;
        }
        // Counted while it was read, it goes out in any case, and counts as long as it has become.
        let read = answer.extensions_mut().remove::<Place>().is_some();
        match self.take(person, length, read || !again) {
            Some(place) => answer.map(|inner| Body::new(Counted { inner, place })),
            None => no_room().into_response(),
        }
    }

    /// Bytes held now.
    pub fn held(&self) -> usize {
        self.counts().bytes
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use axum::Router;
    use axum::middleware::from_fn_with_state;
    use http::{StatusCode, Uri, header};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};

    use super::*;
    use crate::http::inflight::{InFlight, limit};

    const MIB: usize = 1024 * 1024;

    fn person(number: u8) -> Option<Uuid> {
        Some(Uuid::from_bytes([number; 16]))
    }

    /// As many answers of 4 MiB as there is room for.
    fn fill(answers: &Answers, person: Option<Uuid>) -> Vec<Place> {
        std::iter::from_fn(|| answers.take(person, 4 * MIB, false)).take(100).collect()
    }

    #[test]
    fn one_person_has_a_third_and_the_others_find_room() {
        let answers = Answers::default();
        let first = fill(&answers, person(1));
        assert_eq!((first.len(), answers.held()), (4, PERSON_MAX));
        // However many do so, whoever has nothing yet gets an answer while there is room.
        let others = [person(2), None, person(3), person(4)].map(|person| fill(&answers, person));
        assert_eq!(others.each_ref().map(Vec::len), [4, 1, 1, 1]);
        assert_eq!(answers.held(), BYTES_MAX - FOR_SHORT);
        // The last of it is for short ones, and for no one's second long one.
        assert!(answers.take(person(5), STEP + 1, false).is_none());
        let short = [answers.take(person(5), STEP / 2, false), answers.take(person(5), STEP / 2, false)];
        assert!(short.iter().all(Option::is_some) && answers.take(person(5), 1, false).is_none());
        let more: Vec<_> = (6..100).filter_map(|number| answers.take(person(number), STEP, false)).collect();
        assert_eq!((more.len(), answers.held()), (FOR_SHORT / STEP - 1, BYTES_MAX));
        // What is given back is there for the next.
        drop((first, others));
        assert_eq!(fill(&answers, person(5)).len(), 3);
        drop((short, more));
        assert!(answers.held() == 0 && answers.counts().people.is_empty());
    }

    #[test]
    fn another_listener_has_the_same_shares_of_its_own_room() {
        let answers = Answers::of(12 * MIB);
        let mine = fill(&answers, person(1));
        assert_eq!((mine.len(), answers.held()), (1, 4 * MIB));
        // Their own second one is over their part, somebody else's first one is not.
        assert!(answers.take(person(1), STEP, false).is_none());
        let other = answers.take(person(2), 7 * MIB, false);
        assert!(other.is_some() && answers.take(person(3), STEP + 1, false).is_none());
        // The last twelfth is for short ones, and none of a body.
        assert!(answers.take_body(Uuid::nil(), 1).is_none());
        assert!(answers.take(person(3), STEP, false).is_some());
    }

    #[test]
    fn a_place_grows_while_there_is_room() {
        let answers = Answers::default();
        let place = answers.begin(person(1));
        assert!(place.grow(UNCOUNTED_MAX) && answers.held() == 0, "a short one is not counted");
        assert!(place.grow(UNCOUNTED_MAX + 1) && answers.held() == STEP);
        assert!(place.grow(4 * MIB) && place.grow(MIB) && answers.held() == 4 * MIB, "it keeps what it has");
        // The only one of its person: up to the last of the room. Another of theirs has what one person may have.
        let other = answers.take(person(2), 4 * MIB, false);
        let room = BYTES_MAX - FOR_SHORT - 4 * MIB;
        assert!(place.grow(room) && !place.grow(room + 1));
        drop((place, other));
        let two = [answers.begin(person(1)), answers.begin(person(1))];
        assert!(two[0].grow(4 * MIB) && two[1].grow(PERSON_MAX - 4 * MIB) && !two[1].grow(PERSON_MAX));
        drop(two);
        assert!(answers.held() == 0 && answers.counts().people.is_empty());
    }

    #[test]
    fn of_two_that_grow_side_by_side_one_gets_to_its_end() {
        let answers = Answers::default();
        let two = [answers.begin(person(1)), answers.begin(person(1))];
        let mut on = [true; 2];
        // Each as long as all that one person may have.
        for step in 1..=PERSON_MAX / STEP {
            for (place, on) in two.iter().zip(&mut on) {
                if *on && !place.grow(step * STEP) {
                    *on = false;
                    place.leave();
                }
            }
        }
        assert_eq!((on, answers.held()), ([false, true], PERSON_MAX));
        drop(two);
        assert!(answers.held() == 0 && answers.counts().people.is_empty());
    }

    #[tokio::test]
    async fn a_text_is_written_in_pieces_and_read_as_one() {
        let bytes: Vec<u8> = (0..3 * STEP + 7).map(|at| (at % 251) as u8).collect();
        for length in [0, 10, STEP - 1, STEP, STEP + 1, 3 * STEP, 3 * STEP + 7] {
            let mut text = JsonText { before: b"first".to_vec(), ..JsonText::default() };
            text.write_all(&bytes).unwrap();
            text.truncate(length);
            assert_eq!(text.length(), length);
            // It goes on where it was cut.
            for some in bytes[length..].chunks(1000) {
                text.write_all(some).unwrap();
            }
            assert_eq!((text.length(), text.full.len()), (bytes.len(), 3));
            assert!(text.full.iter().chain([&text.last]).all(|piece| piece.capacity() <= STEP), "no room for nothing");
            let body = text.into_response().into_body();
            assert_eq!(body.size_hint().exact(), Some(5 + bytes.len() as u64));
            let read = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            assert!(read.strip_prefix(b"first") == Some(&bytes[..]), "cut at {length}");
        }
        // The first piece grows with what is written, up to its own length.
        let mut text = JsonText::default();
        for length in [100, 150 << 10, 50 << 10, 60 << 10] {
            text.write_all(&bytes[..length]).unwrap();
            assert!(text.last.capacity() <= STEP, "{} bytes for {}", text.last.capacity(), text.length());
        }
        assert_eq!(text.full.len(), 1);
    }

    #[test]
    fn a_first_answer_may_be_longer_than_all_the_room() {
        let answers = Answers::default();
        let schema = answers.take(person(1), BYTES_MAX + MIB, false);
        assert!(schema.is_some());
        assert!([person(1), person(2)].iter().all(|person| answers.take(*person, MIB, false).is_none()));
    }

    #[test]
    fn an_answer_is_refused_only_where_its_request_may_be_sent_again() {
        let answers = Answers::default();
        let of = |length| Response::new(Body::from(vec![b'a'; length]));
        let _all = answers.take(person(1), BYTES_MAX, false);
        let refused = answers.keep(of(MIB), person(2), true);
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(refused.headers().contains_key(header::RETRY_AFTER));
        // Not counted: a short one, and one that is made while it is sent.
        let mut pieces = of(MIB);
        pieces.extensions_mut().insert(InPieces);
        for answer in [of(UNCOUNTED_MAX), pieces] {
            assert_eq!(answers.keep(answer, person(2), true).status(), StatusCode::OK);
        }
        // Its request has changed something.
        let changed = answers.keep(of(MIB), person(2), false);
        assert_eq!((changed.status(), answers.held()), (StatusCode::OK, BYTES_MAX + MIB));
        // It was counted while it was read.
        let mut read = of(MIB);
        read.extensions_mut().insert(answers.take(person(3), 4 * MIB, true).unwrap());
        let read = answers.keep(read, person(3), true);
        assert_eq!((read.status(), answers.held()), (StatusCode::OK, BYTES_MAX + 2 * MIB));
    }

    /// A listener whose every answer is as long as the path says, and the count of its answers.
    async fn listening() -> (SocketAddr, Answers) {
        let answers = Answers::default();
        let limiter = InFlight::new("test", "/", 8).with_answers(answers.clone());
        let app = Router::new()
            .fallback(|uri: Uri| async move { vec![b'a'; uri.path()[1..].parse().unwrap()] })
            .layer(from_fn_with_state(limiter, limit));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::server::serve(listener, app, std::future::pending()));
        (addr, answers)
    }

    async fn ask(client: &mut TcpStream, length: usize) {
        client.write_all(format!("GET /{length} HTTP/1.1\r\nhost: a\r\n\r\n").as_bytes()).await.unwrap();
    }

    /// Reads an answer to its end: the length of its body.
    async fn read(client: &mut TcpStream) -> usize {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap();
        let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap().parse().unwrap();
        let mut body = vec![0; length];
        client.read_exact(&mut body).await.unwrap();
        assert!(body.iter().all(|byte| *byte == b'a'));
        length
    }

    async fn until(answers: &Answers, held: usize) {
        for _ in 0..1_000 {
            if answers.held() == held {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{} bytes held, not {held}", answers.held());
    }

    #[tokio::test]
    async fn an_answer_keeps_its_place_until_its_last_byte_is_written() {
        let (addr, answers) = listening().await;
        // The client's own kernel takes no more than about this, whatever the machine allows.
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(200_000).unwrap();
        let mut client = socket.connect(addr).await.unwrap();
        // One after the other on the same connection, short ones and long ones.
        for length in [20_000, 8 * MIB, 200_000, 0, 8 * MIB] {
            ask(&mut client, length).await;
            assert_eq!(read(&mut client).await, length);
            until(&answers, 0).await;
        }
        // Two requests at once are answered in turn, the first one while nobody reads.
        ask(&mut client, MIB).await;
        ask(&mut client, 30_000).await;
        client.readable().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(answers.held(), MIB);
        assert_eq!((read(&mut client).await, read(&mut client).await), (MIB, 30_000));
        until(&answers, 0).await;
        // The client goes in the middle of its answer.
        ask(&mut client, 8 * MIB).await;
        client.read_u8().await.unwrap();
        assert_eq!(answers.held(), 8 * MIB);
        drop(client);
        until(&answers, 0).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn an_answer_that_nobody_takes_is_let_go_of() {
        let (addr, answers) = listening().await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        // Longer than what the client's own kernel may take of it.
        ask(&mut client, 32 * MIB).await;
        client.read_u8().await.unwrap();
        assert_eq!(answers.held(), 32 * MIB);
        // The client is still there.
        until(&answers, 0).await;
        assert!(client.peer_addr().is_ok());
    }
}
