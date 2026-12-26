//! Long request bodies of people who are signed in (contract README "Load shedding").
//!
//! A body above [`UNCOUNTED_MAX`] takes its length of the room that large answers have too ([`crate::http::answers`])
//! before any of it is read, or as much as its route allows where it does not say its length, and keeps that until its
//! answer is made: what it was parsed into lives as long. Where there is no room it waits, unread, for [`WAIT`] at
//! most: whoever gives some back hands it to the one that has waited longest. On its way it may take as long as it
//! likes, as long as it brings something every [`QUIET`]: its request has no slot then, there can be only as many of
//! them as there is room for, and its time runs again once the body is whole ([`Clock`]).
//!
//! What a short body is parsed into takes of that room as well where it has many values ([`Upload::of_values`]): few
//! bytes can make them ([`crate::http::weight`]). The routes that take long ones make of them no more than they are
//! long (`tests/body_memory.rs`).
//!
//! Not here: what somebody sends who is not signed in ([`crate::http::bodies`]). Strangers must not be able to take the
//! room that a deployment needs.

use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use http_body_util::BodyExt;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::http::answers::{Answers, Place};
use crate::http::extract::data;
use crate::http::inflight::{Slot, note_shed};
use crate::http::to_end::Clock;
use crate::http::{bodies, weight};

/// A body is not counted up to this, what every route takes.
pub const UNCOUNTED_MAX: usize = crate::http::BODY_LIMIT;
/// How long a body waits for room.
const WAIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// How often it looks for some by itself: what was given back just before it began to wait is not handed to it.
const LOOK: Duration = Duration::from_millis(50);
/// So many bodies wait at the same time, a quarter of them of one person at most; one more is refused at once. Nobody
/// reads what has come of them: the kernel holds that and counts it to the server, 128 KiB of each, so 10 MiB of all
/// (`tests/body_memory.rs`). Of one that comes byte by byte it keeps as much as `net.ipv4.tcp_rmem` lets a connection
/// have, until all connections of the machine together reach `net.ipv4.tcp_mem`; the server's limit has room for that.
pub const WAITING_MAX: usize = 80;
/// How long a body may bring nothing.
const QUIET: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// Whether the body of `req` may turn out to be a long one: its route's limit is not on it yet.
pub fn may_be_long(req: &Request) -> bool {
    req.body().size_hint().upper().is_none_or(|bytes| bytes > UNCOUNTED_MAX as u64)
}

/// A long body that is to be read.
pub struct Upload {
    answers: Answers,
    person: Uuid,
    /// As long as it may become.
    bytes: usize,
    slot: Slot,
    clock: Option<Clock>,
}

impl Upload {
    /// Of a request whose body has its route's limit; `None` when it is not one that counts here.
    pub fn of(req: &Request) -> Option<Self> {
        let bytes = usize::try_from(req.body().size_hint().upper()?).ok()?;
        if bytes <= UNCOUNTED_MAX {
            return None;
        }
        let slot = req.extensions().get::<Slot>()?;
        Some(Self {
            answers: slot.answers()?.clone(),
            person: slot.person()?,
            bytes,
            slot: slot.clone(),
            clock: req.extensions().get::<Clock>().cloned(),
        })
    }

    /// What `json`, a short body that is there, will take once it is parsed; `None` when its values are few, or nobody
    /// is signed in: what such a request is parsed into has only texts. The body and its texts alone are not counted,
    /// as long as they may be: somebody's SQL waits for its database, not for room.
    pub fn of_values(slot: Slot, json: &[u8]) -> Option<Self> {
        let person = slot.person()?;
        let bytes = weight::parsed(json, |takes| takes.values > bodies::UNCOUNTED_MAX)?.all;
        Some(Self { answers: slot.answers()?.clone(), person, bytes, slot, clock: None })
    }

    /// Keeps room for them until the answer is made, once there is some.
    pub async fn kept(self) -> AppResult<()> {
        self.slot.keep(room(&self.answers, self.person, self.bytes).await?);
        Ok(())
    }

    /// The whole body, once there is room for it.
    pub async fn read(self, mut body: Body) -> AppResult<Bytes> {
        let Self { answers, person, bytes, slot, clock } = self;
        let _stopped = clock.map(Clock::stop);
        slot.keep(room(&answers, person, bytes).await?);
        slot.release();
        let mut whole = Vec::new();
        let _ = whole.try_reserve_exact(bytes);
        let quiet = |_| AppError::request_timeout();
        while let Some(frame) = tokio::time::timeout(QUIET, body.frame()).await.map_err(quiet)? {
            if let Some(piece) = data(frame)? {
                whole.extend_from_slice(&piece);
            }
        }
        slot.reacquire().await?;
        Ok(Bytes::from(whole))
    }
}

/// Room for a body of `bytes` that `person` sends: `503 overloaded` when there is none for [`WAIT`].
async fn room(answers: &Answers, person: Uuid, bytes: usize) -> AppResult<Place> {
    let no_room = || {
        note_shed("bodies");
        AppError::overloaded()
    };
    if let Some(place) = answers.take_body(person, bytes) {
        return Ok(place);
    }
    let mut waits = answers.waits(person, bytes, WAITING_MAX).ok_or_else(no_room)?;
    let looks = async {
        loop {
            let turn = tokio::time::timeout(LOOK, &mut waits.place).await;
            if let Some(place) = turn.ok().and_then(Result::ok).or_else(|| answers.take_body(person, bytes)) {
                return place;
            }
        }
    };
    tokio::time::timeout(WAIT, looks).await.map_err(|_| no_room())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::SocketAddr;

    use axum::Router;
    use axum::extract::DefaultBodyLimit;
    use axum::middleware::from_fn_with_state;
    use axum::routing::post;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::Instant;

    use super::*;
    use crate::http::answers::{BYTES_MAX, PERSON_MAX};
    use crate::http::extract::read_body;
    use crate::http::inflight::{InFlight, limit};
    use crate::http::to_end::{Deadline, deadline};

    const MIB: usize = 1024 * 1024;
    /// As much as the listener's route takes, like a deployment's.
    const LONG: usize = 6 * MIB;
    /// How long a request may take there.
    const LIMIT: Duration = Duration::from_millis(1_500);

    fn person(name: char) -> Uuid {
        Uuid::from_bytes([name as u8; 16])
    }

    struct Listening {
        addr: SocketAddr,
        answers: Answers,
        in_flight: InFlight,
    }

    /// Answers how long the body was, at `/late` only long after it has read it.
    async fn read(req: Request) -> AppResult<String> {
        if let (Some(slot), Some(name)) = (req.extensions().get::<Slot>(), req.headers().get("x-person")) {
            slot.note_person(Uuid::from_bytes([name.as_bytes()[0]; 16]));
        }
        let late = req.uri().path() == "/late";
        let length = read_body(req).await?.len();
        if late {
            tokio::time::sleep(4 * LIMIT).await;
        }
        Ok(length.to_string())
    }

    /// A listener as the console's is, for `places` requests at once.
    async fn listening(places: usize) -> Listening {
        let answers = Answers::default();
        let in_flight = InFlight::new("test", "/", places).with_answers(answers.clone());
        let app = Router::new()
            .route("/", post(read))
            .route("/late", post(read))
            .layer(from_fn_with_state(Deadline(LIMIT), deadline))
            .layer(DefaultBodyLimit::max(LONG))
            .layer(from_fn_with_state(in_flight.clone(), limit));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::server::serve(listener, app, std::future::pending()));
        Listening { addr, answers, in_flight }
    }

    impl Listening {
        /// A request of the person with this name, of whose body nothing has come; `None`: it does not say how long.
        async fn ask(&self, path: &str, name: char, length: Option<usize>) -> TcpStream {
            let mut client = TcpStream::connect(self.addr).await.unwrap();
            let length = length.map_or("transfer-encoding: chunked".into(), |bytes| format!("content-length: {bytes}"));
            let head = format!("POST {path} HTTP/1.1\r\nhost: a\r\nx-person: {name}\r\n{length}\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            client
        }

        /// The answer to a request that has sent all of its body.
        async fn sent(&self, name: char, length: usize) -> Answer {
            let mut client = self.ask("/", name, Some(length)).await;
            client.write_all(&vec![b'a'; length]).await.unwrap();
            answer(&mut client).await
        }

        /// A request that has sent this.
        async fn send(&self, path: &str, json: &str) -> TcpStream {
            let mut client = self.ask(path, 'a', Some(json.len())).await;
            client.write_all(json.as_bytes()).await.unwrap();
            client
        }

        async fn until(&self, what: &str, is: impl Fn(&Self) -> bool) {
            for _ in 0..1_000 {
                if is(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not {what}: {} bytes held, {} in flight", self.answers.held(), self.in_flight.in_flight());
        }
    }

    #[derive(Debug)]
    struct Answer {
        status: u16,
        head: String,
        text: String,
    }

    async fn answer(client: &mut TcpStream) -> Answer {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.unwrap());
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).unwrap().parse().unwrap();
        let mut text = vec![0; length];
        client.read_exact(&mut text).await.unwrap();
        Answer { status: head[9..12].parse().unwrap(), text: String::from_utf8(text).unwrap(), head }
    }

    #[tokio::test]
    async fn what_one_person_leaves_open_keeps_nobody_else_out() {
        let to = listening(1_024).await;
        let mut left = Vec::new();
        for _ in 0..40 {
            let mut client = to.ask("/", 'a', Some(LONG)).await;
            client.write_all(b"a").await.unwrap();
            left.push(client);
        }
        // Two are on their way, as many as may wait do so with their slots, and the others are refused.
        to.until("all there", |to| to.in_flight.in_flight() == WAITING_MAX / 4).await;
        assert_eq!(to.answers.held(), 2 * LONG);
        // Somebody else.
        let other = to.sent('b', LONG).await;
        assert_eq!((other.status, other.text.as_str()), (200, "6291456"));
        // What brings nothing more ends, and what finds no room; until then no more is held than one person may.
        let mut ends = tokio::spawn(async move {
            let mut statuses = BTreeMap::new();
            for client in &mut left {
                let Answer { status, head, .. } = answer(client).await;
                assert!(status != 408 || head.contains("\r\nconnection: close\r\n"), "{head}");
                assert!(status != 503 || head.contains("\r\nretry-after: "), "{head}");
                *statuses.entry(status).or_insert(0) += 1;
            }
            statuses
        });
        let statuses = loop {
            assert!(to.answers.held() <= PERSON_MAX);
            if let Ok(ended) = tokio::time::timeout(Duration::from_millis(10), &mut ends).await {
                break ended.unwrap();
            }
        };
        assert!(statuses.len() == 2 && statuses[&408] >= 2 && statuses[&503] >= 30, "{statuses:?}");
        to.until("over", |to| to.answers.held() == 0 && to.in_flight.in_flight() == 0).await;
    }

    #[tokio::test]
    async fn a_third_one_waits_and_gets_its_answer() {
        let to = listening(1_024).await;
        let mut first = to.ask("/", 'a', Some(LONG)).await;
        let _second = to.ask("/", 'a', Some(LONG)).await;
        to.until("on their way", |to| to.answers.held() == 2 * LONG).await;
        let mut third = to.ask("/", 'a', Some(LONG)).await;
        let third = tokio::spawn(async move {
            third.write_all(&vec![b'a'; LONG]).await.unwrap();
            answer(&mut third).await
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!third.is_finished(), "it waits");
        first.write_all(&vec![b'a'; LONG]).await.unwrap();
        assert_eq!(answer(&mut first).await.status, 200);
        let third = third.await.unwrap();
        assert_eq!((third.status, third.text.as_str()), (200, "6291456"));
    }

    #[tokio::test]
    async fn whoever_has_waited_longest_is_next() {
        let answers = Answers::default();
        let take = |bytes| answers.take_body(person('a'), bytes).unwrap();
        let mut held = vec![take(LONG), take(LONG)];
        let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
        // Each has its place in the line once this one has let the others go on.
        let waits = |number: usize, bytes| {
            let (answers, tell) = (answers.clone(), tell.clone());
            tokio::spawn(async move {
                let place = room(&answers, person('a'), bytes).await.unwrap();
                tell.send((number, place)).unwrap();
            })
        };
        for number in 0..WAITING_MAX / 4 {
            waits(number, LONG);
            tokio::task::yield_now().await;
        }
        for number in 0..WAITING_MAX / 4 {
            drop(held.pop());
            // It is not there for anybody who comes now.
            assert!(answers.take_body(person('a'), LONG).is_none());
            let (next, place) = told.recv().await.unwrap();
            assert_eq!(next, number);
            held.insert(0, place);
        }
        // Too little for the one in front: the next one has it, and the one in front is still that.
        let small = take(4 * MIB);
        for (number, bytes) in [(0, LONG), (1, MIB), (2, LONG), (3, LONG)] {
            waits(number, bytes);
            tokio::task::yield_now().await;
        }
        drop(small);
        assert_eq!(told.recv().await.unwrap().0, 1);
        let gone = waits(4, LONG);
        tokio::task::yield_now().await;
        drop(held.pop());
        let (next, first) = told.recv().await.unwrap();
        assert_eq!(next, 0);
        // Whoever leaves hands on what was theirs already.
        waits(5, LONG);
        tokio::task::yield_now().await;
        for number in [2, 3] {
            drop(held.pop());
            let (next, place) = told.recv().await.unwrap();
            assert_eq!(next, number);
            held.push(place);
        }
        drop(first);
        gone.abort();
        assert_eq!(told.recv().await.unwrap().0, 5);
        drop(held);
        assert_eq!(answers.held(), 0);
    }

    /// Longer than a request may take, on a listener for one request at a time.
    #[tokio::test]
    async fn a_slow_one_gets_through_and_is_in_nobodys_way() {
        let to = listening(1).await;
        let mut slow = to.ask("/", 'a', Some(LONG)).await;
        let began = Instant::now();
        for _ in 0..10 {
            to.until("on its way", |to| to.answers.held() == LONG && to.in_flight.in_flight() == 0).await;
            assert_eq!(to.sent('b', 2).await.status, 200);
            tokio::time::sleep(Duration::from_millis(300)).await;
            slow.write_all(&vec![b'a'; LONG / 10]).await.unwrap();
        }
        slow.write_all(&[b'a'; LONG % 10]).await.unwrap();
        let slow = answer(&mut slow).await;
        assert_eq!((slow.status, slow.text.as_str()), (200, "6291456"));
        assert!(began.elapsed() > 2 * LIMIT - Duration::from_millis(1), "{:?}", began.elapsed());
        assert_eq!(to.answers.held(), 0);
    }

    #[tokio::test]
    async fn what_a_short_one_is_parsed_into_needs_room_too() {
        let to = listening(1_024).await;
        let many = format!("[{}0]", "{\"\":0},".repeat(2_000));
        let bytes = weight::parsed(many.as_bytes(), |_| true).unwrap().all;
        assert!(many.len() < UNCOUNTED_MAX && bytes > MIB, "{bytes}");
        // Somebody else has all that bodies may have: it waits, and little ones do not.
        let all = to.answers.take_body(person('b'), BYTES_MAX - 4 * MIB).unwrap();
        let mut waits = to.send("/", &many).await;
        let waits = tokio::spawn(async move { answer(&mut waits).await });
        assert_eq!(answer(&mut to.send("/", r#"{"name":"shop","config":{"port":3000}}"#).await).await.status, 200);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!waits.is_finished());
        drop(all);
        let waited = waits.await.unwrap();
        assert_eq!((waited.status, waited.text), (200, many.len().to_string()));
        to.until("over", |to| to.answers.held() == 0).await;
        // As long as its request works with them.
        let _late = to.send("/late", &many).await;
        to.until("there", |to| to.answers.held() == bytes).await;
        to.until("over", |to| to.answers.held() == 0 && to.in_flight.in_flight() == 0).await;
    }

    #[tokio::test]
    async fn what_looks_like_values_in_a_text_needs_no_room() {
        let to = listening(1_024).await;
        // Nobody finds any.
        let all = to.answers.begin(None);
        assert!(all.grow(BYTES_MAX));
        let sql = |rows| json!({ "sql": r#"(1, '{"a": [1, 2]}', ARRAY[3, 4], E'\\'), "#.repeat(rows) }).to_string();
        let long = sql(1_400);
        assert!((60 << 10..UNCOUNTED_MAX).contains(&long.len()), "{}", long.len());
        // More at once than may wait.
        let mut clients = Vec::new();
        for _ in 0..WAITING_MAX {
            clients.push(to.send("/", &long).await);
        }
        for client in &mut clients {
            assert_eq!(answer(client).await.status, 200);
        }
        // The same as values does.
        let _waits = to.send("/", &format!("[{}0]", r#"{"a": [1, 2]}, "#.repeat(1_400))).await;
        to.until("waiting", |to| to.in_flight.in_flight() == 1).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(to.in_flight.in_flight(), 1);
    }

    #[tokio::test]
    async fn a_request_is_late_by_the_time_since_its_body_was_whole() {
        let to = listening(1_024).await;
        let mut client = to.ask("/late", 'a', Some(LONG)).await;
        for piece in [LONG - 2, 1, 1] {
            tokio::time::sleep(LIMIT / 2).await;
            client.write_all(&vec![b'a'; piece]).await.unwrap();
        }
        let whole = Instant::now();
        assert_eq!(answer(&mut client).await.status, 503);
        let took = whole.elapsed();
        assert!(LIMIT / 10 * 9 < took && took < 3 * LIMIT, "{took:?}");
        // Its work goes on without the client, and so does what the body was parsed into.
        assert_eq!(to.answers.held(), LONG);
        to.until("at its end", |to| to.answers.held() == 0).await;
    }

    #[tokio::test]
    async fn whoever_leaves_gives_back_their_room() {
        let to = listening(1_024).await;
        let mut clients = Vec::new();
        for _ in 0..6 {
            let mut client = to.ask("/", 'a', Some(LONG)).await;
            client.write_all(&[b'a'; 1_000]).await.unwrap();
            clients.push(client);
        }
        to.until("all there", |to| to.answers.held() == 2 * LONG && to.in_flight.in_flight() == 4).await;
        drop(clients);
        to.until("gone", |to| to.answers.held() == 0 && to.in_flight.in_flight() == 0).await;
        assert_eq!(to.sent('a', LONG).await.status, 200);
    }

    #[tokio::test]
    async fn only_a_long_one_needs_room() {
        let to = listening(1_024).await;
        let all = to.answers.begin(None);
        assert!(all.grow(BYTES_MAX));
        assert_eq!(to.sent('a', UNCOUNTED_MAX).await.status, 200);
        assert_eq!(to.sent('a', UNCOUNTED_MAX + 1).await.status, 503);
        drop(all);
        assert_eq!(to.sent('a', UNCOUNTED_MAX + 1).await.status, 200);
        // One that does not say its length may become as long as its route allows.
        let mut client = to.ask("/", 'a', None).await;
        to.until("on its way", |to| to.answers.held() == LONG).await;
        client.write_all(b"3\r\nabc\r\n0\r\n\r\n").await.unwrap();
        let answer = answer(&mut client).await;
        assert_eq!((answer.status, answer.text.as_str()), (200, "3"));
        // Too long all the same.
        assert_eq!(to.sent('a', LONG + 1).await.status, 413);
        to.until("over", |to| to.answers.held() == 0).await;
    }

    #[test]
    fn a_first_answer_is_not_refused_for_its_persons_uploads() {
        let answers = Answers::default();
        let uploads = [answers.take_body(person('a'), LONG), answers.take_body(person('a'), LONG)];
        assert!(uploads.iter().all(Option::is_some));
        let others = answers.begin(Some(person('b')));
        // More than three quarters are in use then: the rest is for first ones.
        assert!(others.grow(26 * MIB));
        let [first, second] = [answers.begin(Some(person('a'))), answers.begin(Some(person('a')))];
        assert!(first.grow(MIB) && !second.grow(MIB));
        drop((others, second));
        // And bodies and answers are one person's together: 13 MiB here.
        assert!(answers.take_body(person('a'), LONG).is_none());
        assert!(answers.take_body(person('a'), 3 * MIB).is_some());
        assert!(answers.take_body(person('b'), LONG).is_some());
        drop((uploads, first));
        assert_eq!(answers.held(), 0);
    }

    #[test]
    fn bodies_leave_the_last_of_the_room_to_answers() {
        let answers = Answers::default();
        let of = |names: std::ops::RangeInclusive<char>, bytes| {
            names.filter_map(|name| answers.take_body(person(name), bytes)).collect::<Vec<_>>()
        };
        // Everybody's first, so many of them, and however short: 44 MiB in all.
        let (long, short) = (of('a'..='z', LONG), of('A'..='Z', UNCOUNTED_MAX + 1));
        assert_eq!((long.len(), short.len()), (7, 26));
        assert!(answers.take_body(person('0'), 2 * MIB).is_none());
        let answer = answers.begin(Some(person('a')));
        assert!(answer.grow(MIB / 4));
        drop((long, short, answer));
        assert_eq!(answers.held(), 0);
    }

    #[test]
    fn so_many_may_wait_and_a_quarter_of_them_of_one_person() {
        let answers = Answers::default();
        let all_of = |name| -> Vec<_> {
            (0..WAITING_MAX).map_while(|_| answers.waits(person(name), MIB, WAITING_MAX)).collect()
        };
        let mut waits = Vec::new();
        for name in ['a', 'b', 'c', 'd'] {
            let of_one = all_of(name);
            assert_eq!(of_one.len(), WAITING_MAX / 4);
            waits.extend(of_one);
        }
        // The last place is taken, and is there again when one goes.
        assert!(answers.waits(person('e'), MIB, WAITING_MAX).is_none());
        drop(waits.pop());
        let last = answers.waits(person('e'), MIB, WAITING_MAX);
        assert!(last.is_some() && answers.waits(person('d'), MIB, WAITING_MAX).is_none());
        drop((waits, last));
        assert_eq!(all_of('d').len(), WAITING_MAX / 4);
    }

    #[tokio::test]
    async fn where_so_many_wait_one_more_is_refused_and_they_get_their_answers() {
        let to = listening(1_024).await;
        let all = to.answers.begin(None);
        assert!(all.grow(BYTES_MAX));
        let body = vec![b'a'; UNCOUNTED_MAX + 1];
        let mut waiting = Vec::new();
        for name in ['a', 'b', 'c', 'd'] {
            for _ in 0..WAITING_MAX / 4 {
                waiting.push(to.ask("/", name, Some(body.len())).await);
            }
            to.until("all of one", |to| to.in_flight.in_flight() == waiting.len()).await;
            let one_more = answer(&mut to.ask("/", name, Some(body.len())).await).await;
            assert!(one_more.status == 503 && one_more.head.contains("\r\nretry-after: "));
        }
        assert_eq!(answer(&mut to.ask("/", 'e', Some(body.len())).await).await.status, 503);
        assert_eq!(to.in_flight.in_flight(), WAITING_MAX);
        drop(all);
        for client in &mut waiting {
            client.write_all(&body).await.unwrap();
        }
        for client in &mut waiting {
            assert_eq!(answer(client).await.status, 200);
        }
        assert_eq!(to.sent('e', body.len()).await.status, 200);
        assert_eq!((to.answers.held(), to.in_flight.in_flight()), (0, 0));
    }
}
