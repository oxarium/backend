//! Request bodies that are still arriving (auth.md "Limits").
//!
//! A request takes its place in flight only once its body is whole, so a
//! slow sender cannot hold one. While a body arrives it is counted here
//! instead: at most [`ARRIVING_MAX`] such requests on the listener and
//! [`BYTES_MAX`] of their bytes, counted as they arrive, one address at
//! most a quarter of either; a body is whole within its deadline or the
//! request ends `408`. A body that came with its head is never counted:
//! two polls of the stream, no lock and no allocation beyond its bytes.
//! What JSON becomes once it is parsed counts too, where that is much
//! ([`Bodies::with_values`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use http::HeaderValue;
use http_body_util::{BodyExt, Limited};

use crate::error::AppError;
use crate::http::weight::{self, Weight};

/// Requests whose body is arriving, on the listener.
pub const ARRIVING_MAX: usize = 1_024;
/// Bytes of the bodies arriving, on the listener.
pub const BYTES_MAX: usize = 48 * 1024 * 1024;
/// A body is whole within this, unless its route allows more.
pub const DEADLINE: Duration = Duration::from_secs(30);

/// Why a body was not read.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Too many bodies or bytes arriving (or of this address): `503`.
    Overloaded,
    /// Not whole within its deadline: `408`, and the connection closes.
    Timeout,
    /// Longer than the route allows: `413`.
    TooLarge,
    /// The client broke off: `400`.
    Broken,
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        match self {
            Self::Overloaded => AppError::overloaded().into_response(),
            Self::Timeout => {
                let mut response = AppError::request_timeout().into_response();
                response.headers_mut().insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                response
            }
            Self::TooLarge => AppError::payload_too_large().into_response(),
            Self::Broken => AppError::bad_request("the request body was not whole").into_response(),
        }
    }
}

/// A body that came whole with its head is not counted up to this.
pub const UNCOUNTED_MAX: usize = 16 * 1024;
/// Bodies of routes that allow more than this (proofs, notifications) take
/// at most half of [`BYTES_MAX`]: they cannot stop everybody else's.
pub const SMALL_MAX: usize = 64 * 1024;

/// Reads a body whole into one buffer, `max` bytes at most. Never `collect()` for this: hyper hands a body over in the
/// pieces it arrives in, and each of them keeps the whole buffer it was read into (8 KiB at least), so that a body in
/// small pieces would hold many times its size until it is whole.
pub async fn whole<B>(body: B, max: usize) -> Result<Bytes, Box<dyn std::error::Error + Send + Sync>>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut body = Limited::new(body, max);
    let mut whole = Vec::new();
    while let Some(frame) = body.frame().await {
        if let Ok(piece) = frame?.into_data() {
            whole.extend_from_slice(&piece);
        }
    }
    Ok(Bytes::from(whole))
}

/// Whether one address that holds `mine` of a cap may take `cost` more while
/// `used` of it is in use: up to a quarter of the cap while less than half
/// is in use, above that at most a quarter of what is still free (the
/// routers' rule). Four addresses that take all they can leave the others
/// room. The cap itself is checked apart.
fn may_take(cap: usize, used: usize, mine: usize, cost: usize) -> bool {
    let allowed = if used < cap / 2 { cap / 4 } else { (cap - used.min(cap)) / 4 };
    mine + cost <= allowed
}

#[derive(Default)]
struct Counts {
    /// Requests whose body is arriving.
    requests: usize,
    /// Bytes of bodies held, arriving or whole until their answer.
    bytes: usize,
    /// The part of `bytes` of routes that allow more than [`SMALL_MAX`].
    large: usize,
    /// Per address (as the limits count it): requests and bytes.
    addresses: HashMap<IpAddr, (usize, usize)>,
}

/// The bodies arriving on one listener.
#[derive(Clone, Default)]
pub struct Bodies {
    counts: Arc<Mutex<Counts>>,
}

/// A body's place: its request while it arrives, its bytes until the answer
/// (keep it with the request's place in flight). Given back when dropped.
/// Or that of a long answer ([`Bodies::for_answer`]).
pub struct Held {
    counts: Arc<Mutex<Counts>>,
    ip: IpAddr,
    bytes: usize,
    large: bool,
    arriving: bool,
}

impl Held {
    fn add(&mut self, n: usize) -> Result<(), Refused> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = counts.addresses.get(&self.ip).map_or(0, |(_, bytes)| *bytes);
        if counts.bytes + n > BYTES_MAX
            || !may_take(BYTES_MAX, counts.bytes, mine, n)
            || (self.large && counts.large + n > BYTES_MAX / 2)
        {
            return Err(Refused::Overloaded);
        }
        counts.bytes += n;
        if self.large {
            counts.large += n;
        }
        counts.addresses.entry(self.ip).or_insert((0, 0)).1 += n;
        self.bytes += n;
        Ok(())
    }

    /// `text` as the body of the answer that this is the place of: it counts as long as it is from here on, until its
    /// last byte is taken.
    pub fn until_taken(mut self, mut text: Vec<u8>) -> Body {
        text.shrink_to_fit();
        let less = self.bytes.saturating_sub(text.len());
        {
            let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
            counts.bytes = counts.bytes.saturating_sub(less);
            if self.large {
                counts.large = counts.large.saturating_sub(less);
            }
            if let Some(entry) = counts.addresses.get_mut(&self.ip) {
                entry.1 = entry.1.saturating_sub(less);
            }
        }
        self.bytes -= less;
        Body::from(Bytes::from_owner(Kept { text, _held: self }))
    }

    /// The body is whole: its request is no longer arriving; its bytes stay.
    fn arrived(&mut self) {
        if !std::mem::replace(&mut self.arriving, false) {
            return;
        }
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.requests = counts.requests.saturating_sub(1);
        if let Some(entry) = counts.addresses.get_mut(&self.ip) {
            entry.0 = entry.0.saturating_sub(1);
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if self.arriving {
            counts.requests = counts.requests.saturating_sub(1);
        }
        counts.bytes = counts.bytes.saturating_sub(self.bytes);
        if self.large {
            counts.large = counts.large.saturating_sub(self.bytes);
        }
        if let Some(entry) = counts.addresses.get_mut(&self.ip) {
            if self.arriving {
                entry.0 = entry.0.saturating_sub(1);
            }
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 == 0 && entry.1 == 0 {
                counts.addresses.remove(&self.ip);
            }
        }
    }
}

/// The text of an answer with its place.
struct Kept {
    text: Vec<u8>,
    _held: Held,
}

impl AsRef<[u8]> for Kept {
    fn as_ref(&self) -> &[u8] {
        &self.text
    }
}

impl Bodies {
    /// A place for a long answer to `ip` that takes `bytes` while it is made, or `None` without room: it counts as the
    /// bodies of the long routes do ([`Held::until_taken`]).
    pub fn for_answer(&self, ip: IpAddr, bytes: usize) -> Option<Held> {
        let mut held = self.hold(ip, true, false).ok()?;
        held.add(bytes).ok()?;
        Some(held)
    }

    /// A place for a body of `ip`: `arriving` counts its request too.
    fn hold(&self, ip: IpAddr, large: bool, arriving: bool) -> Result<Held, Refused> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if arriving {
            let mine = counts.addresses.get(&ip).map_or(0, |(requests, _)| *requests);
            if counts.requests >= ARRIVING_MAX || !may_take(ARRIVING_MAX, counts.requests, mine, 1) {
                return Err(Refused::Overloaded);
            }
            counts.requests += 1;
            counts.addresses.entry(ip).or_insert((0, 0)).0 += 1;
        }
        Ok(Held { counts: Arc::clone(&self.counts), ip, bytes: 0, large, arriving })
    }

    /// Counts what the values of `json`, a whole body of `ip`, will take once they are parsed, with what is `held` of
    /// it already: `limit` is its route's. Head, body and values are not counted up to [`UNCOUNTED_MAX`] together: as
    /// many of them may be there as there are requests in flight. Without room `503`, and the values are never made.
    /// Nothing is made of what only stands in a text.
    pub fn with_values(
        &self,
        held: Option<Held>,
        head: usize,
        json: &[u8],
        limit: usize,
        ip: IpAddr,
    ) -> Result<Option<Held>, Refused> {
        let much = |takes: &Weight| takes.all > 0 && (held.is_some() || head + takes.all > UNCOUNTED_MAX);
        let Some(takes) = weight::parsed(json, much) else { return Ok(held) };
        let mut held = match held {
            Some(held) => held,
            None => self.hold(ip, limit > SMALL_MAX, false)?,
        };
        held.add(takes.all)?;
        Ok(Some(held))
    }

    /// Bodies arriving now, and the bytes held (tests, metrics).
    pub fn arriving(&self) -> (usize, usize) {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        (counts.requests, counts.bytes)
    }

    /// Reads a body whole: at most `limit` bytes within `deadline`. `ip` is
    /// the address as the limits count it (IPv6 per /64). The place it
    /// answers with holds the body's bytes: keep it until the answer.
    pub async fn read(
        &self,
        body: Body,
        limit: usize,
        ip: IpAddr,
        deadline: Duration,
    ) -> Result<(Bytes, Option<Held>), Refused> {
        self.read_beside(0, body, limit, ip, deadline).await
    }

    /// The same where the request's head is kept until its answer: its `head`
    /// bytes count as the body's do.
    pub async fn read_beside(
        &self,
        head: usize,
        body: Body,
        limit: usize,
        ip: IpAddr,
        deadline: Duration,
    ) -> Result<(Bytes, Option<Held>), Refused> {
        let large = limit > SMALL_MAX;
        let mut stream = body.into_data_stream();
        // What came with the head: a small whole body ends here, uncounted.
        // The context is not `Send`: it ends before the first await.
        let mut ready: Vec<Bytes> = Vec::new();
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut size = 0;
            loop {
                match Pin::new(&mut stream).poll_next(&mut cx) {
                    Poll::Ready(Some(Ok(chunk))) => {
                        size += chunk.len();
                        if size > limit {
                            return Err(Refused::TooLarge);
                        }
                        ready.push(chunk);
                        // Ready chunks are taken while they fit in what a
                        // body may hold uncounted; the rest is counted.
                        if size <= UNCOUNTED_MAX {
                            continue;
                        }
                        break;
                    }
                    Poll::Ready(None) => {
                        let whole = match ready.len() {
                            0 => Bytes::new(),
                            1 => ready.pop().unwrap_or_default(),
                            _ => Bytes::from(ready.concat()),
                        };
                        if head + whole.len() <= UNCOUNTED_MAX {
                            return Ok((whole, None));
                        }
                        let mut held = self.hold(ip, large, false)?;
                        held.add(head + whole.len())?;
                        return Ok((whole, Some(held)));
                    }
                    Poll::Ready(Some(Err(_))) => return Err(Refused::Broken),
                    Poll::Pending => break,
                }
            }
        }
        let mut held = self.hold(ip, large, true)?;
        held.add(head + ready.iter().map(Bytes::len).sum::<usize>())?;
        let rest = async {
            let mut whole = ready.concat();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| Refused::Broken)?;
                if whole.len() + chunk.len() > limit {
                    return Err(Refused::TooLarge);
                }
                held.add(chunk.len())?;
                whole.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(whole))
        };
        let whole = tokio::time::timeout(deadline, rest).await.unwrap_or(Err(Refused::Timeout))?;
        held.arrived();
        Ok((whole, Some(held)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Pieces of a body: how many of them are held now, and the most there were at once.
    #[derive(Clone, Default)]
    pub(crate) struct Pieces {
        held: Arc<AtomicUsize>,
        most: Arc<AtomicUsize>,
    }

    struct Piece(Pieces);

    impl AsRef<[u8]> for Piece {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for Piece {
        fn drop(&mut self) {
            self.0.held.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl Pieces {
        /// A body of `count` pieces with one byte each, as a slow sender's arrive: one, then nothing for a moment.
        pub(crate) fn body(&self, count: usize) -> Body {
            let pieces = self.clone();
            Body::from_stream(futures_util::stream::iter(0..count).then(move |_| {
                let pieces = pieces.clone();
                async move {
                    tokio::task::yield_now().await;
                    let now = pieces.held.fetch_add(1, Ordering::Relaxed) + 1;
                    pieces.most.fetch_max(now, Ordering::Relaxed);
                    Ok::<_, std::convert::Infallible>(Bytes::from_owner(Piece(pieces)))
                }
            }))
        }

        pub(crate) fn most(&self) -> usize {
            self.most.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn an_answer_counts_as_long_as_it_is_until_it_is_taken() {
        let bodies = Bodies::default();
        let place = bodies.for_answer(ip(1), 4 << 20).unwrap();
        assert_eq!(bodies.arriving(), (0, 4 << 20));
        let mut body = place.until_taken(vec![b'x'; 100_000]);
        assert_eq!(bodies.arriving(), (0, 100_000));
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(data.len() == 100_000 && body.frame().await.is_none());
        // Its data are still on their way.
        drop(body);
        assert_eq!(bodies.arriving(), (0, 100_000));
        drop(data);
        assert_eq!(bodies.arriving(), (0, 0));

        // They have half of the room, with the bodies of the long routes, and one address a quarter of it.
        assert_eq!((0..100).map_while(|_| bodies.for_answer(ip(1), 4 << 20)).collect::<Vec<_>>().len(), 3);
        let places: Vec<_> = (0..100).map_while(|last| bodies.for_answer(ip(last), 4 << 20)).collect();
        assert_eq!((places.len(), bodies.arriving()), (6, (0, BYTES_MAX / 2)));
        drop(places);
        assert_eq!(bodies.arriving(), (0, 0));
    }

    #[tokio::test]
    async fn no_piece_of_a_body_is_kept() {
        let pieces = Pieces::default();
        let read = whole(pieces.body(3_000), 3_000).await;
        assert_eq!((read.ok().map(|bytes| bytes.len()), pieces.most()), (Some(3_000), 1));
        assert!(whole(pieces.body(3_001), 3_000).await.is_err(), "one byte more than allowed");
        let read = Bodies::default().read(pieces.body(3_000), 3_000, ip(90), DEADLINE).await;
        assert_eq!((read.ok().map(|(bytes, _)| bytes.len()), pieces.most()), (Some(3_000), 1));
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[tokio::test]
    async fn a_body_with_its_head_is_not_counted() {
        let bodies = Bodies::default();
        let read = bodies.read(Body::from("whole"), 64, ip(1), DEADLINE).await;
        assert_eq!(read.as_ref().ok().map(|(bytes, held)| (&bytes[..], held.is_none())), Some((&b"whole"[..], true)));
        assert_eq!(bodies.arriving(), (0, 0));
        let too_long = bodies.read(Body::from("x".repeat(65)), 64, ip(1), DEADLINE).await;
        assert_eq!(too_long.err(), Some(Refused::TooLarge));
    }

    #[tokio::test]
    async fn a_slow_body_is_counted_and_ends_at_its_deadline() {
        let bodies = Bodies::default();
        let slow = Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let reading = {
            let bodies = bodies.clone();
            tokio::spawn(async move { bodies.read(slow, 64, ip(2), Duration::from_millis(200)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bodies.arriving().0, 1, "an arriving body is counted");
        assert_eq!(reading.await.ok().and_then(Result::err), Some(Refused::Timeout));
        assert_eq!(bodies.arriving(), (0, 0), "and given back");
    }

    #[tokio::test]
    async fn chunks_that_are_ready_together_are_all_kept() {
        for size in [10, 20 * 1024] {
            let bodies = Bodies::default();
            let chunks: Vec<Result<Bytes, std::io::Error>> =
                (b'a'..=b'c').map(|c| Ok(Bytes::from(vec![c; size]))).collect();
            let sent: Vec<u8> = (b'a'..=b'c').flat_map(|c| vec![c; size]).collect();
            let body = Body::from_stream(futures_util::stream::iter(chunks));
            let read = bodies.read(body, 3 * size, ip(80), DEADLINE).await;
            assert_eq!(read.as_ref().ok().map(|(bytes, _)| bytes.to_vec()), Some(sent), "{size}");
            let broken =
                futures_util::stream::iter(vec![Ok(Bytes::from_static(b"part")), Err(std::io::Error::other("cut"))]);
            let read = bodies.read(Body::from_stream(broken), 64, ip(81), DEADLINE).await;
            assert_eq!(read.err(), Some(Refused::Broken), "a cut body is not whole");
            let chunks: Vec<Result<Bytes, std::io::Error>> =
                (0..3).map(|_| Ok(Bytes::from(vec![b'x'; size]))).collect();
            let over =
                bodies.read(Body::from_stream(futures_util::stream::iter(chunks)), 3 * size - 1, ip(82), DEADLINE);
            assert_eq!(over.await.err(), Some(Refused::TooLarge), "the limit is on the sum");
        }
    }

    #[tokio::test]
    async fn four_addresses_do_not_take_everything() {
        let bodies = Bodies::default();
        let mut held = Vec::new();
        for last in 10..14 {
            while let Ok(place) = bodies.hold(ip(last), false, true) {
                held.push(place);
            }
        }
        assert!(held.len() < ARRIVING_MAX * 3 / 4, "{} of {ARRIVING_MAX}", held.len());
        assert!(bodies.hold(ip(20), false, true).is_ok(), "a fifth address still gets a place");
    }

    #[tokio::test]
    async fn bodies_are_held_until_the_answer_and_large_ones_take_half() {
        let bodies = Bodies::default();
        let big = "x".repeat(UNCOUNTED_MAX + 1);
        let read = bodies.read(Body::from(big), SMALL_MAX, ip(30), DEADLINE).await;
        let (_, held) = read.ok().unzip();
        assert_eq!(bodies.arriving(), (0, UNCOUNTED_MAX + 1), "a whole body above 16 KiB is counted");
        drop(held);
        assert_eq!(bodies.arriving(), (0, 0), "until its answer");
        let mut large = Vec::new();
        for last in 40..60 {
            let mut place = bodies.hold(ip(last), true, true).ok();
            if place.as_mut().is_some_and(|p| p.add(3 * 1024 * 1024).is_ok()) {
                large.extend(place);
            }
        }
        assert!(large.len() * 3 * 1024 * 1024 <= BYTES_MAX / 2, "large bodies take at most half");
        let mut small = bodies.hold(ip(70), false, true).ok();
        assert_eq!(small.as_mut().map(|p| p.add(SMALL_MAX)), Some(Ok(())), "and leave the rest to the others");
    }

    #[tokio::test]
    async fn a_large_head_counts_with_its_body() {
        let bodies = Bodies::default();
        let head = 30 * 1024;
        let whole = bodies.read_beside(head, Body::from("whole"), 64, ip(50), DEADLINE).await;
        assert_eq!((whole.is_ok(), bodies.arriving()), (true, (0, head + 5)));
        drop(whole);
        let slow = Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let reading = {
            let bodies = bodies.clone();
            tokio::spawn(async move { bodies.read_beside(head, slow, 64, ip(50), Duration::from_millis(200)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(bodies.arriving(), (1, head));
        assert!(matches!(reading.await, Ok(Err(Refused::Timeout))));
        let small = bodies.read_beside(1_024, Body::from("whole"), 64, ip(50), DEADLINE).await;
        assert!(matches!(small, Ok((_, None))));
        assert_eq!(bodies.arriving(), (0, 0));
    }

    #[test]
    fn the_values_of_a_body_count_before_they_are_made() {
        let bodies = Bodies::default();
        let take = |json: &[u8], last| bodies.with_values(None, 1_024, json, SMALL_MAX, ip(last));
        let few = br#"{"email":"ana@example.com","password":"a long and unusual one","data":{"name":"Ana"}}"#;
        assert!(matches!(take(few, 60), Ok(None)));
        assert_eq!(bodies.arriving(), (0, 0));
        // Four KiB that become 400.
        let many = format!("[{}0]", "{\"\":0},".repeat(600));
        let all = |json: &[u8]| weight::parsed(json, |_| true).unwrap().all;
        let bytes = all(many.as_bytes());
        assert!(bytes > 400 * 1024, "{bytes}");
        let held: Vec<_> = std::iter::from_fn(|| take(many.as_bytes(), 60).ok()?).collect();
        assert_eq!(held.len(), BYTES_MAX / 4 / bytes, "a quarter for one address");
        assert_eq!(bodies.arriving(), (0, held.len() * bytes));
        assert_eq!(take(many.as_bytes(), 60).err(), Some(Refused::Overloaded));
        assert!(matches!(take(few, 60), Ok(None)), "an ordinary one gets in");
        assert!(matches!(take(many.as_bytes(), 61), Ok(Some(_))), "and somebody else");
        drop(held);
        assert_eq!(bodies.arriving(), (0, 0));
        // With a head and a body that are counted already.
        let mut place = bodies.hold(ip(62), false, false).ok();
        assert_eq!(place.as_mut().map(|place| place.add(UNCOUNTED_MAX + 1)), Some(Ok(())));
        let place = bodies.with_values(place, 1_024, few, SMALL_MAX, ip(62));
        assert_eq!(bodies.arriving(), (0, UNCOUNTED_MAX + 1 + all(few)));
        drop(place);
        assert_eq!(bodies.arriving(), (0, 0));
    }

    #[test]
    fn what_looks_like_values_in_a_text_counts_as_its_length() {
        let bodies = Bodies::default();
        let sign_up = |signs: usize| {
            let note = "{[,".repeat(signs);
            format!(r#"{{"email":"ana@example.com","password":"a long and unusual one","data":{{"note":"{note}"}}}}"#)
        };
        let take = |json: &str| bodies.with_values(None, 1_024, json.as_bytes(), SMALL_MAX, ip(63));
        // Four KiB of them are not counted, sixteen are: with the text that is made of them.
        assert!(matches!(take(&sign_up(1_400)), Ok(None)));
        let long = sign_up(5_400);
        let held = take(&long);
        let (_, bytes) = bodies.arriving();
        assert!(held.is_ok() && bytes > 2 * long.len() && bytes < 3 * long.len(), "{bytes} of {}", long.len());
        drop(held);
        assert_eq!(bodies.arriving(), (0, 0));
    }

    #[tokio::test]
    async fn one_address_holds_at_most_a_quarter() {
        let bodies = Bodies::default();
        let held: Vec<_> = (0..ARRIVING_MAX / 4).filter_map(|_| bodies.hold(ip(3), false, true).ok()).collect();
        assert_eq!(held.len(), ARRIVING_MAX / 4);
        assert!(bodies.hold(ip(3), false, true).is_err(), "the address's quarter is full");
        assert!(bodies.hold(ip(4), false, true).is_ok(), "another address is not");
        let mut one = bodies.hold(ip(5), false, true).ok();
        let over = one.as_mut().map(|a| a.add(BYTES_MAX / 4 + 1));
        assert_eq!(over, Some(Err(Refused::Overloaded)), "nor its quarter of the bytes");
    }
}
