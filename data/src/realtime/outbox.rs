//! What waits to be written to one socket. Whoever has something for it puts it in and never waits for the client; the
//! socket's own task takes it out.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, sleep};

use super::frame::{Close, Frame, goodbye};
use super::message::Version;
use crate::budget::Charge;

/// When so many messages wait for a client, or messages of so many bytes, the next one ends its socket. The client
/// comes back and begins anew: better than a client that is told of everything a minute later.
const WAITING: usize = 1024;
const BYTES: usize = 256 << 10;
/// A client that took nothing for this long, though something waits for it, gives way when others need the room.
const SLOW: Duration = Duration::from_secs(1);

/// A message in the forms of those who get it, once for all of them.
pub struct Message {
    one: Option<Frame>,
    two: Option<Frame>,
    /// Given back when the last of them has it.
    _charge: Charge,
}

impl Message {
    pub fn new(one: Option<Frame>, two: Option<Frame>, charge: Charge) -> Arc<Self> {
        Arc::new(Self { one, two, _charge: charge })
    }

    /// What the two take of the memory together.
    pub fn weight(one: &Option<Frame>, two: &Option<Frame>) -> usize {
        size_of::<Self>() + [one, two].into_iter().flatten().map(Frame::weight).sum::<usize>()
    }

    /// `None`: this form has no words for it.
    pub fn frame(&self, version: Version) -> Option<&Frame> {
        match version {
            Version::One => self.one.as_ref(),
            Version::Two => self.two.as_ref(),
        }
    }

    /// Its bytes in the form of `version`.
    pub fn len(&self, version: Version) -> usize {
        self.frame(version).map_or(0, |frame| frame.bytes().len())
    }
}

/// How a socket ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// After what waits, and with this as its last frame.
    Said(Close),
    /// The client said so first, with this code.
    Theirs(Option<u16>),
    /// At once: nobody reads there any more.
    Gone,
}

impl End {
    /// The last frame, if there is one.
    pub fn frame(self) -> Option<Frame> {
        match self {
            Self::Said(close) => Some(close.frame()),
            Self::Theirs(code) => Some(goodbye(code)),
            Self::Gone => None,
        }
    }
}

pub struct Outbox {
    pub version: Version,
    queue: Mutex<Queue>,
    /// Something came, or it ends.
    news: Notify,
}

struct Queue {
    waiting: VecDeque<Arc<Message>>,
    /// Bytes that the client has not taken, also of messages that its socket has taken out.
    bytes: usize,
    /// When it last took some, or when there were some again.
    moved: Instant,
    end: Option<End>,
}

impl Outbox {
    pub fn new(version: Version) -> Self {
        let queue = Queue { waiting: VecDeque::new(), bytes: 0, moved: Instant::now(), end: None };
        Self { version, queue: Mutex::new(queue), news: Notify::new() }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, message: &Arc<Message>) {
        let len = message.len(self.version);
        if len == 0 {
            return;
        }
        let mut queue = self.queue();
        if queue.end.is_some() {
            return;
        }
        if queue.waiting.len() >= WAITING || queue.bytes > BYTES {
            // It hears why, if it reads after all.
            let dropped = std::mem::take(&mut queue.waiting);
            queue.bytes -= dropped.iter().map(|m| m.len(self.version)).sum::<usize>();
            queue.end = Some(End::Said(Close::Later));
            drop(queue);
            drop(dropped);
        } else {
            if queue.bytes == 0 {
                queue.moved = Instant::now();
            }
            queue.bytes += len;
            queue.waiting.push_back(message.clone());
        }
        self.news.notify_one();
    }

    /// A message to this socket alone. It is not charged: a socket whose own answers wait reads nothing more.
    pub fn say(&self, frame: Frame) {
        let (one, two) = match self.version {
            Version::One => (Some(frame), None),
            Version::Two => (None, Some(frame)),
        };
        self.push(&Message::new(one, two, Charge::default()));
    }

    /// Ends the socket, with what is said first. One that nobody reads any more ends without a word in any case.
    pub fn end(&self, end: End) {
        let mut queue = self.queue();
        if queue.end.is_none() || end == End::Gone {
            queue.end = Some(end);
        }
        let dropped = (end == End::Gone).then(|| std::mem::take(&mut queue.waiting));
        drop(queue);
        drop(dropped);
        self.news.notify_one();
    }

    pub fn ended(&self) -> Option<End> {
        self.queue().end
    }

    /// Whether one more message of `len` bytes would be far from ending the socket.
    pub fn has_room(&self, len: usize) -> bool {
        let queue = self.queue();
        queue.end.is_some() || queue.waiting.len() < WAITING / 2 && (queue.bytes == 0 || queue.bytes + len <= BYTES)
    }

    /// Messages that wait.
    pub fn waiting(&self) -> usize {
        self.queue().waiting.len()
    }

    /// The next messages, at most `most`.
    pub fn take(&self, most: usize) -> Vec<Arc<Message>> {
        let mut queue = self.queue();
        let some = queue.waiting.len().min(most);
        let next = queue.waiting.drain(..some).collect();
        if queue.waiting.is_empty() {
            // Most sockets have nothing to write at most times.
            queue.waiting = VecDeque::new();
        }
        next
    }

    /// The client has taken so many bytes.
    pub fn taken(&self, bytes: usize) {
        let mut queue = self.queue();
        queue.bytes = queue.bytes.saturating_sub(bytes);
        queue.moved = Instant::now();
    }

    /// Until something comes, or it ends.
    pub async fn news(&self) {
        self.news.notified().await;
    }

    /// Waits a moment for a client that takes what was sent to it before. One that is slow is not waited for.
    pub async fn takes_more(&self, len: usize, patience: &mut Duration) -> bool {
        const STEP: Duration = Duration::from_millis(5);
        while !self.has_room(len) {
            if self.is_slow(Instant::now()) || patience.is_zero() {
                return false;
            }
            *patience = patience.saturating_sub(STEP);
            sleep(STEP).await;
        }
        true
    }

    /// Whether its client lets others wait.
    pub fn is_slow(&self, now: Instant) -> bool {
        let queue = self.queue();
        queue.bytes > 0 && now.duration_since(queue.moved) > SLOW
    }
}

#[cfg(test)]
mod tests {
    use super::super::frame::{Draft, Kind};
    use super::*;

    fn frame(len: usize) -> Frame {
        let mut draft = Draft::with_room(len);
        draft.put(&vec![b'a'; len]);
        draft.message(Kind::Text)
    }

    fn message(len: usize) -> Arc<Message> {
        Message::new(None, Some(frame(len)), Charge::default())
    }

    #[tokio::test]
    async fn a_client_that_takes_nothing_loses_its_socket() {
        // By their number, by their bytes: the last one that is let in may be larger than all of the room.
        for (len, fit) in [(1, WAITING), (BYTES / 2, 2), (3 * BYTES, 1)] {
            let out = Outbox::new(Version::Two);
            let message = message(len);
            for n in 0..fit {
                out.push(&message);
                assert_eq!((out.waiting(), out.ended()), (n + 1, None), "{len} bytes each");
            }
            out.push(&message);
            assert_eq!((out.waiting(), out.ended()), (0, Some(End::Said(Close::Later))), "{len} bytes each");
            assert_eq!(Arc::strong_count(&message), 1, "nothing of it is kept");
            out.push(&message);
            assert_eq!(out.waiting(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn who_is_slow() {
        let out = Outbox::new(Version::Two);
        tokio::time::advance(2 * SLOW).await;
        assert!(!out.is_slow(Instant::now()), "nothing waits");
        out.push(&message(10));
        assert!(!out.is_slow(Instant::now()), "it has only come");
        tokio::time::advance(2 * SLOW).await;
        assert!(out.is_slow(Instant::now()));
        // Taken out is not taken by the client.
        assert_eq!(out.take(16).len(), 1);
        assert!(out.is_slow(Instant::now()));
        out.taken(5);
        assert!(!out.is_slow(Instant::now()));
        out.taken(7);
        tokio::time::advance(2 * SLOW).await;
        assert!(!out.is_slow(Instant::now()));
    }

    #[tokio::test]
    async fn an_end_is_said_once_and_nobody_is_told_after_it() {
        let out = Outbox::new(Version::Two);
        let one = Message::new(Some(frame(1)), None, Charge::default());
        out.push(&one);
        assert_eq!(out.waiting(), 0, "it is not in this form");
        out.say(frame(1));
        out.end(End::Said(Close::Restarts));
        out.end(End::Said(Close::Refused));
        assert_eq!((out.waiting(), out.ended()), (1, Some(End::Said(Close::Restarts))), "what waits is still written");
        out.say(frame(1));
        assert_eq!(out.waiting(), 1);
        out.end(End::Gone);
        assert_eq!((out.waiting(), out.ended()), (0, Some(End::Gone)));
        out.news().await;
    }
}
