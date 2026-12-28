//! WebSocket frames (RFC 6455), the server's side. No extension is ever agreed on, so what a frame carries is what was
//! sent.
//!
//! [`Reader`] takes the bytes as they come from the socket, in whatever pieces, and says what is whole. It holds nothing
//! while no message is under way: that is most sockets at any moment.

use data_encoding::BASE64;
use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};

/// The largest message, in all of its frames.
pub const MESSAGE_MAX: usize = 256 << 10;
/// A message of more than this has to have room before it is taken ([`Event::Needs`]).
pub const UNASKED: usize = 4 << 10;
/// The most that a frame of the protocol itself may carry.
const CONTROL_MAX: usize = 125;
/// The longest head of a frame that is not masked.
const HEAD_MAX: usize = 10;

/// What `Sec-WebSocket-Accept` says to `key`.
pub fn accept(key: &str) -> String {
    let mut sha1 = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    sha1.update(key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    BASE64.encode(sha1.finish().as_ref())
}

/// Whether `key` is what a client has to send: 16 bytes in Base64.
pub fn is_key(key: &str) -> bool {
    BASE64.decode(key.as_bytes()).is_ok_and(|bytes| bytes.len() == 16)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Binary,
}

const CONTINUED: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// Why a socket ends, as its last frame says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    /// Nothing is here for it any more.
    Away = 1001,
    /// What came is no WebSocket.
    Protocol = 1002,
    /// It may not go on.
    Refused = 1008,
    TooLarge = 1009,
    /// The service starts again: come back.
    Restarts = 1012,
    /// It does not take what it is sent, or there is no room for more: come back later.
    Later = 1013,
}

impl Close {
    fn reason(self) -> &'static str {
        match self {
            Self::Protocol => "",
            Self::Away => "nothing is here any more",
            Self::Refused => "not allowed any more",
            Self::TooLarge => "a message may have 256 KiB",
            Self::Restarts => "the service starts again",
            Self::Later => "too much waits here; try again later",
        }
    }

    pub fn frame(self) -> Frame {
        let reason = self.reason().as_bytes();
        let mut draft = Draft::with_room(2 + reason.len());
        draft.put(&(self as u16).to_be_bytes()).put(reason);
        draft.whole(CLOSE)
    }
}

/// The answer to a client that ends the socket: its own code again, or none if it said none.
pub fn goodbye(code: Option<u16>) -> Frame {
    let code = code.map(u16::to_be_bytes);
    let code = code.as_ref().map_or(&[][..], |code| code);
    let mut draft = Draft::with_room(code.len());
    draft.put(code);
    draft.whole(CLOSE)
}

/// A frame to a client, as it is written.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame {
    buf: Vec<u8>,
    /// Where it begins: the length decides how long the head is.
    from: usize,
}

impl Frame {
    pub fn bytes(&self) -> &[u8] {
        &self.buf[self.from..]
    }

    /// What it takes of the memory.
    pub fn weight(&self) -> usize {
        self.buf.capacity()
    }
}

/// A frame that somebody fills. Room for the longest head stands before the payload until its length is known.
pub struct Draft(Vec<u8>);

impl Draft {
    /// For about `payload` bytes.
    pub fn with_room(payload: usize) -> Self {
        let mut buf = Vec::with_capacity(HEAD_MAX + payload);
        buf.resize(HEAD_MAX, 0);
        Self(buf)
    }

    pub fn put(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.extend_from_slice(bytes);
        self
    }

    /// `text` as JSON.
    pub fn put_json(&mut self, text: &str) -> &mut Self {
        // Writing to a vector does not fail.
        let _ = serde_json::to_writer(&mut self.0, text);
        self
    }

    pub fn message(self, kind: Kind) -> Frame {
        self.whole(if kind == Kind::Text { TEXT } else { BINARY })
    }

    fn whole(mut self, opcode: u8) -> Frame {
        let (head, len) = head(opcode, self.0.len() - HEAD_MAX);
        let from = HEAD_MAX - len;
        self.0[from..HEAD_MAX].copy_from_slice(&head[..len]);
        Frame { buf: self.0, from }
    }
}

/// The head of a frame of `len` bytes, and how many bytes it has itself.
fn head(opcode: u8, len: usize) -> ([u8; HEAD_MAX], usize) {
    let mut head = [0; HEAD_MAX];
    head[0] = 0x80 | opcode;
    match (u8::try_from(len), u16::try_from(len)) {
        (Ok(len @ 0..=125), _) => {
            head[1] = len;
            (head, 2)
        }
        (_, Ok(len)) => {
            head[1] = 126;
            head[2..4].copy_from_slice(&len.to_be_bytes());
            (head, 4)
        }
        _ => {
            head[1] = 127;
            head[2..].copy_from_slice(&(len as u64).to_be_bytes());
            (head, HEAD_MAX)
        }
    }
}

pub fn pong(said: &[u8]) -> Frame {
    let mut draft = Draft::with_room(said.len());
    draft.put(said);
    draft.whole(PONG)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Message(Kind, Vec<u8>),
    /// To be answered with the same bytes.
    Ping(Vec<u8>),
    /// The other side ends it, and may say why.
    Close(Option<u16>),
    /// The message under way takes this many bytes from now on. It is read further with the next call: whoever has no
    /// room for it waits until then.
    Needs(usize),
}

/// The frame whose payload is read.
struct Coming {
    opcode: u8,
    last: bool,
    /// Bytes of it that are still to come.
    left: usize,
    /// What the buffer has to hold for it, with what is there already.
    room: usize,
    mask: [u8; 4],
    /// Where the mask goes on.
    at: usize,
}

#[derive(Default)]
pub struct Reader {
    /// What there is of a head that is not whole.
    head: [u8; 14],
    known: u8,
    frame: Option<Coming>,
    /// The message so far, and what it is. Frames of the protocol itself may come between its parts.
    kind: Option<Kind>,
    message: Vec<u8>,
    control: Vec<u8>,
}

impl Reader {
    /// Takes from `input` until something is whole; `None`: all of it is taken, and more must come.
    pub fn next(&mut self, input: &mut &[u8]) -> Result<Option<Event>, Close> {
        loop {
            let Some(frame) = &mut self.frame else {
                let Some(mut frame) = self.head(input)? else { return Ok(None) };
                frame.room = self.begins(&frame)?;
                let needs = (frame.room > UNASKED.max(self.message.capacity())).then_some(frame.room);
                self.frame = Some(frame);
                if let Some(bytes) = needs {
                    return Ok(Some(Event::Needs(bytes)));
                }
                continue;
            };
            let control = frame.opcode >= CLOSE;
            let into = if control { &mut self.control } else { &mut self.message };
            let (now, later) = input.split_at(frame.left.min(input.len()));
            *input = later;
            into.reserve_exact(frame.room.saturating_sub(into.len()));
            let from = into.len();
            into.extend_from_slice(now);
            for (i, byte) in into[from..].iter_mut().enumerate() {
                *byte ^= frame.mask[(frame.at + i) % 4];
            }
            frame.at = (frame.at + now.len()) % 4;
            frame.left -= now.len();
            if frame.left > 0 {
                return Ok(None);
            }
            let (opcode, last) = (frame.opcode, frame.last);
            self.frame = None;
            if control {
                let said = std::mem::take(&mut self.control);
                match opcode {
                    CLOSE => return ends(&said).map(Some),
                    PING => return Ok(Some(Event::Ping(said))),
                    _ => continue,
                }
            }
            if last && let Some(kind) = self.kind.take() {
                return Ok(Some(Event::Message(kind, std::mem::take(&mut self.message))));
            }
        }
    }

    /// A frame's head, once it is whole.
    fn head(&mut self, input: &mut &[u8]) -> Result<Option<Coming>, Close> {
        loop {
            let known = usize::from(self.known);
            let wants = match (known, self.head[1] & 0x7f) {
                (0 | 1, _) => 2,
                (_, 126) => 8,
                (_, 127) => 14,
                _ => 6,
            };
            // No extension gave the reserved bits a meaning, and a client always masks.
            if known >= 2 && (self.head[0] & 0x70 != 0 || self.head[1] & 0x80 == 0) {
                return Err(Close::Protocol);
            }
            if known == wants {
                break;
            }
            let (now, later) = input.split_at((wants - known).min(input.len()));
            if now.is_empty() {
                return Ok(None);
            }
            self.head[known..known + now.len()].copy_from_slice(now);
            self.known += now.len() as u8;
            *input = later;
        }
        let known = usize::from(std::mem::take(&mut self.known));
        let head = std::mem::take(&mut self.head);
        let len = match head[1] & 0x7f {
            126 => u64::from(u16::from_be_bytes([head[2], head[3]])),
            127 => u64::from_be_bytes([head[2], head[3], head[4], head[5], head[6], head[7], head[8], head[9]]),
            len => u64::from(len),
        };
        let mask = [head[known - 4], head[known - 3], head[known - 2], head[known - 1]];
        let left = usize::try_from(len).map_err(|_| Close::TooLarge)?;
        Ok(Some(Coming { opcode: head[0] & 0x0f, last: head[0] & 0x80 != 0, left, room: 0, mask, at: 0 }))
    }

    /// Whether `frame` may come now, and the room that it needs in its buffer.
    fn begins(&mut self, frame: &Coming) -> Result<usize, Close> {
        match frame.opcode {
            CLOSE | PING | PONG if frame.last && frame.left <= CONTROL_MAX => return Ok(frame.left),
            TEXT if self.kind.is_none() => self.kind = Some(Kind::Text),
            BINARY if self.kind.is_none() => self.kind = Some(Kind::Binary),
            CONTINUED if self.kind.is_some() => {}
            _ => return Err(Close::Protocol),
        }
        let so_far = self.message.len();
        if frame.left > MESSAGE_MAX - so_far {
            return Err(Close::TooLarge);
        }
        let (all, before) = (so_far + frame.left, self.message.capacity());
        // Twice as much as before at least: a message in many small parts is not copied for each of them.
        Ok(if all > before { all.max(2 * before).min(MESSAGE_MAX) } else { before })
    }
}

/// What a frame says that ends the socket: nothing, or one of the codes that may be sent, and words that nobody reads.
fn ends(said: &[u8]) -> Result<Event, Close> {
    match *said {
        [] => Ok(Event::Close(None)),
        [high, low, ..] => match u16::from_be_bytes([high, low]) {
            code @ (1000..=1003 | 1007..=1014 | 3000..=4999) => Ok(Event::Close(Some(code))),
            _ => Err(Close::Protocol),
        },
        _ => Err(Close::Protocol),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A frame as a client sends it.
    pub(crate) fn masked(opcode: u8, last: bool, payload: &[u8]) -> Vec<u8> {
        let (head, len) = head(opcode, payload.len());
        let mut frame = head[..len].to_vec();
        if !last {
            frame[0] &= 0x7f;
        }
        frame[1] |= 0x80;
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        frame
    }

    impl Reader {
        /// What its buffers have room for.
        pub(crate) fn holds(&self) -> usize {
            self.message.capacity() + self.control.capacity()
        }
    }

    /// What comes of `bytes` when they arrive `step` at a time.
    fn read(bytes: &[u8], step: usize) -> (Vec<Event>, Result<(), Close>) {
        let (mut reader, mut events) = (Reader::default(), Vec::new());
        for mut piece in bytes.chunks(step) {
            loop {
                match reader.next(&mut piece) {
                    Ok(Some(event)) => events.push(event),
                    Ok(None) => break,
                    Err(close) => return (events, Err(close)),
                }
            }
            assert!(piece.is_empty());
        }
        assert!(reader.known == 0 && reader.frame.is_none() && reader.kind.is_none(), "something is left");
        (events, Ok(()))
    }

    #[test]
    fn the_handshake_of_the_rfc() {
        assert_eq!(accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert!(is_key("dGhlIHNhbXBsZSBub25jZQ=="));
        for other in ["", "dGhlIHNhbXBsZQ==", "not base64 at all", "dGhlIHNhbXBsZSBub25jZQ"] {
            assert!(!is_key(other), "{other:?}");
        }
    }

    #[test]
    fn a_message_is_the_same_in_whatever_pieces_it_comes() {
        let text = |t: &str| Event::Message(Kind::Text, t.as_bytes().to_vec());
        let long = "x".repeat(300);
        let mut bytes = masked(TEXT, true, b"Hello");
        bytes.extend(masked(BINARY, true, &[0, 255, 7]));
        bytes.extend(masked(TEXT, true, b""));
        bytes.extend(masked(TEXT, false, b"in "));
        bytes.extend(masked(PING, true, b"between"));
        bytes.extend(masked(CONTINUED, false, b""));
        bytes.extend(masked(PONG, true, b"unasked"));
        bytes.extend(masked(CONTINUED, true, b"parts"));
        bytes.extend(masked(TEXT, true, long.as_bytes()));
        bytes.extend(masked(CLOSE, true, &1000u16.to_be_bytes()));
        let expected = [
            text("Hello"),
            Event::Message(Kind::Binary, vec![0, 255, 7]),
            text(""),
            Event::Ping(b"between".to_vec()),
            text("in parts"),
            text(&long),
            Event::Close(Some(1000)),
        ];
        for step in [1, 2, 3, 5, 7, 64, bytes.len()] {
            let (events, end) = read(&bytes, step);
            assert_eq!((events.as_slice(), end), (expected.as_slice(), Ok(())), "{step} bytes at a time");
        }
    }

    #[test]
    fn a_larger_message_says_what_it_needs_before_it_is_taken() {
        let body = vec![b'a'; UNASKED + 1];
        let (events, end) = read(&masked(TEXT, true, &body), 1000);
        assert_eq!(
            (events.as_slice(), end),
            (&[Event::Needs(body.len()), Event::Message(Kind::Text, body)][..], Ok(()))
        );
        // Nothing of it is there yet when it says so.
        let whole = masked(TEXT, true, &vec![b'a'; MESSAGE_MAX]);
        let (mut reader, mut input) = (Reader::default(), whole.as_slice());
        assert_eq!(reader.next(&mut input), Ok(Some(Event::Needs(MESSAGE_MAX))));
        assert_eq!((reader.message.capacity(), whole.len() - input.len()), (0, 14));
        // Parts that are small by themselves count together, and the buffer grows by more than each of them: it is
        // asked for a few times and not thousands of times.
        let mut parts = masked(BINARY, false, &[1]);
        for _ in 0..2 * UNASKED {
            parts.extend(masked(CONTINUED, false, &[2]));
        }
        parts.extend(masked(CONTINUED, true, b""));
        let (events, _) = read(&parts, parts.len());
        let expected = [&[1][..], &vec![2; 2 * UNASKED]].concat();
        assert_eq!(
            events,
            [Event::Needs(2 * UNASKED), Event::Needs(4 * UNASKED), Event::Message(Kind::Binary, expected)]
        );
    }

    #[test]
    fn what_is_no_websocket_ends_it() {
        let unmasked = [&[0x80 | TEXT, 2][..], b"hi"].concat();
        let mut compressed = masked(TEXT, true, b"hi");
        compressed[0] |= 0x40;
        let mut huge = vec![0x81, 0xff];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        huge.extend_from_slice(&[0; 4]);
        let twice = [masked(TEXT, false, b"a"), masked(TEXT, true, b"b")].concat();
        let grown = [masked(TEXT, false, &vec![b'a'; MESSAGE_MAX]), masked(CONTINUED, true, b"b")].concat();
        for (what, bytes, close) in [
            ("a frame that is not masked", unmasked, Close::Protocol),
            ("a reserved bit", compressed, Close::Protocol),
            ("an unknown opcode", masked(3, true, b""), Close::Protocol),
            ("a part of no message", masked(CONTINUED, true, b"a"), Close::Protocol),
            ("a message in the middle of another", twice, Close::Protocol),
            ("a ping in parts", masked(PING, false, b""), Close::Protocol),
            ("a ping that is too long", masked(PING, true, &[0; 126]), Close::Protocol),
            ("half a code at the end", masked(CLOSE, true, &[3]), Close::Protocol),
            ("a code that nobody sends", masked(CLOSE, true, &1005u16.to_be_bytes()), Close::Protocol),
            ("a length that nobody can hold", huge, Close::TooLarge),
            ("a message that is too large", masked(TEXT, true, &vec![b'a'; MESSAGE_MAX + 1]), Close::TooLarge),
            ("one that grows too large", grown, Close::TooLarge),
        ] {
            assert_eq!(read(&bytes, bytes.len()).1, Err(close), "{what}");
        }
    }

    #[test]
    fn heads_have_the_shortest_length_that_fits() {
        for (len, head) in [
            (0usize, &[0x82, 0][..]),
            (125, &[0x82, 125]),
            (126, &[0x82, 126, 0, 126]),
            (65_535, &[0x82, 126, 0xff, 0xff]),
            (65_536, &[0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]),
        ] {
            let mut draft = Draft::with_room(len);
            draft.put(&vec![7; len]);
            let frame = draft.message(Kind::Binary);
            assert_eq!(&frame.bytes()[..head.len()], head, "{len} bytes");
            assert_eq!(frame.bytes().len(), head.len() + len);
        }
        assert_eq!(Close::Restarts.frame().bytes()[..4], [0x88, 26, 0x03, 0xf4]);
        assert_eq!(goodbye(Some(3000)).bytes(), [0x88, 2, 0x0b, 0xb8]);
        assert_eq!(goodbye(None).bytes(), [0x88, 0]);
        assert_eq!(pong(b"x").bytes(), [0x8a, 1, b'x']);
    }
}
