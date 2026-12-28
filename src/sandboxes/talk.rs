//! The console's end of a stream with files (contract sandboxes.md "The server agent"): what goes into a sandbox, and
//! what comes out of it.
//!
//! What comes was written by a stranger: the code in a sandbox may be stronger than the agent's own program beside it. So
//! no length, no path and no number in it is believed, and the first thing that does not fit ends the stream.

use std::io::Cursor;
use std::time::Duration;

use axum::body::Bytes;
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Chain, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;

use crate::compute::pieces::{CONTROL, FILE, PIECE_MAX, Pieces, STDERR, STDOUT, piece};
use crate::compute::terminal::{Stream, hold_little};

/// So much a file has at most, whichever way it goes.
pub const FILE_MAX: u64 = 100 * 1024 * 1024;
/// What is in a folder, as JSON.
const LIST_MAX: u64 = 2 * 1024 * 1024;
const PATH_MAX: usize = 1024;
/// A server gives up when nothing has moved for 60 s, and says so.
pub const SILENCE: Duration = Duration::from_secs(70);
/// So long it has to hear that a stream is over.
const FAREWELL: Duration = Duration::from_secs(1);

/// The stream is over before its end, or what came on it is not of the protocol.
#[derive(Debug, PartialEq, Eq)]
pub struct Lost;

/// Whether this can be the path of something in a sandbox.
pub fn is_path(text: &str) -> bool {
    (1..=PATH_MAX).contains(&text.len()) && !text.contains(char::is_control)
}

/// Both ends of a server's stream, the one that speaks and the one that hears.
pub fn ends_of((early, server): Stream) -> (Says<TlsStream<TcpStream>>, Hears<TlsStream<TcpStream>>) {
    hold_little(&server);
    ends(early, server)
}

fn ends<S: AsyncRead + AsyncWrite>(early: Bytes, stream: S) -> (Says<S>, Hears<S>) {
    let (from, to) = tokio::io::split(stream);
    (Says { to, within: SILENCE }, Hears { pieces: Pieces::new(Cursor::new(early).chain(from)), left: None })
}

// ------------------------------------------------------------------ to the server

pub struct Says<S> {
    to: WriteHalf<S>,
    /// So long the server may take nothing.
    within: Duration,
}

impl<S: AsyncRead + AsyncWrite> Says<S> {
    /// For a sandbox that does not run yet: until it does its server takes nothing.
    pub fn waits(&mut self, within: Duration) {
        self.within = within;
    }

    /// A file begins, of so many bytes at most.
    pub async fn file(&mut self, path: &str, bytes: u64) -> Result<(), Lost> {
        self.says(&json!({ "file": { "path": path, "bytes": bytes } })).await
    }

    /// Some of its bytes.
    pub async fn bytes(&mut self, bytes: &[u8]) -> Result<(), Lost> {
        for part in bytes.chunks(PIECE_MAX) {
            self.send(FILE, part).await?;
        }
        Ok(())
    }

    /// That was all of it.
    pub async fn whole(&mut self) -> Result<(), Lost> {
        self.send(FILE, &[]).await
    }

    /// All files are there: the command may start.
    pub async fn go(&mut self) -> Result<(), Lost> {
        self.says(&json!({ "go": true })).await
    }

    /// Nothing more is wanted.
    pub async fn close(mut self) {
        let _ = timeout(FAREWELL, self.to.shutdown()).await;
    }

    async fn says(&mut self, message: &Value) -> Result<(), Lost> {
        self.send(CONTROL, message.to_string().as_bytes()).await
    }

    async fn send(&mut self, channel: u8, content: &[u8]) -> Result<(), Lost> {
        let piece = piece(channel, content);
        let sending = async {
            self.to.write_all(&piece).await?;
            self.to.flush().await
        };
        match timeout(self.within, sending).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Lost),
        }
    }
}

// ------------------------------------------------------------------ from the server

/// What a server says.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    /// The command runs.
    Started,
    /// A file begins, of so many bytes at most. None follow of one that is left out.
    File {
        path: String,
        bytes: u64,
        left_out: bool,
    },
    /// What is in a folder begins, as JSON.
    Folder,
    /// Some bytes of that which has begun. None: that was all of it.
    Bytes(Bytes),
    /// What the command has printed.
    Printed {
        to_stderr: bool,
        bytes: Bytes,
    },
    Ended(Ended),
}

/// How it has ended. A file has no exit code, and a problem only if it was not done.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Ended {
    pub exit_code: Option<i32>,
    pub problem: Option<String>,
    pub truncated: bool,
    pub disk_full: bool,
    pub files_truncated: bool,
    /// The file for a command that could not be written. The command has not started then.
    pub file: Option<NotWritten>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NotWritten {
    pub path: String,
    pub problem: String,
}

#[derive(Deserialize)]
struct Message {
    started: Option<IgnoredAny>,
    file: Option<Begins>,
    folder: Option<IgnoredAny>,
    ended: Option<Ended>,
}

#[derive(Deserialize)]
struct Begins {
    path: String,
    bytes: u64,
    left_out: Option<IgnoredAny>,
}

pub struct Hears<S> {
    pieces: Pieces<Chain<Cursor<Bytes>, ReadHalf<S>>>,
    /// So many bytes of that which has begun may still come.
    left: Option<u64>,
}

impl<S: AsyncRead + AsyncWrite> Hears<S> {
    /// The next thing that it says, however long that takes. What is there of it stays when this is dropped before.
    pub async fn next(&mut self) -> Result<Said, Lost> {
        loop {
            let Ok(Some(piece)) = self.pieces.next().await else { return Err(Lost) };
            let content = Bytes::from(piece);
            let said = match content.first() {
                Some(&CONTROL) => self.word(&content[1..])?,
                Some(&FILE) => Some(self.some(content.slice(1..))?),
                Some(&channel @ (STDOUT | STDERR)) => {
                    Some(Said::Printed { to_stderr: channel == STDERR, bytes: content.slice(1..) })
                }
                _ => return Err(Lost),
            };
            if let Some(said) = said {
                return Ok(said);
            }
        }
    }

    /// `None`: a newer agent has said something that this console does not know.
    fn word(&mut self, said: &[u8]) -> Result<Option<Said>, Lost> {
        let said = serde_json::from_slice::<Message>(said).map_err(|_| Lost)?;
        if let Some(ended) = said.ended {
            return Ok(Some(Said::Ended(ended)));
        }
        if said.file.is_some() || said.folder.is_some() {
            // One after the other.
            if self.left.is_some() {
                return Err(Lost);
            }
        }
        if let Some(Begins { path, bytes, left_out }) = said.file {
            let left_out = left_out.is_some();
            if !is_path(&path) || (bytes > FILE_MAX && !left_out) {
                return Err(Lost);
            }
            self.left = (!left_out).then_some(bytes);
            return Ok(Some(Said::File { path, bytes, left_out }));
        }
        if said.folder.is_some() {
            self.left = Some(LIST_MAX);
            return Ok(Some(Said::Folder));
        }
        Ok(said.started.map(|_| Said::Started))
    }

    fn some(&mut self, bytes: Bytes) -> Result<Said, Lost> {
        let left = self.left.and_then(|left| left.checked_sub(bytes.len() as u64)).ok_or(Lost)?;
        self.left = (!bytes.is_empty()).then_some(left);
        Ok(Said::Bytes(bytes))
    }

    /// The next thing of a server that has something to say.
    pub async fn soon(&mut self) -> Result<Said, Lost> {
        timeout(SILENCE, self.next()).await.unwrap_or(Err(Lost))
    }

    /// How it ends, whatever comes before that and however long it takes.
    pub async fn ended(&mut self) -> Result<Ended, Lost> {
        loop {
            if let Said::Ended(ended) = self.next().await? {
                return Ok(ended);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(word: Value) -> Vec<u8> {
        piece(CONTROL, word.to_string().as_bytes())
    }

    fn file(path: &str, bytes: u64) -> Vec<u8> {
        word(json!({ "file": { "path": path, "bytes": bytes, "left_out": null } }))
    }

    /// Everything that a server says with these pieces, and whether the stream was right to its end.
    async fn heard(pieces: &[Vec<u8>]) -> (Vec<Said>, bool) {
        let (console, mut server) = tokio::io::duplex(1 << 20);
        let all = pieces.concat();
        // Some of it is there before anybody listens.
        let (early, rest) = all.split_at(all.len() / 2);
        let (_says, mut hears) = ends(Bytes::copy_from_slice(early), console);
        let rest = rest.to_vec();
        let sending = tokio::spawn(async move { server.write_all(&rest).await });
        let mut said = Vec::new();
        let right = loop {
            match hears.next().await {
                Ok(Said::Ended(ended)) => {
                    said.push(Said::Ended(ended));
                    break true;
                }
                Ok(one) => said.push(one),
                Err(Lost) => break false,
            }
        };
        sending.abort();
        (said, right)
    }

    #[tokio::test]
    async fn what_a_server_says_of_files_is_understood() {
        let bytes = |bytes: &[u8]| Said::Bytes(Bytes::copy_from_slice(bytes));
        let ended = json!({ "ended": { "exit_code": 3, "problem": null, "truncated": true, "disk_full": false,
                                       "files_truncated": true, "since_a_later_version": [1] } });
        let (said, right) = heard(&[
            word(json!({ "started": {} })),
            word(json!({ "since_a_later_version": {} })),
            piece(STDOUT, b"out"),
            piece(STDERR, b"err"),
            file("a b.txt", 3),
            piece(FILE, b"ab"),
            piece(FILE, b""),
            word(json!({ "file": { "path": "large", "bytes": FILE_MAX * 9, "left_out": "too_large" } })),
            word(json!({ "folder": { "path": "." } })),
            piece(FILE, b"{}"),
            piece(FILE, b""),
            word(ended),
        ])
        .await;
        assert!(right);
        let of = |path: &str, bytes: u64, left_out: bool| Said::File { path: path.to_owned(), bytes, left_out };
        let end = Ended { exit_code: Some(3), truncated: true, files_truncated: true, ..Ended::default() };
        let expected = [
            Said::Started,
            Said::Printed { to_stderr: false, bytes: Bytes::from_static(b"out") },
            Said::Printed { to_stderr: true, bytes: Bytes::from_static(b"err") },
            of("a b.txt", 3, false),
            bytes(b"ab"),
            bytes(b""),
            of("large", FILE_MAX * 9, true),
            Said::Folder,
            bytes(b"{}"),
            bytes(b""),
            Said::Ended(end),
        ];
        assert_eq!(said, expected);
    }

    #[tokio::test]
    async fn no_length_and_no_path_in_it_is_believed() {
        let lies: [&[Vec<u8>]; 11] = [
            // More than was said, at once or with time.
            &[file("a", 3), piece(FILE, b"four")],
            &[file("a", 3), piece(FILE, b"thr"), piece(FILE, b"x")],
            &[file("a", FILE_MAX + 1)],
            // What nobody has begun.
            &[piece(FILE, b"x")],
            &[file("a", 1), piece(FILE, b""), piece(FILE, b"x")],
            &[word(json!({ "file": { "path": "a", "bytes": 9, "left_out": "too_large" } })), piece(FILE, b"x")],
            // One within another.
            &[file("a", 3), file("b", 3)],
            &[file("a", 3), word(json!({ "folder": {} }))],
            &[file("a\nb", 3)],
            &[file(&"a".repeat(PATH_MAX + 1), 3)],
            &[word(json!([]))],
        ];
        for (n, lie) in lies.into_iter().enumerate() {
            assert!(!heard(lie).await.1, "lie {n}");
        }
        let list = |pieces: usize| {
            let mut all = vec![word(json!({ "folder": {} }))];
            all.extend(std::iter::repeat_n(piece(FILE, &[b' '; PIECE_MAX]), pieces));
            all.push(word(json!({ "ended": {} })));
            all
        };
        let most = LIST_MAX as usize / PIECE_MAX;
        assert!(heard(&list(most)).await.1);
        assert!(!heard(&list(most + 1)).await.1);
        assert!(!heard(&[piece(7, b"x")]).await.1);
        assert!(!heard(&[]).await.1, "it breaks off");
    }

    #[tokio::test]
    async fn a_file_goes_in_pieces() {
        let (console, server) = tokio::io::duplex(1 << 20);
        let (mut says, _hears) = ends(Bytes::new(), console);
        let long = vec![7; PIECE_MAX + 1];
        says.file("out/a", 1 << 20).await.unwrap();
        says.bytes(&long).await.unwrap();
        says.whole().await.unwrap();
        says.go().await.unwrap();
        says.close().await;
        let mut pieces = Pieces::new(server);
        let mut came = Vec::new();
        while let Ok(Some(piece)) = pieces.next().await {
            came.push((piece[0], piece[1..].to_vec()));
        }
        let expected = [
            (CONTROL, br#"{"file":{"bytes":1048576,"path":"out/a"}}"#.to_vec()),
            (FILE, vec![7; PIECE_MAX]),
            (FILE, vec![7]),
            (FILE, vec![]),
            (CONTROL, br#"{"go":true}"#.to_vec()),
        ];
        assert_eq!(came, expected);
    }
}
