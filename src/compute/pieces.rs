//! The pieces of a stream between the console and a server (contract exec.md "The server agent"): a channel, a length, and as
//! many bytes.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// So much a piece carries at most, either way.
pub const PIECE_MAX: usize = 32 * 1024;

// The channels of a piece.
pub const STDIN: u8 = 0;
pub const STDOUT: u8 = 1;
pub const STDERR: u8 = 2;
/// What the two ends say to each other, as JSON. Only between the console and a server: to a client it is text.
pub const CONTROL: u8 = 3;
/// The bytes of a file, into a sandbox or out of it. A piece without any ends the file.
pub const FILE: u8 = 4;

/// Of a piece that goes to or comes from a server: its channel, and how long its content is.
const HEAD: usize = 5;

/// One piece as a server reads it.
pub fn piece(channel: u8, content: &[u8]) -> Vec<u8> {
    let mut piece = Vec::with_capacity(HEAD + content.len());
    piece.push(channel);
    piece.extend_from_slice(&(content.len() as u32).to_be_bytes());
    piece.extend_from_slice(content);
    piece
}

/// The pieces of a server, one after the other.
pub struct Pieces<R> {
    from: R,
    head: [u8; HEAD],
    /// So much of the next one is there, its head included.
    have: usize,
    /// Its channel and then its content, as a client gets them.
    piece: Vec<u8>,
}

impl<R: AsyncRead + Unpin> Pieces<R> {
    pub fn new(from: R) -> Self {
        Self { from, head: [0; HEAD], have: 0, piece: Vec::new() }
    }

    /// The next one, `None` at the end. What is there of it stays when this is dropped before it is whole.
    pub async fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        while self.have < HEAD {
            let read = self.from.read(&mut self.head[self.have..]).await?;
            if read == 0 {
                return if self.have == 0 { Ok(None) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
            }
            self.have += read;
            if self.have == HEAD {
                let [channel, length @ ..] = self.head;
                let length = u32::from_be_bytes(length) as usize;
                if length > PIECE_MAX {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.piece = vec![0; 1 + length];
                self.piece[0] = channel;
            }
        }
        while self.have + 1 < HEAD + self.piece.len() {
            let at = self.have + 1 - HEAD;
            let read = self.from.read(&mut self.piece[at..]).await?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            self.have += read;
        }
        self.have = 0;
        Ok(Some(std::mem::take(&mut self.piece)))
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn pieces_come_whole_however_they_arrive() {
        let sent = [piece(STDOUT, b"hi"), piece(CONTROL, b"{}"), piece(STDERR, b""), piece(STDOUT, &[7; PIECE_MAX])];
        let (mut server, client) = tokio::io::duplex(1);
        let bytes = sent.concat();
        let sending = tokio::spawn(async move { server.write_all(&bytes).await.unwrap() });
        let mut pieces = Pieces::new(client);
        let mut came = Vec::new();
        loop {
            // Whoever waits is interrupted all the time, by a ping or by a pause.
            tokio::select! {
                biased;
                piece = pieces.next() => match piece.unwrap() {
                    Some(piece) => came.push(piece),
                    None => break,
                },
                () = tokio::task::yield_now() => {}
            }
        }
        sending.await.unwrap();
        let content = |piece: &Vec<u8>| (piece[0], piece[1..].to_vec());
        let expected = [(STDOUT, b"hi".to_vec()), (CONTROL, b"{}".to_vec()), (STDERR, vec![])];
        assert_eq!(came.iter().take(3).map(content).collect::<Vec<_>>(), expected);
        assert_eq!((came.len(), came[3].len()), (4, 1 + PIECE_MAX));
    }

    #[tokio::test]
    async fn what_is_no_piece_ends_the_stream() {
        let of = |bytes: Vec<u8>| async move { Pieces::new(bytes.as_slice()).next().await.map_err(|err| err.kind()) };
        assert_eq!(of(vec![]).await, Ok(None));
        let mut long = piece(STDOUT, &[0; PIECE_MAX + 1]);
        assert_eq!(of(long.clone()).await, Err(io::ErrorKind::InvalidData));
        long[1] = 0xff;
        assert_eq!(of(long).await, Err(io::ErrorKind::InvalidData));
        for cut in [1, HEAD, HEAD + 1] {
            assert_eq!(of(piece(STDOUT, b"hi")[..cut].to_vec()).await, Err(io::ErrorKind::UnexpectedEof), "{cut}");
        }
    }
}
