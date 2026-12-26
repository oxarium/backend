//! The requests of a connection over HTTP/1.1 are served in turn: each when the answers before it have left.

use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use http::{Request, Response};
use hyper::body::{Body, Incoming};
use hyper::service::{Service, service_fn};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

/// A connection's stream as hyper takes it.
pub type Io<S> = TokioIo<Noting<S>>;

/// What hyper serves a connection with: `stream`, and `service`, which gets a request when the answers before it have
/// left.
pub fn in_turn<S, T, B>(
    stream: S,
    service: T,
) -> (Io<S>, impl Service<Request<Incoming>, Response = Response<B>, Error = T::Error, Future: Send>)
where
    T: Service<Request<Incoming>, Response = Response<B>, Future: Send> + Send + Sync,
    T::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: Body,
{
    let unsent = Arc::new(Unsent::default());
    let io = TokioIo::new(Noting { stream, unsent: unsent.clone() });
    let turn = Arc::new((unsent, service));
    let service = service_fn(move |request| {
        let turn = turn.clone();
        async move {
            let (unsent, service) = &*turn;
            unsent.left().await;
            service.call(request).await
        }
    });
    (io, service)
}

/// Whether what was written to a stream has left.
#[derive(Default)]
struct Unsent {
    waits: AtomicBool,
    left: Notify,
}

impl Unsent {
    /// Resolves when all of it has left. For the task that writes: nothing is written between its look and its wait.
    async fn left(&self) {
        while self.waits.load(Ordering::Relaxed) {
            self.left.notified().await;
        }
    }

    /// `written` of `given` bytes were taken.
    fn wrote(&self, given: usize, written: &Poll<io::Result<usize>>) {
        if !matches!(written, Poll::Ready(Ok(taken)) if *taken == given) {
            self.waits.store(true, Ordering::Relaxed);
        }
    }

    fn flushed(&self, all: bool) {
        if self.waits.load(Ordering::Relaxed) == all {
            self.waits.store(!all, Ordering::Relaxed);
            if all {
                self.left.notify_waiters();
            }
        }
    }
}

/// A stream that notes whether what was written to it has left.
pub struct Noting<S> {
    stream: S,
    unsent: Arc<Unsent>,
}

impl<S> Noting<S> {
    /// The stream alone, for what comes after HTTP.
    pub fn into_inner(self) -> S {
        self.stream
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Noting<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Noting<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.unsent.wrote(buf.len(), &written);
        written
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.unsent.wrote(bufs.iter().map(|buf| buf.len()).sum(), &written);
        written
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = Pin::new(&mut self.stream).poll_flush(cx);
        self.unsent.flushed(flushed.is_ready());
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::poll_fn;
    use std::pin::pin;
    use std::sync::atomic::AtomicUsize;

    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Whatever the two requests and the answer are like, and whether the body of a request is read.
    #[tokio::test]
    async fn a_request_sent_ahead_is_served_when_the_answer_before_it_has_left() {
        // What is on its way in one direction at most: both requests, and not the whole of an answer.
        const ROOM: usize = 256;
        let bodies =
            ["\r\n", "content-length: 4\r\n\r\nbody", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"];
        for body in bodies {
            for (method, text) in [("POST", ""), ("POST", "text"), ("HEAD", "text")] {
                for reads in [false, true] {
                    let case = format!("{method}, {body:?}, the answer's text: {text:?}, the body is read: {reads}");
                    let served = &AtomicUsize::new(0);
                    let answer = |request: Request<Incoming>| async move {
                        served.fetch_add(1, Ordering::Relaxed);
                        let path = request.uri().path().to_owned();
                        if reads {
                            request.into_body().collect().await.unwrap();
                        }
                        let answer = Response::builder().header("path", path).header("long", "x".repeat(ROOM));
                        Ok::<_, Infallible>(answer.body(Full::new(Bytes::from(text))).unwrap())
                    };
                    let (mut client, server) = tokio::io::duplex(ROOM);
                    let requests = format!(
                        "{method} /1 HTTP/1.1\r\nhost: a\r\n{body}\
                         {method} /2 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{body}"
                    );
                    client.write_all(requests.as_bytes()).await.unwrap();
                    let (io, service) = in_turn(server, service_fn(answer));
                    let mut connection = pin!(http1::Builder::new().serve_connection(io, service));
                    // As far as it goes while nobody reads.
                    for _ in 0..10 {
                        let pending = poll_fn(|cx| Poll::Ready(connection.as_mut().poll(cx).is_pending())).await;
                        assert!(pending, "{case}");
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(served.load(Ordering::Relaxed), 1, "nobody took the first answer yet: {case}");
                    let mut answers = String::new();
                    let (ended, read) = tokio::join!(connection, client.read_to_string(&mut answers));
                    ended.unwrap();
                    read.unwrap();
                    let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
                    assert_eq!(paths, ["/1", "/2"], "{case}: {answers}");
                }
            }
        }
    }
}
