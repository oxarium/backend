//! The requests of a connection over HTTP/1.1 are served in turn: each when the answers before it have left.

use std::fmt::Debug;
use std::future::poll_fn;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum::Router;
use axum::extract::connect_info::Connected;
use axum::extract::{ConnectInfo, Request};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Serves `router` on `listener` until `stop`.
pub async fn serve<L>(listener: L, router: Router, stop: impl Future<Output = ()> + Send + 'static) -> io::Result<()>
where
    L: Listener<Addr: Debug>,
{
    let router = router.layer(middleware::from_fn(in_turn));
    let service = router.into_make_service_with_connect_info::<Turn>();
    axum::serve(NotingListener(listener), service).with_graceful_shutdown(stop).await
}

async fn in_turn(ConnectInfo(turn): ConnectInfo<Turn>, request: Request, next: Next) -> Response {
    turn.0.left().await;
    next.run(request).await
}

/// Whether what was written to a connection has left.
#[derive(Default)]
struct Unsent {
    waits: AtomicBool,
}

impl Unsent {
    /// Resolves when all of it has left. For what is a part of the connection's own task, which is woken then
    /// ([`Noting`]).
    async fn left(&self) {
        poll_fn(|_| if self.waits.load(Ordering::Relaxed) { Poll::Pending } else { Poll::Ready(()) }).await;
    }

    /// `written` of `given` bytes were taken.
    fn wrote(&self, given: usize, written: &Poll<io::Result<usize>>) {
        if !matches!(written, Poll::Ready(Ok(taken)) if *taken == given) {
            self.waits.store(true, Ordering::Relaxed);
        }
    }

    /// `true`: something has waited, and now all of it has left.
    fn flushed(&self, all: bool) -> bool {
        self.waits.swap(!all, Ordering::Relaxed) && all
    }
}

/// What a connection's requests know of it.
#[derive(Clone)]
struct Turn(Arc<Unsent>);

impl<L: Listener> Connected<IncomingStream<'_, NotingListener<L>>> for Turn {
    fn connect_info(stream: IncomingStream<'_, NotingListener<L>>) -> Self {
        Self(stream.io().unsent.clone())
    }
}

/// A listener whose connections note whether what was written to them has left.
struct NotingListener<L>(L);

impl<L: Listener> Listener for NotingListener<L> {
    type Io = Noting<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) = self.0.accept().await;
        (Noting { stream, unsent: Arc::default() }, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

struct Noting<S> {
    stream: S,
    unsent: Arc<Unsent>,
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
        if self.unsent.flushed(flushed.is_ready()) {
            // A request that was sent ahead may wait for this, and nothing else wakes its connection.
            cx.waker().wake_by_ref();
        }
        flushed
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use axum::body::Bytes;
    use axum::http::{HeaderMap, HeaderValue};
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::time::timeout;

    use super::*;

    /// A listener with one connection.
    struct One(Option<DuplexStream>);

    impl Listener for One {
        type Io = DuplexStream;
        type Addr = ();

        async fn accept(&mut self) -> (DuplexStream, ()) {
            match self.0.take() {
                Some(stream) => (stream, ()),
                None => std::future::pending().await,
            }
        }

        fn local_addr(&self) -> io::Result<()> {
            Ok(())
        }
    }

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
                    let served = Arc::new(AtomicUsize::new(0));
                    let count = served.clone();
                    let router = Router::new().fallback(move |request: Request| async move {
                        count.fetch_add(1, Ordering::Relaxed);
                        let mut headers = HeaderMap::new();
                        headers.insert("path", HeaderValue::from_str(request.uri().path()).unwrap());
                        headers.insert("long", HeaderValue::from_str(&"x".repeat(ROOM)).unwrap());
                        if reads {
                            request.into_body().collect().await.unwrap();
                        }
                        (headers, Bytes::from(text)).into_response()
                    });
                    let (mut client, server) = tokio::io::duplex(ROOM);
                    let requests = format!(
                        "{method} /1 HTTP/1.1\r\nhost: a\r\n{body}\
                         {method} /2 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n{body}"
                    );
                    client.write_all(requests.as_bytes()).await.unwrap();
                    let serving = tokio::spawn(serve(One(Some(server)), router, std::future::pending()));
                    // As far as it goes while nobody reads: everything here runs on one thread, in turns.
                    for _ in 0..100 {
                        tokio::task::yield_now().await;
                    }
                    assert_eq!(served.load(Ordering::Relaxed), 1, "nobody took the first answer yet: {case}");
                    let mut answers = String::new();
                    let read = timeout(Duration::from_secs(10), client.read_to_string(&mut answers)).await;
                    assert!(matches!(read, Ok(Ok(_))), "{case}: {read:?}, {answers}");
                    let paths: Vec<&str> = answers.lines().filter_map(|line| line.strip_prefix("path: ")).collect();
                    assert_eq!(paths, ["/1", "/2"], "{case}: {answers}");
                    serving.abort();
                }
            }
        }
    }
}
