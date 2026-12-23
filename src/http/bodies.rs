//! Request bodies that are still arriving (auth.md "Limits").
//!
//! A request takes its place in flight only once its body is whole, so a
//! slow sender cannot hold one. While a body arrives it is counted here
//! instead: at most [`ARRIVING_MAX`] such requests on the listener and
//! [`BYTES_MAX`] of their bytes, counted as they arrive, one address at
//! most a quarter of either; a body is whole within its deadline or the
//! request ends `408`. A body that came with its head is never counted:
//! two polls of the stream, no lock and no allocation beyond its bytes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::response::{IntoResponse, Response};
use futures_util::{Stream, StreamExt};
use http::{HeaderValue, StatusCode};

use crate::error::AppError;

/// Requests whose body is arriving, on the listener.
pub const ARRIVING_MAX: i64 = 1_024;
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

#[derive(Default)]
struct Counts {
    requests: i64,
    bytes: usize,
    /// Per address (as the limits count it): requests and bytes.
    addresses: HashMap<IpAddr, (i64, usize)>,
}

/// The bodies arriving on one listener.
#[derive(Clone, Default)]
pub struct Bodies {
    counts: Arc<Mutex<Counts>>,
}

/// A body arriving: its request and bytes are given back when dropped.
struct Arriving {
    counts: Arc<Mutex<Counts>>,
    ip: IpAddr,
    bytes: usize,
}

impl Arriving {
    fn add(&mut self, n: usize) -> Result<(), Refused> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let address = counts.addresses.get(&self.ip).map_or(0, |(_, bytes)| *bytes);
        if counts.bytes + n > BYTES_MAX || address + n > BYTES_MAX / 4 {
            return Err(Refused::Overloaded);
        }
        counts.bytes += n;
        if let Some(entry) = counts.addresses.get_mut(&self.ip) {
            entry.1 += n;
        }
        self.bytes += n;
        Ok(())
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.requests -= 1;
        counts.bytes = counts.bytes.saturating_sub(self.bytes);
        if let Some(entry) = counts.addresses.get_mut(&self.ip) {
            entry.0 -= 1;
            entry.1 = entry.1.saturating_sub(self.bytes);
            if entry.0 <= 0 {
                counts.addresses.remove(&self.ip);
            }
        }
    }
}

impl Bodies {
    fn arrive(&self, ip: IpAddr) -> Result<Arriving, Refused> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let of_address = counts.addresses.get(&ip).map_or(0, |(requests, _)| *requests);
        if counts.requests >= ARRIVING_MAX || of_address >= ARRIVING_MAX / 4 {
            return Err(Refused::Overloaded);
        }
        counts.requests += 1;
        counts.addresses.entry(ip).or_insert((0, 0)).0 += 1;
        Ok(Arriving { counts: Arc::clone(&self.counts), ip, bytes: 0 })
    }

    /// Bodies arriving now, and their bytes (tests, metrics).
    pub fn arriving(&self) -> (i64, usize) {
        let counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        (counts.requests, counts.bytes)
    }

    /// Reads a body whole: at most `limit` bytes within `deadline`. `ip` is
    /// the address as the limits count it (IPv6 per /64).
    pub async fn read(&self, body: Body, limit: usize, ip: IpAddr, deadline: Duration) -> Result<Bytes, Refused> {
        let mut stream = body.into_data_stream();
        let mut cx = Context::from_waker(Waker::noop());
        // What came with the head: a whole body ends here, uncounted.
        let first = match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(None) => return Ok(Bytes::new()),
            Poll::Ready(Some(Ok(chunk))) => {
                if chunk.len() > limit {
                    return Err(Refused::TooLarge);
                }
                if let Poll::Ready(None) = Pin::new(&mut stream).poll_next(&mut cx) {
                    return Ok(chunk);
                }
                chunk
            }
            Poll::Ready(Some(Err(_))) => return Err(Refused::Broken),
            Poll::Pending => Bytes::new(),
        };
        let mut arriving = self.arrive(ip)?;
        arriving.add(first.len())?;
        let rest = async {
            let mut whole = Vec::with_capacity(first.len());
            whole.extend_from_slice(&first);
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| Refused::Broken)?;
                if whole.len() + chunk.len() > limit {
                    return Err(Refused::TooLarge);
                }
                arriving.add(chunk.len())?;
                whole.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(whole))
        };
        tokio::time::timeout(deadline, rest).await.unwrap_or(Err(Refused::Timeout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[tokio::test]
    async fn a_body_with_its_head_is_not_counted() {
        let bodies = Bodies::default();
        let read = bodies.read(Body::from("whole"), 64, ip(1), DEADLINE).await;
        assert_eq!(read.as_deref().ok(), Some(&b"whole"[..]));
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
    async fn one_address_holds_at_most_a_quarter() {
        let bodies = Bodies::default();
        let held: Vec<_> = (0..ARRIVING_MAX / 4).filter_map(|_| bodies.arrive(ip(3)).ok()).collect();
        assert_eq!(held.len() as i64, ARRIVING_MAX / 4);
        assert!(bodies.arrive(ip(3)).is_err(), "the address's quarter is full");
        assert!(bodies.arrive(ip(4)).is_ok(), "another address is not");
        let mut one = bodies.arrive(ip(5)).ok();
        let over = one.as_mut().map(|a| a.add(BYTES_MAX / 4 + 1));
        assert_eq!(over, Some(Err(Refused::Overloaded)), "nor its quarter of the bytes");
    }
}
