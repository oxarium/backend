//! Large answers that their client has not taken yet (contract README "Load shedding").
//!
//! An answer is made in memory, and it stays there until its last byte has left for its client, however long that one
//! takes. Above [`UNCOUNTED_MAX`] its bytes are counted here for so long: at most [`BYTES_MAX`] on the console's
//! listener, one address at most half of that. Where there is no room for an answer `503 overloaded` goes out instead,
//! if the request can be sent again without doing its work twice. The listener gives the bytes back once the kernel has
//! sent them ([`crate::server`]), not when it has taken them: what it keeps for a client that does not read is this
//! server's memory as well.
//!
//! Not here: what is the same for everybody (the dashboard's files and all else outside `/v1/`), and files that are
//! passed on in pieces ([`InPieces`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hyper::body::Body;

use crate::enduser::limits::address_key;
use crate::error::{AppError, AppResult};
use crate::http::extract::client_ip;
use crate::http::inflight::{Changed, note_shed};
use crate::state::AppState;

/// Bytes of the answers that are counted, on the listener.
pub const BYTES_MAX: usize = 48 * 1024 * 1024;
/// An answer is not counted up to this.
pub const UNCOUNTED_MAX: usize = 16 * 1024;

/// How long a request waits for the room that its answer may need ([`Answers::wait`]).
const WAIT: Duration = Duration::from_secs(3);
/// How often it looks.
const LOOK: Duration = Duration::from_millis(50);

/// On an answer that is made while it is sent, however long it is (a response extension).
#[derive(Clone, Copy, Debug)]
pub struct InPieces;

/// Whether an address that holds `mine` may take `cost` more while `used` of [`BYTES_MAX`] is in use: up to half of it
/// while less than half is in use, above that at most a quarter of what is still free (the routers' rule). The first
/// answer of an address may be longer than that: a database's schema is one answer, however large it is.
fn may_take(used: usize, mine: usize, cost: usize) -> bool {
    if used < BYTES_MAX / 2 {
        return mine == 0 || mine + cost <= BYTES_MAX / 2;
    }
    mine + cost <= BYTES_MAX.saturating_sub(used) / 4
}

#[derive(Default)]
struct Counts {
    bytes: usize,
    /// Per address, as the limits count it.
    addresses: HashMap<IpAddr, usize>,
}

/// The large answers under way on one listener.
#[derive(Clone, Default)]
pub struct Answers {
    counts: Arc<Mutex<Counts>>,
}

struct Held {
    counts: Arc<Mutex<Counts>>,
    ip: IpAddr,
    bytes: usize,
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.bytes = counts.bytes.saturating_sub(self.bytes);
        if let Some(mine) = counts.addresses.get_mut(&self.ip) {
            *mine = mine.saturating_sub(self.bytes);
            if *mine == 0 {
                counts.addresses.remove(&self.ip);
            }
        }
    }
}

/// An answer's bytes, given back when its last copy is dropped: a response extension until the listener keeps it.
#[derive(Clone)]
pub struct Place {
    _held: Arc<Held>,
}

impl Answers {
    /// A place for an answer of `bytes` to `ip` (as the limits count it), or `None` when there is no room for it.
    pub fn take(&self, ip: IpAddr, bytes: usize) -> Option<Place> {
        self.hold(ip, bytes, false)
    }

    /// Room for an answer of up to `bytes` before the work that must not be done twice, as an extension of its answer:
    /// `503 overloaded` when there is none for [`WAIT`].
    pub async fn wait(&self, ip: Option<IpAddr>, bytes: usize) -> AppResult<Place> {
        let ip = address_key(ip);
        let taken = tokio::time::timeout(WAIT, async {
            loop {
                if let Some(place) = self.take(ip, bytes) {
                    return place;
                }
                tokio::time::sleep(LOOK).await;
            }
        });
        taken.await.map_err(|_| {
            note_shed("answers");
            AppError::overloaded()
        })
    }

    /// `anyway`: the answer goes out whether there is room or not.
    fn hold(&self, ip: IpAddr, bytes: usize, anyway: bool) -> Option<Place> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = counts.addresses.get(&ip).copied().unwrap_or(0);
        if !anyway && !may_take(counts.bytes, mine, bytes) {
            return None;
        }
        counts.bytes += bytes;
        *counts.addresses.entry(ip).or_insert(0) += bytes;
        Some(Place { _held: Arc::new(Held { counts: Arc::clone(&self.counts), ip, bytes }) })
    }

    /// Bytes held now.
    pub fn held(&self) -> usize {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).bytes
    }
}

/// Middleware, right outside [`crate::http::inflight::limit`]: a large answer gets its place, or it is not kept.
pub async fn count(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !req.uri().path().starts_with("/v1/") {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let ip = client_ip(&parts, &state);
    let mut response = next.run(Request::from_parts(parts, body)).await;
    // What was kept free for it is counted anew, as long as it has become.
    let waited = response.extensions_mut().remove::<Place>();
    let length = response.body().size_hint().exact().and_then(|length| usize::try_from(length).ok()).unwrap_or(0);
    if length <= UNCOUNTED_MAX || response.extensions().get::<InPieces>().is_some() {
        return response;
    }
    let must_go = waited.is_some() || response.extensions().get::<Changed>().is_some();
    match state.answers.hold(address_key(ip), length, must_go) {
        Some(place) => {
            response.extensions_mut().insert(place);
            response
        }
        None => {
            note_shed("answers");
            AppError::overloaded().into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1024 * 1024;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[test]
    fn one_address_takes_half_and_the_others_find_room() {
        let answers = Answers::default();
        let mut held: Vec<_> = std::iter::from_fn(|| answers.take(ip(1), 4 * MIB)).take(100).collect();
        assert_eq!((held.len(), answers.held()), (6, BYTES_MAX / 2));
        // The others share what is left, each a quarter of it.
        let more: Vec<_> = (2..100).filter_map(|last| answers.take(ip(last), MIB)).collect();
        assert!(more.len() >= 16, "{}", more.len());
        assert!(answers.held() <= BYTES_MAX);
        assert!(answers.take(ip(100), 64 * 1024).is_some(), "a small one still finds room");
        held.pop();
        assert!(answers.take(ip(101), MIB).is_some(), "what is given back is there for the next");
        drop((held, more));
        assert_eq!(answers.held(), 0);
        assert!(answers.counts.lock().is_ok_and(|counts| counts.addresses.is_empty()));
    }

    #[test]
    fn a_first_answer_may_be_longer_than_all_the_room() {
        let answers = Answers::default();
        let schema = answers.take(ip(1), BYTES_MAX + MIB);
        assert!(schema.is_some());
        assert!(answers.take(ip(1), MIB).is_none() && answers.take(ip(2), MIB).is_none());
        let place = answers.hold(ip(2), MIB, true);
        assert!(place.is_some(), "what must go out goes out");
        assert_eq!(answers.held(), BYTES_MAX + 2 * MIB);
        // A place counts until its last copy is gone.
        let copy = schema.clone();
        drop(schema);
        assert_eq!(answers.held(), BYTES_MAX + 2 * MIB);
        drop((copy, place));
        assert_eq!(answers.held(), 0);
    }
}
