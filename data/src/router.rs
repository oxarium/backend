//! Connections through the DB routers of the snapshot: the [`Connect`] of the service.
//!
//! The TLS configurations are read again when the identity files are renewed (every 16 h of a
//! 24 h certificate), so they sit behind a lock and each dial takes the current one.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::Receive;
use crate::conn::{Conn, ConnError, cancel, dial};
use crate::pool::Dial;
use crate::run::Cancel;
use crate::server::{Connect, Login};

/// How long opening a connection may take: the router may have to wake the database.
pub const DIAL_WITHIN: Duration = Duration::from_secs(15);
const CANCEL_WITHIN: Duration = Duration::from_secs(1);

/// What every dial reads: the router addresses and the TLS configuration of now.
pub struct Shared {
    pub routers: RwLock<Vec<SocketAddr>>,
    pub tls: RwLock<Option<Arc<rustls::ClientConfig>>>,
    receive: Receive,
    next: AtomicUsize,
}

impl Shared {
    pub fn new(receive: Receive) -> Self {
        Self { routers: RwLock::default(), tls: RwLock::default(), receive, next: AtomicUsize::new(0) }
    }

    fn tls(&self) -> Result<Arc<rustls::ClientConfig>, ConnError> {
        self.tls.read().unwrap_or_else(PoisonError::into_inner).clone().ok_or(ConnError::Timeout)
    }

    /// The routers in the order to try: round robin over the snapshot's.
    fn order(&self) -> Vec<SocketAddr> {
        let routers = self.routers.read().unwrap_or_else(PoisonError::into_inner).clone();
        if routers.is_empty() {
            return routers;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed) % routers.len();
        routers[start..].iter().chain(&routers[..start]).copied().collect()
    }
}

pub struct RouterDial {
    shared: Arc<Shared>,
    db_ref: String,
    login: Login,
}

impl Dial for RouterDial {
    type Stream = TlsStream<TcpStream>;

    async fn dial(&self) -> Result<Conn<Self::Stream>, ConnError> {
        let tls = self.shared.tls()?;
        let mut last = ConnError::Timeout;
        // Another router when one cannot be reached; an answer from the database is final.
        for addr in self.shared.order() {
            let login = self.login.name();
            match dial(tls.clone(), addr, &self.db_ref, login, DIAL_WITHIN, self.shared.receive).await {
                Ok(d) => return Ok(d.conn),
                Err(e @ (ConnError::Server(_) | ConnError::AuthAsked)) => return Err(e),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

pub struct RouterCancel {
    shared: Arc<Shared>,
}

impl Cancel for RouterCancel {
    async fn cancel(&self, key: Bytes, origin: Option<SocketAddr>) {
        let (Some(addr), Ok(tls)) = (origin, self.shared.tls()) else { return };
        if let Err(e) = cancel(tls, addr, &key, CANCEL_WITHIN).await {
            tracing::warn!(error = %e, "a cancel could not be sent");
        }
    }
}

pub struct Routers {
    shared: Arc<Shared>,
    cancel: Arc<RouterCancel>,
}

impl Routers {
    pub fn new(shared: Arc<Shared>) -> Self {
        Self { cancel: Arc::new(RouterCancel { shared: shared.clone() }), shared }
    }
}

impl Connect for Routers {
    type D = RouterDial;
    type C = RouterCancel;

    fn dialer(&self, db_ref: &str, login: Login) -> RouterDial {
        RouterDial { shared: self.shared.clone(), db_ref: db_ref.to_owned(), login }
    }

    fn canceller(&self) -> Arc<RouterCancel> {
        self.cancel.clone()
    }
}
