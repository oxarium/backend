//! The CLI tunnel (database.md DB-10): a WebSocket (subprotocol
//! `oxarium-tunnel.v1`, binary frames of raw bytes) piped to a router's
//! `control` listener in `relay` mode. The end user authenticates inside
//! the tunnel with a temporary login, so the router applies normal SCRAM.
//!
//! Close codes: `1000` upstream closed or idle timeout, `1008` a text frame
//! (policy), `1011` relay failure.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use uuid::Uuid;

pub const SUBPROTOCOL: &str = "oxarium-tunnel.v1";
/// Open tunnels per account (or token) on this instance.
pub const PER_ACTOR: usize = 4;
pub const IDLE: Duration = Duration::from_secs(30 * 60);
const BUF: usize = 16 * 1024;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_POLICY: u16 = 1008;
pub const CLOSE_ERROR: u16 = 1011;

/// Counts open tunnels per actor.
#[derive(Default)]
pub struct TunnelSlots {
    open: Arc<Mutex<HashMap<Uuid, usize>>>,
}

/// Frees its slot when dropped.
pub struct Slot {
    open: Arc<Mutex<HashMap<Uuid, usize>>>,
    actor: Uuid,
}

impl TunnelSlots {
    /// A slot, or `None` at the limit.
    pub fn acquire(&self, actor: Uuid) -> Option<Slot> {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let count = open.entry(actor).or_insert(0);
        if *count >= PER_ACTOR {
            return None;
        }
        *count += 1;
        Some(Slot { open: Arc::clone(&self.open), actor })
    }

    pub fn open_for(&self, actor: Uuid) -> usize {
        self.open.lock().unwrap_or_else(|p| p.into_inner()).get(&actor).copied().unwrap_or(0)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = open.get_mut(&self.actor) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.actor);
            }
        }
    }
}

/// What a finished tunnel reports for its audit event.
#[derive(Debug, Clone, Copy, Default)]
pub struct Totals {
    /// Bytes from the client to the database.
    pub bytes_in: u64,
    /// Bytes from the database to the client.
    pub bytes_out: u64,
    pub close_code: u16,
}

async fn close(socket: &mut WebSocket, code: u16, reason: &'static str) {
    let frame = CloseFrame { code, reason: reason.into() };
    let _ = tokio::time::timeout(Duration::from_secs(5), socket.send(Message::Close(Some(frame)))).await;
}

/// Pipes bytes both ways until either side closes or the tunnel is idle for
/// [`IDLE`].
pub async fn relay(mut socket: WebSocket, mut upstream: TlsStream<TcpStream>, idle: Duration) -> Totals {
    let mut totals = Totals { close_code: CLOSE_NORMAL, ..Totals::default() };
    let mut buf = vec![0u8; BUF];
    let idle_timer = tokio::time::sleep(idle);
    tokio::pin!(idle_timer);
    loop {
        tokio::select! {
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Binary(bytes))) => {
                        totals.bytes_in += bytes.len() as u64;
                        if upstream.write_all(&bytes).await.is_err() || upstream.flush().await.is_err() {
                            totals.close_code = CLOSE_ERROR;
                            close(&mut socket, CLOSE_ERROR, "upstream write failed").await;
                            break;
                        }
                    }
                    Some(Ok(Message::Text(_))) => {
                        totals.close_code = CLOSE_POLICY;
                        close(&mut socket, CLOSE_POLICY, "binary frames only").await;
                        break;
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Err(_)) => {
                        totals.close_code = CLOSE_ERROR;
                        break;
                    }
                }
                idle_timer.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            read = upstream.read(&mut buf) => {
                match read {
                    Ok(0) => {
                        close(&mut socket, CLOSE_NORMAL, "database closed the connection").await;
                        break;
                    }
                    Ok(n) => {
                        totals.bytes_out += n as u64;
                        let chunk = axum::body::Bytes::copy_from_slice(&buf[..n]);
                        if socket.send(Message::Binary(chunk)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        totals.close_code = CLOSE_ERROR;
                        close(&mut socket, CLOSE_ERROR, "upstream read failed").await;
                        break;
                    }
                }
                idle_timer.as_mut().reset(tokio::time::Instant::now() + idle);
            }
            () = &mut idle_timer => {
                close(&mut socket, CLOSE_NORMAL, "idle").await;
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), upstream.shutdown()).await;
    totals
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::expect_used)]
    fn slots_limit_per_actor() {
        let slots = TunnelSlots::default();
        let a = Uuid::now_v7();
        let held: Vec<Slot> = (0..PER_ACTOR).map(|_| slots.acquire(a).expect("slot")).collect();
        assert!(slots.acquire(a).is_none());
        assert!(slots.acquire(Uuid::now_v7()).is_some());
        drop(held);
        assert_eq!(slots.open_for(a), 0);
        assert!(slots.acquire(a).is_some());
    }
}
