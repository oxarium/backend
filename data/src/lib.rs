//! The Data API: PostgREST's dialect as `postgrest-js` uses it.
//!
//! A request becomes a plan and the plan SQL text and parameters: `parse` reads the query string,
//! `prefer` the header beside it, `schema` is the cache of what a caller may reach, and `plan` writes
//! the statement. Nothing of the request reaches SQL except through the schema cache (names) and
//! parameters (values). These four are pure code.
//!
//! The statement then goes to the database: `wire` is the protocol's framing, `pipeline` one
//! request's exchange (pure as well), `catalog` and `cache` the schema cache's loader, `statements`
//! what a connection has prepared, `conn` a connection through a DB router, `pool` the connections
//! of a database and login, `run` one request with what may be tried again, `server` the HTTP side,
//! `listener` its connections and `router` those through the DB routers. Who calls: `snapshot` (the addresses served
//! and their keys), `revocations` (tokens refused early), `control` (both read from the control
//! plane), `report` (what goes back to it), `jws` (the token check, shared with the backend by
//! path) and `token` (the role); `tls` the fleet's certificates.

pub mod body;
pub mod budget;
pub mod cache;
pub mod catalog;
pub mod conn;
pub mod control;
pub mod errors;
pub mod jws;
pub mod listener;
pub mod parse;
pub mod pipeline;
pub mod plan;
pub mod pool;
pub mod prefer;
pub mod report;
pub mod revocations;
pub mod router;
pub mod run;
pub mod schema;
pub mod server;
pub mod snapshot;
pub mod statements;
pub mod tls;
pub mod token;
pub mod wire;

/// Connections served at once (each holds buffers; the HTTP routers keep theirs alive).
pub const MAX_CONNECTIONS: u32 = 1024;

/// Listens on `addr`, with room in the kernel for as many connections that wait to be accepted as are
/// served at once. The default of 128 is less than an HTTP router opens when hundreds of requests
/// come in one moment: the kernel drops the rest, and their next try is a second later.
pub fn listen(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(MAX_CONNECTIONS)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    /// Nobody accepts here, so every connection stands in the kernel's queue. One that found no room
    /// there would come back after a second.
    #[tokio::test]
    async fn a_burst_of_connections_finds_room_to_wait() {
        let listener = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut burst = tokio::task::JoinSet::new();
        for _ in 0..600 {
            burst.spawn(tokio::net::TcpStream::connect(addr));
        }
        let (mut open, mut first_error) = (Vec::new(), None);
        let _ = tokio::time::timeout(Duration::from_millis(900), async {
            while let Some(one) = burst.join_next().await {
                match one.unwrap() {
                    Ok(stream) => open.push(stream),
                    Err(e) => first_error = Some(e),
                }
            }
        })
        .await;
        assert_eq!(open.len(), 600, "connected within 0.9 s; {first_error:?}");
    }
}
