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
pub mod realtime;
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

/// What the kernel may keep of a connection until the service reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receive {
    /// Little, on a server with little memory. A body that waits for room in the budget waits there ([`budget`]), and
    /// those of all connections have to fit beside the process.
    Little,
    /// What the kernel finds right: it usually begins with 128 KiB for each and goes on to megabytes. No body takes
    /// longer than it must then, also from a router on another server.
    Free,
}

impl Receive {
    /// On this server.
    pub fn here() -> Self {
        Self::with(std::fs::read_to_string("/proc/meminfo").ok().and_then(|text| memory(&text)))
    }

    /// On one with so many KiB of memory.
    fn with(kib: Option<u64>) -> Self {
        if kib.is_some_and(|kib| kib >= ENOUGH) { Self::Free } else { Self::Little }
    }
}

/// So many KiB of memory have room for what the kernel keeps by itself: a server of 4 GB says a little less than that.
const ENOUGH: u64 = 3584 << 10;
/// [`Receive::Little`], as it is asked for: the kernel takes twice as much, for what it needs itself. A larger body
/// comes in turns of about 25 KiB, each as long as the way to the router and back.
const RECEIVE: u32 = 16 << 10;
/// The same for a connection to a database. There are few of them, and it is the most that Linux grants when nobody has
/// said otherwise (`net.core.rmem_max`).
const RECEIVE_ROWS: u32 = 208 << 10;
/// What the kernel takes of an answer beyond what it can send. The rest stays in the budget, however many clients do
/// not read theirs.
const UNSENT: u32 = 16 << 10;

/// Listens on `addr`, with room in the kernel for as many connections that wait to be accepted as are
/// served at once. The default of 128 is less than an HTTP router opens when hundreds of requests
/// come in one moment: the kernel drops the rest, and their next try is a second later.
pub fn listen(addr: std::net::SocketAddr, receive: Receive) -> std::io::Result<tokio::net::TcpListener> {
    let socket = socket(addr)?;
    // Its connections begin with what it has: afterwards is too late, because so much is on its way before anybody
    // accepts them, and what then does not fit is lost and sent again.
    if receive == Receive::Little {
        socket.set_recv_buffer_size(RECEIVE)?;
    }
    socket2::SockRef::from(&socket).set_tcp_notsent_lowat(UNSENT)?;
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(MAX_CONNECTIONS)
}

fn socket(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpSocket> {
    if addr.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }
}

/// `MemTotal` in KiB: a container reads its server's, not a limit of its own.
fn memory(meminfo: &str) -> Option<u64> {
    let said = meminfo.lines().find_map(|line| line.strip_prefix("MemTotal:"))?;
    said.trim().strip_suffix(" kB")?.parse().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::Duration;

    use super::{Receive, listen, memory};

    /// Servers as they are sold, and what they say of themselves.
    #[test]
    fn a_server_with_little_memory_keeps_little() {
        for (sold, says, receive) in [
            ("1 GB", "MemTotal:         985540 kB\nMemFree:           81200 kB\n", Receive::Little),
            ("2 GB", "MemTotal:        2010628 kB\nMemFree:          512044 kB\n", Receive::Little),
            ("4 GB", "MemTotal:        3915776 kB\nMemFree:         3101200 kB\n", Receive::Free),
            ("64 GB", "MemTotal:       65765212 kB\nMemFree:         9101200 kB\n", Receive::Free),
            ("nobody knows", "", Receive::Little),
        ] {
            assert_eq!(Receive::with(memory(says)), receive, "{sold}");
        }
        assert!(memory(&std::fs::read_to_string("/proc/meminfo").unwrap()).is_some());
    }

    /// Nobody accepts here, so every connection stands in the kernel's queue. One that found no room
    /// there would come back after a second.
    #[tokio::test]
    async fn a_burst_of_connections_finds_room_to_wait() {
        let listener = listen("127.0.0.1:0".parse().unwrap(), Receive::Little).unwrap();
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
