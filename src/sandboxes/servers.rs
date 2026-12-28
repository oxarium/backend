//! Whether a server has sandboxes, and room for one more.

use std::cmp::Reverse;

use super::numbers::{
    ADDRESSES, ADDRESSES_LEFT, ADDRESSES_MAX, CEILING_PART, MEMORY_MB, MEMORY_USUAL_MB, MIB, WAITING_BYTES_MAX,
};
use crate::config::{Config, Sandbox};
use crate::domain::Pool;
use crate::fleet::{SANDBOX_SINCE, agent_knows};
use crate::repo;
use crate::repo::fleet::DISK_FULL;
use crate::repo::sandboxes::Server;
use crate::state::AppState;

/// Why there are none here. The first of them is the nearest to a server that has some.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CannotSandbox {
    AgentTooOld,
    /// The smallest sandbox does not fit into what all of them may have.
    TooSmall,
    /// Its kernel cannot count connections.
    NoConnectionLimit,
    /// Apps run without gVisor here.
    NoSandbox,
    /// `SANDBOXES_MEMORY_MB=0`.
    SwitchedOff,
    /// None has joined yet, or none is in service.
    NoServer,
    /// No apps at all, or an edition that has none.
    NotSetUp,
}

impl CannotSandbox {
    /// As `GET /v1/meta` says it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentTooOld => "agent_too_old",
            Self::TooSmall => "too_small",
            Self::NoConnectionLimit => "no_connection_limit",
            Self::NoSandbox => "no_sandbox",
            Self::SwitchedOff => "switched_off",
            Self::NoServer => "no_server",
            Self::NotSetUp => "not_set_up",
        }
    }

    /// For whoever wanted one.
    pub fn detail(self) -> &'static str {
        match self {
            Self::AgentTooOld => "The server agent is too old for sandboxes: update the server first.",
            Self::TooSmall => "This server is too small for sandboxes: the smallest one takes 128 MB of memory.",
            Self::NoConnectionLimit => {
                "There are no sandboxes here, because this server's kernel cannot limit their connections."
            }
            Self::NoSandbox => "There are no sandboxes here, because apps run without gVisor on this server.",
            Self::SwitchedOff => "Sandboxes are switched off on this server.",
            Self::NoServer => "No server is there for sandboxes: join one, or put one back into service.",
            Self::NotSetUp => "This installation has no sandboxes.",
        }
    }
}

/// What all sandboxes of a server with this much memory may have together, in bytes: a part of what its containers
/// have, or what the operator says, up to all of it.
fn ceiling(config: &Config, pool: Pool, memory_bytes: i64) -> i64 {
    let containers = (memory_bytes - pool.reserve_bytes()).max(0);
    let said = config.compute.sandboxes_memory_mb;
    said.map_or(containers / CEILING_PART, |mb| (i64::from(mb) * MIB).min(containers))
}

/// What this installation says of all of its servers.
pub fn allowed(config: &Config) -> Result<(), CannotSandbox> {
    if !config.compute.enabled() || config.cloud() {
        return Err(CannotSandbox::NotSetUp);
    }
    if config.compute.sandbox != Sandbox::Gvisor {
        return Err(CannotSandbox::NoSandbox);
    }
    if config.compute.sandboxes_memory_mb == Some(0) { Err(CannotSandbox::SwitchedOff) } else { Ok(()) }
}

/// What a server is told that all of its sandboxes may have together, when it can have any.
pub fn for_all(
    config: &Config,
    pool: Pool,
    agent_version: Option<&str>,
    cannot: Option<&str>,
    memory_bytes: i64,
) -> Result<i64, CannotSandbox> {
    allowed(config)?;
    if !agent_knows(agent_version, SANDBOX_SINCE) {
        return Err(CannotSandbox::AgentTooOld);
    }
    if cannot.is_some() {
        return Err(CannotSandbox::NoConnectionLimit);
    }
    let bytes = ceiling(config, pool, memory_bytes);
    if bytes < MEMORY_MB.start() * MIB { Err(CannotSandbox::TooSmall) } else { Ok(bytes) }
}

/// The same of a [`Server`].
pub fn has(config: &Config, of: &Server) -> Result<i64, CannotSandbox> {
    for_all(config, of.pool, of.agent_version.as_deref(), of.cannot_sandbox.as_deref(), of.memory_bytes)
}

/// Whether one of the servers has sandboxes, or why none does.
pub fn offer(config: &Config, servers: &[Server]) -> Result<(), CannotSandbox> {
    allowed(config)?;
    servers.iter().map(|server| has(config, server).map(drop)).min().unwrap_or(Err(CannotSandbox::NoServer))
}

/// [`offer`] of the servers as they are now. Where the installation itself has none, no server is asked for.
pub async fn offered(state: &AppState) -> Result<Result<(), CannotSandbox>, sqlx::Error> {
    if let Err(why) = allowed(&state.config) {
        return Ok(Err(why));
    }
    Ok(offer(&state.config, &repo::sandboxes::servers(&state.db, None, None).await?))
}

/// The most memory that a sandbox can have here, in MB, and what one gets without a word about it: half of what all of
/// them may have, where that is less than usual.
pub fn sizes(config: &Config, servers: &[Server]) -> (i64, i64) {
    let most = servers.iter().filter_map(|server| has(config, server).ok()).max().unwrap_or(0) / MIB;
    let most = most.min(*MEMORY_MB.end());
    (most, (most / 2).clamp(*MEMORY_MB.start(), MEMORY_USUAL_MB))
}

/// What a server has too little of for one more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    /// All sandboxes have what they may have together.
    Ceiling,
    /// The server itself has less memory free.
    Memory,
    Disk,
    Addresses,
    /// What it is told of those that do not run yet.
    Waiting,
    /// It does not answer now.
    Silent,
}

impl Full {
    pub fn detail(self) -> &'static str {
        match self {
            Self::Ceiling => {
                "The sandboxes that are there have the memory that all of them may have together. End one, ask for \
                 less, or try again later."
            }
            Self::Memory => "The server has too little memory free now. Ask for less, or try again later.",
            Self::Disk => "The server's disk has no room for another sandbox now.",
            Self::Addresses => "The server has no address for another sandbox now. Try again in a minute.",
            Self::Waiting => "Too much waits for the server to start it. Try again in a moment.",
            Self::Silent => "The server does not answer now. Try again in a minute.",
        }
    }
}

/// Whether a server has room for a sandbox of `memory` and `disk` bytes now, and how much memory is left for others
/// then: of several servers the one with the most gets it.
pub fn room(config: &Config, of: &Server, memory: i64, disk: i64) -> Result<i64, Full> {
    if !of.healthy {
        return Err(Full::Silent);
    }
    let of_all = has(config, of).map_err(|_| Full::Ceiling)? - of.taken_bytes - memory;
    if of_all < 0 {
        return Err(Full::Ceiling);
    }
    // What does not run yet is not in the server's last word about its memory.
    let of_its_own = of.memory_free.map_or(i64::MAX, |free| free - of.coming_bytes - memory);
    if of_its_own < 0 {
        return Err(Full::Memory);
    }
    if let (Some(used), Some(free)) = (of.disk_used, of.disk_free) {
        #[allow(clippy::cast_precision_loss)] // disks are far below 2^53 bytes
        let (would_be, full) = ((used + of.unwritten_bytes + disk) as f64, (used + free) as f64 * DISK_FULL);
        if would_be > full {
            return Err(Full::Disk);
        }
    }
    let of_sandboxes = of.sandboxes + of.resting;
    if of_sandboxes >= ADDRESSES_MAX || of_sandboxes + of.others >= ADDRESSES - ADDRESSES_LEFT {
        return Err(Full::Addresses);
    }
    if of.waiting_bytes > WAITING_BYTES_MAX {
        return Err(Full::Waiting);
    }
    Ok(of_all.min(of_its_own))
}

/// Those that have room for it, the best first: one that has its image already, then the one with the most memory left.
/// Without one: what the first of them has too little of.
pub fn best<'a>(config: &Config, servers: &'a [Server], memory: i64, disk: i64) -> Result<Vec<&'a Server>, Full> {
    let (mut can, mut full) = (Vec::new(), None);
    for of in servers.iter().filter(|of| has(config, of).is_ok()) {
        match room(config, of, memory, disk) {
            Ok(left) => can.push((left, of)),
            Err(why) => full = full.or(Some(why)),
        }
    }
    if can.is_empty() {
        return Err(full.unwrap_or(Full::Silent));
    }
    can.sort_by_key(|(left, of)| (!of.has_image, Reverse(*left), of.id));
    Ok(can.into_iter().map(|(_, of)| of).collect())
}

/// In how many seconds it is worth asking again: something is free on one of them then, or one has spoken.
pub fn again_in(why: Full, servers: &[Server]) -> u64 {
    if why == Full::Waiting {
        // A few of them run by then, or none ever will.
        return 5;
    }
    servers.iter().filter_map(|of| of.next_free_s).min().unwrap_or(60).clamp(1, 3600).unsigned_abs()
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn told(vars: &[(&str, &str)]) -> Config {
        let key = "A".repeat(43) + "=";
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", key.as_str()),
            ("ALLOWED_ORIGINS", "https://c.example"),
            ("APPS_DOMAIN", "apps.example.com"),
            ("HTTP_ROUTER_IMAGE", "ghcr.io/oxarium/http-router:1"),
        ];
        // The last of a name counts.
        let of = |name: &str| base.iter().chain(vars).rfind(|(k, _)| *k == name).map(|(_, value)| (*value).to_owned());
        Config::from_lookup(of).unwrap_or_else(|e| panic!("{e}"))
    }

    /// The one server of an installation, as its kernel shows its memory.
    fn server(memory_mib: i64) -> Server {
        Server {
            id: Uuid::nil(),
            pool: Pool::System,
            agent_version: Some("0.10.0".into()),
            cannot_sandbox: None,
            healthy: true,
            memory_bytes: memory_mib * MIB,
            memory_free: Some(memory_mib * MIB / 2),
            disk_used: Some(10 << 30),
            disk_free: Some(30 << 30),
            taken_bytes: 0,
            coming_bytes: 0,
            unwritten_bytes: 0,
            waiting_bytes: 0,
            sandboxes: 0,
            resting: 0,
            others: 5,
            next_free_s: None,
            has_image: false,
        }
    }

    #[test]
    fn a_server_says_why_it_has_none() {
        let config = told(&[]);
        let why = |of: Server| offer(&config, &[of]).err();
        assert_eq!(why(server(1974)), None);
        let too_old = Some(CannotSandbox::AgentTooOld);
        assert_eq!(why(Server { agent_version: Some("0.9.9".into()), ..server(1974) }), too_old);
        assert_eq!(why(Server { agent_version: None, ..server(1974) }), too_old);
        let word = Some("no_connection_limit".to_owned());
        assert_eq!(why(Server { cannot_sandbox: word, ..server(1974) }), Some(CannotSandbox::NoConnectionLimit));
        assert_eq!(why(server(700)), Some(CannotSandbox::TooSmall));
        // One that has them is enough, and of the others the nearest to it says why.
        assert_eq!(offer(&config, &[server(700), server(1974)]), Ok(()));
        let old = Server { agent_version: None, ..server(1974) };
        assert_eq!(offer(&config, &[server(700), old]), Err(CannotSandbox::AgentTooOld));
        assert_eq!(offer(&config, &[]), Err(CannotSandbox::NoServer));
        for (var, value, why) in [
            ("SANDBOXES_MEMORY_MB", "0", CannotSandbox::SwitchedOff),
            ("COMPUTE_SANDBOX", "runc", CannotSandbox::NoSandbox),
            ("APPS_DOMAIN", "", CannotSandbox::NotSetUp),
        ] {
            let config = told(&[(var, value)]);
            assert_eq!(offer(&config, &[server(8000)]), Err(why), "{var}");
            assert_eq!(offer(&config, &[]), Err(why), "{var}, without a server");
        }
    }

    /// Servers with 1, 2, 4, 8 and 32 GB, as their kernels show them: what all sandboxes may have, and what one gets.
    #[test]
    fn a_quarter_of_what_containers_have() {
        let config = told(&[]);
        let of = |memory| {
            let of = server(memory);
            (has(&config, &of).unwrap_or(0) / MIB, sizes(&config, &[of]))
        };
        assert_eq!(of(968), (178, (178, 128)));
        assert_eq!(of(1974), (429, (429, 214)));
        assert_eq!(of(3914), (914, (914, 457)));
        assert_eq!(of(7941), (1921, (1921, 512)));
        assert_eq!(of(64_000), (15_936, (8192, 512)));
        // What the operator says counts, up to all that containers have.
        let config = told(&[("SANDBOXES_MEMORY_MB", "1024")]);
        assert_eq!(
            [968, 1974, 64_000].map(|memory| has(&config, &server(memory)).unwrap_or(0) / MIB),
            [712, 1024, 1024]
        );
    }

    #[test]
    fn room_for_one_more() {
        let config = told(&[]);
        let of = server(7940);
        let one = |of: &Server| room(&config, of, 512 * MIB, 1 << 30);
        assert_eq!(one(&of), Ok(1409 * MIB));
        assert_eq!(one(&Server { healthy: false, ..of.clone() }), Err(Full::Silent));
        // 1,921 MB for all of them.
        assert_eq!(one(&Server { taken_bytes: 1409 * MIB, ..of.clone() }), Ok(0));
        assert_eq!(one(&Server { taken_bytes: 1410 * MIB, ..of.clone() }), Err(Full::Ceiling));
        // Free by the server's last word, less those that it did not know of then.
        let free = |memory: i64, coming: i64| {
            let (memory_free, coming_bytes) = (Some(memory * MIB), coming * MIB);
            one(&Server { memory_free, coming_bytes, taken_bytes: coming_bytes, ..of.clone() })
        };
        assert_eq!((free(512, 0), free(511, 0), free(0, 0)), (Ok(0), Err(Full::Memory), Err(Full::Memory)));
        assert_eq!((free(1024, 512), free(1023, 512)), (Ok(0), Err(Full::Memory)));
        // 40 GB of disk are full at 32, and 10 are used.
        assert!(one(&Server { unwritten_bytes: 21 << 30, ..of.clone() }).is_ok());
        assert_eq!(one(&Server { unwritten_bytes: (21 << 30) + 1, ..of.clone() }), Err(Full::Disk));
        // 128 addresses at most, those that rest among them, and 32 that no sandbox takes from the apps.
        let addresses = |sandboxes, resting, others| {
            one(&Server { sandboxes, resting, others, ..of.clone() }) != Err(Full::Addresses)
        };
        assert!(addresses(1, 126, 5) && !addresses(1, 127, 5) && !addresses(128, 0, 0));
        assert!(addresses(0, 0, 220) && !addresses(0, 0, 221) && !addresses(1, 0, 220));
        assert!(one(&Server { waiting_bytes: 2 * MIB, ..of.clone() }).is_ok());
        assert_eq!(one(&Server { waiting_bytes: 2 * MIB + 1, ..of.clone() }), Err(Full::Waiting));
    }

    #[test]
    fn the_best_of_several_servers() {
        let config = told(&[]);
        let named = |n: u128, of: Server| Server { id: Uuid::from_u128(n), ..of };
        let of = |servers: &[Server]| {
            best(&config, servers, 512 * MIB, 1 << 30)
                .map(|best| best.iter().map(|of| of.id.as_u128()).collect::<Vec<_>>())
        };
        let has_image = |n, memory| Server { has_image: true, ..named(n, server(memory)) };
        let full = |n| Server { taken_bytes: 1500 * MIB, ..named(n, server(7940)) };
        let servers = [named(1, server(3914)), named(2, server(15_900)), full(3), has_image(4, 7940)];
        assert_eq!(of(&servers), Ok(vec![4, 2, 1]));
        // One that has none at all is not the reason when another one is only full now.
        assert_eq!(of(&[Server { agent_version: None, ..server(7940) }, full(3)]), Err(Full::Ceiling));
        assert_eq!(of(&[Server { healthy: false, ..server(7940) }, full(3)]), Err(Full::Silent));
        assert_eq!(of(&[]), Err(Full::Silent));

        let free_in = |next_free_s| Server { next_free_s, ..server(7940) };
        let again_in = |of: &[Server]| again_in(Full::Ceiling, of);
        assert_eq!(again_in(&[free_in(Some(840)), free_in(None), free_in(Some(25))]), 25);
        assert_eq!([again_in(&[free_in(Some(-3))]), again_in(&[free_in(Some(86_400))])], [1, 3600]);
        assert_eq!([again_in(&[free_in(None)]), again_in(&[])], [60, 60]);
        assert_eq!(super::again_in(Full::Waiting, &[free_in(Some(840))]), 5);
    }
}
