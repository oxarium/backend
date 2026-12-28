//! Where builds run, and what one may use there (compute.md "Where builds run" and "Limits of a `build` instance").
//!
//! A server of the pool `builder` is there for builds. On the one that has the console and the apps a build is a guest:
//! it gets a part of the memory, and never more memory or disk than is free when it begins.

use crate::apps::restores::reserve;
use crate::config::{ComputeConfig, Sandbox};
use crate::fleet::{COMPOSE_SINCE, GIT_SINCE, agent_knows};
use crate::repo::builds::Place;

const MIB: i64 = 1 << 20;
/// From here on a server builds without being told to: one with 2 GB, of which its kernel shows a little less.
const SERVER_MIN: i64 = 1800 * MIB;
/// The most that a build gets beside apps, on the largest server too. Excalidraw, Umami and other large ones need more
/// than 3 GiB, and none that was tried more than 6.
const MEMORY_MAX: i64 = 8192 * MIB;
/// A build whose limit is higher begins with this much.
const MEMORY_MIN: i64 = 512 * MIB;
/// What it leaves of the free memory.
const LEFT_FREE: i64 = 128 * MIB;

/// How much memory a build is after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Memory {
    /// Its part of the server.
    Usual,
    /// All that is free: one of its project has needed more than its part before.
    AllFree,
    /// The same, and clearly more than this, with which it ran out.
    MoreThan(i64),
}
/// The most that a build fills of a server's disk. Linkwarden, the largest that was tried, fills 8.1 GiB, Umami 5.3.
const DISK_MAX: i64 = 16 << 30;
/// Without this much none begins: a new Next.js project fills 1.7 GiB while it is built.
const DISK_MIN: i64 = 2 << 30;
/// The same where the server has not said how full its disk is.
const DISK_UNKNOWN: i64 = 4 << 30;

/// Why nothing is built here. The first of them is the nearest to a server that builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CannotBuild {
    AgentTooOld,
    TooSmall,
    /// Apps run without gVisor here, and nobody has said that builds may.
    NoSandbox,
    /// `BUILD_ON_SYSTEM_NODE=false`.
    SwitchedOff,
    /// None has joined yet, or none is in service.
    NoServer,
    /// No apps at all, no image of the builder, no registry, or no bucket for what is uploaded.
    NotSetUp,
}

impl CannotBuild {
    /// As `GET /v1/meta` says it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentTooOld => "agent_too_old",
            Self::TooSmall => "too_small",
            Self::NoSandbox => "no_sandbox",
            Self::SwitchedOff => "switched_off",
            Self::NoServer => "no_server",
            Self::NotSetUp => "not_set_up",
        }
    }

    /// For whoever wanted a build.
    pub fn detail(self) -> &'static str {
        match self {
            Self::AgentTooOld => "The server agent is too old to build from source: update the server first.",
            Self::TooSmall => {
                "This server is too small to build from source, which takes 2 GB of memory: push the images and deploy \
                 with source.type = images."
            }
            Self::NoSandbox => {
                "This server builds nothing, because apps run without the gVisor sandbox here: push the images and \
                 deploy with source.type = images."
            }
            Self::SwitchedOff => {
                "Builds are switched off on this server: push the images and deploy with source.type = images."
            }
            Self::NoServer => "No server is there to build from source: join one, or put one back into service.",
            Self::NotSetUp => {
                "This installation cannot build from source yet: push the images and deploy with source.type = images."
            }
        }
    }
}

/// What a build may use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub memory_bytes: i64,
    pub cpu_millis: i64,
    pub disk_bytes: i64,
    pub pids: i64,
    pub weight: i64,
    /// Builds at once.
    pub concurrent: i64,
    pub max_image_bytes: i64,
}

fn is_builder(node: &Place) -> bool {
    node.pool == "builder"
}

/// How the deployment calls the place.
pub fn location(node: &Place) -> &'static str {
    if is_builder(node) { "builder" } else { "system" }
}

/// Its agent builds from any Git, and brings what a build leaves behind.
pub fn knows_git(node: &Place) -> bool {
    agent_knows(node.agent_version.as_deref(), GIT_SINCE)
}

/// Its agent builds the services of a compose file.
pub fn knows_compose(node: &Place) -> bool {
    agent_knows(node.agent_version.as_deref(), COMPOSE_SINCE)
}

/// What a build may use on a node, or why none runs there.
fn limits(c: &ComputeConfig, node: &Place) -> Result<Limits, CannotBuild> {
    let limits = if is_builder(node) {
        Limits {
            memory_bytes: 4096 * MIB,
            cpu_millis: 2000,
            disk_bytes: 8 << 30,
            pids: 2048,
            weight: 100,
            concurrent: 2,
            max_image_bytes: 2 << 30,
        }
    } else {
        match c.build_on_system_node {
            Some(true) => {}
            Some(false) => return Err(CannotBuild::SwitchedOff),
            None if c.sandbox != Sandbox::Gvisor => return Err(CannotBuild::NoSandbox),
            None if node.memory_bytes < SERVER_MIN => return Err(CannotBuild::TooSmall),
            None if !knows_git(node) => return Err(CannotBuild::AgentTooOld),
            None => {}
        }
        Limits {
            // Two fifths of the server, in steps of 16 MiB.
            memory_bytes: (node.memory_bytes / 5 * 2).clamp(384 * MIB, MEMORY_MAX) / (16 * MIB) * (16 * MIB),
            cpu_millis: node.cpu_millis.clamp(1000, 4000),
            disk_bytes: DISK_MAX,
            // As on a builder: in gVisor each process of a build takes two of them and more.
            pids: 2048,
            weight: 10,
            concurrent: 1,
            max_image_bytes: 1 << 30,
        }
    };
    Ok(Limits {
        memory_bytes: c.build_memory_mb.map_or(limits.memory_bytes, |mb| i64::from(mb) * MIB),
        cpu_millis: c.build_cpu_millis.map_or(limits.cpu_millis, i64::from),
        ..limits
    })
}

/// What has to be free beside the apps before a build begins.
fn begins_with(limits: &Limits) -> i64 {
    limits.memory_bytes.min(MEMORY_MIN) + LEFT_FREE
}

/// What is free on a node's disk, and what of it no build gets: with less the databases there take no more writes, and
/// the image that comes out of the build needs its place too.
fn disk(node: &Place, limits: &Limits) -> Option<(i64, i64)> {
    let (used, free) = (node.disk_used?, node.disk_free?);
    (used + free > 0).then(|| (free, reserve(used + free) + limits.max_image_bytes))
}

/// The first of these nodes that has room for a build, and what it may use there now. In the pool `builder` builds
/// have only each other; elsewhere they get what is free.
pub fn room<'a>(c: &ComputeConfig, nodes: &'a [Place], wants: Memory) -> Option<(&'a Place, Limits)> {
    nodes.iter().filter(|node| node.healthy).find_map(|node| {
        let mut limits = limits(c, node).ok().filter(|limits| node.running < limits.concurrent)?;
        if is_builder(node) {
            return Some((node, limits));
        }
        if let Some(free) = node.available_bytes {
            if free < begins_with(&limits) {
                return None;
            }
            let most =
                if wants == Memory::Usual || c.build_memory_mb.is_some() { limits.memory_bytes } else { MEMORY_MAX };
            limits.memory_bytes = most.min((free - LEFT_FREE) / MIB * MIB);
        }
        if let Memory::MoreThan(had) = wants
            && limits.memory_bytes < had + had / 8
        {
            return None;
        }
        let spare = disk(node, &limits).map_or(DISK_UNKNOWN, |(free, kept)| (free - kept) / MIB * MIB);
        limits.disk_bytes = limits.disk_bytes.min(spare);
        (spare >= DISK_MIN).then_some((node, limits))
    })
}

/// What a deployment says whose build has waited for room in vain.
pub fn no_room(c: &ComputeConfig, nodes: &[Place]) -> String {
    let of = |node: &Place| {
        let limits = limits(c, node).ok()?;
        Some((node.available_bytes?, begins_with(&limits), disk(node, &limits)))
    };
    let begins = |what: &str, wanted: i64, free: i64, helps: &str| {
        let (wanted, free) = (wanted / MIB, free / MIB);
        format!(
            "a build begins with {wanted} MiB of free {what}, and the server had {free} MiB for 10 minutes: {helps}"
        )
    };
    match nodes.iter().filter(|node| node.healthy && !is_builder(node)).filter_map(of).max_by_key(|(free, ..)| *free) {
        Some((free, wanted, _)) if free < wanted => {
            begins("memory", wanted, free, "stop an app, or give one a smaller limit")
        }
        Some((.., Some((free, kept)))) => {
            begins("disk", kept + DISK_MIN, free, "delete what nobody needs there, or give the server a larger disk")
        }
        _ => "no server was there for this build for 10 minutes".to_owned(),
    }
}

const ELSEWHERE: &str = "build it in GitHub Actions or with `oxa deploy`, which bring the finished image";

/// Whether a build that ran out of the memory that it `had` on `node` may get more there. One with less than its part
/// had all that was free, and so had one with more.
pub fn gets_more(c: &ComputeConfig, node: &Place, had: i64) -> bool {
    let usual = limits(c, node).is_ok_and(|limits| limits.memory_bytes == had);
    usual && had < MEMORY_MAX && c.build_memory_mb.is_none() && !is_builder(node)
}

/// What a deployment says whose build needed more memory than it `had` on `node`.
pub fn needed_more(c: &ComputeConfig, node: Option<&Place>, had: i64) -> String {
    let beside_apps = node.is_some_and(|node| !is_builder(node));
    let (all, helps) = if beside_apps && c.build_memory_mb.is_none() && had < MEMORY_MAX {
        (", all that was free,", "stop an app, give the server more memory, or ")
    } else {
        ("", "")
    };
    format!("the build had {} MiB of memory{all} and needed more: {helps}{ELSEWHERE}", had / MIB)
}

/// What a deployment says whose build ended although it had not used what it had: the apps, the databases and the build
/// together had used up the server's memory, and a build is the first to go then.
pub fn used_up_by_all() -> String {
    format!(
        "apps, databases and this build together had used up the server's memory, and then a build is the first to end: \
         stop an app and try again, or {ELSEWHERE}"
    )
}

/// The same of the disk.
pub fn needed_more_disk(node: Option<&Place>, had: i64) -> String {
    let helps = match node {
        Some(node) if !is_builder(node) && had < DISK_MAX => "free some on the server and it gets more, or ",
        _ => "",
    };
    format!("the build had {} MiB of disk and needed more: {helps}{ELSEWHERE}", had / MIB)
}

/// Whether one of the nodes runs builds, of those that are `able` to run this kind; or why none does.
pub fn offer(c: &ComputeConfig, nodes: &[Place], able: impl Fn(&Place) -> bool) -> Result<(), CannotBuild> {
    let one = |node: &Place| match limits(c, node) {
        Ok(_) if !able(node) => Err(CannotBuild::AgentTooOld),
        other => other.map(drop),
    };
    nodes.iter().map(one).min().unwrap_or(Err(CannotBuild::NoServer))
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::config::Config;

    fn server(memory_mib: i64) -> Place {
        Place {
            id: Uuid::nil(),
            pool: "system".into(),
            agent_version: Some("0.8.0".into()),
            healthy: true,
            cpu_millis: 2000,
            memory_bytes: memory_mib * MIB,
            available_bytes: None,
            disk_used: None,
            disk_free: None,
            running: 0,
        }
    }

    fn told(vars: &[(&str, &str)]) -> ComputeConfig {
        let key = "A".repeat(43) + "=";
        let base = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("ENCRYPTION_KEY", key.as_str()),
            ("ALLOWED_ORIGINS", "https://c.example"),
        ];
        let of = |name: &str| base.iter().chain(vars).find(|(k, _)| *k == name).map(|(_, value)| (*value).to_owned());
        Config::from_lookup(of).unwrap_or_else(|e| panic!("{e}")).compute
    }

    #[test]
    fn a_build_without_memory_says_how_much_it_had() {
        let c = told(&[]);
        let says = |c: &ComputeConfig, memory, had| needed_more(c, Some(&server(memory)), had * MIB);
        let elsewhere = ELSEWHERE;
        for had in [510, 784, 1172] {
            let full = format!(
                "the build had {had} MiB of memory, all that was free, and needed more: stop an app, give the server \
                 more memory, or {elsewhere}"
            );
            assert_eq!(says(&c, 1966, had), full);
        }
        // No server gives one more than that.
        let most = "the build had 8192 MiB of memory and needed more: ";
        assert_eq!(says(&c, 32_000, 8192), format!("{most}{elsewhere}"));
        assert_eq!(needed_more(&c, None, 8192 * MIB), format!("{most}{elsewhere}"));
        let set = told(&[("BUILD_MEMORY_MB", "1024")]);
        assert!(says(&set, 1966, 1024).ends_with(&format!("needed more: {elsewhere}")));
        // Those that are there for builds have one size for all of them.
        let builder = Place { pool: "builder".into(), ..server(32_000) };
        assert!(needed_more(&c, Some(&builder), 4096 * MIB).ends_with(&format!("needed more: {elsewhere}")));
    }

    /// The servers with 1, 2, 4, 8, 16 and 32 GB, as their kernels show them.
    #[test]
    fn a_build_gets_two_fifths_of_a_server() {
        let mib = |c: &ComputeConfig, memory| limits(c, &server(memory)).map(|limits| limits.memory_bytes / MIB);
        let c = told(&[]);
        let sizes = [968, 1974, 3914, 7941, 15_990, 32_000].map(|memory| mib(&c, memory));
        assert_eq!(sizes, [Err(CannotBuild::TooSmall), Ok(784), Ok(1552), Ok(3168), Ok(6384), Ok(8192)]);
        // Whoever says so gets builds on a small one too, and of any size.
        assert_eq!(mib(&told(&[("BUILD_ON_SYSTEM_NODE", "true")]), 968), Ok(384));
        let c = told(&[("BUILD_MEMORY_MB", "2048"), ("BUILD_CPU_MILLIS", "500")]);
        assert_eq!(mib(&c, 1974), Ok(2048));
        assert_eq!(limits(&c, &server(1974)).map(|limits| limits.cpu_millis), Ok(500));
    }

    #[test]
    fn a_server_that_builds_nothing_says_why() {
        let git = |c: &ComputeConfig, nodes: &[Place]| offer(c, nodes, knows_git);
        let old = |memory| Place { agent_version: Some("0.7.2".into()), ..server(memory) };
        let c = told(&[]);
        assert_eq!(git(&c, &[]), Err(CannotBuild::NoServer));
        assert_eq!(git(&c, &[server(1974)]), Ok(()));
        assert_eq!(git(&c, &[old(968)]), Err(CannotBuild::TooSmall));
        // Of several the nearest to it: this one needs an update and nothing else.
        assert_eq!(git(&c, &[old(968), old(1974)]), Err(CannotBuild::AgentTooOld));
        assert_eq!(git(&c, &[old(1974), server(3914)]), Ok(()));
        for (vars, why) in [
            (("BUILD_ON_SYSTEM_NODE", "false"), CannotBuild::SwitchedOff),
            (("COMPUTE_SANDBOX", "runc"), CannotBuild::NoSandbox),
        ] {
            assert_eq!(git(&told(&[vars]), &[server(3914)]), Err(why));
        }
        // Where builds were switched on, an older agent goes on with what it knows.
        let c = told(&[("BUILD_ON_SYSTEM_NODE", "true")]);
        assert_eq!(offer(&c, &[old(1974)], |_| true), Ok(()));
        assert_eq!(git(&c, &[old(1974)]), Err(CannotBuild::AgentTooOld));
        assert_eq!(offer(&told(&[]), &[Place { pool: "builder".into(), ..old(1974) }], |_| true), Ok(()));
    }

    #[test]
    fn a_build_gets_what_is_free() {
        let c = told(&[]);
        let with = |free: i64| Place { available_bytes: Some(free * MIB), ..server(1974) };
        let gets = |nodes: &[Place]| room(&c, nodes, Memory::Usual).map(|(_, limits)| limits.memory_bytes / MIB);
        let each = [1300, 912, 800, 640, 639].map(|free| gets(&[with(free)]));
        assert_eq!(each, [Some(784), Some(784), Some(672), Some(512), None]);
        assert!(no_room(&c, &[with(639)]).contains("640 MiB of free memory, and the server had 639 MiB"));
        assert_eq!(gets(&[Place { running: 1, ..with(1300) }]), None);
        assert_eq!(gets(&[Place { healthy: false, ..with(1300) }, with(800)]), Some(672));
        assert!(no_room(&c, &[Place { healthy: false, ..with(400) }]).starts_with("no server was there"));
        assert_eq!(gets(&[Place { pool: "builder".into(), running: 1, ..with(700) }]), Some(4096));
    }

    #[test]
    fn a_build_that_ran_out_gets_all_that_is_free() {
        let c = told(&[]);
        let with = |free: i64| Place { available_bytes: Some(free * MIB), ..server(1974) };
        let gets =
            |wants: Memory, free: i64| room(&c, &[with(free)], wants).map(|(_, limits)| limits.memory_bytes / MIB);
        assert_eq!(
            [1300, 912, 700, 639].map(|free| gets(Memory::AllFree, free)),
            [Some(1172), Some(784), Some(572), None]
        );
        let more = Memory::MoreThan(784 * MIB);
        assert_eq!([1300, 1010, 1009].map(|free| gets(more, free)), [Some(1172), Some(882), None]);
        let large = Place { available_bytes: Some(30_000 * MIB), ..server(32_000) };
        assert_eq!(room(&c, &[large], Memory::AllFree).map(|(_, limits)| limits.memory_bytes / MIB), Some(8192));
        // Whoever has said how much a build gets has decided that.
        let set = told(&[("BUILD_MEMORY_MB", "700")]);
        let limit = room(&set, &[with(1300)], Memory::AllFree).map(|(_, limits)| limits.memory_bytes / MIB);
        assert_eq!((limit, gets_more(&set, &with(1300), 700 * MIB)), (Some(700), false));
        assert_eq!([700, 784, 1172].map(|had| gets_more(&c, &with(1300), had * MIB)), [false, true, false]);
        let builder = Place { pool: "builder".into(), ..with(1300) };
        assert!(!gets_more(&c, &builder, 4096 * MIB) && !gets_more(&c, &server(32_000), 8192 * MIB));
    }

    /// The databases on a server write as long as a twentieth of its disk is free, and at least 1 GiB.
    #[test]
    fn a_build_never_fills_the_disk_of_the_databases() {
        let c = told(&[]);
        let with = |size: i64, free: i64| Place {
            available_bytes: Some(1300 * MIB),
            disk_used: Some((size - free) << 30),
            disk_free: Some(free << 30),
            ..server(1974)
        };
        let gets = |node: Place| room(&c, &[node], Memory::Usual).map(|(_, limits)| limits.disk_bytes >> 30);
        let small = [20, 10, 6, 4, 3].map(|free| gets(with(20, free)));
        assert_eq!(small, [Some(16), Some(8), Some(4), Some(2), None]);
        assert_eq!([30, 8, 7].map(|free| gets(with(100, free))), [Some(16), Some(2), None]);
        assert_eq!(gets(server(1974)), Some(4), "a server that has said nothing yet");
        let says = no_room(&c, &[with(100, 7)]);
        assert!(
            says.starts_with("a build begins with 8192 MiB of free disk, and the server had 7168 MiB for"),
            "{says}"
        );
        let both = Place { available_bytes: Some(400 * MIB), ..with(100, 7) };
        assert!(no_room(&c, &[both]).contains("MiB of free memory"));
        let builder = Place { pool: "builder".into(), ..with(100, 1) };
        assert_eq!(gets(builder.clone()), Some(8));

        let had = |node: &Place, had: i64| needed_more_disk(Some(node), had << 30);
        let more = "the build had 4096 MiB of disk and needed more: free some on the server and it gets more, or ";
        assert_eq!(had(&server(1974), 4), format!("{more}{ELSEWHERE}"));
        let most = "the build had 16384 MiB of disk and needed more: ";
        assert_eq!(had(&server(1974), 16), format!("{most}{ELSEWHERE}"));
        assert!(had(&builder, 8).ends_with(&format!("needed more: {ELSEWHERE}")));
    }
}
