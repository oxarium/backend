//! Scheduler for system workloads: a deterministic, pure [`plan`] over the
//! current fleet state, and [`run_pass`], which loads that state, applies the
//! plan and wakes the affected nodes, all in one transaction under a
//! transaction-scoped advisory lock (one writer at a time across replicas).
//!
//! Rules (fleet-protocol.md, "Scheduler"):
//! - eligible nodes are `ready` + `healthy`, in the workload's pool; `system`
//!   nodes accept every pool (preferred last); a workload with `egress_to` needs
//!   an agent that knows the field, and leaves a node whose agent went back;
//! - fit: placed memory ≤ what the node has for instances × its pool's overcommit
//!   factor, CPU ≤ capacity × its CPU factor (retiring instances still count);
//!   on a `system` node the built-in routers cost nothing, the reserve holds them, and builds
//!   neither: they get what is free;
//! - spread: fewest replicas of the workload first, then most free memory,
//!   then node id;
//! - instances on `down` or removed nodes are deleted and re-placed;
//! - draining nodes and spec changes move instances make-before-break: the
//!   old instance is kept (retiring) until its replacement reports `running`
//!   at its generation, or for at most 60 s; spec changes roll one instance
//!   per workload at a time;
//! - when fewer than `replicas` can be placed, the workload gets an
//!   `unschedulable_reason` (what could be placed stays placed).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{NodeHealth, NodeStatus, Pool};
use crate::error::AppResult;
use crate::repo;
use crate::state::AppState;

/// Longest wait for a replacement before the old instance goes anyway.
pub const MOVE_TIMEOUT: time::Duration = time::Duration::seconds(60);
/// Periodic pass (also catches move timeouts and operation deadlines).
const PERIOD: Duration = Duration::from_secs(5);
/// Peer-set changes reach every node's desired state at most this often.
const PEERS_DEBOUNCE: Duration = Duration::from_secs(1);

/// Memory kept on a `system` node for what runs there outside the scheduler's
/// instances: the backend, the control-plane Postgres, containerd, the agent, the
/// routers and the OS (self-host.md "Memory budget"). Placed instances never get it,
/// so their limits cannot add up to all of the server's memory (fleet-protocol.md
/// "Scheduler"). An agent that says what its containers may hold together keeps more
/// (`nodes.placeable_memory_bytes`).
pub const SYSTEM_RESERVE_BYTES: i64 = 256 << 20;

/// The built-in routers: on a `system` node the reserve already holds them, so their instances
/// cost no CPU and no memory of their own there (fleet-protocol.md "Fit on a `system` node").
pub fn is_builtin_router(workload_name: &str) -> bool {
    workload_name == crate::db::ROUTER_WORKLOAD || workload_name == crate::compute::ROUTER_WORKLOAD
}

/// What an instance is, as far as its fit is concerned (fleet-protocol.md "Fit on a `system` node").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placed {
    /// A built-in router: the reserve holds it.
    BuiltinRouter,
    /// It begins with what the others leave free, and is the first to end when memory gets short.
    Build,
    /// So does a sandbox. What all of them have together has a limit of its own ([`crate::sandboxes`]).
    Sandbox,
    /// May sleep (`sleep_after_s` set): an app or a database.
    Sleeps,
    /// An app, a static service, a cron run or a release command that does not sleep.
    App,
    /// Everything else: a database that never sleeps, a verification, a dump, a system workload.
    Other,
}

/// What an instance counts of its CPU and memory limits on a node: on a `system` node by what it
/// is, on every other node whole, but for a sandbox, which counts nothing anywhere. The one table
/// behind `placed_instances!` (whose SQL a test holds to [`Share::of_instance`]) and every
/// placement in Rust.
impl Placed {
    /// What a stored instance is, read as `placed_instances!` reads it: its `kind`, its system
    /// workload's name, and whether its own `spec` lets it sleep or makes it an app.
    pub fn of_instance(kind: &str, workload_name: Option<&str>, spec: &serde_json::Value) -> Self {
        if kind == "sandbox" {
            Placed::Sandbox
        } else if workload_name.is_some_and(is_builtin_router) {
            Placed::BuiltinRouter
        } else if kind == "build" {
            Placed::Build
        } else if spec.get("sleep_after_s").is_some_and(serde_json::Value::is_number) {
            Placed::Sleeps
        } else if kind == "container" && spec.get("service").is_some_and(serde_json::Value::is_object) {
            Placed::App
        } else {
            Placed::Other
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Share {
    Nothing,
    Quarter,
    Half,
    Whole,
}

impl Share {
    pub fn on(pool: Pool, placed: Placed) -> Self {
        if pool != Pool::System && placed != Placed::Sandbox {
            return Share::Whole;
        }
        match placed {
            Placed::BuiltinRouter | Placed::Build | Placed::Sandbox => Share::Nothing,
            Placed::Sleeps => Share::Quarter,
            Placed::App => Share::Half,
            Placed::Other => Share::Whole,
        }
    }

    /// The same for a stored instance ([`Placed::of_instance`]).
    pub fn of_instance(pool: Pool, kind: &str, workload_name: Option<&str>, spec: &serde_json::Value) -> Self {
        Self::on(pool, Placed::of_instance(kind, workload_name, spec))
    }

    /// What one counts in for a limit: 0 for nothing, else the divisor (integer division, as in SQL).
    fn divisor(self) -> i64 {
        match self {
            Share::Nothing => 0,
            Share::Quarter => 4,
            Share::Half => 2,
            Share::Whole => 1,
        }
    }

    /// `(cpu, memory)` counted.
    pub fn count(self, cpu_millis: i64, memory_bytes: i64) -> (i64, i64) {
        match self.divisor() {
            0 => (0, 0),
            d => (cpu_millis / d, memory_bytes / d),
        }
    }

    /// The largest limit whose count is at most `room`.
    pub fn largest(self, room: i64) -> i64 {
        match self.divisor() {
            0 => i64::MAX,
            d => room.max(0).saturating_mul(d).saturating_add(d - 1),
        }
    }
}

#[derive(Clone, Debug)]
pub struct SchedNode {
    pub id: Uuid,
    pub pool: Pool,
    pub status: NodeStatus,
    pub health: NodeHealth,
    pub cpu_millis: i64,
    /// Its memory for instances (`nodes.placeable_memory_bytes`).
    pub memory_bytes: i64,
    /// The most of both that it has had since it joined ([`servers_for`]).
    pub most_cpu_millis: i64,
    pub most_memory_bytes: i64,
    /// Its agent knows `egress_to` ([`crate::fleet::EGRESS_TO_SINCE`]); an older one refuses the instance.
    pub knows_egress_to: bool,
    /// Its agent knows the containers of a compose file ([`crate::fleet::APPS_SINCE`]).
    pub knows_apps: bool,
}

impl SchedNode {
    fn alive(&self) -> bool {
        self.status != NodeStatus::Removed && self.health != NodeHealth::Down
    }

    /// The node's pool runs workloads of `pool` (`system` runs every kind).
    fn serves(&self, pool: Pool) -> bool {
        self.pool == pool || self.pool == Pool::System
    }

    pub fn accepts(&self, pool: Pool) -> bool {
        self.status == NodeStatus::Ready && self.health == NodeHealth::Healthy && self.serves(pool)
    }

    /// What may be placed here: `(cpu, memory)` ([`Pool::placeable`]). One instance may have no more
    /// memory than that by itself either, whatever its share.
    fn limits(&self) -> (i64, i64) {
        self.pool.placeable(self.cpu_millis, self.memory_bytes)
    }
}

/// The servers as somebody finds them who looks for a place. Whatever is new, or wants more than before, finds them with
/// what they have. `had_one`: it takes no more than it had there already, or begins again after its version before has
/// gone. That finds a server which has got smaller since then as it was, and one whose agent keeps more for the server
/// than an older one did: the server is overcommitted then, but nothing that ran there loses its place, and nobody the
/// way to repair their app.
pub fn servers_for(nodes: &[SchedNode], had_one: bool) -> Cow<'_, [SchedNode]> {
    let has_less = |n: &SchedNode| n.cpu_millis < n.most_cpu_millis || n.memory_bytes < n.most_memory_bytes;
    if !had_one || !nodes.iter().any(has_less) {
        return Cow::Borrowed(nodes);
    }
    let as_it_was = |n: &SchedNode| SchedNode {
        cpu_millis: n.cpu_millis.max(n.most_cpu_millis),
        memory_bytes: n.memory_bytes.max(n.most_memory_bytes),
        ..n.clone()
    };
    Cow::Owned(nodes.iter().map(as_it_was).collect())
}

#[derive(Clone, Debug)]
pub struct SchedWorkload {
    pub id: Uuid,
    pub name: String,
    pub pool: Pool,
    pub replicas: u32,
    pub generation: i64,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    pub unschedulable_reason: Option<String>,
    /// `network: host`: at most one replica per node (host ports).
    pub host_network: bool,
    /// The spec has `egress_to`: only for a node whose agent knows it.
    pub egress_to: bool,
}

#[derive(Clone, Debug)]
pub struct SchedInstance {
    pub id: Uuid,
    pub workload_id: Uuid,
    pub node_id: Uuid,
    pub generation: i64,
    pub cpu_millis: i64,
    pub memory_bytes: i64,
    /// Reported `running` at its current generation.
    pub running: bool,
    pub replaced_by: Option<Uuid>,
    pub retiring_since: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInstance {
    pub id: Uuid,
    pub workload_id: Uuid,
    pub node_id: Uuid,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub creates: Vec<NewInstance>,
    pub deletes: Vec<Uuid>,
    /// `(old, replacement)`: the old instance retires once the replacement runs.
    pub retire: Vec<(Uuid, Uuid)>,
    pub unretire: Vec<Uuid>,
    /// Instances moved to their workload's generation in place (no room
    /// for a replacement elsewhere; the agent replaces them locally).
    pub upgrades: Vec<Uuid>,
    /// Workloads whose `unschedulable_reason` changes.
    pub reasons: Vec<(Uuid, Option<String>)>,
    /// Nodes whose desired state changes (sorted).
    pub touched_nodes: Vec<Uuid>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.creates.is_empty()
            && self.deletes.is_empty()
            && self.retire.is_empty()
            && self.unretire.is_empty()
            && self.upgrades.is_empty()
            && self.reasons.is_empty()
    }
}

struct Fleet<'a> {
    nodes: BTreeMap<Uuid, &'a SchedNode>,
    /// (cpu, memory) placed per node.
    used: HashMap<Uuid, (i64, i64)>,
    /// Active replicas per (workload, node).
    replicas: HashMap<(Uuid, Uuid), u32>,
    /// The built-in routers' workloads: free on a `system` node.
    free_on_system: HashSet<Uuid>,
}

/// Why a replica could not be placed: the contract's
/// `SystemWorkload.status.unschedulable_reason` codes, most specific first.
/// (`not_enough_nodes_to_spread` never applies: spread is a preference, so
/// replicas share nodes once every eligible node has one.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NoPlacement {
    /// No node (other than removed) serves the pool.
    NoNodesInPool,
    /// Nodes exist, but none is ready and healthy.
    NoReadyNodes,
    /// Nodes are ready, but their agents do not know a field of the spec.
    AgentTooOld,
    InsufficientMemory,
    InsufficientCpu,
}

impl NoPlacement {
    fn code(self) -> &'static str {
        match self {
            Self::NoNodesInPool => "no_nodes_in_pool",
            Self::NoReadyNodes => "no_ready_nodes",
            Self::AgentTooOld => "agent_too_old",
            Self::InsufficientMemory => "insufficient_memory",
            Self::InsufficientCpu => "insufficient_cpu",
        }
    }
}

impl<'a> Fleet<'a> {
    fn new(nodes: &'a [SchedNode], used: HashMap<Uuid, (i64, i64)>, workloads: &[SchedWorkload]) -> Self {
        Fleet {
            nodes: nodes.iter().map(|n| (n.id, n)).collect(),
            used,
            replicas: HashMap::new(),
            free_on_system: workloads.iter().filter(|w| is_builtin_router(&w.name)).map(|w| w.id).collect(),
        }
    }

    /// What an instance of `workload` (`None`: not a system workload) costs on `node`.
    fn cost(&self, workload: Option<Uuid>, node: Uuid, cpu: i64, memory: i64) -> (i64, i64) {
        let system = self.nodes.get(&node).is_some_and(|n| n.pool == Pool::System);
        if system && workload.is_some_and(|w| self.free_on_system.contains(&w)) { (0, 0) } else { (cpu, memory) }
    }

    fn add(&mut self, workload: Option<Uuid>, node: Uuid, cpu: i64, memory: i64) {
        let (cpu, memory) = self.cost(workload, node, cpu, memory);
        let entry = self.used.entry(node).or_insert((0, 0));
        entry.0 += cpu;
        entry.1 += memory;
    }

    fn remove(&mut self, workload: Option<Uuid>, node: Uuid, cpu: i64, memory: i64) {
        let (cpu, memory) = self.cost(workload, node, cpu, memory);
        let entry = self.used.entry(node).or_insert((0, 0));
        entry.0 -= cpu;
        entry.1 -= memory;
    }

    fn count(&self, workload: Uuid, node: Uuid) -> u32 {
        self.replicas.get(&(workload, node)).copied().unwrap_or(0)
    }

    fn adjust(&mut self, workload: Uuid, node: Uuid, delta: i32) {
        let entry = self.replicas.entry((workload, node)).or_insert(0);
        *entry = entry.saturating_add_signed(delta);
    }

    /// Picks a node for one more replica of `w`.
    fn place(&self, w: &SchedWorkload, exclude: Option<Uuid>) -> Result<Uuid, NoPlacement> {
        self.place_as(w, exclude, None)
    }

    /// As [`Fleet::place`]; `placed` says what the instance is (`None`: a system workload, by
    /// [`Fleet::cost`]). By itself it has to fit with its whole memory on a `system` node.
    fn place_as(&self, w: &SchedWorkload, exclude: Option<Uuid>, placed: Option<Placed>) -> Result<Uuid, NoPlacement> {
        let (mut in_pool, mut eligible, mut too_old) = (false, false, false);
        let (mut short_on_cpu_only, mut short_on_memory) = (false, false);
        let mut best: Option<((u8, u32, i64, Uuid), Uuid)> = None;
        for node in self.nodes.values() {
            in_pool |= node.serves(w.pool);
            if !node.accepts(w.pool) || Some(node.id) == exclude {
                continue;
            }
            if w.host_network && self.count(w.id, node.id) > 0 {
                continue;
            }
            if w.egress_to && !node.knows_egress_to {
                too_old = true;
                continue;
            }
            eligible = true;
            let (cpu, memory) = self.used.get(&node.id).copied().unwrap_or((0, 0));
            let (want_cpu, want_memory) = match placed {
                Some(p) => Share::on(node.pool, p).count(w.cpu_millis, w.memory_bytes),
                None => self.cost(Some(w.id), node.id, w.cpu_millis, w.memory_bytes),
            };
            let (cpu_limit, memory_limit) = node.limits();
            // A router that costs nothing here always has its place.
            let cpu_fits = cpu + want_cpu <= cpu_limit || want_cpu == 0;
            let memory_fits = want_memory == 0
                || (memory + want_memory <= memory_limit
                    && (node.pool != Pool::System || w.memory_bytes <= memory_limit));
            if !cpu_fits || !memory_fits {
                short_on_memory |= !memory_fits;
                short_on_cpu_only |= memory_fits;
                continue;
            }
            let free_memory = memory_limit - memory - want_memory;
            let key = (u8::from(node.pool != w.pool), self.count(w.id, node.id), -free_memory, node.id);
            if best.as_ref().is_none_or(|(k, _)| key < *k) {
                best = Some((key, node.id));
            }
        }
        match best {
            Some((_, node)) => Ok(node),
            None if eligible && short_on_cpu_only && !short_on_memory => Err(NoPlacement::InsufficientCpu),
            None if eligible => Err(NoPlacement::InsufficientMemory),
            None if too_old => Err(NoPlacement::AgentTooOld),
            None if in_pool => Err(NoPlacement::NoReadyNodes),
            None => Err(NoPlacement::NoNodesInPool),
        }
    }
}

/// Computes what to change. Deterministic for a given input and id source.
/// Placement of one database instance (database.md "Tiers, placement"):
/// ready and healthy nodes serving `pool` (a `system` node serves every
/// pool), memory and CPU fit against `used`, then the node with the most
/// free memory (spread). `Err` carries the reason code.
pub fn place_database(
    nodes: &[SchedNode],
    used: &HashMap<Uuid, (i64, i64)>,
    pool: Pool,
    cpu_millis: i64,
    memory_bytes: i64,
    exclude: &[Uuid],
) -> Result<Uuid, &'static str> {
    place_as(nodes, used, pool, cpu_millis, memory_bytes, Placed::Other, exclude)
}

/// [`place_database`] for an instance that counts by what it is ([`Share`]): `used` holds what
/// is placed as `placed_instances!` counts it; the node's own count is [`Share::on`] its pool.
pub fn place_as(
    nodes: &[SchedNode],
    used: &HashMap<Uuid, (i64, i64)>,
    pool: Pool,
    cpu_millis: i64,
    memory_bytes: i64,
    placed: Placed,
    exclude: &[Uuid],
) -> Result<Uuid, &'static str> {
    let fleet = Fleet::new(nodes, used.clone(), &[]);
    let probe = SchedWorkload {
        id: Uuid::nil(),
        name: String::new(),
        pool,
        replicas: 1,
        generation: 1,
        cpu_millis,
        memory_bytes,
        unschedulable_reason: None,
        host_network: false,
        egress_to: false,
    };
    let mut excluded = fleet;
    for id in exclude {
        excluded.nodes.remove(id);
    }
    excluded.place_as(&probe, None, Some(placed)).map_err(NoPlacement::code)
}

/// [`place_as`] for a container of a compose file: only a node whose agent knows what it may have,
/// and only `node` when its disks or the others of its app are there.
pub fn place_app(
    nodes: &[SchedNode],
    used: &HashMap<Uuid, (i64, i64)>,
    cpu_millis: i64,
    memory_bytes: i64,
    placed: Placed,
    node: Option<Uuid>,
) -> Result<Uuid, &'static str> {
    let there: Vec<&SchedNode> = nodes.iter().filter(|n| node.is_none_or(|id| n.id == id)).collect();
    let able: Vec<SchedNode> = there.iter().copied().filter(|n| n.knows_apps).cloned().collect();
    if able.is_empty() && there.iter().any(|n| n.accepts(Pool::Compute)) {
        return Err(NoPlacement::AgentTooOld.code());
    }
    place_as(&able, used, Pool::Compute, cpu_millis, memory_bytes, placed, &[])
}

/// A server with room for all containers of an app, `(cpu, memory)` of each: they find each other by
/// their names on one only. The one with the most free memory of those.
pub fn place_apps(
    nodes: &[SchedNode],
    used: &HashMap<Uuid, (i64, i64)>,
    each: &[(i64, i64)],
) -> Result<Uuid, &'static str> {
    let free = |n: &SchedNode| n.limits().1 - used.get(&n.id).map_or(0, |(_, memory)| *memory);
    let mut ready: Vec<&SchedNode> = nodes.iter().filter(|n| n.accepts(Pool::Compute)).collect();
    ready.sort_by_key(|n| (std::cmp::Reverse(free(n)), n.id));
    let mut why = None;
    for node in ready {
        let mut used = used.clone();
        let fits = each.iter().try_for_each(|&(cpu, memory)| {
            place_app(nodes, &used, cpu, memory, Placed::App, Some(node.id))?;
            let (cpu, memory) = Share::on(node.pool, Placed::App).count(cpu, memory);
            let entry = used.entry(node.id).or_insert((0, 0));
            *entry = (entry.0 + cpu, entry.1 + memory);
            Ok(())
        });
        match fits {
            Ok(()) => return Ok(node.id),
            Err(code) => why = why.or(Some(code)),
        }
    }
    Err(why.unwrap_or(NoPlacement::NoReadyNodes.code()))
}

/// The pool of `node` (`None`: not among `nodes`).
pub fn pool_of(nodes: &[SchedNode], node: Uuid) -> Option<Pool> {
    nodes.iter().find(|n| n.id == node).map(|n| n.pool)
}

/// The most CPU and memory one ready node of `pool` still has room for, each on its own
/// (`does_not_fit`'s `free`): on a single server exactly what is left.
pub fn most_free(nodes: &[SchedNode], used: &HashMap<Uuid, (i64, i64)>, pool: Pool) -> (i64, i64) {
    let free = most_room(nodes, used, pool);
    (free.cpu, free.memory)
}

/// What one ready node of `pool` still has: counted ([`Share`]), and the most memory one instance
/// may have by itself; `system` when that node is a `system` node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Room {
    pub cpu: i64,
    pub memory: i64,
    pub alone_memory: i64,
    pub system: bool,
    /// A ready node there starts the containers of a compose file.
    pub apps: bool,
}

impl Room {
    /// The pool whose [`Share`] applies there.
    pub fn pool(&self, pool: Pool) -> Pool {
        if self.system { Pool::System } else { pool }
    }
}

/// [`most_free`] with what one instance may have by itself (a single server: exactly its numbers).
pub fn most_room(nodes: &[SchedNode], used: &HashMap<Uuid, (i64, i64)>, pool: Pool) -> Room {
    nodes.iter().filter(|n| n.accepts(pool)).fold(Room::default(), |room, n| {
        let (used_cpu, used_memory) = used.get(&n.id).copied().unwrap_or((0, 0));
        let (cpu_limit, memory_limit) = n.limits();
        Room {
            cpu: room.cpu.max(cpu_limit - used_cpu),
            memory: room.memory.max(memory_limit - used_memory),
            alone_memory: room.alone_memory.max(memory_limit),
            system: room.system || n.pool == Pool::System,
            apps: room.apps || n.knows_apps,
        }
    })
}

pub fn plan(
    nodes: &[SchedNode],
    workloads: &[SchedWorkload],
    instances: &[SchedInstance],
    reserved: &[(Uuid, i64, i64)],
    now: OffsetDateTime,
    new_id: &mut dyn FnMut() -> Uuid,
) -> Plan {
    let mut out = Plan::default();
    let mut touched: BTreeSet<Uuid> = BTreeSet::new();
    let mut fleet = Fleet::new(nodes, HashMap::new(), workloads);
    let needs_egress_to: HashMap<Uuid, bool> = workloads.iter().map(|w| (w.id, w.egress_to)).collect();

    // Instances on down / removed nodes are gone, and an agent that went back refuses what it does
    // not know: delete them (re-placed below).
    let mut live: Vec<&SchedInstance> = Vec::new();
    for inst in instances {
        let stays = fleet.nodes.get(&inst.node_id).is_some_and(|n| {
            n.alive() && needs_egress_to.get(&inst.workload_id).is_some_and(|needs| !needs || n.knows_egress_to)
        });
        if stays {
            live.push(inst);
        } else {
            out.deletes.push(inst.id);
            touched.insert(inst.node_id);
        }
    }
    for inst in &live {
        fleet.add(Some(inst.workload_id), inst.node_id, inst.cpu_millis, inst.memory_bytes);
    }
    // Capacity held by database and app instances (placed by their controllers).
    for &(node, cpu, memory) in reserved {
        fleet.add(None, node, cpu, memory);
    }
    let live_ids: HashSet<Uuid> = live.iter().map(|i| i.id).collect();

    let mut sorted: Vec<&SchedWorkload> = workloads.iter().collect();
    sorted.sort_by_key(|w| w.id);
    for w in sorted {
        let mine: Vec<&SchedInstance> = live.iter().copied().filter(|i| i.workload_id == w.id).collect();
        let mut deleted: HashSet<Uuid> = HashSet::new();
        let mut delete = |fleet: &mut Fleet<'_>, out: &mut Plan, inst: &SchedInstance, deleted: &mut HashSet<Uuid>| {
            if deleted.insert(inst.id) {
                out.deletes.push(inst.id);
                touched.insert(inst.node_id);
                fleet.remove(Some(inst.workload_id), inst.node_id, inst.cpu_millis, inst.memory_bytes);
            }
        };

        // Retiring instances: finish or cancel the move.
        let mut active: Vec<&SchedInstance> = Vec::new();
        let mut in_flight = 0u32;
        for inst in &mine {
            match inst.replaced_by {
                None => active.push(inst),
                Some(replacement) => {
                    let successor = mine.iter().find(|i| i.id == replacement);
                    let expired = inst.retiring_since.is_none_or(|since| now - since >= MOVE_TIMEOUT);
                    match successor {
                        _ if w.replicas == 0 => delete(&mut fleet, &mut out, inst, &mut deleted),
                        None if !live_ids.contains(&replacement) => {
                            out.unretire.push(inst.id);
                            active.push(inst);
                        }
                        Some(next) if next.running => delete(&mut fleet, &mut out, inst, &mut deleted),
                        _ if expired => delete(&mut fleet, &mut out, inst, &mut deleted),
                        _ => in_flight += 1,
                    }
                }
            }
        }
        for inst in &active {
            fleet.adjust(w.id, inst.node_id, 1);
        }

        // Scale down: drop extras (draining nodes first, then not running,
        // then the most crowded node, then the newest).
        let wanted = usize::try_from(w.replicas).unwrap_or(usize::MAX);
        if active.len() > wanted {
            let mut ranked = active.clone();
            ranked.sort_by_key(|i| {
                let draining = fleet.nodes.get(&i.node_id).is_some_and(|n| n.status == NodeStatus::Draining);
                (!draining, i.running, std::cmp::Reverse(fleet.count(w.id, i.node_id)), std::cmp::Reverse(i.id))
            });
            for inst in ranked.into_iter().take(active.len() - wanted) {
                fleet.adjust(w.id, inst.node_id, -1);
                delete(&mut fleet, &mut out, inst, &mut deleted);
            }
            active.retain(|i| !deleted.contains(&i.id));
        }

        let mut failure: Option<NoPlacement> = None;
        let mut create = |fleet: &mut Fleet<'_>, out: &mut Plan, node: Uuid| -> Uuid {
            let id = new_id();
            out.creates.push(NewInstance { id, workload_id: w.id, node_id: node });
            touched.insert(node);
            fleet.add(Some(w.id), node, w.cpu_millis, w.memory_bytes);
            fleet.adjust(w.id, node, 1);
            id
        };

        // Drain: move instances off draining nodes, make-before-break.
        let mut count = active.len();
        for inst in active.clone() {
            let draining = fleet.nodes.get(&inst.node_id).is_some_and(|n| n.status == NodeStatus::Draining);
            if !draining {
                continue;
            }
            match fleet.place(w, Some(inst.node_id)) {
                Ok(node) => {
                    let id = create(&mut fleet, &mut out, node);
                    out.retire.push((inst.id, id));
                    fleet.adjust(w.id, inst.node_id, -1);
                    in_flight += 1;
                }
                Err(why) => failure = Some(why),
            }
        }

        // Scale up.
        while count < wanted {
            match fleet.place(w, None) {
                Ok(node) => {
                    create(&mut fleet, &mut out, node);
                    count += 1;
                }
                Err(why) => {
                    failure = Some(why);
                    break;
                }
            }
        }

        // Rolling update: one outdated instance at a time.
        if in_flight == 0 {
            let mut outdated: Vec<&&SchedInstance> = active
                .iter()
                .filter(|i| i.generation < w.generation && !out.retire.iter().any(|(old, _)| *old == i.id))
                .collect();
            outdated.sort_by_key(|i| (i.running, i.id));
            if let Some(old) = outdated.first() {
                match fleet.place(w, None) {
                    Ok(node) => {
                        let id = create(&mut fleet, &mut out, node);
                        out.retire.push((old.id, id));
                        fleet.adjust(w.id, old.node_id, -1);
                    }
                    Err(_) => {
                        // No room for a second copy: replace in place.
                        out.upgrades.push(old.id);
                        touched.insert(old.node_id);
                        fleet.add(
                            Some(w.id),
                            old.node_id,
                            w.cpu_millis - old.cpu_millis,
                            w.memory_bytes - old.memory_bytes,
                        );
                    }
                }
            }
        }

        // Missing replicas, or replacements a drain could not place.
        let reason = if count < wanted {
            Some(failure.unwrap_or(NoPlacement::InsufficientMemory).code().to_owned())
        } else {
            failure.map(|why| why.code().to_owned())
        };
        if reason != w.unschedulable_reason {
            out.reasons.push((w.id, reason));
        }
    }

    out.touched_nodes = touched.into_iter().collect();
    out
}

/// Result of one scheduler pass.
#[derive(Debug, Default)]
pub struct PassOutcome {
    /// Another replica held the lock; nothing was done.
    pub skipped: bool,
    pub plan: Plan,
    /// Generation bumps that were published.
    pub bumped: usize,
    /// The peer set changed but propagation was debounced.
    pub peers_pending: bool,
    /// Every node was bumped for a peer-set change.
    pub peers_propagated: bool,
}

/// One pass: plan + apply, operation deadlines, peer-set propagation.
pub async fn run_pass(state: &AppState, propagate_peers: bool) -> AppResult<PassOutcome> {
    let owed = state.fleet.peers_owed.swap(false, std::sync::atomic::Ordering::SeqCst);
    let outcome = pass_once(state, propagate_peers, owed).await;
    if owed && !outcome.as_ref().is_ok_and(|o| o.peers_propagated) {
        state.fleet.owe_peers();
    }
    outcome
}

async fn pass_once(state: &AppState, propagate_peers: bool, owed: bool) -> AppResult<PassOutcome> {
    let mut tx = state.db.begin().await?;
    let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_xact_lock($1)")
        .bind(repo::fleet::SCHEDULER_LOCK)
        .fetch_one(&mut *tx)
        .await?;
    if !locked {
        return Ok(PassOutcome { skipped: true, ..PassOutcome::default() });
    }
    let nodes = repo::workloads::load_sched_nodes(&mut tx).await?;
    let workloads = repo::workloads::load_sched_workloads(&mut tx).await?;
    let instances = repo::workloads::load_sched_instances(&mut tx).await?;
    let reserved = repo::workloads::load_database_usage(&mut tx).await?;
    let plan = plan(&nodes, &workloads, &instances, &reserved, OffsetDateTime::now_utc(), &mut Uuid::now_v7);
    // A plain read: the pass never writes the `fleet_state` row inside its
    // transaction (joins bump `peers_version` there after their commits).
    let (peers_version, peers_applied): (i64, i64) =
        sqlx::query_as("SELECT peers_version, peers_applied FROM fleet_state").fetch_one(&mut *tx).await?;
    let pending = peers_version != peers_applied || owed;
    lock_rows(&mut tx, &plan, &instances, pending && propagate_peers).await?;
    let mut touched: BTreeSet<Uuid> = repo::workloads::apply_plan(&mut tx, &plan).await?.into_iter().collect();
    touched.extend(repo::workloads::expire_operations(&mut tx).await?);

    let mut peers_pending = false;
    if pending {
        if propagate_peers {
            sqlx::query("UPDATE nodes SET generation = generation + 1, updated_at = now() WHERE status <> 'removed'")
                .execute(&mut *tx)
                .await?;
            repo::fleet::notify_everyone(&mut tx).await?;
            // Everyone was bumped already.
            touched.clear();
        } else {
            peers_pending = true;
        }
    }
    let touched: Vec<Uuid> = touched.into_iter().collect();
    let bumped = repo::fleet::bump_generations(&mut tx, &touched, false).await?;
    tx.commit().await?;
    state.fleet.hub.publish_all(&bumped);
    if pending && propagate_peers {
        // Recorded after the commit, in its own statement. If this fails or a
        // join bumped the version meanwhile, the next pass propagates again
        // (harmless: nodes re-read the same peers).
        let applied = sqlx::query("UPDATE fleet_state SET peers_applied = $1 WHERE peers_applied < $1")
            .bind(peers_version)
            .execute(&state.db)
            .await;
        if let Err(err) = applied {
            tracing::warn!(error = %err, "recording the propagated peer-set version failed");
        }
        crate::fleet::hub::resync(state).await;
    }
    if !plan.is_empty() {
        tracing::info!(
            created = plan.creates.len(),
            deleted = plan.deletes.len(),
            moving = plan.retire.len(),
            upgraded = plan.upgrades.len(),
            "scheduler applied changes"
        );
    }
    Ok(PassOutcome {
        skipped: false,
        plan,
        bumped: bumped.len(),
        peers_pending,
        peers_propagated: pending && propagate_peers,
    })
}

/// Takes, in the fleet's lock order (see [`repo::fleet::lock_nodes`]), the
/// workload and node rows of everything the pass is about to write: workloads
/// that get instances or a new `unschedulable_reason`, then the nodes of every
/// instance and expiring operation it changes (all nodes when the peer set is
/// propagated). Without this, a pass that deletes an instance and then bumps
/// its node deadlocks with that node's report, which locks the node and then
/// updates the instance.
async fn lock_rows(
    tx: &mut sqlx::PgConnection,
    plan: &Plan,
    instances: &[SchedInstance],
    all_nodes: bool,
) -> AppResult<()> {
    let workloads: BTreeSet<Uuid> =
        plan.creates.iter().map(|c| c.workload_id).chain(plan.reasons.iter().map(|(id, _)| *id)).collect();
    repo::workloads::lock_many(tx, &workloads.into_iter().collect::<Vec<_>>()).await?;
    if all_nodes {
        repo::fleet::lock_all_nodes(tx).await?;
        return Ok(());
    }
    let node_of: HashMap<Uuid, Uuid> = instances.iter().map(|i| (i.id, i.node_id)).collect();
    let mut nodes: BTreeSet<Uuid> = plan.touched_nodes.iter().copied().collect();
    nodes.extend(plan.creates.iter().map(|c| c.node_id));
    nodes.extend(
        plan.deletes
            .iter()
            .chain(&plan.unretire)
            .chain(plan.retire.iter().map(|(old, _)| old))
            .chain(&plan.upgrades)
            .filter_map(|id| node_of.get(id).copied()),
    );
    nodes.extend(repo::workloads::expiring_operation_nodes(tx).await?);
    repo::fleet::lock_nodes(tx, &nodes.into_iter().collect::<Vec<_>>()).await?;
    Ok(())
}

/// Scheduler loop: a pass on every kick (NOTIFY `oxarium_sched`, local
/// changes) and every 5 s. Runs until aborted.
pub async fn run(state: AppState) {
    let mut last_peers = Instant::now().checked_sub(PEERS_DEBOUNCE).unwrap_or_else(Instant::now);
    // A replica that crashed between a join's commit and its peer-set bump
    // owes that propagation: every replica propagates once at start.
    state.fleet.owe_peers();
    // The deployment controller's next timer (a health deadline, a drain).
    let mut compute_timer: Option<Duration> = None;
    let gate = crate::http::inflight::PassGate::default();
    loop {
        tokio::select! {
            () = state.fleet.scheduler_kick.notified() => {}
            () = tokio::time::sleep(compute_timer.map_or(PERIOD, |t| t.min(PERIOD))) => {}
        }
        // Coalesce bursts of kicks.
        tokio::time::sleep(Duration::from_millis(20)).await;
        if gate.defer(&state.db, "scheduler pass deferred") {
            tokio::time::sleep(Duration::from_secs(1)).await;
            state.fleet.kick_scheduler();
            continue;
        }
        let propagate = last_peers.elapsed() >= PEERS_DEBOUNCE;
        // Each pass in a background turn of its own (`turns.rs`); the sleeps
        // below are outside them.
        // Databases first: their placements count in the container pass.
        if state.config.databases.enabled() {
            let databases = {
                let _turn = state.turns.take("database controller pass").await;
                crate::db::controller::run_pass(&state).await
            };
            match databases {
                Ok(true) => state.fleet.kick_scheduler(),
                Ok(false) => {}
                Err(err) if crate::http::inflight::starved(&err, "database controller pass") => {}
                Err(err) => tracing::warn!(error = ?err, "database controller pass failed"),
            }
        }
        let placed = {
            let _turn = state.turns.take("scheduler pass").await;
            run_pass(&state, propagate).await
        };
        match placed {
            Ok(outcome) if outcome.skipped => {
                // Another replica is mid-pass; look again shortly.
                tokio::time::sleep(Duration::from_millis(250)).await;
                state.fleet.kick_scheduler();
            }
            Ok(outcome) => {
                if propagate {
                    last_peers = Instant::now();
                }
                if outcome.peers_pending {
                    let state = state.clone();
                    let wait = PEERS_DEBOUNCE.saturating_sub(last_peers.elapsed());
                    tokio::spawn(async move {
                        tokio::time::sleep(wait).await;
                        state.fleet.kick_scheduler();
                    });
                }
            }
            Err(err) => {
                if !crate::http::inflight::starved(&err, "scheduler pass") {
                    tracing::warn!(error = %err, "scheduler pass failed");
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        // Deployments last: they see the routers the pass above just placed.
        if state.config.compute.enabled() {
            let deployments = {
                let _turn = state.turns.take("deployment controller pass").await;
                crate::compute::controller::run_pass(&state).await
            };
            match deployments {
                Ok(pass) => {
                    if pass.more {
                        state.fleet.kick_scheduler();
                    }
                    compute_timer = pass.next;
                }
                Err(err) => {
                    if !crate::http::inflight::starved(&err, "deployment controller pass") {
                        tracing::warn!(error = ?err, "deployment controller pass failed");
                    }
                    compute_timer = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: i64 = 1024 * 1024 * 1024;

    fn ids() -> impl FnMut() -> Uuid {
        let mut n = 0u128;
        move || {
            n += 1;
            Uuid::from_u128(0xffff_0000 + n)
        }
    }

    /// A server with this much memory, whose agent does not say what containers may hold together.
    fn node(n: u128, pool: Pool, cpu: i64, memory: i64) -> SchedNode {
        let memory = memory - pool.reserve_bytes();
        SchedNode {
            id: Uuid::from_u128(n),
            pool,
            status: NodeStatus::Ready,
            health: NodeHealth::Healthy,
            cpu_millis: cpu,
            memory_bytes: memory,
            most_cpu_millis: cpu,
            most_memory_bytes: memory,
            knows_egress_to: true,
            knows_apps: true,
        }
    }

    fn workload(n: u128, pool: Pool, replicas: u32, memory: i64) -> SchedWorkload {
        SchedWorkload {
            id: Uuid::from_u128(0x1000 + n),
            name: format!("w{n}"),
            pool,
            replicas,
            generation: 1,
            cpu_millis: 100,
            memory_bytes: memory,
            unschedulable_reason: None,
            host_network: false,
            egress_to: false,
        }
    }

    fn instance(id: Uuid, w: &SchedWorkload, node: &SchedNode, running: bool) -> SchedInstance {
        SchedInstance {
            id,
            workload_id: w.id,
            node_id: node.id,
            generation: w.generation,
            cpu_millis: w.cpu_millis,
            memory_bytes: w.memory_bytes,
            running,
            replaced_by: None,
            retiring_since: None,
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap_or(OffsetDateTime::UNIX_EPOCH)
    }

    /// Applies a plan to the inputs (what the database would hold next).
    fn apply(instances: &[SchedInstance], workloads: &[SchedWorkload], plan: &Plan) -> Vec<SchedInstance> {
        let mut next: Vec<SchedInstance> =
            instances.iter().filter(|i| !plan.deletes.contains(&i.id)).cloned().collect();
        for i in &mut next {
            if plan.unretire.contains(&i.id) {
                i.replaced_by = None;
                i.retiring_since = None;
            }
            if let Some((_, new)) = plan.retire.iter().find(|(old, _)| *old == i.id) {
                i.replaced_by = Some(*new);
                i.retiring_since = Some(now());
            }
        }
        for c in &plan.creates {
            let Some(w) = workloads.iter().find(|w| w.id == c.workload_id) else { continue };
            next.push(SchedInstance {
                id: c.id,
                workload_id: w.id,
                node_id: c.node_id,
                generation: w.generation,
                cpu_millis: w.cpu_millis,
                memory_bytes: w.memory_bytes,
                running: false,
                replaced_by: None,
                retiring_since: None,
            });
        }
        next
    }

    /// The containers of an app find each other by their names on one server only, and only an agent that
    /// knows them can start them.
    #[test]
    fn an_app_has_one_server() {
        let id = Uuid::from_u128;
        let mut nodes = vec![node(1, Pool::System, 4000, 4 * GIB), node(2, Pool::System, 4000, 2 * GIB)];
        let (none, two) = (HashMap::new(), [(250, GIB); 2]);
        assert_eq!(place_apps(&nodes, &none, &two), Ok(id(1)), "the one with the most free memory");
        let taken = HashMap::from([(id(1), (0, 3 * GIB))]);
        assert_eq!(place_apps(&nodes, &taken, &two), Ok(id(2)));
        // Each one fits by itself, and all of them nowhere.
        let one = |node| place_app(&nodes, &none, 250, GIB, Placed::App, node);
        assert_eq!((one(None), one(Some(id(2)))), (Ok(id(1)), Ok(id(2))));
        assert_eq!(place_apps(&nodes, &none, &[(250, GIB); 9]), Err("insufficient_memory"));
        assert_eq!(place_apps(&nodes, &none, &[(4000, 64 << 20); 9]), Err("insufficient_cpu"));

        nodes[0].knows_apps = false;
        assert_eq!(place_apps(&nodes, &none, &two), Ok(id(2)));
        assert_eq!(place_app(&nodes, &none, 250, GIB, Placed::App, Some(id(1))), Err("agent_too_old"));
        nodes[1].knows_apps = false;
        assert_eq!(place_apps(&nodes, &none, &two), Err("agent_too_old"));
        assert_eq!(place_apps(&[], &none, &two), Err("no_ready_nodes"));
    }

    #[test]
    fn spreads_and_is_deterministic() {
        let nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB), node(2, Pool::Compute, 4000, 8 * GIB)];
        let w = vec![workload(1, Pool::Compute, 3, GIB)];
        let a = plan(&nodes, &w, &[], &[], now(), &mut ids());
        let b = plan(&nodes, &w, &[], &[], now(), &mut ids());
        assert_eq!(a, b);
        assert_eq!(a.creates.len(), 3);
        let on = |n: u128| a.creates.iter().filter(|c| c.node_id == Uuid::from_u128(n)).count();
        assert_eq!((on(1), on(2)), (2, 1));
        assert_eq!(a.touched_nodes, vec![Uuid::from_u128(1), Uuid::from_u128(2)]);
        // Stable afterwards.
        let next = apply(&[], &w, &a);
        assert!(plan(&nodes, &w, &next, &[], now(), &mut ids()).is_empty());
    }

    #[test]
    fn eligibility_and_pools() {
        let mut nodes = vec![
            node(1, Pool::Compute, 4000, 8 * GIB),
            node(2, Pool::Edge, 4000, 8 * GIB),
            node(3, Pool::System, 4000, 8 * GIB),
        ];
        nodes[0].status = NodeStatus::Cordoned;
        let w = vec![workload(1, Pool::Compute, 1, GIB)];
        let p = plan(&nodes, &w, &[], &[], now(), &mut ids());
        // Cordoned compute node is skipped; the system node accepts any pool.
        assert_eq!(p.creates.iter().map(|c| c.node_id).collect::<Vec<_>>(), vec![Uuid::from_u128(3)]);
        nodes[2].health = NodeHealth::Suspect;
        let p = plan(&nodes, &w, &[], &[], now(), &mut ids());
        assert!(p.creates.is_empty());
        assert_eq!(p.reasons, vec![(w[0].id, Some("no_ready_nodes".into()))]);
        let p = plan(&nodes[..2], &[workload(2, Pool::DbPaid, 1, GIB)], &[], &[], now(), &mut ids());
        assert_eq!(p.reasons[0].1.as_deref(), Some("no_nodes_in_pool"));
    }

    /// An agent that does not know `egress_to` gets no workload with it, however much room its
    /// node has; every other workload goes there as before.
    #[test]
    fn egress_to_needs_an_agent_that_knows_it() {
        let mut nodes = vec![node(1, Pool::Edge, 4000, 16 * GIB), node(2, Pool::Edge, 4000, 8 * GIB)];
        nodes[0].knows_egress_to = false;
        let mut w = vec![workload(1, Pool::Edge, 1, GIB), workload(2, Pool::Edge, 1, GIB)];
        w[0].egress_to = true;
        let p = plan(&nodes, &w, &[], &[], now(), &mut ids());
        let placed = |w: &SchedWorkload| p.creates.iter().find(|c| c.workload_id == w.id).map(|c| c.node_id);
        assert_eq!(placed(&w[0]), Some(nodes[1].id));
        assert_eq!(placed(&w[1]), Some(nodes[0].id), "most free memory");
        assert!(p.reasons.is_empty());

        // Only the older one: not placed, and the reason names it. Two replicas share the newer one.
        let p = plan(&nodes[..1], &w[..1], &[], &[], now(), &mut ids());
        assert!(p.creates.is_empty());
        assert_eq!(p.reasons, vec![(w[0].id, Some("agent_too_old".into()))]);
        w[0].replicas = 2;
        let p = plan(&nodes, &w[..1], &[], &[], now(), &mut ids());
        assert_eq!(p.creates.iter().map(|c| c.node_id).collect::<Vec<_>>(), vec![nodes[1].id; 2]);

        // Room is the reason once an agent knows it; no ready node at all stays that.
        let small = vec![nodes[0].clone(), node(3, Pool::Edge, 4000, GIB / 2)];
        assert_eq!(
            plan(&small, &w[..1], &[], &[], now(), &mut ids()).reasons[0].1.as_deref(),
            Some("insufficient_memory")
        );
        nodes[0].health = NodeHealth::Suspect;
        assert_eq!(
            plan(&nodes[..1], &w[..1], &[], &[], now(), &mut ids()).reasons[0].1.as_deref(),
            Some("no_ready_nodes")
        );
    }

    /// A node whose agent went back to one that does not know `egress_to` loses the instance to one
    /// that does; its other instances stay.
    #[test]
    fn an_agent_that_went_back_loses_the_instance() {
        let mut nodes = vec![node(1, Pool::Edge, 4000, 8 * GIB), node(2, Pool::Edge, 4000, 8 * GIB)];
        let mut w = vec![workload(1, Pool::Edge, 1, GIB), workload(2, Pool::Edge, 1, GIB)];
        w[0].egress_to = true;
        let current = vec![
            instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true),
            instance(Uuid::from_u128(0xa2), &w[1], &nodes[0], true),
        ];
        assert!(plan(&nodes, &w, &current, &[], now(), &mut ids()).is_empty());
        nodes[0].knows_egress_to = false;
        let p = plan(&nodes, &w, &current, &[], now(), &mut ids());
        assert_eq!(p.deletes, vec![current[0].id]);
        assert_eq!(
            p.creates.iter().map(|c| (c.workload_id, c.node_id)).collect::<Vec<_>>(),
            vec![(w[0].id, nodes[1].id)]
        );
        assert_eq!(p.touched_nodes, vec![nodes[0].id, nodes[1].id]);
    }

    #[test]
    fn memory_fit_and_overcommit() {
        let nodes = vec![node(1, Pool::Edge, 64_000, 4 * GIB)];
        let w = vec![workload(1, Pool::Edge, 5, GIB)];
        let p = plan(&nodes, &w, &[], &[], now(), &mut ids());
        assert_eq!(p.creates.len(), 4);
        assert_eq!(p.reasons[0].1.as_deref(), Some("insufficient_memory"));
        let mut cpu_bound = workload(2, Pool::Edge, 2, GIB);
        cpu_bound.cpu_millis = 40_000;
        let p = plan(&nodes, &[cpu_bound], &[], &[], now(), &mut ids());
        assert_eq!((p.creates.len(), p.reasons[0].1.as_deref()), (1, Some("insufficient_cpu")));

        let db = vec![node(1, Pool::DbFree, 64_000, 4 * GIB)];
        let w = vec![workload(1, Pool::DbFree, 20, GIB)];
        let p = plan(&db, &w, &[], &[], now(), &mut ids());
        assert_eq!(p.creates.len(), 16, "db-free overcommits memory 4x");

        let compute = vec![node(1, Pool::Compute, 64_000, 4 * GIB)];
        let w = vec![workload(1, Pool::Compute, 20, GIB)];
        let p = plan(&compute, &w, &[], &[], now(), &mut ids());
        assert_eq!(p.creates.len(), 8, "compute overcommits memory 2x");

        let cpu = vec![node(1, Pool::Compute, 250, 64 * GIB)];
        let w = vec![workload(1, Pool::Compute, 3, GIB)];
        assert_eq!(plan(&cpu, &w, &[], &[], now(), &mut ids()).creates.len(), 2, "CPU is never overcommitted");
    }

    /// One that has got smaller takes nothing new, and nobody who had a place there loses it: neither for what the others
    /// count, nor because one alone is larger than the server is now.
    #[test]
    fn a_server_that_has_got_smaller_keeps_a_place_for_what_had_one() {
        const MIB: i64 = 1 << 20;
        let mut server = node(1, Pool::System, 4000, 4 * GIB);
        let same = [server.clone()];
        assert!(matches!(servers_for(&same, true), Cow::Borrowed(_)));
        (server.cpu_millis, server.memory_bytes) = (1000, GIB - SYSTEM_RESERVE_BYTES);
        let server = [server];
        let place = |had_one: bool, used: (i64, i64), cpu: i64, memory: i64| {
            let used = HashMap::from([(server[0].id, used)]);
            place_as(&servers_for(&server, had_one), &used, Pool::Compute, cpu, memory, Placed::App, &[])
        };
        let (full, there) = ((1000, 2 * GIB), Ok(server[0].id));
        assert_eq!(place(false, full, 250, 64 * MIB), Err("insufficient_memory"));
        assert_eq!(place(true, full, 250, 64 * MIB), there);
        assert_eq!(place(false, (6000, 0), 250, 64 * MIB), Err("insufficient_cpu"));
        assert_eq!(place(true, (6000, 0), 250, 64 * MIB), there);
        assert_eq!(place(false, (0, 0), 250, GIB), Err("insufficient_memory"), "by itself, whole");
        assert_eq!(place(true, (0, 0), 250, GIB), there);
        // By what the server had, and not by more.
        assert_eq!(place(true, full, 250, 4 * GIB), Err("insufficient_memory"));
        assert_eq!(place(true, (15_900, 0), 250, 64 * MIB), Err("insufficient_cpu"));
        // For an app too, whose containers go to one server together.
        let app = |had_one| place_apps(&servers_for(&server, had_one), &HashMap::new(), &[(250, GIB); 2]);
        assert_eq!((app(false), app(true)), (Err("insufficient_memory"), there));
        // What it has now is what there is to say of it.
        assert_eq!(most_room(&server, &HashMap::new(), Pool::Compute).memory, 768 * MIB);
    }

    /// A one-server install keeps memory for the platform: a database cannot take
    /// all of a 1 GiB server, and what apps hold there counts against it.
    #[test]
    fn system_node_keeps_the_platform_reserve() {
        const MIB: i64 = 1 << 20;
        let one = vec![node(1, Pool::System, 2000, GIB)];
        let none = HashMap::new();
        assert_eq!(place_database(&one, &none, Pool::DbPaid, 250, 900 * MIB, &[]), Err("insufficient_memory"));
        assert_eq!(place_database(&one, &none, Pool::DbFree, 250, 900 * MIB, &[]), Err("insufficient_memory"));
        assert!(place_database(&one, &none, Pool::DbPaid, 250, 768 * MIB, &[]).is_ok());
        // An app of 256 MiB already there: 768 MiB no longer fits, 512 does.
        let app = HashMap::from([(Uuid::from_u128(1), (250, 256 * MIB))]);
        assert_eq!(place_database(&one, &app, Pool::DbPaid, 250, 768 * MIB, &[]), Err("insufficient_memory"));
        assert!(place_database(&one, &app, Pool::DbPaid, 250, 512 * MIB, &[]).is_ok());
        // Other pools have no reserve.
        let compute = vec![node(1, Pool::DbPaid, 2000, GIB)];
        assert!(place_database(&compute, &none, Pool::DbPaid, 250, GIB, &[]).is_ok());
    }

    /// What an instance counts: on a `system` node by what it is, elsewhere whole; integer division.
    #[test]
    fn what_an_instance_counts() {
        use serde_json::json;
        let app = json!({ "service": { "kind": "web" }, "sleep_after_s": null });
        let sleeping_app = json!({ "service": { "kind": "web" }, "sleep_after_s": 1800 });
        let db = json!({ "database_id": "d", "sleep_after_s": 3600 });
        let never = json!({ "database_id": "d", "sleep_after_s": null });
        let cases = [
            ("container", None, &sleeping_app, Share::Quarter),
            ("container", None, &app, Share::Half),
            ("postgres", None, &db, Share::Quarter),
            ("postgres", None, &never, Share::Whole),
            ("build", None, &sleeping_app, Share::Nothing),
            ("container", Some("http-router"), &app, Share::Nothing),
            ("container", Some("db-router"), &never, Share::Nothing),
            ("container", Some("analytics"), &never, Share::Whole),
        ];
        for (kind, workload, spec, share) in cases {
            assert_eq!(Share::of_instance(Pool::System, kind, workload, spec), share, "{kind} {workload:?} {spec}");
            for pool in [Pool::Compute, Pool::DbFree, Pool::DbPaid, Pool::Edge, Pool::Builder] {
                assert_eq!(Share::of_instance(pool, kind, workload, spec), Share::Whole, "{pool:?}");
            }
        }
        // No app is refused because of a sandbox, wherever it runs.
        for pool in [Pool::System, Pool::Compute] {
            assert_eq!(Share::of_instance(pool, "sandbox", None, &json!({})), Share::Nothing, "{pool:?}");
        }
        assert_eq!(Share::Quarter.count(250, 128 << 20), (62, 32 << 20));
        assert_eq!(Share::Half.count(251, 3), (125, 1));
        assert_eq!(Share::Nothing.count(250, 128), (0, 0));
        // The largest limit whose count still fits, and one more does not.
        for share in [Share::Quarter, Share::Half, Share::Whole] {
            let most = share.largest(1000);
            assert!(share.count(0, most).1 <= 1000 && share.count(0, most + 1).1 > 1000, "{share:?}");
        }
    }

    /// The promise of fleet-protocol.md "Fit on a `system` node": on 990 872 KiB and one vCPU the
    /// Workspace DB, eight projects with a database and an app each (128 MiB, 250 millicores, all
    /// may sleep) and the second instance of one app during a deployment. By itself an instance
    /// still needs its whole memory: a 900 MiB database stays refused, even though it may sleep.
    /// All of it also where the agent holds the containers together to what the server can spare.
    #[test]
    fn a_one_gigabyte_server_holds_eight_projects_that_may_sleep() {
        let server = node(1, Pool::System, 1000, 990_872 * 1024);
        eight_projects_that_may_sleep(&server);
        eight_projects_that_may_sleep(&SchedNode { memory_bytes: 587 << 20, ..server });
    }

    fn eight_projects_that_may_sleep(server: &SchedNode) {
        const MIB: i64 = 1 << 20;
        let server = std::slice::from_ref(server);
        let mut used: HashMap<Uuid, (i64, i64)> = HashMap::new();
        let take = |used: &mut HashMap<Uuid, (i64, i64)>, pool: Pool, cpu: i64, memory: i64, what: Placed| {
            let placed = place_as(server, used, pool, cpu, memory, what, &[]);
            if let Ok(node) = placed {
                let (cpu, memory) = Share::on(Pool::System, what).count(cpu, memory);
                let entry = used.entry(node).or_insert((0, 0));
                entry.0 += cpu;
                entry.1 += memory;
            }
            placed.is_ok()
        };
        assert!(take(&mut used, Pool::DbFree, 250, 128 * MIB, Placed::Sleeps), "the Workspace DB");
        for project in 1..=8 {
            assert!(take(&mut used, Pool::DbFree, 250, 128 * MIB, Placed::Sleeps), "project {project}'s database");
            assert!(take(&mut used, Pool::Compute, 250, 128 * MIB, Placed::Sleeps), "project {project}'s app");
        }
        assert!(take(&mut used, Pool::Compute, 250, 128 * MIB, Placed::Sleeps), "a second instance while deployed");
        assert_eq!(used[&server[0].id], (18 * 62, 18 * 32 * MIB));
        assert_eq!(
            place_as(server, &HashMap::new(), Pool::DbFree, 250, 900 * MIB, Placed::Sleeps, &[]),
            Err("insufficient_memory"),
            "by itself"
        );
        // What is left, counted, and what one instance may have by itself.
        let room = most_room(server, &used, Pool::DbFree);
        assert_eq!(room.memory, server[0].memory_bytes - 18 * 32 * MIB);
        assert_eq!(room.alone_memory, server[0].memory_bytes);
        assert!(room.system);
    }

    /// A mixed server: a database that never sleeps counts whole (its size is a guarantee), an app
    /// that never sleeps half; and the other pools count limits whole, as before.
    #[test]
    fn a_database_that_never_sleeps_counts_whole_and_other_pools_are_unchanged() {
        const MIB: i64 = 1 << 20;
        let server = vec![node(1, Pool::System, 1000, 990_872 * 1024)];
        let none = HashMap::new();
        // 711 MiB placeable: a 512 MiB database that never sleeps fits alone ...
        assert!(place_as(&server, &none, Pool::DbFree, 250, 512 * MIB, Placed::Other, &[]).is_ok());
        // ... but not beside an app of 512 MiB that never sleeps (256 counted), while one that
        // sleeps (128 counted) leaves room.
        let app_awake = HashMap::from([(server[0].id, (125, 256 * MIB))]);
        let app_asleep = HashMap::from([(server[0].id, (62, 128 * MIB))]);
        assert_eq!(
            place_as(&server, &app_awake, Pool::DbFree, 250, 512 * MIB, Placed::Other, &[]),
            Err("insufficient_memory")
        );
        assert!(place_as(&server, &app_asleep, Pool::DbFree, 250, 512 * MIB, Placed::Other, &[]).is_ok());
        // Other pools: whole, with their overcommit, whatever the instance is.
        for pool in [Pool::DbFree, Pool::Compute, Pool::DbPaid] {
            let nodes = vec![node(2, pool, 1000, GIB)];
            let (_, memory) = nodes[0].limits();
            for what in [Placed::Sleeps, Placed::App, Placed::Other] {
                assert!(place_as(&nodes, &none, pool, 250, memory, what, &[]).is_ok(), "{pool:?} {what:?}");
                let full = HashMap::from([(nodes[0].id, (0, memory - MIB))]);
                assert_eq!(
                    place_as(&nodes, &full, pool, 250, 2 * MIB, what, &[]),
                    Err("insufficient_memory"),
                    "{pool:?} {what:?}"
                );
            }
        }
    }

    /// A fresh server with 1 GB and one vCPU (fleet-protocol.md "Fit on a `system` node"): the
    /// reserve holds the routers, so the Workspace DB, a project with its database and one app,
    /// and that app's second instance during a deployment all get a place. A paid 512 MiB database
    /// does not. On an `edge` and a `compute` node the routers count.
    #[test]
    fn a_one_gigabyte_server_runs_an_app_with_a_database() {
        const MIB: i64 = 1 << 20;
        let server = vec![node(1, Pool::System, 1000, 990_872 * 1024)];
        let router = |n: u128, name: &str| {
            let mut w = workload(n, Pool::Edge, 1, 256 * MIB);
            w.name = name.to_owned();
            w.cpu_millis = 500;
            w
        };
        let routers = vec![router(1, crate::db::ROUTER_WORKLOAD), router(2, crate::compute::ROUTER_WORKLOAD)];
        assert!(routers.iter().all(|w| is_builtin_router(&w.name)));
        let p = plan(&server, &routers, &[], &[], now(), &mut ids());
        assert_eq!(p.creates.len(), 2, "{p:?}");
        assert!(p.reasons.is_empty(), "{p:?}");
        // What `placed_instances` answers for them there: nothing. Then the rest, one by one.
        let mut used: HashMap<Uuid, (i64, i64)> = HashMap::new();
        let mut take = |pool: Pool, cpu: i64, memory: i64| {
            let placed = place_database(&server, &used, pool, cpu, memory, &[]);
            if let Ok(node) = placed {
                let entry = used.entry(node).or_insert((0, 0));
                entry.0 += cpu;
                entry.1 += memory;
            }
            placed.is_ok()
        };
        assert!(take(Pool::DbFree, 250, 128 * MIB), "the Workspace DB");
        assert!(take(Pool::DbFree, 250, 128 * MIB), "the project's database");
        assert!(take(Pool::Compute, 250, 128 * MIB), "the app");
        assert!(take(Pool::Compute, 250, 128 * MIB), "its second instance during a deployment");
        assert!(!take(Pool::DbPaid, 1000, 512 * MIB), "a paid 512 MiB database");
        // An existing router instance there costs nothing, and a router always has its place.
        let current = [
            instance(Uuid::from_u128(0xa1), &routers[0], &server[0], true),
            instance(Uuid::from_u128(0xa2), &routers[1], &server[0], true),
        ];
        let full = [(server[0].id, 4000, 700 * MIB)];
        assert!(plan(&server, &routers, &current, &full, now(), &mut ids()).is_empty());

        // Two servers that are not `system`: there the routers count.
        let pair = vec![node(2, Pool::Edge, 1000, 990_872 * 1024), node(3, Pool::Compute, 1000, 990_872 * 1024)];
        let p = plan(&pair, &routers, &[], &[], now(), &mut ids());
        assert!(p.creates.iter().all(|c| c.node_id == pair[0].id) && p.creates.len() == 2, "{p:?}");
        let placed = apply(&[], &routers, &p);
        let mut more = routers.clone();
        more.push(workload(3, Pool::Edge, 1, 64 * MIB));
        let p = plan(&pair, &more, &placed, &[], now(), &mut ids());
        assert_eq!(p.reasons, vec![(more[2].id, Some("insufficient_cpu".to_owned()))], "{p:?}");
        let used = HashMap::new();
        assert!(place_database(&pair, &used, Pool::Compute, 250, 128 * MIB, &[]).is_ok(), "the app's node");
    }

    #[test]
    fn down_node_reschedules() {
        let mut nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB), node(2, Pool::Compute, 4000, 8 * GIB)];
        let w = vec![workload(1, Pool::Compute, 2, GIB)];
        let current = vec![
            instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true),
            instance(Uuid::from_u128(0xa2), &w[0], &nodes[1], true),
        ];
        nodes[0].health = NodeHealth::Down;
        let p = plan(&nodes, &w, &current, &[], now(), &mut ids());
        assert_eq!(p.deletes, vec![Uuid::from_u128(0xa1)]);
        assert_eq!(p.creates.len(), 1);
        assert_eq!(p.creates[0].node_id, Uuid::from_u128(2));
        assert_eq!(p.touched_nodes, vec![Uuid::from_u128(1), Uuid::from_u128(2)]);
    }

    #[test]
    fn drain_is_make_before_break() {
        let mut nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB), node(2, Pool::Compute, 4000, 8 * GIB)];
        let w = vec![workload(1, Pool::Compute, 1, GIB)];
        let old = instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true);
        nodes[0].status = NodeStatus::Draining;
        let p = plan(&nodes, &w, std::slice::from_ref(&old), &[], now(), &mut ids());
        assert!(p.deletes.is_empty());
        assert_eq!(p.creates.len(), 1);
        assert_eq!(p.retire, vec![(old.id, p.creates[0].id)]);
        // Replacement not running yet: nothing changes.
        let mut next = apply(std::slice::from_ref(&old), &w, &p);
        assert!(plan(&nodes, &w, &next, &[], now(), &mut ids()).is_empty());
        // Replacement runs: the old one goes.
        for i in &mut next {
            if i.id != old.id {
                i.running = true;
            }
        }
        let p2 = plan(&nodes, &w, &next, &[], now(), &mut ids());
        assert_eq!(p2.deletes, vec![old.id]);
        // Or after 60 s even if it never runs.
        for i in &mut next {
            i.running = false;
        }
        let later = now() + MOVE_TIMEOUT;
        assert_eq!(plan(&nodes, &w, &next, &[], later, &mut ids()).deletes, vec![old.id]);
    }

    #[test]
    fn drain_without_room_keeps_instance_and_reports() {
        let mut nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB)];
        let w = vec![workload(1, Pool::Compute, 1, GIB)];
        let old = instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true);
        nodes[0].status = NodeStatus::Draining;
        let p = plan(&nodes, &w, &[old], &[], now(), &mut ids());
        assert!(p.deletes.is_empty() && p.creates.is_empty());
        assert_eq!(p.reasons[0].1.as_deref(), Some("no_ready_nodes"));
    }

    #[test]
    fn rolling_update_one_at_a_time() {
        let nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB), node(2, Pool::Compute, 4000, 8 * GIB)];
        let mut w = vec![workload(1, Pool::Compute, 2, GIB)];
        let current = vec![
            instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true),
            instance(Uuid::from_u128(0xa2), &w[0], &nodes[1], true),
        ];
        w[0].generation = 2;
        let p = plan(&nodes, &w, &current, &[], now(), &mut ids());
        assert_eq!(p.creates.len(), 1);
        assert_eq!(p.retire.len(), 1);
        let next = apply(&current, &w, &p);
        // In flight: the second instance waits.
        assert!(plan(&nodes, &w, &next, &[], now(), &mut ids()).creates.is_empty());
    }

    #[test]
    fn scale_down_prefers_not_running() {
        let nodes = vec![node(1, Pool::Compute, 4000, 8 * GIB), node(2, Pool::Compute, 4000, 8 * GIB)];
        let mut w = vec![workload(1, Pool::Compute, 2, GIB)];
        let current = vec![
            instance(Uuid::from_u128(0xa1), &w[0], &nodes[0], true),
            instance(Uuid::from_u128(0xa2), &w[0], &nodes[1], false),
        ];
        w[0].replicas = 1;
        assert_eq!(plan(&nodes, &w, &current, &[], now(), &mut ids()).deletes, vec![Uuid::from_u128(0xa2)]);
        w[0].replicas = 0;
        assert_eq!(plan(&nodes, &w, &current, &[], now(), &mut ids()).deletes.len(), 2);
    }
}
