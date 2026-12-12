//! The release state machine (compute.md "Release (DP-08)"), free of I/O.
//!
//! Services start in rank order (workers and cron, then api, then web): the
//! new instance set of a rank is placed next to the old one and must become
//! healthy before the next rank starts. Only when every service is healthy
//! are the routes switched, all in one routes generation; until then a
//! failure removes every new instance and the old ones keep serving.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::domain::ServiceKind;

/// Old instances keep their in-flight requests this long after the switch.
pub const DRAIN: Duration = Duration::seconds(30);
/// On top of `health.start_timeout_s`: the agent has to fetch its desired
/// state and pull the image before the container's own start timeout runs.
pub const PLACEMENT_GRACE: Duration = Duration::seconds(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Pending,
    Starting,
    Healthy,
}

impl Phase {
    pub fn parse(text: &str) -> Self {
        match text {
            "starting" => Phase::Starting,
            "healthy" => Phase::Healthy,
            _ => Phase::Pending,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Pending => "pending",
            Phase::Starting => "starting",
            Phase::Healthy => "healthy",
        }
    }
}

/// What a new instance's last report says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observed {
    /// Not reported for its generation yet, starting, or not healthy yet.
    Waiting,
    Ready,
    Failed {
        message: Option<String>,
    },
}

/// Reads an instance report for the health gate. `current`: the report is
/// about the instance's current generation.
pub fn observe(
    kind: ServiceKind,
    current: bool,
    state: &str,
    healthy: Option<bool>,
    message: Option<&str>,
) -> Observed {
    if !current {
        return Observed::Waiting;
    }
    match (state, kind) {
        ("failed", _) => Observed::Failed { message: message.map(str::to_owned) },
        // A cron service keeps no container: accepted once the agent has it.
        ("running" | "stopped" | "sleeping", ServiceKind::Cron) => Observed::Ready,
        // It slept, so it had started and passed its check.
        ("sleeping", _) => Observed::Ready,
        ("running", ServiceKind::Worker) if healthy != Some(false) => Observed::Ready,
        ("running", ServiceKind::Web | ServiceKind::Api) if healthy == Some(true) => Observed::Ready,
        _ => Observed::Waiting,
    }
}

/// One service of the deployment being released.
#[derive(Clone, Debug)]
pub struct ServiceState {
    pub service_id: Uuid,
    pub name: String,
    pub kind: ServiceKind,
    pub phase: Phase,
    /// Instances the release wants (the runtime's replicas; cron: at most 1).
    pub wanted: usize,
    /// The deployment's own instances of this service.
    pub new: Vec<Observed>,
    /// When the health gate of this service gives up.
    pub deadline: Option<OffsetDateTime>,
    pub start_timeout_s: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Place the new instances of these services (one rank).
    Start(Vec<Uuid>),
    /// These services passed their health gate.
    Healthy(Vec<Uuid>),
    /// Waiting for reports; look again at the deadline at the latest.
    Wait(Option<OffsetDateTime>),
    /// Every service is healthy: switch the routes and drain the old instances.
    Switch,
    Fail {
        message: &'static str,
        detail: String,
    },
}

fn failure(service: &ServiceState, message: Option<&str>) -> Step {
    let text = message.unwrap_or("the instance failed to start");
    let pull = text.to_ascii_lowercase().contains("pull");
    Step::Fail {
        message: if pull { "image_pull_failed" } else { "unhealthy" },
        detail: format!("service `{}`: {}", service.name, text.chars().take(1800).collect::<String>()),
    }
}

/// The next step of a release.
pub fn next(services: &[ServiceState], now: OffsetDateTime) -> Step {
    // A failed or late instance fails the whole deployment.
    for service in services.iter().filter(|s| s.phase == Phase::Starting) {
        if let Some(Observed::Failed { message }) = service.new.iter().find(|o| matches!(o, Observed::Failed { .. })) {
            return failure(service, message.as_deref());
        }
    }
    let ready = |s: &ServiceState| s.new.len() >= s.wanted && s.new.iter().all(|o| *o == Observed::Ready);
    let passed: Vec<Uuid> =
        services.iter().filter(|s| s.phase == Phase::Starting && ready(s)).map(|s| s.service_id).collect();
    if !passed.is_empty() {
        return Step::Healthy(passed);
    }
    for service in services.iter().filter(|s| s.phase == Phase::Starting) {
        if service.deadline.is_some_and(|deadline| deadline <= now) {
            return Step::Fail {
                message: "unhealthy",
                detail: format!(
                    "service `{}` did not pass its health check within {} s",
                    service.name, service.start_timeout_s
                ),
            };
        }
    }
    let Some(rank) = services.iter().filter(|s| s.phase != Phase::Healthy).map(|s| s.kind.release_rank()).min() else {
        return Step::Switch;
    };
    let pending: Vec<Uuid> = services
        .iter()
        .filter(|s| s.kind.release_rank() == rank && s.phase == Phase::Pending)
        .map(|s| s.service_id)
        .collect();
    if !pending.is_empty() {
        return Step::Start(pending);
    }
    Step::Wait(services.iter().filter(|s| s.phase == Phase::Starting).filter_map(|s| s.deadline).min())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Strategy {
    Rolling,
    Recreate,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Strategy::Rolling => "rolling",
            Strategy::Recreate => "recreate",
        }
    }
}

/// How a service's new instances are brought up. `fits`: the new set fits
/// next to the old one. `None`: nothing fits and there is nothing to
/// recreate (`insufficient_capacity`).
pub fn strategy(asks_recreate: bool, has_old: bool, fits: bool) -> Option<Strategy> {
    match (asks_recreate && has_old, fits, has_old) {
        (true, _, _) => Some(Strategy::Recreate),
        (false, true, _) => Some(Strategy::Rolling),
        (false, false, true) => Some(Strategy::Recreate),
        (false, false, false) => None,
    }
}

/// What to do with an old instance after the switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drain {
    /// Still draining: look again at this time.
    Keep(OffsetDateTime),
    /// 30 s passed: ask the agent to stop it (`SIGTERM`, `SIGKILL` after the grace).
    Stop(OffsetDateTime),
    Remove,
}

pub fn drain(
    draining_since: OffsetDateTime,
    drain: Duration,
    stop_grace_s: u32,
    stop_asked: bool,
    reported_stopped: bool,
    now: OffsetDateTime,
) -> Drain {
    let stop_at = draining_since + drain;
    let remove_at = stop_at + Duration::seconds(i64::from(stop_grace_s));
    if now >= remove_at || (stop_asked && reported_stopped) {
        Drain::Remove
    } else if now >= stop_at {
        if stop_asked { Drain::Keep(remove_at) } else { Drain::Stop(remove_at) }
    } else {
        Drain::Keep(stop_at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(n: u128, kind: ServiceKind, phase: Phase, new: Vec<Observed>) -> ServiceState {
        ServiceState {
            service_id: Uuid::from_u128(n),
            name: format!("s{n}"),
            kind,
            phase,
            wanted: 1,
            new,
            deadline: None,
            start_timeout_s: 60,
        }
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::days(20_000)
    }

    fn failed(message: &str) -> Observed {
        Observed::Failed { message: Some(message.to_owned()) }
    }

    #[test]
    fn ranks_start_in_order_and_switch_together() {
        use Phase::*;
        use ServiceKind::*;
        let id = Uuid::from_u128;
        // Workers and cron first.
        let mut s = vec![
            service(1, Web, Pending, vec![]),
            service(2, Api, Pending, vec![]),
            service(3, Worker, Pending, vec![]),
            service(4, Cron, Pending, vec![]),
        ];
        assert_eq!(next(&s, now()), Step::Start(vec![id(3), id(4)]));
        s[2].phase = Starting;
        s[2].new = vec![Observed::Waiting];
        s[3].phase = Starting;
        s[3].new = vec![Observed::Ready];
        // The cron service passed; the worker is still awaited and the api does not start yet.
        assert_eq!(next(&s, now()), Step::Healthy(vec![id(4)]));
        s[3].phase = Healthy;
        assert_eq!(next(&s, now()), Step::Wait(None));
        s[2].new = vec![Observed::Ready];
        assert_eq!(next(&s, now()), Step::Healthy(vec![id(3)]));
        s[2].phase = Healthy;
        // Then api, then web.
        assert_eq!(next(&s, now()), Step::Start(vec![id(2)]));
        s[1].phase = Starting;
        s[1].new = vec![Observed::Ready];
        assert_eq!(next(&s, now()), Step::Healthy(vec![id(2)]));
        s[1].phase = Healthy;
        assert_eq!(next(&s, now()), Step::Start(vec![id(1)]));
        s[0].phase = Starting;
        s[0].new = vec![Observed::Ready];
        assert_eq!(next(&s, now()), Step::Healthy(vec![id(1)]));
        s[0].phase = Healthy;
        // Nothing switched before this point.
        assert_eq!(next(&s, now()), Step::Switch);
        assert_eq!(next(&[], now()), Step::Switch);
    }

    #[test]
    fn every_replica_must_be_ready() {
        let mut web = service(1, ServiceKind::Web, Phase::Starting, vec![Observed::Ready, Observed::Waiting]);
        web.wanted = 2;
        web.deadline = Some(now() + Duration::seconds(5));
        assert_eq!(next(std::slice::from_ref(&web), now()), Step::Wait(web.deadline));
        web.new = vec![Observed::Ready];
        assert_eq!(next(std::slice::from_ref(&web), now()), Step::Wait(web.deadline));
        web.new = vec![Observed::Ready, Observed::Ready];
        assert_eq!(next(std::slice::from_ref(&web), now()), Step::Healthy(vec![web.service_id]));
        // No replicas wanted: healthy at once.
        let mut none = service(2, ServiceKind::Api, Phase::Starting, vec![]);
        none.wanted = 0;
        assert_eq!(next(&[none.clone()], now()), Step::Healthy(vec![none.service_id]));
    }

    #[test]
    fn failures_and_deadlines_fail_the_deployment() {
        let healthy_worker = service(1, ServiceKind::Worker, Phase::Healthy, vec![Observed::Ready]);
        let mut web = service(2, ServiceKind::Web, Phase::Starting, vec![failed("exit code 1: boom")]);
        match next(&[healthy_worker.clone(), web.clone()], now()) {
            Step::Fail { message, detail } => {
                assert_eq!(message, "unhealthy");
                assert!(detail.contains("s2") && detail.contains("boom"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        web.new = vec![failed("image pull failed: manifest unknown")];
        assert!(matches!(next(std::slice::from_ref(&web), now()), Step::Fail { message: "image_pull_failed", .. }));

        web.new = vec![Observed::Waiting];
        web.deadline = Some(now());
        match next(std::slice::from_ref(&web), now()) {
            Step::Fail { message, detail } => {
                assert_eq!(message, "unhealthy");
                assert!(detail.contains("60 s"), "{detail}");
            }
            other => panic!("{other:?}"),
        }
        // Ready at the deadline still passes.
        web.new = vec![Observed::Ready];
        assert_eq!(next(std::slice::from_ref(&web), now()), Step::Healthy(vec![web.service_id]));
    }

    #[test]
    fn health_gate_per_kind() {
        use ServiceKind::*;
        assert_eq!(observe(Web, false, "running", Some(true), None), Observed::Waiting);
        assert_eq!(observe(Web, true, "running", None, None), Observed::Waiting);
        assert_eq!(observe(Web, true, "running", Some(false), None), Observed::Waiting);
        assert_eq!(observe(Api, true, "running", Some(true), None), Observed::Ready);
        assert_eq!(observe(Api, true, "sleeping", None, None), Observed::Ready);
        assert_eq!(observe(Web, true, "starting", None, None), Observed::Waiting);
        assert_eq!(observe(Worker, true, "running", None, None), Observed::Ready);
        assert_eq!(observe(Worker, true, "running", Some(false), None), Observed::Waiting);
        assert_eq!(observe(Worker, true, "stopped", None, None), Observed::Waiting);
        assert_eq!(observe(Cron, true, "stopped", None, None), Observed::Ready);
        assert_eq!(observe(Cron, true, "pulling", None, None), Observed::Waiting);
        assert_eq!(observe(Cron, true, "failed", None, Some("no such image")), failed("no such image"));
    }

    #[test]
    fn recreate_only_when_asked_or_nothing_fits() {
        assert_eq!(strategy(false, true, true), Some(Strategy::Rolling));
        assert_eq!(strategy(false, false, true), Some(Strategy::Rolling));
        assert_eq!(strategy(true, true, true), Some(Strategy::Recreate));
        // First deployment of a service that asks for recreate: nothing to recreate.
        assert_eq!(strategy(true, false, true), Some(Strategy::Rolling));
        assert_eq!(strategy(false, true, false), Some(Strategy::Recreate));
        assert_eq!(strategy(false, false, false), None);
        assert_eq!(strategy(true, false, false), None);
    }

    #[test]
    fn drain_timers() {
        let since = now();
        let at = |s: i64| since + Duration::seconds(s);
        assert_eq!(drain(since, DRAIN, 10, false, false, at(0)), Drain::Keep(at(30)));
        assert_eq!(drain(since, DRAIN, 10, false, false, at(29)), Drain::Keep(at(30)));
        assert_eq!(drain(since, DRAIN, 10, false, false, at(30)), Drain::Stop(at(40)));
        assert_eq!(drain(since, DRAIN, 10, true, false, at(31)), Drain::Keep(at(40)));
        // Reported stopped after the stop was asked: gone before the grace ends.
        assert_eq!(drain(since, DRAIN, 10, true, true, at(31)), Drain::Remove);
        // A sleeping (stopped) instance is not removed before it was asked to stop.
        assert_eq!(drain(since, DRAIN, 10, false, true, at(5)), Drain::Keep(at(30)));
        assert_eq!(drain(since, DRAIN, 10, true, false, at(40)), Drain::Remove);
        assert_eq!(drain(since, DRAIN, 0, false, false, at(30)), Drain::Remove);
    }
}
