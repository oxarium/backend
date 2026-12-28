//! The release state machine (compute.md "Release (DP-08)"), free of I/O.
//!
//! Services start in rank order (workers and cron, then api, then web): the
//! new instance set of a rank is placed next to the old one and must become
//! healthy before the next rank starts. Only when every service is healthy
//! are the routes switched, all in one routes generation; until then a
//! failure removes every new instance and the old ones keep serving.
//!
//! The services of a compose file start as Docker Compose starts them
//! (apps.md "Release"): each one when what it waits for is there.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::compute::config::{Compose, Until};
use crate::domain::ServiceKind;

/// Old instances keep their in-flight requests this long after the switch.
pub const DRAIN: Duration = Duration::seconds(30);
/// On top of `health.start_timeout_s`: the agent has to fetch its desired
/// state and pull the image before the container's own start timeout runs.
pub const PLACEMENT_GRACE: Duration = Duration::seconds(120);
/// A service of a compose file may end again and again for so long. Such files count on that: an app
/// that finds no database yet ends, and Docker starts it again.
pub const PATIENCE_S: u32 = 240;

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

/// How an agent begins to say that an app was not ready in time.
const NOT_READY: &str = "start_timeout: ";
/// What it says then of one that listens on another port, or on 127.0.0.1 only.
const ELSEWHERE: [&str; 2] = [", but on ", " inside the app"];

/// What an agent says of an instance that did not start well, without what is only for itself.
fn said(message: &str) -> &str {
    // Its agent starts it again. With the deployment it goes.
    let message = message.rsplit_once("; restarting in ").map_or(message, |(why, _)| why);
    ["crash_loop: ", NOT_READY].iter().find_map(|code| message.strip_prefix(code)).unwrap_or(message)
}

/// How a service has failed that was not ready in its time. `last`: what its agent has said last.
pub fn late(what: &str, seconds: u32, last: Option<&str>) -> String {
    let text = match last {
        // With the time that it was given.
        Some(last) if last.starts_with(NOT_READY) => format!("was {}", said(last)),
        Some(last) => format!("{what} within {seconds} s: {}", said(last)),
        None => format!("{what} within {seconds} s"),
    };
    text.chars().take(1600).collect()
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
        // It runs and listens where nobody asks. The next try would end like this one.
        ("starting", _)
            if message.is_some_and(|m| m.starts_with(NOT_READY) && ELSEWHERE.iter().any(|said| m.contains(said))) =>
        {
            Observed::Failed { message: message.map(str::to_owned) }
        }
        // A cron service keeps no container: accepted once the agent has it.
        ("running" | "stopped" | "sleeping", ServiceKind::Cron) => Observed::Ready,
        // It slept, so it had started and passed its check.
        ("sleeping", _) => Observed::Ready,
        ("running", ServiceKind::Worker) if healthy != Some(false) => Observed::Ready,
        ("running", ServiceKind::Web | ServiceKind::Api) if healthy == Some(true) => Observed::Ready,
        _ => Observed::Waiting,
    }
}

/// What an agent says of one instance.
#[derive(Clone, Copy, Debug)]
pub struct Report<'a> {
    /// It is about the instance as it is wanted now.
    pub current: bool,
    pub state: &'a str,
    pub healthy: Option<bool>,
    pub message: Option<&'a str>,
    /// How it ended, if it was to run once.
    pub exit_code: Option<i64>,
}

impl Report<'_> {
    /// Its process has been started, whether all is well with it or not.
    pub fn started(&self) -> bool {
        let state = matches!(self.state, "starting" | "running" | "sleeping" | "stopped");
        self.current && (state || self.crashes())
    }

    /// It ended a few times in a row and is still started again.
    fn crashes(&self) -> bool {
        self.state == "failed" && self.message.is_some_and(|message| message.starts_with("crash_loop"))
    }
}

/// [`observe`] for a service of a compose file. `patient`: less than [`PATIENCE_S`] has passed since it
/// was placed.
pub fn observe_app(kind: ServiceKind, compose: &Compose, report: &Report<'_>, patient: bool) -> Observed {
    if !report.current {
        return Observed::Waiting;
    }
    let ready = |well: bool| if well { Observed::Ready } else { Observed::Waiting };
    let failed = |message: Option<String>| Observed::Failed { message };
    match report.state {
        // A job of the file has all of its time. What runs before a service has as much as that one.
        "failed"
            if report.crashes() && (patient || (compose.job && compose.on_failure && compose.before.is_none())) =>
        {
            Observed::Waiting
        }
        "failed" => failed(report.message.map(str::to_owned)),
        "stopped" if compose.job || compose.on_failure => match (report.exit_code, report.message) {
            (Some(0), _) if kind.routed() => failed(Some("it ended with code 0 before it was ready".to_owned())),
            (Some(0), _) => Observed::Ready,
            (_, Some(message)) => failed(Some(message.to_owned())),
            (Some(code), None) => failed(Some(format!("it ended with code {code}"))),
            (None, None) => failed(Some("it ended without an exit code".to_owned())),
        },
        _ if compose.job => Observed::Waiting,
        "sleeping" => Observed::Ready,
        // For a moment after the agent's own start nothing is known of a check: that is no success.
        "running" if kind.routed() || compose.retries.is_some() => ready(report.healthy == Some(true)),
        "running" => ready(report.healthy != Some(false)),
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
    /// What it has not done by then: `did not pass its health check within 60 s`.
    pub late: String,
    /// Of a service from a compose file: what it waits for. None: the rank of its kind decides.
    pub after: Option<Vec<(Uuid, Until)>>,
    /// Its new containers have been started, well or not.
    pub started: bool,
    /// Which service it is that this one runs before, once ([`Compose::before`]).
    pub before: Option<String>,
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
    let text = said(message.unwrap_or("the instance failed to start"));
    let pull = text.to_ascii_lowercase().contains("pull");
    let text: String = text.chars().take(1800).collect();
    if let Some(name) = service.before.as_ref().filter(|_| !pull) {
        // "it ended with code 3", "exited with code 3 (5 failures in 10 minutes)"
        let text = text.strip_prefix("it ").unwrap_or(&text);
        let how = if ["ended ", "exited "].iter().any(|end| text.starts_with(end)) { " " } else { " failed: " };
        return Step::Fail {
            message: "release_command_failed",
            detail: format!("service `{name}`: the release command{how}{text}"),
        };
    }
    Step::Fail {
        message: if pull { "image_pull_failed" } else { "unhealthy" },
        detail: format!("service `{}`: {text}", service.name),
    }
}

/// Whether what a service waits for is there. A service that this deployment does not release runs
/// already.
fn holds(services: &[ServiceState], id: Uuid, until: Until) -> bool {
    services.iter().find(|s| s.service_id == id).is_none_or(|s| match (s.phase, until) {
        (Phase::Healthy, _) => true,
        (Phase::Starting, Until::Started) => s.started,
        _ => false,
    })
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
            return match &service.before {
                Some(name) => Step::Fail {
                    message: "release_command_failed",
                    detail: format!("service `{name}`: the release command {}", service.late),
                },
                None => {
                    Step::Fail { message: "unhealthy", detail: format!("service `{}` {}", service.name, service.late) }
                }
            };
        }
    }
    if services.iter().all(|s| s.phase == Phase::Healthy) {
        return Step::Switch;
    }
    let ranked = services.iter().filter(|s| s.after.is_none() && s.phase != Phase::Healthy);
    let rank = ranked.map(|s| s.kind.release_rank()).min();
    let its_turn = |s: &ServiceState| match &s.after {
        Some(after) => after.iter().all(|(id, until)| holds(services, *id, *until)),
        None => Some(s.kind.release_rank()) == rank,
    };
    let pending: Vec<Uuid> =
        services.iter().filter(|s| s.phase == Phase::Pending && its_turn(s)).map(|s| s.service_id).collect();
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
            late: "did not pass its health check within 60 s".to_owned(),
            after: None,
            started: false,
            before: None,
        }
    }

    fn waits(n: u128, phase: Phase, after: &[(u128, Until)]) -> ServiceState {
        let after = after.iter().map(|(n, until)| (Uuid::from_u128(*n), *until)).collect();
        ServiceState { after: Some(after), ..service(n, ServiceKind::Worker, phase, vec![]) }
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
        for (message, text) in [
            ("crash_loop: exited with code 1 (5 failures); restarting in 60s", "exited with code 1 (5 failures)"),
            (ON_3000, "not ready within 60s: nothing listens on port 8080, but on 3000"),
        ] {
            web.new = vec![failed(message)];
            let Step::Fail { detail, .. } = next(std::slice::from_ref(&web), now()) else { panic!("it goes on") };
            assert_eq!(detail, format!("service `s2`: {text}"));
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
    fn what_runs_before_a_service_fails_in_its_name() {
        let mut job = service(2, ServiceKind::Worker, Phase::Starting, vec![]);
        job.before = Some("web".to_owned());
        for (message, wanted) in [
            ("exited with code 1", "service `web`: the release command exited with code 1"),
            ("it ended with code 3", "service `web`: the release command ended with code 3"),
            ("no such file", "service `web`: the release command failed: no such file"),
        ] {
            job.new = vec![failed(message)];
            let Step::Fail { message, detail } = next(std::slice::from_ref(&job), now()) else { panic!("it goes on") };
            assert_eq!((message, &*detail), ("release_command_failed", wanted));
        }
        job.new = vec![failed("image pull failed: manifest unknown")];
        assert!(matches!(next(std::slice::from_ref(&job), now()), Step::Fail { message: "image_pull_failed", .. }));
        job.new = vec![Observed::Waiting];
        (job.deadline, job.late) = (Some(now()), "did not come to its end within 900 s".to_owned());
        let Step::Fail { message, detail } = next(std::slice::from_ref(&job), now()) else { panic!("it goes on") };
        let wanted = "service `web`: the release command did not come to its end within 900 s";
        assert_eq!((message, &*detail), ("release_command_failed", wanted));
    }

    /// Of an app with a port of its own.
    const ON_3000: &str =
        "start_timeout: not ready within 60s: nothing listens on port 8080, but on 3000; restarting in 1s";

    #[test]
    fn one_that_starts_again_and_again() {
        let sees = |message: &str| observe(ServiceKind::Web, true, "starting", None, Some(message));
        for sure in [
            ON_3000,
            "start_timeout: not ready within 60s: port 8080 is open only inside the app (127.0.0.1): it has to listen on 0.0.0.0",
            "start_timeout: not ready within 60s: nothing listens on port 8080, only on 127.0.0.1:3000 inside the app: it has to listen on 0.0.0.0:8080",
        ] {
            assert_eq!(sees(sure), failed(sure));
        }
        // It may only be slow.
        let slow = "start_timeout: not ready within 60s: nothing listens on port 8080";
        assert_eq!(sees(slow), Observed::Waiting);
        let what = "did not pass its health check";
        assert_eq!(late(what, 70, None), "did not pass its health check within 70 s");
        assert_eq!(late(what, 70, Some(slow)), "was not ready within 60s: nothing listens on port 8080");
        let ends = "exited with code 1; restarting in 4s";
        assert_eq!(late(what, 70, Some(ends)), "did not pass its health check within 70 s: exited with code 1");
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

    /// `web` waits for a healthy database, for a cache that has started and for a job that has ended.
    #[test]
    fn a_compose_file_says_who_waits_for_whom() {
        use Phase::*;
        let id = Uuid::from_u128;
        let mut s = vec![
            waits(1, Pending, &[(2, Until::Healthy), (3, Until::Started), (4, Until::Completed)]),
            waits(2, Pending, &[]),
            waits(3, Pending, &[]),
            // The job needs the database too.
            waits(4, Pending, &[(2, Until::Healthy)]),
        ];
        assert_eq!(next(&s, now()), Step::Start(vec![id(2), id(3)]));
        for n in [1, 2] {
            s[n].phase = Starting;
            s[n].new = vec![Observed::Waiting];
        }
        // Both run, and nobody waits for that alone.
        (s[1].started, s[2].started) = (true, true);
        assert_eq!(next(&s, now()), Step::Wait(None));
        s[1].phase = Healthy;
        assert_eq!(next(&s, now()), Step::Start(vec![id(4)]));
        s[3].phase = Starting;
        s[3].new = vec![Observed::Waiting];
        s[3].started = true;
        assert_eq!(next(&s, now()), Step::Wait(None), "a job that runs has not ended");
        s[3].phase = Healthy;
        // The cache has only started: that is enough.
        assert_eq!(next(&s, now()), Step::Start(vec![id(1)]));
        s[2].started = false;
        assert_eq!(next(&s, now()), Step::Wait(None));
        // Without the cache in this deployment there is nothing to wait for.
        s.remove(2);
        assert_eq!(next(&s, now()), Step::Start(vec![id(1)]));
        s[0].phase = Healthy;
        assert_eq!(next(&s, now()), Step::Switch);
    }

    /// Services that somebody made beside the file keep their ranks, and the two do not wait for each other.
    #[test]
    fn a_compose_file_and_other_services_are_released_together() {
        use Phase::*;
        let mut s = vec![
            service(1, ServiceKind::Web, Pending, vec![]),
            service(2, ServiceKind::Api, Pending, vec![]),
            waits(3, Pending, &[]),
        ];
        assert_eq!(next(&s, now()), Step::Start(vec![Uuid::from_u128(2), Uuid::from_u128(3)]));
        s[1].phase = Healthy;
        s[2].phase = Starting;
        s[2].new = vec![Observed::Waiting];
        assert_eq!(next(&s, now()), Step::Start(vec![Uuid::from_u128(1)]));
    }

    #[test]
    fn what_an_agent_says_of_a_container_from_a_compose_file() {
        use ServiceKind::{Web, Worker};
        let says = |state, healthy, message| Report { current: true, state, healthy, message, exit_code: None };
        let plain = Compose::default();
        let checked = Compose { retries: Some(3), ..Compose::default() };
        let job = Compose { job: true, ..Compose::default() };
        let tries = Compose { on_failure: true, ..job.clone() };
        let by_hand = Compose { before: Some("web".to_owned()), ..tries.clone() };
        let may_end = Compose { on_failure: true, ..Compose::default() };
        let of = |kind, compose: &Compose, report: Report<'_>| observe_app(kind, compose, &report, true);

        assert_eq!(of(Worker, &plain, says("running", None, None)), Observed::Ready);
        assert_eq!(of(Web, &plain, says("running", None, None)), Observed::Waiting);
        assert_eq!(of(Web, &plain, says("running", Some(true), None)), Observed::Ready);
        // A check of the file's own: only its success counts.
        assert_eq!(of(Worker, &checked, says("starting", None, None)), Observed::Waiting);
        assert_eq!(of(Worker, &checked, says("running", None, None)), Observed::Waiting);
        assert_eq!(of(Worker, &checked, says("running", Some(true), None)), Observed::Ready);
        let old = Report { current: false, ..says("running", Some(true), None) };
        assert_eq!(of(Worker, &checked, old), Observed::Waiting);

        let ended = |code, message| Report { exit_code: code, ..says("stopped", None, message) };
        assert_eq!(of(Worker, &job, says("running", None, None)), Observed::Waiting);
        assert_eq!(of(Worker, &job, ended(Some(0), None)), Observed::Ready);
        assert_eq!(of(Worker, &job, ended(Some(3), Some("exited with code 3"))), failed("exited with code 3"));
        assert_eq!(of(Worker, &job, ended(Some(3), None)), failed("it ended with code 3"));
        assert_eq!(of(Worker, &plain, ended(None, None)), Observed::Waiting);
        // What is not to last has done all it is there for, but a page has to answer.
        assert_eq!(of(Worker, &may_end, says("running", None, None)), Observed::Ready);
        assert_eq!(of(Worker, &may_end, ended(Some(0), None)), Observed::Ready);
        assert_eq!(of(Web, &may_end, ended(Some(0), None)), failed("it ended with code 0 before it was ready"));

        // It may end a few times while others come up, but not for ever.
        let crashes = says("failed", None, Some("crash_loop: exited with code 1 (5 failures in 10 minutes)"));
        assert_eq!(of(Web, &plain, crashes), Observed::Waiting);
        for ends in [&plain, &may_end, &job, &by_hand] {
            assert!(matches!(observe_app(Web, ends, &crashes, false), Observed::Failed { .. }));
        }
        assert_eq!(of(Worker, &by_hand, crashes), Observed::Waiting);
        assert_eq!(observe_app(Worker, &tries, &crashes, false), Observed::Waiting);
        assert_eq!(of(Worker, &tries, ended(Some(0), None)), Observed::Ready);
        let pull = says("failed", None, Some("image_pull_failed: no such image"));
        assert_eq!(of(Web, &plain, pull), failed("image_pull_failed: no such image"));

        let begun = ["starting", "running", "stopped"].map(|state| says(state, None, None).started());
        assert_eq!((begun, crashes.started()), ([true; 3], true));
        let not_begun = [says("pending", None, None), says("pulling", None, None), pull, old].map(|r| r.started());
        assert_eq!(not_begun, [false; 4]);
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
