//! Whether a newer release of Oxarium is out, and an operator's word to install it (self-host.md
//! "A new version").
//!
//! Once a day one of the consoles asks where `releases/latest` leads: the end of that address is the
//! newest full release. The question says nothing about this server.
//!
//! The console has no right to install anything, and gets none for this. It puts the version into a
//! file. A unit that is root takes it from there, sees for itself that it is newer and ours, and does
//! what `install.sh upgrade` does. What it says of that is in a file that only root writes.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::io::AsyncReadExt;

use crate::error::{AppError, AppResult, ErrorCode};
use crate::outbound::{self, Request};
use crate::platform::notify::{self, Notice};
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Where the releases are, unless `RELEASES_URL` says another place.
pub const RELEASES: &str = "https://github.com/oxarium/oxarium/releases";

/// A console looks so long after its start whether it is time to ask, and then so often.
const FIRST_LOOK: Duration = Duration::from_secs(40);
const TICK: Duration = Duration::from_secs(300);
/// The unit takes a request at once. One that still lies there after so long, nobody takes.
const TAKEN_WITHIN: Duration = Duration::from_secs(60);
/// As much is read of a file that says something of an upgrade, and shown of why it did not work.
const FILE_MAX: u64 = 4096;
const WHY_MAX: usize = 500;

/// How the word of an operator reaches the part of the server that is root.
#[derive(Clone, Debug)]
pub struct Upgrades {
    /// The unit that waits for it (`UPGRADE_UNIT`). Without this file nobody does.
    pub unit: PathBuf,
    /// Where the console puts the version: `upgrade` in its own directory in `/run`.
    pub request: PathBuf,
    /// What root says of the upgrade (`UPGRADE_STATE`): lines `name=value`.
    pub state: PathBuf,
}

impl Upgrades {
    pub fn read(get: &impl Fn(&str) -> Option<String>) -> Self {
        let path = |name: &str, default: &str| PathBuf::from(get(name).unwrap_or_else(|| default.to_owned()));
        Self {
            unit: path("UPGRADE_UNIT", "/etc/systemd/system/oxarium-upgrade.path"),
            request: path("RUNTIME_DIRECTORY", "/run/oxarium-backend").join("upgrade"),
            state: path("UPGRADE_STATE", "/run/oxarium-upgrade/state"),
        }
    }

    /// Whether this server can install a release by itself.
    async fn possible(&self) -> bool {
        tokio::fs::try_exists(&self.unit).await.unwrap_or(false)
    }

    /// The upgrade that is running, or the last one that did not work.
    async fn last(&self) -> Option<Upgrade> {
        if let Some((version, since)) = text_of(&self.request).await {
            // The unit takes the file away before it does anything else.
            let waits = OffsetDateTime::now_utc() - since <= TAKEN_WITHIN;
            let error = (!waits).then(|| "the server did not begin with it: journalctl -u oxarium-upgrade".to_owned());
            return Some(Upgrade { version: version.trim().to_owned(), since, error });
        }
        let (text, written) = text_of(&self.state).await?;
        let line = |name: &str| text.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix('='));
        let error = match line("state")? {
            "running" => None,
            _ => Some(line("error").unwrap_or_default().chars().filter(|c| !c.is_control()).take(WHY_MAX).collect()),
        };
        let since = line("started_at").and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()).unwrap_or(written);
        Some(Upgrade { version: line("version")?.to_owned(), since, error })
    }

    /// The version is there whole, or not at all.
    async fn ask_for(&self, version: &str) -> std::io::Result<()> {
        let new = self.request.with_extension("new");
        tokio::fs::write(&new, format!("{version}\n")).await?;
        tokio::fs::rename(&new, &self.request).await
    }
}

/// An upgrade that somebody asked for; it is running while there is no error.
struct Upgrade {
    version: String,
    since: OffsetDateTime,
    error: Option<String>,
}

/// The beginning of a small file, and when it was written. None: there is none.
async fn text_of(path: &Path) -> Option<(String, OffsetDateTime)> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let written = file.metadata().await.ok()?.modified().ok()?;
    let mut bytes = Vec::new();
    file.take(FILE_MAX).read_to_end(&mut bytes).await.ok()?;
    Some((String::from_utf8_lossy(&bytes).into_owned(), written.into()))
}

/// A full release (`0.1.2`), or one from before it (`0.1.2-rc.1`), which is older.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Release {
    numbers: [u32; 3],
    full: bool,
}

impl Release {
    fn read(text: &str) -> Option<Self> {
        let (numbers, before) = text.split_once('-').map_or((text, None), |(numbers, before)| (numbers, Some(before)));
        if before == Some("") {
            return None;
        }
        let mut parts = numbers.split('.').map(|part| {
            let digits = (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
            part.parse().ok().filter(|_| digits && (part == "0" || !part.starts_with('0')))
        });
        let numbers = [parts.next()??, parts.next()??, parts.next()??];
        parts.next().is_none().then_some(Self { numbers, full: before.is_none() })
    }

    fn full(text: &str) -> Option<Self> {
        Self::read(text).filter(|release| release.full)
    }
}

/// Whether the full release `version` is newer than the one that runs.
fn is_newer(version: &str, running: &str) -> bool {
    Release::full(version) > Release::read(running) && Release::read(running).is_some()
}

/// Asks for the newest release, day after day. None: `RELEASES_URL` is off, or it is not the
/// server's owner who upgrades it.
pub fn spawn(state: &AppState) -> Option<tokio::task::JoinHandle<()>> {
    state.config.releases_url.as_ref()?;
    let state = state.clone();
    Some(tokio::spawn(async move {
        let mut wait = FIRST_LOOK;
        loop {
            tokio::time::sleep(wait).await;
            wait = TICK;
            if let Err(error) = ask(&state).await
                && !crate::http::inflight::starved(&error, "the newest release")
            {
                tracing::warn!(%error, "looking for a newer release failed");
            }
        }
    }))
}

/// Asks when it is time to, and keeps the answer.
pub async fn ask(state: &AppState) -> AppResult<()> {
    let Some(releases) = &state.config.releases_url else { return Ok(()) };
    {
        // Only one of several consoles gets the turn. An hour later the next one does, unless an
        // answer has come by then.
        let _turn = state.turns.take("the newest release").await;
        let taken = sqlx::query(
            "UPDATE platform_installation SET release_ask_at = now() + interval '1 hour' WHERE release_ask_at <= now()",
        )
        .execute(&state.db)
        .await?;
        if taken.rows_affected() == 0 {
            return Ok(());
        }
    }
    let version = match newest(state, releases).await {
        Ok(version) => version,
        Err(why) => {
            tracing::info!(%why, "whether a newer release is out is not known, and in an hour it is asked again");
            return Ok(());
        }
    };
    let _turn = state.turns.take("the newest release").await;
    sqlx::query(
        "UPDATE platform_installation SET release_newest = $1, release_checked_at = now(), \
                release_ask_at = now() + interval '1 day' + random() * interval '1 hour'",
    )
    .bind(&version)
    .execute(&state.db)
    .await?;
    if is_newer(&version, &state.config.release) && state.config.operator_telegram.is_some() {
        let notice = Notice {
            kind: "release",
            dedupe_key: Some(format!("release:{version}")),
            text: format!("Oxarium {version} is out."),
            link: Some("/servers/installation".to_owned()),
            review: false,
        };
        notify::enqueue_logged(state, notice).await;
    }
    Ok(())
}

/// Where `latest` leads: to the newest full release, never to one from before it.
async fn newest(state: &AppState, releases: &str) -> Result<String, String> {
    let latest = format!("{releases}/latest");
    let request = Request { max_bytes: 0, ..Request::head(&latest) };
    let answer = outbound::fetch(state, request).await.map_err(|e| e.to_string())?;
    let status = answer.status.as_u16();
    let to = answer.header("location").filter(|_| (300..400).contains(&status));
    let version = to
        .ok_or_else(|| format!("the answer was {status}"))?
        .strip_prefix(releases)
        .and_then(|rest| rest.strip_prefix("/tag/v"))
        .ok_or("it leads to no release")?;
    Release::full(version).map(|_| version.to_owned()).ok_or_else(|| "it leads to no full release".to_owned())
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// The newest release that is newer than the one that runs, and when that was last known.
async fn heard(state: &AppState) -> AppResult<(Option<String>, Option<OffsetDateTime>)> {
    if state.config.releases_url.is_none() {
        return Ok((None, None));
    }
    let (newest, at): (Option<String>, Option<OffsetDateTime>) =
        sqlx::query_as("SELECT release_newest, release_checked_at FROM platform_installation")
            .fetch_one(&state.db)
            .await?;
    Ok((newest.filter(|version| is_newer(version, &state.config.release)), at))
}

/// `GET /v1/instance/release` (`InstanceRelease`).
pub async fn view(state: &AppState) -> AppResult<Value> {
    let config = &state.config;
    let (newest, checked_at) = heard(state).await?;
    let releases = config.releases_url.as_deref().unwrap_or(RELEASES);
    // One that did not work is over when the server has that release, or a later one, all the same.
    let upgrade = config.upgrades.last().await.filter(|upgrade| is_newer(&upgrade.version, &config.release));
    Ok(json!({
        "version": config.release,
        "newest": newest.map(|version| json!({
            "notes_url": format!("{releases}/tag/v{version}"),
            "version": version,
        })),
        "checked_at": checked_at.map(rfc3339),
        "can_upgrade": config.upgrades.possible().await,
        "upgrade": upgrade.map(|upgrade| json!({
            "version": upgrade.version,
            "state": if upgrade.error.is_none() { "running" } else { "failed" },
            "started_at": rfc3339(upgrade.since),
            "error": upgrade.error.filter(|why| !why.is_empty()),
        })),
    }))
}

/// `POST /v1/instance/release/upgrade`: after a recent sign-in, to the newest release and to no other.
pub async fn upgrade(state: &AppState, caller: &Caller, body: &Value) -> AppResult<Value> {
    let version = body
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("version"))
        .and_then(Value::as_str)
        .filter(|version| Release::full(version).is_some())
        .ok_or_else(|| AppError::field("version", "invalid"))?;
    let upgrades = &state.config.upgrades;
    if !upgrades.possible().await {
        return Err(AppError::not_supported("upgrades from the console"));
    }
    if heard(state).await?.0.as_deref() != Some(version) {
        return Err(AppError::field("version", "not_newest"));
    }
    if upgrades.last().await.is_some_and(|upgrade| upgrade.error.is_none()) {
        return Err(AppError::conflict(ErrorCode::Conflict, "an upgrade is running already"));
    }
    // First who asked for it: nothing begins that the audit log does not know.
    repo::audit::insert(
        &state.db,
        &AuditCtx::from_caller(caller)
            .event(None, "platform.upgrade_requested")
            .resource(Resource { kind: "release", id: None, name: version })
            .meta(json!({ "version": version, "from": state.config.release })),
    )
    .await?;
    upgrades.ask_for(version).await.map_err(AppError::internal)?;
    view(state).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_release_is_newer_than_what_led_to_it() {
        for (version, running) in [
            ("0.1.1", "0.1.0"),
            ("0.1.10", "0.1.9"),
            ("0.2.0", "0.1.99"),
            ("1.0.0", "0.9.9"),
            ("0.1.0", "0.1.0-rc.4.4"),
            ("0.1.2", "0.1.1-rc.1"),
        ] {
            assert!(is_newer(version, running), "{version} over {running}");
            assert!(!is_newer(running, version), "{running} over {version}");
        }
        assert!(!is_newer("0.1.1", "0.1.1"));
        assert!(!is_newer("0.1.2-rc.1", "0.1.1"), "one from before a release is offered to nobody");
        assert!(!is_newer("0.1.1", "a build of somebody"));
    }

    #[test]
    fn what_is_no_version_is_none() {
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "v1.2.3",
            "01.2.3",
            "1.2.3-",
            " 1.2.3",
            "1.2.3\n",
            "1..3",
            "1.2.1234567",
        ] {
            assert_eq!(Release::read(text), None, "{text:?}");
        }
        assert_eq!(Release::read("0.10.2"), Some(Release { numbers: [0, 10, 2], full: true }));
        assert_eq!(Release::full("0.10.2-rc.1"), None);
    }
}
