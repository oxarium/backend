//! Private channels: who may be in one, and what they may do there, is what the policies of `realtime.messages` say in
//! the project's database (the node agent's `messages.sql`).
//!
//! They are asked in the name of whoever wants to know: about reading when they join, about writing when they write
//! first. The answer counts until they have another token. Whoever has the secret key is not asked for.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::time::{Instant, timeout_at};

use super::Place;
use super::changes::{Database, Failed, Viewer};
use super::reader::{CANCELLED, passes};
use crate::budget::{Charge, Room};
use crate::server::search_path;

/// What a policy is about, as rows of the table have it in `extension`.
pub const BROADCAST: &str = "broadcast";
pub const PRESENCE: &str = "presence";

const ASK: &str = "SELECT realtime.authorize($1, $2, $3)";
/// `text`, and twice `text[]`.
const TYPES: &[u32] = &[25, 1009, 1009];
/// How long the policies may take, in milliseconds, and how long whoever asks waits for an answer in all.
const TIME: u64 = 5000;
const WITHIN: Duration = Duration::from_secs(10);
pub const ANSWER_MAX: usize = 1 << 10;
/// Questions of one project at a time: half of its connections are left for `/rest/v1`, however many join at once.
pub const AT_ONCE: usize = 3;

/// Which of the extensions that were asked about somebody may read and write.
#[derive(Debug, Deserialize)]
pub struct Rights {
    read: Vec<String>,
    write: Vec<String>,
}

impl Rights {
    pub fn read(&self, extension: &str) -> bool {
        self.read.iter().any(|one| one == extension)
    }

    pub fn write(&self, extension: &str) -> bool {
        self.write.iter().any(|one| one == extension)
    }
}

/// Why the policies said nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Silent {
    /// The database cannot be asked now.
    Away,
    /// They took too long.
    Slow,
    /// One of them failed, or the role may not use the table at all.
    Broken,
}

/// Asks the policies whether `viewer` may read and write these extensions in the private channel `name`.
pub async fn asks(
    db: &dyn Database,
    room: Room<'_>,
    viewer: &Viewer,
    name: &str,
    (reads, writes): (&[&str], &[&str]),
) -> Result<Rights, Silent> {
    let list = |extensions: &[&str]| format!("{{{}}}", extensions.join(","));
    let (reads, writes, path) = (list(reads), list(writes), search_path("public"));
    let settings = viewer.settings(TIME, &path, false);
    match db.call(Some(settings), ASK, TYPES, &[name, &reads, &writes], room).await {
        Ok(Some((json, _charge))) => serde_json::from_slice(&json).map_err(|_| Silent::Broken),
        Ok(None) | Err(Failed::TooLarge) => Err(Silent::Broken),
        Err(Failed::Away | Failed::Lost) => Err(Silent::Away),
        Err(Failed::Slow) => Err(Silent::Slow),
        Err(Failed::Refused(why)) if why.code == CANCELLED => Err(Silent::Slow),
        Err(Failed::Refused(why)) if passes(&why) => Err(Silent::Away),
        Err(Failed::Refused(_)) => Err(Silent::Broken),
    }
}

/// What somebody may do in a private channel. What was not asked yet is `None`.
pub struct May {
    pub viewer: Arc<Viewer>,
    /// They hear what is sent there.
    pub hears: bool,
    /// They see who is there.
    pub watches: Option<bool>,
    pub sends: Option<bool>,
    pub tracks: Option<bool>,
    _charge: Charge,
}

impl May {
    /// Asks what `viewer` may read in the channel `name`: what is sent there and, if they want to know it, who is there.
    pub async fn read(
        place: &Place,
        (viewer, charge): (Arc<Viewer>, Charge),
        name: &str,
        watches: bool,
    ) -> Result<Self, Silent> {
        let asked: &[&str] = if watches { &[BROADCAST, PRESENCE] } else { &[BROADCAST] };
        let rights = place.asks(&viewer, name, (asked, &[])).await?;
        let (hears, watches) = (rights.read(BROADCAST), watches.then(|| rights.read(PRESENCE)));
        Ok(Self { viewer, hears, watches, sends: None, tracks: None, _charge: charge })
    }

    /// Asks whether they may send something there.
    pub async fn send(&mut self, place: &Place, name: &str) -> Result<bool, Silent> {
        let rights = place.asks(&self.viewer, name, (&[], &[BROADCAST])).await?;
        Ok(*self.sends.insert(rights.write(BROADCAST)))
    }

    /// Asks whether they may say that they are there. Who does wants to know who else is.
    pub async fn track(&mut self, place: &Place, name: &str) -> Result<bool, Silent> {
        let reads: &[&str] = if self.watches.is_none() { &[PRESENCE] } else { &[] };
        let rights = place.asks(&self.viewer, name, (reads, &[PRESENCE])).await?;
        self.watches.get_or_insert(rights.read(PRESENCE));
        Ok(*self.tracks.insert(rights.write(PRESENCE)))
    }
}

impl Place {
    /// The same for somebody who has a socket here. When many ask at once they wait for each other.
    pub async fn asks(&self, viewer: &Viewer, name: &str, about: (&[&str], &[&str])) -> Result<Rights, Silent> {
        let by = Instant::now() + WITHIN;
        let _turn = timeout_at(by, self.questions.acquire()).await.map_err(|_| Silent::Away)?;
        asks(&*self.database(), self.room(by, ANSWER_MAX), viewer, name, about).await
    }
}
