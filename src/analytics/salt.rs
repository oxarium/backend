//! The daily salt of visitor hashes (insights.md "Event", `visitor`).
//!
//! The HTTP router hashes (salt, project, client address, User-Agent) into
//! the 64 bits it reports, so the control plane never sees an address. The
//! salt comes with the routes snapshot, changes at 00:00 Asia/Jakarta and is
//! deleted after 48 hours: yesterday's visitors cannot be linked to today's.

use std::sync::Mutex;

use time::{Date, OffsetDateTime, UtcOffset};

use crate::error::AppResult;
use crate::repo;
use crate::state::AppState;

/// Asia/Jakarta has no daylight saving time.
const JAKARTA: UtcOffset = match UtcOffset::from_hms(7, 0, 0) {
    Ok(offset) => offset,
    Err(_) => UtcOffset::UTC,
};

/// What the routes snapshot carries (`analytics`).
#[derive(Clone, Debug, serde::Serialize)]
pub struct Salt {
    /// The day in Asia/Jakarta, `YYYY-MM-DD`.
    #[serde(serialize_with = "iso_date")]
    pub day: Date,
    /// Base64 of 32 random bytes.
    pub salt: String,
}

fn iso_date<S: serde::Serializer>(day: &Date, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{:04}-{:02}-{:02}", day.year(), u8::from(day.month()), day.day()))
}

/// This replica's copy of today's salt.
#[derive(Default)]
pub struct Salts(Mutex<Option<Salt>>);

fn today() -> Date {
    OffsetDateTime::now_utc().to_offset(JAKARTA).date()
}

impl Salts {
    fn cached(&self) -> Option<Salt> {
        let slot = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        slot.clone().filter(|salt| salt.day == today())
    }

    fn store(&self, salt: Salt) {
        *self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(salt);
    }
}

/// Today's salt: every replica reads the same row, the first one creates it.
pub async fn current(state: &AppState) -> AppResult<Salt> {
    if let Some(salt) = state.analytics.salt.cached() {
        return Ok(salt);
    }
    let fresh = crate::crypto::random_array::<32>()?;
    let mut conn = state.db.acquire().await?;
    let (day, bytes) = repo::analytics::salt_of_today(&mut conn, &fresh).await?;
    conn.done();
    let salt = Salt { day, salt: data_encoding::BASE64.encode(&bytes) };
    state.analytics.salt.store(salt.clone());
    Ok(salt)
}

/// Run every minute: at the change of day, routers get a new snapshot.
pub async fn rotate(state: &AppState) {
    if !state.config.compute.enabled() {
        return;
    }
    let had = state.analytics.salt.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).is_some();
    if state.analytics.salt.cached().is_some() {
        return;
    }
    match current(state).await {
        // The first read after a start changes nothing for the routers.
        Ok(_) if had => crate::compute::routes::changed(state).await,
        Ok(_) => {}
        Err(err) => tracing::warn!(error = %err, "analytics salt rotation failed"),
    }
}
