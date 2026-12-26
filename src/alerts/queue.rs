//! Messages on their way (contract insights.md "Alerts", "Sending"). They are written down in the
//! transaction that finds what they tell of, and sent beside it: no pass, no request and no other
//! channel waits for a stranger's server. Those of one channel go one after the other, and what a
//! restart cuts off is sent again under the same id.

use std::time::Duration;

use serde_json::Value;
use sqlx::PgConnection;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use uuid::Uuid;

use super::message::Message;
use super::send::{self, Failure, WAY, Way};
use crate::error::AppError;
use crate::http::inflight::starved;
use crate::pool::Db;
use crate::state::AppState;

/// Messages of one process that are sent at the same time.
const AT_ONCE: usize = 8;
/// So many wait for a channel. Then the oldest go, and the next one says how many are missing.
const WAITING: i64 = 50;
const TRIES: i32 = 3;
/// Between two tries, when the other side names no time.
const PAUSE: Duration = Duration::from_secs(10);
/// How often the worker looks when nobody wakes it.
const IDLE: Duration = Duration::from_secs(60);

/// Wakes the worker.
#[derive(Default)]
pub struct Queue {
    kick: Notify,
}

impl Queue {
    /// Messages were written down, and their transaction is over.
    pub fn kick(&self) {
        self.kick.notify_one();
    }
}

/// Puts `messages`, each with its channel, behind those that wait already.
pub async fn put(conn: &mut PgConnection, messages: &[(Uuid, Message)]) -> Result<(), sqlx::Error> {
    if messages.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = messages.iter().map(|_| Uuid::now_v7()).collect();
    let channels: Vec<Uuid> = messages.iter().map(|(channel, _)| *channel).collect();
    let texts: Vec<Value> = messages.iter().map(|(_, m)| serde_json::to_value(m).unwrap_or_default()).collect();
    sqlx::query(
        "INSERT INTO alert_messages (id, channel_id, message) SELECT * FROM UNNEST($1::uuid[], $2::uuid[], $3::jsonb[])",
    )
    .bind(&ids)
    .bind(&channels)
    .bind(&texts)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "WITH places AS (SELECT id, row_number() OVER (PARTITION BY channel_id ORDER BY id DESC) AS place \
                          FROM alert_messages WHERE channel_id = ANY($1)), \
              gone AS (DELETE FROM alert_messages m USING places p WHERE p.id = m.id AND p.place > $2 \
                       RETURNING m.channel_id), \
              sums AS (SELECT channel_id, count(*)::int AS n FROM gone GROUP BY channel_id) \
         UPDATE alert_channels c SET missed = c.missed + s.n FROM sums s WHERE s.channel_id = c.id",
    )
    .bind(&channels)
    .bind(WAITING)
    .execute(conn)
    .await
    .map(|_| ())
}

/// One that this process sends now.
#[derive(sqlx::FromRow)]
struct Due {
    id: Uuid,
    message: Value,
    /// This one included.
    tries: i32,
    enabled: bool,
    status: String,
    missed: i32,
    #[sqlx(flatten)]
    way: Way,
}

/// Takes the first message of each channel, if its time has come. Nobody else gets it for a minute,
/// which is longer than a try lasts.
///
/// When there are more than can be sent at once, chance decides and not their age: a slow server
/// for which fifty wait would come before everybody else's one. Channels that fail come last.
async fn claim(db: &Db, room: usize) -> Result<Vec<Due>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH first AS (SELECT DISTINCT ON (channel_id) id FROM alert_messages ORDER BY channel_id, id), \
              due AS (SELECT m.id FROM alert_messages m JOIN first f ON f.id = m.id \
                        JOIN alert_channels o ON o.id = m.channel_id WHERE m.next_at <= now() \
                       ORDER BY o.failures > 0, random() LIMIT $1 FOR UPDATE OF m SKIP LOCKED) \
         UPDATE alert_messages m SET tries = m.tries + 1, next_at = now() + interval '60 seconds' \
           FROM due, alert_channels c WHERE m.id = due.id AND c.id = m.channel_id \
         RETURNING m.id, m.message, m.tries, c.enabled, c.status, c.missed, {WAY}"
    )))
    .bind(i64::try_from(room).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await
}

/// Until the next message may be sent. One that is being sent stands before those of its channel.
async fn pause(db: &Db) -> Result<Duration, sqlx::Error> {
    let seconds: Option<f64> = sqlx::query_scalar(
        "SELECT extract(epoch FROM min(next_at) - now())::float8 \
           FROM (SELECT DISTINCT ON (channel_id) next_at FROM alert_messages ORDER BY channel_id, id) first",
    )
    .fetch_one(db)
    .await?;
    Ok(seconds.map_or(IDLE, |s| Duration::from_secs_f64(s.clamp(0.1, IDLE.as_secs_f64()))))
}

/// Begins with every message whose time has come, as far as there is room.
async fn begin(state: &AppState, sending: &mut JoinSet<()>) -> Result<(), sqlx::Error> {
    let room = AT_ONCE.saturating_sub(sending.len());
    if room > 0 {
        for due in claim(&state.db, room).await? {
            sending.spawn(attempt(state.clone(), due));
        }
    }
    Ok(())
}

/// Sends what comes into the queue, for as long as the process runs.
pub async fn run(state: AppState) {
    let mut sending = JoinSet::new();
    loop {
        let turn = state.turns.take("alert messages").await;
        let next = match begin(&state, &mut sending).await {
            // No room: the next one that ends makes some.
            Ok(()) if sending.len() >= AT_ONCE => Ok(IDLE),
            Ok(()) => pause(&state.db).await,
            Err(e) => Err(e),
        };
        drop(turn);
        let next = next.unwrap_or_else(|e| {
            let err = AppError::from(e);
            if !starved(&err, "alert messages") {
                tracing::warn!(error = %err, "alert messages wait");
            }
            PAUSE
        });
        tokio::select! {
            () = state.alerts.kick.notified() => {}
            Some(_) = sending.join_next() => {}
            () = tokio::time::sleep(next) => {}
        }
    }
}

/// Sends all that may be sent now and returns when it is done: for tests, where no worker runs.
pub async fn send_waiting(state: &AppState) -> Result<(), sqlx::Error> {
    let mut sending = JoinSet::new();
    loop {
        begin(state, &mut sending).await?;
        if sending.join_next().await.is_none() {
            return Ok(());
        }
    }
}

async fn attempt(state: AppState, due: Due) {
    let result: Option<Result<(), Failure>> = if !due.enabled {
        // Turned off meanwhile.
        None
    } else if due.tries > TRIES {
        // Whoever began the last ones never came back to say how it went.
        Some(Err(send::Code::NoAnswer.into()))
    } else {
        match serde_json::from_value::<Message>(due.message) {
            Ok(message) => Some(send::send(&state, &due.way, due.id, &message, due.missed).await),
            Err(e) => {
                tracing::error!(error = %e, message_id = %due.id, "an alert message cannot be read");
                Some(Err(send::Code::Refused.into()))
            }
        }
    };
    let _turn = state.turns.take("alert messages").await;
    let noted = match result {
        None => forget(&state.db, due.way.channel_id).await,
        Some(Ok(())) => arrived(&state.db, &due.way, Some(due.id), due.missed).await,
        Some(Err(failure)) if failure.code.passes() && due.tries < TRIES && due.status != "failing" => {
            again(&state.db, due.id, failure.after.unwrap_or(PAUSE)).await
        }
        Some(Err(failure)) => lost(&state.db, &due.way, Some(due.id), &failure).await,
    };
    if let Err(e) = noted {
        tracing::warn!(error = %e, channel_id = %due.way.channel_id, "the outcome of an alert message is not noted");
    }
}

/// Drops what waits for a channel.
pub async fn forget(db: impl sqlx::PgExecutor<'_>, channel_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alert_messages WHERE channel_id = $1").bind(channel_id).execute(db).await.map(|_| ())
}

async fn again(db: &Db, id: Uuid, after: Duration) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE alert_messages SET next_at = now() + make_interval(secs => $2) WHERE id = $1")
        .bind(id)
        .bind(after.as_secs_f64())
        .execute(db)
        .await
        .map(|_| ())
}

/// A message has arrived (`None`: a test, which waited nowhere), and with it how many are missing.
/// What it says about the channel counts for the address that it was sent to.
pub async fn arrived(db: &Db, way: &Way, id: Option<Uuid>, told: i32) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH sent AS (DELETE FROM alert_messages WHERE id = $1) \
         UPDATE alert_channels SET failures = 0, status = 'active', last_error = NULL, missed = greatest(missed - $4, 0) \
          WHERE id = $2 AND url_sealed IS NOT DISTINCT FROM $3 \
            AND (failures <> 0 OR status <> 'active' OR last_error IS NOT NULL OR missed <> 0)",
    )
    .bind(id)
    .bind(way.channel_id)
    .bind(&way.url_sealed)
    .bind(told)
    .execute(db)
    .await
    .map(|_| ())
}

/// A message has not arrived and is not tried again. The channel is `failing` at once when its
/// address is gone, else after three in a row.
pub async fn lost(db: &Db, way: &Way, id: Option<Uuid>, failure: &Failure) -> Result<(), sqlx::Error> {
    sqlx::query(
        "WITH lost AS (DELETE FROM alert_messages WHERE id = $1) \
         UPDATE alert_channels \
            SET failures = failures + 1, missed = missed + CASE WHEN $1 IS NULL THEN 0 ELSE 1 END, \
                status = CASE WHEN $4 = 'gone' OR failures + 1 >= 3 THEN 'failing' ELSE status END, \
                last_error = jsonb_build_object('code', $4, 'status', $5::int, 'at', now()) \
          WHERE id = $2 AND url_sealed IS NOT DISTINCT FROM $3",
    )
    .bind(id)
    .bind(way.channel_id)
    .bind(&way.url_sealed)
    .bind(failure.code.as_str())
    .bind(failure.status.map(i32::from))
    .execute(db)
    .await
    .map(|_| ())
}
