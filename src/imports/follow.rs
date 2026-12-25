//! The browsers that are still at the source after the cutover (docs/auth-parity.md section 7 point 3): they go on
//! there until the app's address leads here, and get a new refresh token about every hour. A random one says nothing
//! of the one before it, so the import looks for the new ones once a minute and brings the sessions that they belong to
//! up to date ([`super::sessions`]), under the same rules as the cutover. Whoever signed out there, was banned or
//! deleted has no new one: so each look also compares the sessions of some more accounts, one round after the other.
//!
//! It keeps the connection to the source sealed for that, in a row of its own (`import_follows`), for a day at most.
//! Before that it ends when the source has not answered for ten minutes (whoever moved an app pauses it), or when
//! somebody says so. Whatever ends it deletes the row.

use std::time::Duration;

use serde::Deserialize;
use uuid::Uuid;

use super::sessions::{BATCH, Limits, Reader, Writer, Written, array, owners};
use super::source::{self, SourceConn};
use super::users::Columns;
use super::{JobError, catalog, job};
use crate::crypto::Aad;
use crate::repo;
use crate::repo::imports::{Follow, Saw};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Looks that a replica takes at a time: a source that is slow to answer keeps no other one waiting.
pub const AT_A_TIME: usize = 4;
/// A look is over before the next one of its import may begin, which is a minute after it began.
const LOOK_MAX: Duration = Duration::from_secs(50);
/// Tokens of one answer of the source.
const PAGE: usize = 1_000;
/// Batches of accounts that a look goes on with its round.
const ROUND: usize = 4;

/// The look that has been due for the longest time.
pub async fn due(state: &AppState) -> Option<Follow> {
    let _turn = state.turns.take("import look").await;
    repo::imports::due_follow(&state.db).await.unwrap_or_else(|err| {
        tracing::warn!(error = %err, "import: no look at a source could begin");
        None
    })
}

/// Takes the looks that are due, one after the other; returns how many.
pub async fn run_due(state: &AppState) -> usize {
    let mut taken = 0;
    while let Some(follow) = due(state).await {
        look(state, &follow).await;
        taken += 1;
    }
    taken
}

/// One look at the source, or the end of all of them.
pub async fn look(state: &AppState, follow: &Follow) {
    let id = follow.import_id;
    let ended = if follow.over {
        Some("time")
    } else {
        match tokio::time::timeout(LOOK_MAX, newer(state, follow)).await {
            Ok(Ok(())) => None,
            // Not the source's fault: the next look tries again.
            Ok(Err(err)) if !err.code.starts_with("source_") => {
                tracing::warn!(code = err.code, import = %id, "import: a look at the source failed");
                None
            }
            silent => {
                let code = silent.map_or("timeout", |looked| looked.map_or_else(|err| err.code, |()| "none"));
                tracing::info!(code, import = %id, "import: the source did not say which tokens are newer");
                let given_up = repo::imports::follow_silent(&state.db, id).await.unwrap_or_else(|err| {
                    tracing::warn!(error = %err, import = %id, "import: a silent source could not be noted");
                    false
                });
                given_up.then_some("source")
            }
        }
    };
    if let Some(by) = ended
        && let Err(err) = crate::service::imports::end_follow(state, id, by, &AuditCtx::system()).await
    {
        tracing::warn!(error = %err, import = %id, "import: the connection to the source could not be erased");
    }
}

/// The tokens after the one with the id `$1`.
#[derive(Deserialize)]
struct Newer {
    /// The highest id among them.
    upto: Option<i64>,
    /// There may be more.
    full: bool,
    /// Whose they are.
    users: Vec<Uuid>,
}

impl Newer {
    async fn read(src: &mut SourceConn, after: i64) -> Result<Self, JobError> {
        let sql = format!(
            "SELECT jsonb_build_object('upto', max(n.id), 'full', count(*) = {PAGE}, 'users', \
                      coalesce(jsonb_agg(DISTINCT n.user_id) FILTER (WHERE n.user_id IS NOT NULL), '[]'::jsonb)) \
               FROM (SELECT r.id, s.user_id FROM auth.refresh_tokens r \
                       LEFT JOIN auth.sessions s ON s.id = r.session_id \
                      WHERE r.id > $1::bigint ORDER BY r.id LIMIT {PAGE}) n"
        );
        let answer: Vec<Self> = catalog::rows_with(src, &sql, vec![Some(after.to_string())]).await?;
        let newer = answer.into_iter().next().filter(|newer| newer.upto.is_none_or(|upto| upto > after));
        newer.ok_or_else(|| JobError::new("source_invalid", "The source does not say which tokens are newer."))
    }
}

/// Brings the sessions up to date that got a token since the last look but one, and those of the next accounts of the
/// round.
async fn newer(state: &AppState, follow: &Follow) -> Result<(), JobError> {
    let Some(row) = repo::imports::get(&state.db, follow.import_id).await? else { return Ok(()) };
    let aad = Aad::FollowedSource { workspace_id: row.workspace_id, import_id: row.id };
    let (source, _) = job::unseal(state, &follow.source_key_id, &follow.source_sealed, aad)?;
    let limits = Limits::default();
    let room = (limits.all as u64).saturating_sub(u64::try_from(follow.came).unwrap_or(0));
    let mut writer = Writer::new(state, &row, room).await?;
    // Nothing is asked for that could not be written.
    if writer.target.database().await? != Some(true) {
        return Ok(());
    }
    let mut src = source::connect(state, &source).await?;
    source::newest(&mut src).await.map_err(|e| source::query_error(&e))?;
    let mut reader = Reader::new(&Columns::read(&mut src).await?, limits);
    if reader.report.unread {
        return Err(JobError::new("source_invalid", "The source's sessions can no longer be read."));
    }
    let accounts = owners("coalesce(c.subject, c.user_id) = ANY ($2::uuid[])");
    let (mut after, mut round_after) = (follow.after_id, follow.round_after);
    loop {
        let newer = Newer::read(&mut src, after).await?;
        if !repo::imports::follow_answered(&state.db, row.id).await? {
            // Somebody ended the looks.
            return Ok(());
        }
        let Some(upto) = newer.upto else { break };
        for users in newer.users.chunks(BATCH) {
            let owners = writer.owners(&accounts, array(users.iter().copied())).await?;
            writer.bring(&mut src, &mut reader, owners, true, &|| Ok(())).await?;
        }
        note(state, follow, &mut writer, Some(upto), round_after).await?;
        after = upto;
        if !newer.full {
            break;
        }
    }
    for _ in 0..ROUND {
        let owners = writer.noted(round_after).await?;
        let through = owners.is_empty();
        // Every id that this import made is later than its own: from there the next round begins.
        round_after = owners.last().map_or(row.id, |owner| owner.holder);
        writer.bring(&mut src, &mut reader, owners, true, &|| Ok(())).await?;
        note(state, follow, &mut writer, None, round_after).await?;
        if through {
            break;
        }
    }
    catalog::finish(&mut src).await;
    src.close().await;
    Ok(())
}

/// Notes how far the look came, with what was written since the last note.
async fn note(
    state: &AppState,
    follow: &Follow,
    writer: &mut Writer<'_>,
    upto: Option<i64>,
    round_after: Uuid,
) -> Result<(), JobError> {
    let Written { renewed, opened, ended, .. } = std::mem::take(&mut writer.done);
    let saw = Saw { upto, round_after, renewed, opened, ended };
    Ok(repo::imports::follow_saw(&state.db, follow, &saw).await?)
}
