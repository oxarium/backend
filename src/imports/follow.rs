//! The browsers that are still at the source after the cutover (docs/auth-parity.md section 7 point 3). They go on
//! there until the app's address leads here, and get a new refresh token about every hour, which says nothing of the
//! one before it. So the import looks at the source once a minute. A session that came along and that nobody has used
//! here goes on as it does there: it gets the newer token, and it ends where somebody signed out, was banned or
//! deleted. No other one is opened, and what somebody has used here is out of the source's reach.
//!
//! The connection to the source is kept sealed for that, in a row of its own (`import_follows`), for a day at most.
//! It ends before that when no session waits any more, when the source has not answered for ten minutes (whoever moved
//! an app pauses it), or when somebody says so. Whatever ends it deletes the row.

use std::time::{Duration, Instant};

use serde::Deserialize;
use uuid::Uuid;

use super::sessions::{BATCH, Limits, Reader, Writer, Written, unreadable};
use super::source::{self, SourceConn};
use super::users::Columns;
use super::{JobError, catalog, job};
use crate::crypto::Aad;
use crate::repo;
use crate::repo::imports::{Follow, Saw};
use crate::service::AuditCtx;
use crate::state::AppState;

/// Looks that a replica takes at a time, one of each workspace: nobody's slow sources keep the others waiting.
pub const AT_A_TIME: usize = 4;
/// A look is over before the next one of its import may begin, which is a minute after it began.
const LOOK_MAX: Duration = Duration::from_secs(50);
/// Before that it begins nothing more: the next one goes on where it stopped. The newer tokens may take half of it.
const ENOUGH: Duration = Duration::from_secs(40);
/// How long the source may take to go on with an answer. Else it does not answer.
const SILENCE: Duration = Duration::from_secs(20);
/// Tokens of one answer of the source.
const PAGE: usize = 1_000;
/// Batches of accounts with which a look goes on with its round of all that wait: 5,000 accounts a minute.
const ROUND: usize = 20;

/// The look that has been due for the longest time, but for those of the workspaces `busy`.
pub async fn due(state: &AppState, busy: &[Uuid]) -> Option<Follow> {
    let _turn = state.turns.take("import look").await;
    repo::imports::due_follow(&state.db, busy).await.unwrap_or_else(|err| {
        tracing::warn!(error = %err, "import: no look at a source could begin");
        None
    })
}

/// Takes the looks that are due, one after the other; returns how many.
pub async fn run_due(state: &AppState) -> usize {
    let mut taken = 0;
    while let Some(follow) = due(state, &[]).await {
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
        match tokio::time::timeout(LOOK_MAX, catch_up(state, follow)).await {
            Ok(Ok(waits)) => (!waits).then_some("done"),
            Ok(Err(err)) if err.code.starts_with("source_") => {
                tracing::info!(code = err.code, import = %id, "import: the source says nothing of its sessions");
                let given_up = repo::imports::follow_silent(&state.db, id).await.unwrap_or_else(|err| {
                    tracing::warn!(error = %err, import = %id, "import: a silent source could not be noted");
                    false
                });
                given_up.then_some("source")
            }
            // Not the source's fault: the next look goes on.
            failed => {
                let code = failed.map_or("timeout", |looked| looked.map_or_else(|err| err.code, |_| "none"));
                tracing::warn!(code, import = %id, "import: a look at the source was not finished");
                None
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

/// Brings the sessions that wait here up to date: of whoever got a token since the last look but one, and of the next
/// accounts of the round. `false`: none waits any more.
async fn catch_up(state: &AppState, follow: &Follow) -> Result<bool, JobError> {
    let began = Instant::now();
    let Some(row) = repo::imports::get(&state.db, follow.import_id).await? else { return Ok(true) };
    let aad = Aad::FollowedSource { workspace_id: row.workspace_id, import_id: row.id };
    let (source, _) = job::unseal(state, &follow.source_key_id, &follow.source_sealed, aad)?;
    let mut writer = Writer::new(state, &row, Limits::LOOK.all as u64).await?;
    // Nothing is asked for that could not be written. Without a database no session is left.
    match writer.target.database().await? {
        Some(true) => {}
        away => return Ok(away.is_some()),
    }
    let mut src = source::connect(state, &source).await?;
    src.stream_mut().wait_for(SILENCE);
    source::newest(&mut src).await.map_err(|e| source::query_error(&e))?;
    let mut reader = Reader::new(&Columns::read(&mut src).await?, Limits::LOOK);
    if reader.report.unread {
        return Err(unreadable());
    }
    // Somebody may end the looks at any time: it is asked before each batch of accounts.
    let goes_on = || repo::imports::follow_goes_on(&state.db, row.id);
    let mut wanted = true;
    let (mut after, mut round_after) = (follow.after_id, follow.round_after);
    while wanted && began.elapsed() < ENOUGH / 2 {
        let newer = Newer::read(&mut src, after).await?;
        let Some(upto) = newer.upto else { break };
        for users in newer.users.chunks(BATCH) {
            if !goes_on().await? {
                break;
            }
            let owners = writer.waiting_of(users).await?;
            writer.renew(&mut src, &mut reader, owners).await?;
        }
        wanted = note(state, follow, &mut writer, Saw::Tokens(upto)).await?;
        after = upto;
        if !newer.full {
            break;
        }
    }
    let mut waits = true;
    wanted = wanted && goes_on().await?;
    for _ in 0..ROUND {
        if !wanted || began.elapsed() > ENOUGH {
            break;
        }
        let owners = writer.waiting(round_after).await?;
        let Some(last) = owners.last().map(|owner| owner.holder) else {
            // The round is through, and the next look begins another one. Where that finds nobody, it was the last.
            waits = !round_after.is_nil();
            note(state, follow, &mut writer, Saw::Accounts(Uuid::nil())).await?;
            break;
        };
        round_after = last;
        writer.renew(&mut src, &mut reader, owners).await?;
        wanted = note(state, follow, &mut writer, Saw::Accounts(last)).await?;
    }
    catalog::finish(&mut src).await;
    src.close().await;
    Ok(waits)
}

/// Notes how far the look came, with what was written since the last note. `false`: somebody has ended the looks.
async fn note(state: &AppState, follow: &Follow, writer: &mut Writer<'_>, saw: Saw) -> Result<bool, JobError> {
    let Written { renewed, ended, .. } = std::mem::take(&mut writer.done);
    Ok(repo::imports::follow_saw(&state.db, follow, saw, renewed, ended).await?)
}
