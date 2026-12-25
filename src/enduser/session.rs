//! One path to a session (docs/auth-parity.md rule 3.1): a sign-in method
//! proves who the user is ([`Proof`]) and [`complete`] opens the session,
//! records the consent and mints the tokens, with one round trip and one
//! commit (auth.md "Cost per operation").
//!
//! Today it serves the `/auth/v1` adapter, which hands tokens to the app
//! directly; the hosted pages and the OIDC code flow move onto it as they
//! are touched.

use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::factors::{Kind, Passed};
use crate::enduser::flow::{new_token, token_hash};
use crate::enduser::store::{self, Granted, NewRefresh, NewSession, Opening, User, Way};
use crate::enduser::token;
use crate::enduser::web::Ctx;
use crate::error::AppError;
use crate::state::AppState;
use crate::wsdb::Conn;

/// What a sign-in method proved.
pub struct Proof<'a> {
    pub user: &'a User,
    pub way: Way<'a>,
    /// A password was checked without a connection: the session opens only
    /// while the attempt is good.
    pub attempt: Option<store::Attempt>,
    /// A new hash of the checked password, made with the current parameters.
    pub rehash: Option<crate::enduser::store::Rehash>,
    /// The session that asked for this one: the second step that it passed is
    /// this one's as well.
    pub step_of: Option<Uuid>,
}

impl<'a> Proof<'a> {
    /// `user` came in by `way`, and proved nothing more.
    pub fn of(user: &'a User, way: impl Into<Way<'a>>) -> Self {
        Self { user, way: way.into(), attempt: None, rehash: None, step_of: None }
    }
}

/// Tokens for a project's app.
pub struct ForApp<'a> {
    pub client: &'a Client,
    pub env: EnvironmentKind,
    pub scope: &'a str,
    /// The project takes new accounts ([`crate::enduser::takes_new_accounts`]).
    pub open: bool,
}

/// An opened session: the token answer (OIDC shape, with a refresh token)
/// and what it was minted from.
pub struct Completed {
    pub tokens: serde_json::Value,
    pub granted: Granted,
}

/// Why no session was opened.
pub enum Refused {
    /// What proved it counts no longer. While a password sign-in hashed, the
    /// failure limits were reached or somebody set a new password: it answers
    /// like a wrong one. What a passkey has signed was used before, or the
    /// passkey is gone.
    Stale,
    /// The project bans the user: the session just opened is ended again.
    Banned,
    /// The project takes no new accounts and the user has none there:
    /// nothing was written.
    Closed,
    Failed(AppError),
}

impl From<AppError> for Refused {
    fn from(err: AppError) -> Self {
        Refused::Failed(err)
    }
}

impl From<crate::wsdb::DbError> for Refused {
    fn from(err: crate::wsdb::DbError) -> Self {
        Refused::Failed(err.into())
    }
}

/// Opens a session of `proof.user` for `app` and mints its tokens.
pub async fn complete(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    proof: Proof<'_>,
    app: ForApp<'_>,
) -> Result<Completed, Refused> {
    let keys = ctx.keys(state).await?;
    let user = proof.user;
    let passkey = proof.way.passkey;
    // A closed project takes no new account (one round trip more, only then).
    // Whoever has a passkey for it has an account.
    if !app.open && passkey.is_none() && !store::has_account(conn, user.id, app.client.row.project_id).await? {
        return Err(Refused::Closed);
    }
    // The session's own token is never handed out: no cookie on this path.
    let session_token = new_token()?;
    let refresh_token = new_token()?;
    let session_id = Uuid::now_v7();
    let session_hash = token_hash(&session_token);
    let refresh_hash = ctx.bound_hash(&refresh_token);
    // Whose device has checked who holds it has passed the second step with it.
    let step = passkey.filter(|used| used.verified).map(|used| Passed {
        factor: Some(used.passkey),
        method: Some(Kind::Passkey.method().to_owned()),
        at: Some(OffsetDateTime::now_utc()),
        counts: true,
    });
    let opening = Opening {
        session: NewSession {
            id: session_id,
            user_id: user.id,
            token_hash: &session_hash,
            way: proof.way,
            ip: ctx.raw_ip.map(|ip| ip.to_string()),
            user_agent: ctx.user_agent(),
            replaces: None,
            attempt: proof.attempt.as_ref(),
            project_id: Some(app.client.row.project_id),
            step: None,
        },
        refresh: NewRefresh {
            id: Uuid::now_v7(),
            family_id: Uuid::now_v7(),
            token_hash: &refresh_hash,
            user_id: user.id,
            session_id,
            client_id: app.client.id(),
            project_id: app.client.row.project_id,
            scope: app.scope,
            env: app.env.as_str(),
            confidential: false,
            step: step.as_ref(),
        },
        step_of: proof.step_of,
        rehash: proof.rehash.as_ref(),
        give_back: store::give_back_bans(&ctx.macs, &user.email, Some(app.client.row.project_id)),
        open: app.open,
    };
    let Some(granted) = store::open_session(conn, &opening).await? else {
        // Counted like a wrong one, too.
        if let Some(attempt) = &proof.attempt {
            attempt.failed(conn).await?;
        }
        return Err(Refused::Stale);
    };
    if granted.project_banned {
        // Found in the write's own answer; only a banned sign-in pays the
        // second round trip. Its refresh token goes with the session.
        conn.execute("DELETE FROM auth_private.sessions WHERE id = $1", crate::params![session_id]).await?;
        return Err(Refused::Banned);
    }
    let tokens = token::mint(&keys, ctx, &granted, None, Some(refresh_token.as_str()))?;
    Ok(Completed { tokens, granted })
}
