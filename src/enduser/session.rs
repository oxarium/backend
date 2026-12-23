//! One path to a session (docs/auth-parity.md rule 3.1): a sign-in method
//! proves who the user is ([`Proof`]) and [`complete`] opens the session,
//! records the consent and mints the tokens, with one round trip and one
//! commit (auth.md "Cost per operation").
//!
//! Today it serves the `/auth/v1` adapter, which hands tokens to the app
//! directly; the hosted pages and the OIDC code flow move onto it as they
//! are touched.

use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::flow::{new_token, token_hash};
use crate::enduser::key_set;
use crate::enduser::limits::{address_bytes, failure_key};
use crate::enduser::store::{self, Granted, NewRefresh, NewSession, Opening, User};
use crate::enduser::token;
use crate::enduser::web::Ctx;
use crate::error::AppError;
use crate::state::AppState;
use crate::wsdb::Conn;

/// What a sign-in method proved.
pub struct Proof<'a> {
    pub user: &'a User,
    /// The session's `amr`: `pwd`, `otp`, `fed`.
    pub amr: &'static str,
    /// A password was checked without a connection: the session opens only
    /// while the user and the address are still under the failure limits.
    pub password: bool,
    /// A new hash of the password, made with the current parameters.
    pub rehash: Option<String>,
}

/// Tokens for a project's app.
pub struct ForApp<'a> {
    pub client: &'a Client,
    pub env: EnvironmentKind,
    pub scope: &'a str,
}

/// An opened session: the token answer (OIDC shape, with a refresh token)
/// and what it was minted from.
pub struct Completed {
    pub tokens: serde_json::Value,
    pub granted: Granted,
}

/// Why no session was opened.
pub enum Refused {
    /// A password sign-in reached the failure limits while it hashed: it
    /// answers like a wrong password.
    OverLimits,
    /// The project bans the user: the session just opened is ended again.
    Banned,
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
    let keys = key_set(state, ctx.tenant.workspace_id).await?;
    let user = proof.user;
    let limits = proof.password.then(|| {
        (failure_key("password_user", user.email.as_bytes()), failure_key("password_address", &address_bytes(ctx.ip)))
    });
    // The session's own token is never handed out: no cookie on this path.
    let session_token = new_token()?;
    let refresh_token = new_token()?;
    let session_id = Uuid::now_v7();
    let session_hash = token_hash(&session_token);
    let refresh_hash = token_hash(&refresh_token);
    let opening = Opening {
        session: NewSession {
            id: session_id,
            user_id: user.id,
            token_hash: &session_hash,
            amr: proof.amr,
            ip: ctx.raw_ip.map(|ip| ip.to_string()),
            user_agent: ctx.user_agent(),
            replaces: None,
            under_limits: limits.as_ref().map(|(u, a)| (u.as_str(), a.as_str())),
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
        },
        rehash: proof.rehash.as_deref(),
    };
    let Some(granted) = store::open_session(conn, &opening).await? else {
        // Right password over the limit: counted and answered like a wrong one.
        if let Some((user_key, address_key)) = &limits {
            store::password_failed(conn, user_key, address_key).await?;
        }
        return Err(Refused::OverLimits);
    };
    if granted.project_banned {
        // Found in the write's own answer; only a banned sign-in pays the
        // second round trip. Its refresh token goes with the session.
        conn.execute("DELETE FROM auth_private.sessions WHERE id = $1", crate::params![session_id]).await?;
        return Err(Refused::Banned);
    }
    let tokens = token::mint(&keys, &ctx.tenant, &granted, None, Some(refresh_token.as_str()))?;
    Ok(Completed { tokens, granted })
}
