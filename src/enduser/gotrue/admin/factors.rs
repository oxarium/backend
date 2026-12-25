//! `supabase.auth.admin.mfa.*` (auth.md "Phase B: the second step"): a project's server sees which factors an account
//! of its has, and takes one away for somebody who has lost it. No call adds one, reads a secret or passes a step for
//! somebody.

use std::sync::LazyLock;

use axum::Extension;
use axum::extract::{Path, State};
use axum::response::Response;
use serde_json::{Value, json};

use super::super::factors::{factor_id, no_factor};
use super::super::{Error, reply};
use super::{AdminKey, audit, invalid_api_key, no_user, project_of, user_id};
use crate::enduser::factors::{self, Ask, Change, Kind, Look, Outcome, Owner, Verdict, Writes};
use crate::enduser::users::{ACCOUNT_ID, consented};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{connect, notices, relay};
use crate::params;
use crate::state::AppState;
use crate::wsdb::{Json, first};

/// The factors of the account `$2` in project `$1`, as its user object shows them.
static LISTED: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT coalesce(c.factors, '[]'::jsonb) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        consented("c")
    )
});

/// The factor `$3` of the account of user `$2` in project `$1`, in the same shape.
const SHOWN: &str = "SELECT f FROM auth.consents c, jsonb_array_elements(c.factors) f \
                      WHERE c.project_id = $1 AND c.user_id = $2 AND f ->> 'id' = $3";

/// `GET /auth/v1/admin/users/{id}/factors` (`admin.mfa.listFactors`): the bare list.
pub(super) async fn list(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path(id): Path<String>,
) -> Response {
    let result = async {
        let (project, id) = (project_of(&ctx)?, user_id(&id)?);
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let found: Option<Value> = conn.query_opt(&LISTED, params![project, id]).await?;
        let found = found.ok_or(no_user())?;
        audit::read(&state, &key, 1);
        Ok(found)
    };
    reply(result.await)
}

/// `DELETE /auth/v1/admin/users/{id}/factors/{factor_id}` (`admin.mfa.deleteFactor`), and with the last one the
/// recovery codes. The answer is the factor as it was. One that was verified ends every session of the account, and its
/// owner hears of it; one that was not has guarded nothing.
pub(super) async fn delete(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path((id, factor)): Path<(String, String)>,
) -> Response {
    let result = async {
        let (project, id) = (project_of(&ctx)?, user_id(&id)?);
        let factor = factor_id(&factor)?;
        let client = web::client_of(&state, &ctx, &key.owner.project_ref).await?.ok_or(invalid_api_key())?;
        let owner = Owner::Account { project, id };
        let decide = |look: &Look| {
            let found = look.factor(factor).filter(|factor| factor.kind != Kind::Passkey).ok_or(no_factor())?;
            let gone = look.go_with(factor);
            let mut writes = Writes::default();
            let shown = writes.add(SHOWN, params![project, look.user, factor]);
            factors::take_away(&mut writes, owner, look, &gone, "key");
            if found.verified {
                let last = !look.factors.iter().any(|factor| factor.verified && !gone.contains(&factor.id));
                writes.mail(owner, look, Change::Removed { kind: found.kind, last });
            }
            let told = audit::payload(&key, &[], &[("kinds", json!(look.kinds(&gone)))]);
            let (sql, params) = audit::event_parts(project, look.user, "auth.factor_deleted", &told);
            writes.add(sql, params);
            Ok::<_, Error>(Verdict::Write(shown, writes))
        };
        let workspace = ctx.tenant.workspace_id;
        let mut conn = connect(&state, workspace).await?;
        let outcome = factors::settle(&state, workspace, &mut conn, &Ask::of_an_admin(owner), decide).await?;
        drop(conn);
        let (shown, written) = match outcome {
            Outcome::Written(shown, written) => (shown, written),
            Outcome::Refused(refused) => return Err(refused),
            Outcome::Wrong(..) | Outcome::Gone => return Err(no_user()),
        };
        written.ended.tell(&state, workspace).await;
        if let Some((to, change)) = written.notice {
            let app = Some(client.branding.app_name.as_str());
            notices::second_step(&state, &ctx.tenant, ctx.lang(None), &to, app, change);
        }
        relay::relay_soon(&state, workspace);
        let shown: Option<Json<Value>> = first(written.results.into_iter().nth(shown))?;
        shown.map(|Json(shown)| shown).ok_or(no_factor())
    };
    reply(result.await)
}
