//! `supabase.auth.admin.mfa.*` and `admin.passkey.*` (auth.md "Phase B: the second step", "Phase B: passkeys"): a
//! project's server sees which factors and passkeys an account of its has, and takes one away for somebody who has lost
//! it. No call adds one, reads a secret or passes a step for somebody.

use std::sync::LazyLock;

use axum::Extension;
use axum::extract::{Path, State};
use axum::response::Response;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use uuid::Uuid;

use super::super::factors::{factor_id, no_factor};
use super::super::passkeys::{shown_all, unknown};
use super::super::{Error, done, reply};
use super::{AdminKey, audit, invalid_api_key, no_user, project_of, user_id};
use crate::db::pgwire::StatementResult;
use crate::enduser::factors::{self, Ask, Change, Kind, Look, Outcome, Owner, Passkey, Verdict, Writes, passkeys_sql};
use crate::enduser::users::{ACCOUNT_ID, consented};
use crate::enduser::web::{self, Ctx};
use crate::enduser::{connect, notices, relay};
use crate::params;
use crate::state::AppState;
use crate::wsdb::{Json, first};

/// The factors of an account, as its user object shows them.
static FACTORS: LazyLock<String> = LazyLock::new(|| of_account("coalesce(c.factors, '[]'::jsonb)"));
/// Its passkeys, each a [`Passkey`].
static PASSKEYS: LazyLock<String> =
    LazyLock::new(|| of_account(&passkeys_sql("f.user_id = c.user_id AND f.project_id = c.project_id")));

/// SQL: `what` (SQL) of the account `$2` (`c`) in project `$1`.
fn of_account(what: &str) -> String {
    format!(
        "SELECT {what} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {}",
        consented("c")
    )
}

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
    reply(read(&state, &ctx, &key, &id, &FACTORS).await)
}

/// `GET /auth/v1/admin/users/{id}/passkeys` (`admin.passkey.listPasskeys`): as the account itself gets them, and also
/// while passkeys are off.
pub(super) async fn passkeys(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path(id): Path<String>,
) -> Response {
    let found = read::<Vec<Passkey>>(&state, &ctx, &key, &id, &PASSKEYS).await;
    reply(found.and_then(|passkeys| Ok(shown_all(&passkeys)?)))
}

/// What `sql` ([`of_account`]) says of the account of user `id`: one more read of this key.
async fn read<T: DeserializeOwned>(
    state: &AppState,
    ctx: &Ctx,
    key: &AdminKey,
    id: &str,
    sql: &str,
) -> Result<T, Error> {
    let (project, id) = (project_of(ctx)?, user_id(id)?);
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let found = conn.query_opt(sql, params![project, id]).await?.ok_or(no_user())?;
    audit::read(state, key, 1);
    Ok(found)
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
        let find = |look: &Look, writes: &mut Writes| {
            let found = look.factor(factor).ok_or(no_factor())?;
            let shown = writes.add(SHOWN, params![project, look.user, factor]);
            let gone = look.go_with(factor);
            let last = !look.factors.iter().any(|factor| factor.verified && !gone.contains(&factor.id));
            let told = found.verified.then_some(Change::Removed { kind: found.kind, last });
            Ok::<_, Error>(Lost { gone, told, answer: shown })
        };
        let (shown, results) = take(&state, &ctx, &key, (project, id), find).await?;
        let shown: Option<Json<Value>> = first(results.into_iter().nth(shown))?;
        shown.map(|Json(shown)| shown).ok_or(no_factor())
    };
    reply(result.await)
}

/// `DELETE /auth/v1/admin/users/{id}/passkeys/{passkey_id}` (`admin.passkey.deletePasskey`), also while passkeys are
/// off. Every session of the account ends, and its owner hears of it.
pub(super) async fn delete_passkey(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path((id, passkey)): Path<(String, String)>,
) -> Response {
    let result = async {
        let account = (project_of(&ctx)?, user_id(&id)?);
        let passkey = Uuid::try_parse(&passkey).map_err(|_| unknown())?;
        let find = |look: &Look, _: &mut Writes| {
            let gone = vec![look.passkey(passkey).ok_or(unknown())?.id];
            let told = Some(Change::Removed { kind: Kind::Passkey, last: false });
            Ok::<_, Error>(Lost { gone, told, answer: () })
        };
        take(&state, &ctx, &key, account, find).await.map(|_| ())
    };
    done(result.await)
}

/// What a call takes away from an account.
struct Lost<T> {
    gone: Vec<Uuid>,
    /// What its owner hears of, if of anything.
    told: Option<Change>,
    /// For the call's own answer.
    answer: T,
}

/// Takes away what `find` says from the account of user `id` in `project`, while it is held, and tells everybody whom
/// that concerns. Returns its answer with the results of what was written.
async fn take<T>(
    state: &AppState,
    ctx: &Ctx,
    key: &AdminKey,
    (project, id): (Uuid, Uuid),
    find: impl Fn(&Look, &mut Writes) -> Result<Lost<T>, Error>,
) -> Result<(T, Vec<StatementResult>), Error> {
    let client = web::client_of(state, ctx, &key.owner.project_ref).await?.ok_or(invalid_api_key())?;
    let owner = Owner::Account { project, id };
    let decide = |look: &Look| {
        let mut writes = Writes::default();
        let Lost { gone, told, answer } = find(look, &mut writes)?;
        factors::take_away(&mut writes, owner, look, &gone, "key");
        if let Some(change) = told {
            writes.mail(owner, look, change);
        }
        let said = audit::payload(key, &[], &[("kinds", json!(look.kinds(&gone)))]);
        let (sql, params) = audit::event_parts(project, look.user, "auth.factor_deleted", &said);
        writes.add(sql, params);
        Ok::<_, Error>(Verdict::Write(answer, writes))
    };
    let workspace = ctx.tenant.workspace_id;
    let mut conn = connect(state, workspace).await?;
    let outcome = factors::settle(state, workspace, &mut conn, &Ask::of_an_admin(owner), decide).await?;
    drop(conn);
    let (answer, written) = match outcome {
        Outcome::Written(answer, written) => (answer, written),
        Outcome::Refused(refused) => return Err(refused),
        Outcome::Wrong(..) | Outcome::Gone | Outcome::Taken => return Err(no_user()),
    };
    written.ended.tell(state, workspace).await;
    if let Some((to, change)) = written.notice {
        let app = Some(client.branding.app_name.as_str());
        notices::second_step(state, &ctx.tenant, ctx.lang(None), &to, app, change, None);
    }
    relay::relay_soon(state, workspace);
    Ok((answer, written.results))
}
