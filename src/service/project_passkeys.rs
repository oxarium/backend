//! The passkeys of a project's own accounts (auth.md "Phase B: passkeys"): their switch and the name that they are
//! bound to, among the settings of the project's API. Under another name those from before open nothing. So while
//! there are some, giving them one takes a recent sign-in as well as the role, and from a token somebody's approval.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::accounts::hold_for_approval;
use super::enduser_auth::settings_told;
use crate::domain::{Actor, ApprovalAction};
use crate::enduser::clients::automatic_uris;
use crate::enduser::passkeys::unbindable;
use crate::enduser::{self, schema};
use crate::error::{AppError, AppResult, ErrorCode, FieldError};
use crate::models::Approval;
use crate::params;
use crate::principal::Caller;
use crate::repo::enduser::ProjectAuthRow;
use crate::repo::projects::ProjectRow;
use crate::repo::{self, approvals::Locked, audit::Resource};
use crate::service::AuditCtx;
use crate::state::AppState;

/// The field of the name.
pub const NAME: &str = "api_auth.passkeys.rp_id";

/// `api_auth.passkeys`.
#[derive(Debug, Serialize)]
pub struct ProjectPasskeys {
    pub enabled: bool,
    pub rp_id: Option<String>,
    /// The production hostnames that it can be. The audit log goes without them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_ids: Option<Vec<String>>,
    /// After another `rp_id` only: so many are bound to the one before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped: Option<i64>,
}

#[derive(Debug, Default, PartialEq, Deserialize)]
pub struct ProjectPasskeysUpdate {
    pub enabled: Option<bool>,
    pub rp_id: Option<String>,
}

/// Another name for a project's passkeys, looked at before anything is locked: they are in another database.
pub struct Renaming {
    /// The present name.
    pub from: Option<String>,
    pub to: String,
    /// So many passkeys are bound to the present one.
    pub stopped: i64,
}

impl Renaming {
    /// `None` when `name` is the present one, or cannot be theirs: that is among the `errors` then.
    pub async fn of(
        state: &AppState,
        project: &ProjectRow,
        name: &str,
        errors: &mut Vec<FieldError>,
    ) -> AppResult<Option<Self>> {
        let row = repo::enduser::project_settings(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
        let to = name.trim().to_ascii_lowercase();
        if row.passkeys_rp_id.as_ref() == Some(&to) {
            return Ok(None);
        }
        let automatic = automatic_uris(state, &row).await?;
        if let Some(code) = unbindable(&state.config, automatic.production(), &to) {
            errors.push(FieldError::new(NAME, code));
            return Ok(None);
        }
        let stopped = match &row.passkeys_rp_id {
            Some(from) => bound_to(state, project, from).await?,
            None => 0,
        };
        Ok(Some(Self { from: row.passkeys_rp_id, to, stopped }))
    }

    /// Writes it into `row`, which is locked. Not over another name than the one that was looked at.
    pub fn apply(&self, row: &mut ProjectAuthRow) -> AppResult<()> {
        if row.passkeys_rp_id != self.from {
            return Err(changed_meanwhile());
        }
        row.passkeys_rp_id = Some(self.to.clone());
        Ok(())
    }

    /// Lets it wait for somebody's approval.
    pub async fn hold(&self, state: &AppState, caller: &Caller, project: &ProjectRow) -> AppResult<Approval> {
        let (to, from) = (&self.to, self.from.as_deref().unwrap_or("none"));
        let passkeys =
            if self.stopped == 1 { "1 passkey stops".to_owned() } else { format!("{} passkeys stop", self.stopped) };
        let detail = format!("{passkeys} working: {} binds its passkeys to {to} instead of {from}", project.name);
        let params = json!({ "rp_id": to, "from": self.from });
        hold_for_approval(state, caller, project, ApprovalAction::AuthPasskeys, &detail, params).await
    }
}

fn changed_meanwhile() -> AppError {
    AppError::conflict(ErrorCode::Conflict, "Somebody has given the passkeys another name meanwhile.")
}

/// How many passkeys of the project's accounts are bound to `name`.
async fn bound_to(state: &AppState, project: &ProjectRow, name: &str) -> AppResult<i64> {
    let database = repo::enduser::workspace_database(&state.db, project.workspace_id, schema::PASSKEYS).await?;
    if !database.is_some_and(|(_, _, has_them)| has_them) {
        // Nobody had one before there was a place for them.
        return Ok(0);
    }
    let count = "SELECT to_jsonb(count(*)) FROM auth_private.factors \
                  WHERE project_id = $1 AND kind = 'passkey' AND rp_id = $2";
    let mut conn = enduser::connect(state, project.workspace_id).await?;
    Ok(conn.query_opt(count, params![project.id, name]).await?.unwrap_or_default())
}

/// What somebody approves, looked at before the approval is locked.
pub struct Looked {
    project: ProjectRow,
    renaming: Option<Renaming>,
    errors: Vec<FieldError>,
}

/// Looks at what the approval of `auth.passkeys` asks for.
pub async fn look(state: &AppState, approval: &Approval) -> AppResult<Looked> {
    let project = approval.resource.project_id.ok_or_else(|| AppError::internal("approval without a project"))?;
    let project = repo::projects::get(&state.db, project).await?.ok_or_else(AppError::not_found)?;
    let asked = repo::approvals::params(&state.db, approval.id).await?.unwrap_or_default();
    let name = asked["rp_id"].as_str().ok_or_else(|| AppError::internal("passkeys approval without a name"))?;
    let mut errors = Vec::new();
    let renaming = Renaming::of(state, &project, name, &mut errors).await?;
    Ok(Looked { project, renaming, errors })
}

/// Gives the passkeys the name that somebody has approved, in the transaction that holds the approval. What was asked
/// for is another name in place of a certain one: with a third one meanwhile it waits on or is rejected.
pub async fn apply_approved(
    tx: &mut PgConnection,
    audit: &AuditCtx,
    locked: &Locked,
    requester: &Actor,
    looked: Looked,
) -> AppResult<Value> {
    let Looked { project, renaming, errors } = looked;
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let asked = locked.params.clone().unwrap_or_default();
    let renaming = renaming.filter(|renaming| renaming.from.as_deref() == asked["from"].as_str());
    let renaming = renaming.ok_or_else(changed_meanwhile)?;
    repo::projects::lock(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let mut row = repo::enduser::project_settings(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    renaming.apply(&mut row)?;
    repo::enduser::put_project_settings(&mut *tx, &row).await?;
    let mut told = settings_told(&row, &["api_auth"], Some(renaming.stopped));
    told["approval_id"] = json!(locked.id);
    told["requested_by"] = json!(requester);
    let event = audit.event(Some(project.workspace_id), "auth.settings_updated");
    let event = event.resource(Resource::new("project", project.id, &project.name)).project(project.id).meta(told);
    repo::audit::insert(&mut *tx, &event).await?;
    Ok(json!({ "stopped": renaming.stopped }))
}
