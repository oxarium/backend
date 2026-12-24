//! A token's money writes held for a human (billing.md "Approvals of a
//! token's money writes"): `ledger.adjust`, `billing.connection`,
//! `billing.product`, `billing.entitlement`.
//!
//! The services check a token's request like a human's, then [`hold`] stores
//! it with the approval: credentials sealed with the approval id as AAD (and
//! cleared when it is decided), the rest as plain `params`. Approving runs
//! [`apply_approved`]: the same service call as the approving admin, whose
//! role is checked again. Each effect is idempotent per approval, so a retry
//! after a crash between applying and recording cannot apply twice.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::Aad;
use crate::domain::ApprovalAction;
use crate::error::{AppError, AppResult};
use crate::models::Approval;
use crate::principal::Caller;
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::billing::admin::{self, EntitlementChange};
use crate::service::billing::connections::{self, ConnectionInput, Scope};
use crate::service::billing::products::{self, ProductInput};
use crate::service::ledgers::{self, MoveRequest};
use crate::service::variables::Outcome;
use crate::state::AppState;

/// Shown to approvers.
const DETAIL_MAX: usize = 300;

/// The stored request of each action (`approvals.params`).
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Held {
    LedgerAdjust {
        ledger: String,
        /// The token's `Idempotency-Key`: a repeated request finds this approval.
        idempotency_key: String,
        request: MoveRequest,
    },
    Connection {
        project_id: Option<Uuid>,
        provider: String,
        mode: String,
        /// Without credentials (sealed apart).
        input: ConnectionInput,
    },
    ProductCreate {
        project_id: Uuid,
        input: ProductInput,
    },
    ProductUpdate {
        product_id: Uuid,
        input: ProductInput,
    },
    Entitlement {
        project_id: Uuid,
        user_id: Uuid,
        change: EntitlementChange,
    },
}

impl Held {
    fn action(&self) -> ApprovalAction {
        match self {
            Held::LedgerAdjust { .. } => ApprovalAction::LedgerAdjust,
            Held::Connection { .. } => ApprovalAction::BillingConnection,
            Held::ProductCreate { .. } | Held::ProductUpdate { .. } => ApprovalAction::BillingProduct,
            Held::Entitlement { .. } => ApprovalAction::BillingEntitlement,
        }
    }

    /// What a repeated request is recognised by, if anything.
    fn dedupe(&self) -> Option<&str> {
        match self {
            Held::LedgerAdjust { idempotency_key, .. } => Some(idempotency_key),
            _ => None,
        }
    }
}

fn clip(text: &str) -> String {
    let flat: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    match flat.char_indices().nth(DETAIL_MAX) {
        Some((at, _)) => format!("{}…", &flat[..at]),
        None => flat,
    }
}

/// Holds a token's request: `202` with the approval. `project_id` is `None`
/// only for a workspace ledger's adjustment or a workspace connection.
/// `secret` (the credentials, as JSON) is sealed to the approval.
pub async fn hold(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
    held: Held,
    detail: String,
    secret: Option<Vec<u8>>,
) -> AppResult<Approval> {
    let audit = AuditCtx::from_caller(caller);
    let action = held.action();
    let mut tx = state.db.begin().await?;
    if let (Some(key), Some(token_id)) = (held.dedupe(), audit.actor.id) {
        // The same request again (an agent retrying): the approval it already has.
        if let Some(id) = repo::approvals::pending_with_dedupe(&mut *tx, workspace_id, action, token_id, key).await? {
            tx.commit().await?;
            return repo::approvals::get(&state.db, id).await?.ok_or_else(AppError::not_found);
        }
    }
    let environment_id = match project_id {
        Some(project_id) => Some(
            repo::imports::production_environment(&mut *tx, project_id)
                .await?
                .ok_or_else(|| AppError::internal("project without a production environment"))?,
        ),
        None => None,
    };
    let id = Uuid::now_v7();
    let sealed = secret.map(|plain| state.keyring.seal(&plain, Aad::ApprovalValue { approval_id: id })).transpose()?;
    let mut params = serde_json::to_value(&held).map_err(AppError::internal)?;
    if let (Some(key), Value::Object(map)) = (held.dedupe(), &mut params) {
        map.insert("dedupe".to_owned(), json!(key));
    }
    let approval = repo::approvals::insert(
        &mut tx,
        &repo::approvals::NewApproval {
            id,
            workspace_id,
            project_id,
            environment_id,
            action,
            key: None,
            replaces_existing: false,
            value: sealed.as_ref(),
            requested_by: &audit.actor,
            reason: audit.reason.as_deref(),
            database: None,
            compute: None,
            billing: Some(repo::approvals::BillingTarget { detail: clip(&detail), params }),
            end_user: None,
        },
    )
    .await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "approval.requested")
            .resource(Resource::new("approval", approval.id, action.as_str()))
            .maybe_project(project_id)
            .meta(json!({ "approval_action": action, "environment_id": environment_id })),
    )
    .await?;
    tx.commit().await?;
    Ok(approval)
}

/// The approver is a person: their call is never held.
fn applied<T>(outcome: Outcome<T>) -> AppResult<T> {
    match outcome {
        Outcome::Applied(value) => Ok(value),
        Outcome::HeldForApproval(_) => Err(AppError::internal("an approver's own request was held")),
    }
}

/// Runs an approved money write as `approver`. Answers what was done (ids and
/// counts, never a credential).
pub async fn apply_approved(state: &AppState, approver: &Caller, locked: &repo::approvals::Locked) -> AppResult<Value> {
    let params = locked.params.clone().ok_or_else(|| AppError::internal("money approval without params"))?;
    let held: Held = serde_json::from_value(params).map_err(AppError::internal)?;
    Ok(match held {
        Held::LedgerAdjust { ledger, request, .. } => {
            // One key per approval: a retried approval replays the entry.
            let key = format!("approval-{}", locked.id);
            let entry =
                applied(ledgers::adjust(state, approver, locked.workspace_id, &ledger, Some(&key), request).await?)?;
            json!({ "applied": true, "entry": entry })
        }
        Held::Connection { project_id, provider, mode, mut input } => {
            if let (Some(key_id), Some(blob)) = (locked.value_key_id.as_deref(), locked.value_sealed.as_deref()) {
                let plain = state.keyring.open(key_id, blob, Aad::ApprovalValue { approval_id: locked.id })?;
                input.credentials = Some(serde_json::from_slice(&plain).map_err(AppError::internal)?);
            }
            let scope = match project_id {
                Some(project_id) => Scope::Project(project_id),
                None => Scope::Workspace(locked.workspace_id),
            };
            let connection = applied(connections::put(state, approver, scope, &provider, &mode, input).await?)?;
            json!({ "applied": true, "connection_id": connection.id, "provider": provider, "mode": mode })
        }
        Held::ProductCreate { project_id, input } => {
            let product = applied(products::create(state, approver, project_id, input).await?)?;
            json!({ "applied": true, "product_id": product.id, "key": product.key })
        }
        Held::ProductUpdate { product_id, input } => {
            let product = applied(products::update(state, approver, product_id, input).await?)?;
            json!({ "applied": true, "product_id": product.id, "price_version": product.price_version })
        }
        Held::Entitlement { project_id, user_id, change } => {
            let now_has = applied(admin::change_entitlement(state, approver, project_id, user_id, change).await?)?;
            json!({ "applied": true, "user_id": user_id, "entitlements": now_has.len() })
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_connection_keeps_no_credentials_in_its_params() {
        let input = ConnectionInput {
            methods: Some(vec!["qris".into()]),
            credentials: Some([("server_key".to_owned(), "SB-SECRET".to_owned())].into()),
            ..ConnectionInput::default()
        };
        let held = Held::Connection { project_id: None, provider: "midtrans".into(), mode: "live".into(), input };
        let text = serde_json::to_string(&held).unwrap();
        assert!(!text.contains("SB-SECRET") && !text.contains("credentials"), "{text}");
        let back: Held = serde_json::from_str(&text).unwrap();
        assert!(matches!(back, Held::Connection { input: ConnectionInput { credentials: None, .. }, .. }));
    }

    #[test]
    fn a_product_change_keeps_absent_and_null_apart() {
        let input: ProductInput = serde_json::from_value(json!({ "amount": 99000, "entitlement": null })).unwrap();
        let text = serde_json::to_value(Held::ProductUpdate { product_id: Uuid::nil(), input }).unwrap();
        assert_eq!(text["input"], json!({ "amount": 99000, "entitlement": null }));
        let Held::ProductUpdate { input, .. } = serde_json::from_value(text).unwrap() else { panic!() };
        assert_eq!(input.entitlement, Some(None));
        assert_eq!(input.description, None);
    }

    #[test]
    fn details_are_one_short_line() {
        assert_eq!(clip("a\nb"), "a b");
        assert_eq!(clip(&"x".repeat(400)).chars().count(), DETAIL_MAX + 1);
    }
}
