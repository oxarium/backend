//! The audit of the admin calls (auth.md "Phase A admin calls (A5)",
//! audit): each change writes an `auth.*` row into `auth_private.outbox` in
//! the transaction of the change, with the key's name and id, the account's
//! id and the names of the fields, never a value; the relay moves it into
//! the workspace's audit log ([`record_rows`]). Reads are counted per key
//! and hour and written as one event when the hour is over ([`read`],
//! [`flush_reads`]). What an end user does with the button of a mail
//! ([`crate::enduser::not_me`]) goes the same way, without a key.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use serde::de::IgnoredAny;
use serde_json::{Value, json};
use time::OffsetDateTime;
use uuid::Uuid;

use super::AdminKey;
use crate::db::pgwire::Statement;
use crate::domain::Actor;
use crate::params;
use crate::repo::audit::{NewEvent, Resource};
use crate::state::AppState;
use crate::wsdb::statement;

/// The actions an outbox row may name; any other `auth.*` row is dropped.
const ACTIONS: [&str; 6] = [
    "auth.user_created",
    "auth.user_updated",
    "auth.user_deleted",
    "auth.user_invited",
    "auth.link_generated",
    "auth.factor_deleted",
];
/// The outbox row of an end user's "that was not me", which the log has as
/// [`NOT_ME`]. An older replica drops it, and tells no project's webhook.
const NOT_ME_ROW: &str = "auth.not_me";
const NOT_ME: &str = "user.not_me";
/// What the log takes over of a row: of an admin call the first four, of a
/// "that was not me" the others.
const SAID: [&str; 10] =
    ["fields", "soft", "type", "kinds", "about", "changed_at", "password", "ways", "recovery_codes", "second_step"];
/// The action of the hourly count of reads.
const READ: &str = "auth.users_read";

/// The fields of a body whose names an event lists: only these, so that no
/// name the caller made up reaches the log.
const FIELDS: [&str; 13] = [
    "id",
    "email",
    "password",
    "password_hash",
    "email_confirm",
    "phone",
    "phone_confirm",
    "user_metadata",
    "app_metadata",
    "ban_duration",
    "role",
    "data",
    "should_soft_delete",
];

/// The names of the fields a JSON body gives (not `null`), of [`FIELDS`].
pub(super) fn fields_of(raw_body: &[u8]) -> Vec<&'static str> {
    let given: HashMap<String, Option<IgnoredAny>> = serde_json::from_slice(raw_body).unwrap_or_default();
    FIELDS.into_iter().filter(|f| given.get(*f).is_some_and(Option::is_some)).collect()
}

fn key_name(key: &AdminKey) -> String {
    format!("{} secret key", key.owner.environment_kind)
}

/// The payload of an event, without the account (the statement adds it).
pub(super) fn payload(key: &AdminKey, fields: &[&str], extra: &[(&str, Value)]) -> Value {
    let mut audit = json!({ "key_id": key.owner.key_id, "key_name": key_name(key), "fields": fields });
    if let Some(map) = audit.as_object_mut() {
        for (name, value) in extra {
            map.insert((*name).to_owned(), value.clone());
        }
    }
    json!({ "audit": audit })
}

/// The SQL of an event of the account of the holder `$2` in `$1`, of the
/// action `$3` with the payload `$4`; nothing when that account is gone.
pub(crate) const BY_HOLDER: &str = "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
     SELECT uuidv7(), $3::text, c.project_id, c.user_id, \
            jsonb_set($4::jsonb, '{audit,account}', to_jsonb(coalesce(c.subject, c.user_id))) \
       FROM auth.consents c WHERE c.project_id = $1 AND c.user_id = $2";

/// An event of the account of `holder`, for a transaction's statements.
pub(super) fn event<'a>(project: Uuid, holder: Uuid, action: &'static str, payload: &'a Value) -> Statement<'a> {
    statement(BY_HOLDER, params![project, holder, action, payload])
}

/// The SQL of [`BY_HOLDER`] by the account's id `$2`.
const BY_ACCOUNT: &str = "INSERT INTO auth_private.outbox (id, type, project_id, user_id, payload) \
     SELECT uuidv7(), $3::text, c.project_id, c.user_id, \
            jsonb_set($4::jsonb, '{audit,account}', to_jsonb(coalesce(c.subject, c.user_id))) \
       FROM auth.consents c WHERE c.project_id = $1 AND coalesce(c.subject, c.user_id) = $2";

/// An event of the account `account`, for a transaction's statements.
pub(super) fn event_of_account<'a>(
    project: Uuid,
    account: Uuid,
    action: &'static str,
    payload: &'a Value,
) -> Statement<'a> {
    statement(BY_ACCOUNT, params![project, account, action, payload])
}

/// The same as SQL and parameters, for [`crate::enduser::member`]'s runs.
pub(super) fn event_parts(
    project: Uuid,
    holder: Uuid,
    action: &'static str,
    payload: &Value,
) -> (String, Vec<Option<String>>) {
    (BY_HOLDER.to_owned(), params![project, holder, action, payload])
}

/// Reads of a key in an hour: (hour, workspace, project, key name, accounts).
type Read = (i64, Uuid, Uuid, String, u64);
type Reads = HashMap<Uuid, Read>;
static READS: LazyLock<Mutex<Reads>> = LazyLock::new(Mutex::default);

fn hour_now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp() / 3600
}

/// Counts `accounts` read with `key`; the count of an hour that is over is
/// written now, off the request's path.
pub(super) fn read(state: &AppState, key: &AdminKey, accounts: u64) {
    let hour = hour_now();
    let over = {
        let mut reads = READS.lock().unwrap_or_else(PoisonError::into_inner);
        let owner = &key.owner;
        let entry =
            reads.entry(owner.key_id).or_insert_with(|| (hour, owner.workspace_id, owner.project_id, key_name(key), 0));
        let over = (entry.0 != hour).then(|| (owner.key_id, entry.clone()));
        if over.is_some() {
            *entry = (hour, owner.workspace_id, owner.project_id, key_name(key), 0);
        }
        entry.4 = entry.4.saturating_add(accounts);
        over
    };
    if let Some(over) = over {
        write_reads(state, vec![over]);
    }
}

/// Writes the counts of the hours that are over (the relay's sweep calls it,
/// so a key that stops reading is written too).
pub fn flush_reads(state: &AppState) {
    let hour = hour_now();
    let over: Vec<_> = {
        let mut reads = READS.lock().unwrap_or_else(PoisonError::into_inner);
        let keys: Vec<Uuid> = reads.iter().filter(|(_, r)| r.0 != hour).map(|(k, _)| *k).collect();
        keys.into_iter().filter_map(|k| reads.remove(&k).map(|r| (k, r))).collect()
    };
    if !over.is_empty() {
        write_reads(state, over);
    }
}

fn write_reads(state: &AppState, over: Vec<(Uuid, Read)>) {
    let state = state.clone();
    tokio::spawn(async move {
        for (key_id, (hour, workspace, project, name, accounts)) in over {
            if accounts == 0 {
                continue;
            }
            let actor = Actor::token(key_id, &name);
            let from = OffsetDateTime::from_unix_timestamp(hour * 3600).ok();
            let event = NewEvent {
                workspace_id: Some(workspace),
                actor: &actor,
                action: READ,
                resource: None,
                project_id: Some(project),
                ip: None,
                metadata: json!({ "accounts": accounts, "hour": from.map(|t| t.unix_timestamp()) }),
                reason: None,
            };
            if let Err(err) = crate::audit_queue::record(&state, &event).await {
                tracing::warn!(error = %err, "the hourly count of admin reads was not written");
            }
        }
    });
}

/// An outbox row as the relay reads it.
pub struct Row<'a> {
    /// The outbox row's id (a uuidv7): the audit event's.
    pub id: Uuid,
    /// When the change was made: the outbox row's `created_at`.
    pub created_at: OffsetDateTime,
    /// None: it is about a person, who has accounts in many.
    pub project_id: Option<Uuid>,
    pub event_type: &'a str,
    /// JSON.
    pub payload: &'a str,
}

/// Whether an outbox row is for the audit log and not for a webhook.
pub fn is_audit(event_type: &str) -> bool {
    event_type.starts_with("auth.")
}

/// Writes the rows into the audit log, in the relay's transaction;
/// `workspace` is the project's, as the control plane knows it, or the one
/// whose database a row without a project is from.
pub async fn record_rows(cp: &mut sqlx::PgConnection, rows: &[(Row<'_>, Uuid)]) -> Result<(), sqlx::Error> {
    for (row, workspace) in rows {
        let by_user = row.event_type == NOT_ME_ROW;
        let action = if by_user { Some(NOT_ME) } else { ACTIONS.into_iter().find(|a| *a == row.event_type) };
        let Some(action) = action else {
            tracing::warn!(event_type = row.event_type, "an audit row of an unknown action dropped");
            continue;
        };
        let payload: Value = serde_json::from_str(row.payload).unwrap_or_default();
        let audit = payload.get("audit").unwrap_or(&Value::Null);
        let id = |name: &str| audit.get(name).and_then(Value::as_str).and_then(|s| Uuid::try_parse(s).ok());
        let actor = if by_user {
            // As when they delete their account: the log knows no end users.
            Some(Actor::from_columns("system", None, "end user".to_owned()))
        } else {
            let name = audit.get("key_name").and_then(Value::as_str).unwrap_or("secret key");
            id("key_id").map(|key_id| Actor::token(key_id, name))
        };
        let (Some(actor), Some(account)) = (actor, id("account")) else {
            tracing::warn!(event_type = row.event_type, "an audit row without key or account dropped");
            continue;
        };
        let mut metadata = serde_json::Map::new();
        if by_user {
            metadata.insert("actor".to_owned(), "user".into());
        }
        for field in SAID {
            if let Some(value) = audit.get(field) {
                metadata.insert(field.to_owned(), value.clone());
            }
        }
        let event = NewEvent {
            workspace_id: Some(*workspace),
            actor: &actor,
            action,
            resource: Some(Resource::new("end_user", account, "")),
            project_id: row.project_id,
            ip: None,
            metadata: Value::Object(metadata),
            reason: None,
        };
        crate::repo::audit::insert_relayed(&mut *cp, row.id, row.created_at, &event).await?;
    }
    Ok(())
}
