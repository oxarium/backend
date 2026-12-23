//! Biome (migration.md "MG-01: Biome"): accounts, the shared balance, the
//! Aplikasi's plans, consents, payment history and sign-in configuration.
//!
//! Everything is read from one snapshot of the source in keyset batches
//! (at most [`BATCH`] rows, or [`ENTRIES`] wallet entries, held at a time).
//! Writes are idempotent: users and consents `ON CONFLICT DO NOTHING`,
//! ledger entries under `biome:<entry id>`, entitlements under a source id
//! derived from the Biome row, history tables by primary key. A Biome
//! account is matched in the Workspace DB by id, then by email (linked).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::JobError;
use super::catalog::{rows, rows_with};
use super::source::SourceConn;
use crate::db::pgwire::{PgConn, Statement};
use crate::wsdb;

pub const BATCH: usize = 500;
/// Wallet entries of one user read per query.
const ENTRIES: usize = 1000;
/// The actor of every ledger entry a Biome import writes.
pub const ACTOR: &str = "biome-import";
/// Mismatched balances named in the error message.
const MISMATCH_NAMED: usize = 5;

/// `app`: Biome's `gateway_clients.ref_prefix`.
pub fn valid_app(s: &str) -> bool {
    let b = s.as_bytes();
    (2..=8).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// The OIDC client of an Aplikasi in Biome.
fn client_id(prefix: &str) -> String {
    format!("app-{}", prefix.to_ascii_lowercase())
}

fn p(value: impl ToString) -> Option<String> {
    Some(value.to_string())
}

// ------------------------------------------------------------------ report

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub id: Uuid,
    pub prefix: String,
    pub name: String,
    pub status: String,
    pub plan_group: Option<String>,
    pub logo_url: Option<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserCounts {
    pub total: u64,
    pub importable: u64,
    pub suspended: u64,
    pub google: u64,
    #[serde(default)]
    pub skipped: BTreeMap<String, u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WalletCounts {
    pub entries: u64,
    pub accounts: u64,
    pub total: i64,
    pub negative: u64,
    pub grants: u64,
    /// Entries of accounts that are not imported (deleted, invalid email).
    #[serde(default)]
    pub left_out_entries: u64,
    #[serde(default)]
    pub left_out_total: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotCarried {
    pub item: String,
    pub value: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BiomeReport {
    pub app: AppConfig,
    pub users: UserCounts,
    pub consents: u64,
    pub wallet: WalletCounts,
    pub plans: u64,
    pub payments: u64,
    pub plan_grants: u64,
    #[serde(default)]
    pub history_written: bool,
    /// Balances are on (`LEDGER=on`) on this instance.
    #[serde(default)]
    pub ledger_enabled: bool,
    #[serde(default)]
    pub not_carried: Vec<NotCarried>,
}

// ------------------------------------------------------------------ reading

async fn exists(src: &mut SourceConn, table: &str) -> Result<bool, JobError> {
    let found: Vec<bool> = rows_with(src, "SELECT to_jsonb(to_regclass($1::text) IS NOT NULL)", vec![p(table)]).await?;
    Ok(found.first() == Some(&true))
}

/// Biome's own operation and its storefront: never read, always listed.
const NOT_CARRIED: [(&str, &str); 8] = [
    (
        "sign-in sessions, refresh tokens, email links, step-up tokens, signing keys",
        "credentials of Biome's sign-in; users sign in once on the workspace host",
    ),
    ("the Aplikasi's client secret", "Biome keeps only its SHA-256; the project's server key replaces it"),
    ("account.wallet_topups not paid", "top-ups still open at Biome; paid ones already are ledger entries"),
    (
        "account.platform_user_addresses, platform.tenants, tenant.*, shop.*",
        "Biome's storefront: a product's own data, not part of MG-01",
    ),
    ("analytics.*, mail.*", "Insights and mail campaigns start fresh"),
    (
        "system.*, platform roles, permissions, route policies, admin keys, support sessions, waitlist",
        "Biome's own operation",
    ),
    ("platform_users.phone_verified", "there is no phone sign-in"),
    ("platform_users.buyer_welcomed_at", "storefront mail state"),
];

/// Checks the source is Biome and has the Aplikasi, and counts what the
/// import would carry. The caller holds the snapshot.
pub async fn survey(src: &mut SourceConn, prefix: &str) -> Result<BiomeReport, JobError> {
    for table in ["account.platform_users", "account.wallet_entries", "platform.gateway_clients"] {
        if !exists(src, table).await? {
            return Err(JobError::new("source_invalid", &format!("Not a Biome database: {table} is missing.")));
        }
    }
    let app: Vec<Value> = rows_with(
        src,
        "SELECT jsonb_build_object('id', g.id, 'name', g.name, 'status', g.status, \
                'plan_group', to_jsonb(g)->>'plan_group', 'logo_url', to_jsonb(g)->>'logo_url', \
                'callback_url', g.callback_url, 'return_url', g.return_url, \
                'allowed_ips', (SELECT count(*) FROM unnest(g.allowed_ips)), \
                'manual_transfers', coalesce((to_jsonb(g)->>'manual_transfers')::boolean, false), \
                'play_packages', coalesce(to_jsonb(g)->'play_packages', '[]'::jsonb)) \
           FROM platform.gateway_clients g WHERE g.ref_prefix = $1",
        vec![p(prefix)],
    )
    .await?;
    let Some(raw) = app.into_iter().next() else {
        return Err(JobError::new("source_invalid", &format!("Biome has no Aplikasi with the prefix {prefix}.")));
    };
    let client = client_id(prefix);
    let mut config = AppConfig {
        id: raw["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or_default(),
        prefix: prefix.to_owned(),
        name: raw["name"].as_str().unwrap_or_default().to_owned(),
        status: raw["status"].as_str().unwrap_or_default().to_owned(),
        plan_group: raw["plan_group"].as_str().map(str::to_owned),
        logo_url: raw["logo_url"].as_str().map(str::to_owned),
        ..AppConfig::default()
    };
    if exists(src, "account.oidc_client_redirect_uris").await? {
        let uris: Vec<(String, String)> = rows_with(
            src,
            "SELECT jsonb_build_array(kind, redirect_uri) FROM account.oidc_client_redirect_uris \
              WHERE client_id = $1 ORDER BY kind, created_at, redirect_uri LIMIT 40",
            vec![p(&client)],
        )
        .await?;
        for (kind, uri) in uris {
            if kind == "authorization" {
                config.redirect_uris.push(uri);
            } else {
                config.post_logout_redirect_uris.push(uri);
            }
        }
    }
    let mut report = BiomeReport { app: config, ..BiomeReport::default() };

    let users: Vec<Value> = rows(
        src,
        "SELECT jsonb_build_object('total', count(*), \
                'deleted', count(*) FILTER (WHERE status = 'deleted'), \
                'suspended', count(*) FILTER (WHERE status = 'suspended'), \
                'invalid', count(*) FILTER (WHERE status <> 'deleted' AND NOT (email::text ~ '^[^@\\s]+@[^@\\s]+$' \
                                            AND char_length(email::text) BETWEEN 3 AND 254)), \
                'google', count(*) FILTER (WHERE status <> 'deleted' AND google_sub IS NOT NULL)) \
           FROM account.platform_users",
    )
    .await?;
    let u = users.into_iter().next().unwrap_or_default();
    let n = |k: &str| u[k].as_u64().unwrap_or(0);
    report.users.total = n("total");
    report.users.suspended = n("suspended");
    report.users.google = n("google");
    report.users.importable = n("total").saturating_sub(n("deleted") + n("invalid"));
    for (reason, count) in [("deleted", n("deleted")), ("invalid_email", n("invalid"))] {
        if count > 0 {
            report.users.skipped.insert(reason.to_owned(), count);
        }
    }

    if exists(src, "account.oidc_consents").await? {
        let c: Vec<u64> = rows_with(
            src,
            "SELECT to_jsonb(count(*)) FROM account.oidc_consents c JOIN account.platform_users u \
                 ON u.id = c.platform_user_id \
              WHERE c.client_id = $1 AND c.status = 'granted' AND u.status <> 'deleted'",
            vec![p(&client)],
        )
        .await?;
        report.consents = c.first().copied().unwrap_or(0);
    }

    let wallet: Vec<Value> = rows(
        src,
        "WITH b AS (SELECT e.platform_user_id, sum(e.amount) AS balance, count(*) AS entries, \
                           bool_or(u.status = 'deleted' OR NOT (u.email::text ~ '^[^@\\s]+@[^@\\s]+$' \
                                   AND char_length(u.email::text) BETWEEN 3 AND 254)) AS out \
                      FROM account.wallet_entries e JOIN account.platform_users u ON u.id = e.platform_user_id \
                     GROUP BY e.platform_user_id) \
         SELECT jsonb_build_object('entries', coalesce(sum(entries) FILTER (WHERE NOT out), 0), \
                'accounts', count(*) FILTER (WHERE NOT out), \
                'total', coalesce(sum(balance) FILTER (WHERE NOT out), 0), \
                'negative', count(*) FILTER (WHERE NOT out AND balance < 0), \
                'left_out_entries', coalesce(sum(entries) FILTER (WHERE out), 0), \
                'left_out_total', coalesce(sum(balance) FILTER (WHERE out), 0)) FROM b",
    )
    .await?;
    let w = wallet.into_iter().next().unwrap_or_default();
    report.wallet = WalletCounts {
        entries: w["entries"].as_u64().unwrap_or(0),
        accounts: w["accounts"].as_u64().unwrap_or(0),
        total: w["total"].as_i64().unwrap_or(0),
        negative: w["negative"].as_u64().unwrap_or(0),
        grants: 0,
        left_out_entries: w["left_out_entries"].as_u64().unwrap_or(0),
        left_out_total: w["left_out_total"].as_i64().unwrap_or(0),
    };
    let app_id = report.app.id;
    if exists(src, "account.wallet_grants").await? {
        let g: Vec<u64> = rows_with(
            src,
            "SELECT to_jsonb(count(*)) FROM account.wallet_grants WHERE client_id = $1::uuid AND revoked_at IS NULL",
            vec![p(app_id)],
        )
        .await?;
        report.wallet.grants = g.first().copied().unwrap_or(0);
    }
    if let Some(group) = report.app.plan_group.clone()
        && exists(src, "account.plans").await?
    {
        let c: Vec<u64> = rows_with(
            src,
            "SELECT to_jsonb(count(*)) FROM account.plans p JOIN account.platform_users u ON u.id = p.platform_user_id \
              WHERE p.plan_group = $1 AND p.until > now() AND u.status <> 'deleted'",
            vec![p(group)],
        )
        .await?;
        report.plans = c.first().copied().unwrap_or(0);
    }
    if exists(src, "platform.gateway_payments").await? {
        let c: Vec<u64> = rows_with(
            src,
            "SELECT to_jsonb(count(*)) FROM platform.gateway_payments WHERE client_id = $1::uuid",
            vec![p(app_id)],
        )
        .await?;
        report.payments = c.first().copied().unwrap_or(0);
    }
    if exists(src, "account.plan_grants").await? {
        let c: Vec<u64> = rows_with(
            src,
            "SELECT to_jsonb(count(*)) FROM account.plan_grants WHERE client_id = $1::uuid",
            vec![p(app_id)],
        )
        .await?;
        report.plan_grants = c.first().copied().unwrap_or(0);
    }

    // What the owner sets up by hand (never a secret: no key, no hash).
    let gateway = "Biome's DANA gateway is replaced by billing payment connections and the server API";
    let mut listed = vec![
        ("gateway_clients.callback_url", raw["callback_url"].as_str().map(str::to_owned), gateway),
        ("gateway_clients.return_url", raw["return_url"].as_str().map(str::to_owned), gateway),
        ("gateway_clients.public_key, key_id", None, gateway),
    ];
    if raw["allowed_ips"].as_u64().unwrap_or(0) > 0 {
        listed.push(("gateway_clients.allowed_ips", Some(format!("{} ranges", raw["allowed_ips"])), gateway));
    }
    if raw["manual_transfers"].as_bool() == Some(true) {
        listed.push((
            "gateway_clients.manual_transfers",
            Some("true".to_owned()),
            "set up a manual payment connection",
        ));
    }
    if raw["play_packages"].as_array().is_some_and(|a| !a.is_empty()) {
        listed.push((
            "gateway_clients.play_packages",
            Some(raw["play_packages"].to_string()),
            "there is no Google Play billing",
        ));
    }
    if report.wallet.grants > 0 {
        listed.push((
            "account.wallet_grants",
            Some(report.wallet.grants.to_string()),
            "a project moves a workspace ledger with its server key; there is no per-user charge grant",
        ));
    }
    for (item, value, reason) in listed {
        report.not_carried.push(NotCarried { item: item.to_owned(), value, reason: reason.to_owned() });
    }
    for (item, reason) in NOT_CARRIED {
        report.not_carried.push(NotCarried { item: item.to_owned(), value: None, reason: reason.to_owned() });
    }
    Ok(report)
}

// ------------------------------------------------------------------ users

#[derive(Debug, Deserialize)]
struct SourceUser {
    id: Uuid,
    email: String,
    verified: bool,
    name: Option<String>,
    avatar: Option<String>,
    status: String,
    google: Option<String>,
    created_at: Option<String>,
    last_seen_at: Option<String>,
    username: Option<String>,
    locale: Option<String>,
    phone: Option<String>,
}

const USERS: &str = "SELECT jsonb_build_object('id', u.id, 'email', lower(u.email::text), 'verified', u.email_verified, \
       'name', u.name, 'avatar', u.avatar_url, 'status', u.status, 'google', u.google_sub, \
       'created_at', u.created_at, 'last_seen_at', u.last_seen_at, 'username', to_jsonb(u)->>'username', \
       'locale', to_jsonb(u)->>'locale', 'phone', u.phone) \
     FROM account.platform_users u WHERE u.id > $1::uuid ORDER BY u.id LIMIT 500";

fn valid_email(email: &str) -> bool {
    (3..=254).contains(&email.chars().count())
        && email.split('@').count() == 2
        && email.split('@').all(|part| !part.is_empty())
        && !email.chars().any(char::is_whitespace)
}

fn clip(value: Option<String>, max: usize) -> Option<String> {
    value.map(|v| v.chars().take(max).collect::<String>()).filter(|v| !v.trim().is_empty())
}

/// Whether Biome's `email_verified` proves the address (docs/auth-parity.md
/// section 7). Biome sets it after its mailed link, but also after any
/// Google sign-in whose claims say verified, whatever the domain, and on its
/// own imports for anybody with a Google id. Biome keeps no `hd`, so an
/// account with a Google id counts only for Google's own domains. An
/// unproven account comes without its Google identity: a code proves it.
fn proven(u: &SourceUser) -> bool {
    u.verified && (u.google.is_none() || crate::enduser::google::authoritative(true, None, &u.email))
}

/// The row written to `auth.users`, or `None` when the account is skipped.
fn user_row(u: &SourceUser) -> Option<Value> {
    if u.status == "deleted" || !valid_email(&u.email) {
        return None;
    }
    let picture = u.avatar.clone().filter(|a| a.starts_with("https://") && a.chars().count() <= 2000);
    let verified = proven(u);
    Some(json!({
        "id": u.id, "email": u.email, "verified": verified, "name": clip(u.name.clone(), 200),
        "picture": picture, "banned": u.status == "suspended", "created_at": u.created_at,
        "last_seen_at": u.last_seen_at, "google": if verified { u.google.clone() } else { None },
        "username": u.username, "locale": u.locale, "phone": clip(u.phone.clone(), 32),
    }))
}

/// How a Biome account (`s.id`, `s.email`) is found in the Workspace DB:
/// by id, then by email.
const RESOLVE: &str = "coalesce((SELECT x.id FROM auth.users x WHERE x.id = s.id), \
                                (SELECT x.id FROM auth.users x WHERE x.email = s.email))";

/// The workspace attributes the import defines (name, type, validation).
const ATTRIBUTES: [(&str, &str, &str); 3] = [
    ("username", "string", r#"{"max_length": 30, "pattern": "^[a-z0-9_]{3,30}$"}"#),
    ("locale", "enum", r#"{"options": ["id", "en"]}"#),
    ("phone", "string", r#"{"max_length": 32}"#),
];

/// The definitions the values go to: found or created. A name taken with
/// another type (or in a project) gets no values.
async fn ensure_attributes(
    state: &crate::state::AppState,
    workspace_id: Uuid,
    ws: &mut wsdb::Conn,
    notes: &mut Vec<String>,
) -> Result<Vec<(&'static str, Uuid)>, JobError> {
    let mut out = Vec::new();
    for (name, kind, validation) in ATTRIBUTES {
        let found: Vec<Value> = ws
            .query(
                "SELECT jsonb_build_object('id', id, 'type', type, 'scope', scope) FROM auth.attributes WHERE name = $1",
                crate::params![name],
            )
            .await
            .map_err(ws_error)?;
        match found.as_slice() {
            [] => {
                let count: Value = ws
                    .query_one(
                        "SELECT jsonb_build_object('n', count(*)) FROM auth.attributes WHERE scope = 'workspace'",
                        Vec::new(),
                    )
                    .await
                    .map_err(ws_error)?;
                if count["n"].as_i64().unwrap_or(0) >= crate::service::attributes::DEFINITIONS_MAX {
                    notes.push(format!("attribute {name}: the workspace has 50 definitions"));
                    continue;
                }
                let id = Uuid::now_v7();
                crate::repo::enduser::index_attribute(&state.db, id, workspace_id, None).await?;
                ws.execute(
                    "INSERT INTO auth.attributes (id, name, type, scope, validation) \
                     VALUES ($1::uuid, $2, $3, 'workspace', $4::jsonb)",
                    crate::params![id, name, kind, validation],
                )
                .await
                .map_err(ws_error)?;
                out.push((name, id));
            }
            [one] if one["type"] == kind && one["scope"] == "workspace" => {
                if let Some(id) = one["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()) {
                    out.push((name, id));
                }
            }
            _ => notes.push(format!("attribute {name}: already defined with another type or in a project")),
        }
    }
    Ok(out)
}

fn ws_error(err: wsdb::DbError) -> JobError {
    tracing::warn!(error = ?err, "biome import: workspace database statement failed");
    JobError::new("internal", "Writing to the Workspace DB failed.")
}

/// Writes every importable account: users, Google identities, attribute
/// values. Returns the cutover summary.
pub async fn write_users(
    state: &crate::state::AppState,
    workspace_id: Uuid,
    src: &mut SourceConn,
    ws: &mut wsdb::Conn,
    lease: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    let mut notes = Vec::new();
    let attributes = ensure_attributes(state, workspace_id, ws, &mut notes).await?;
    let (mut inserted, mut existing, mut linked, mut skipped, mut identities, mut values) = (0, 0, 0, 0, 0, 0);
    let mut unconfirmed = 0u64;
    let mut after = Uuid::nil();
    loop {
        lease()?;
        let batch: Vec<SourceUser> = rows_with(src, USERS, vec![p(after)]).await?;
        let Some(last) = batch.last() else { break };
        after = last.id;
        let full = batch.len() == BATCH;
        let mut list = Vec::with_capacity(batch.len());
        for u in &batch {
            match user_row(u) {
                Some(row) => {
                    if row["verified"] != true {
                        unconfirmed += 1;
                    }
                    list.push(row)
                }
                None => skipped += 1,
            }
        }
        if !list.is_empty() {
            let per_attribute: Vec<String> = attributes
                .iter()
                .map(|(name, _)| {
                    let values: Vec<Value> = list
                        .iter()
                        .filter(|r| r[*name].is_string())
                        .map(|r| json!({ "id": r["id"], "email": r["email"], "v": r[*name] }))
                        .collect();
                    Value::Array(values).to_string()
                })
                .collect();
            let data = Value::Array(list).to_string();
            let counts: Value = ws
                .query_one(
                    "WITH s AS (SELECT * FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text, verified boolean, \
                                      name text, picture text, banned boolean, created_at timestamptz, \
                                      last_seen_at timestamptz)), \
                          ins AS (INSERT INTO auth.users (id, email, email_verified, name, picture_url, status, \
                                                          banned_reason, created_at, last_seen_at) \
                                  SELECT id, email, verified, name, picture, \
                                         CASE WHEN banned THEN 'banned' ELSE 'active' END, \
                                         CASE WHEN banned THEN 'Suspended in Biome' END, \
                                         coalesce(created_at, now()), last_seen_at FROM s \
                                  ON CONFLICT DO NOTHING RETURNING 1) \
                     SELECT jsonb_build_object('inserted', (SELECT count(*) FROM ins), \
                            'existing', (SELECT count(*) FROM s WHERE EXISTS (SELECT 1 FROM auth.users u WHERE u.id = s.id)), \
                            'linked', (SELECT count(*) FROM s WHERE NOT EXISTS (SELECT 1 FROM auth.users u WHERE u.id = s.id) \
                                                                AND EXISTS (SELECT 1 FROM auth.users u WHERE u.email = s.email)))",
                    crate::params![data],
                )
                .await
                .map_err(ws_error)?;
            inserted += counts["inserted"].as_u64().unwrap_or(0);
            existing += counts["existing"].as_u64().unwrap_or(0);
            linked += counts["linked"].as_u64().unwrap_or(0);
            identities += ws
                .execute(
                    &format!(
                        "INSERT INTO auth.identities (user_id, provider, subject) \
                         SELECT {RESOLVE}, 'google', s.google \
                           FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text, google text) \
                          WHERE s.google IS NOT NULL AND char_length(s.google) <= 255 \
                         ON CONFLICT DO NOTHING"
                    ),
                    crate::params![data],
                )
                .await
                .map_err(ws_error)?;
            for ((name, attribute), rows) in attributes.iter().zip(&per_attribute) {
                if rows == "[]" {
                    continue;
                }
                values += ws
                    .execute(
                        &format!(
                            "INSERT INTO auth.user_attributes (user_id, attribute_id, value) \
                             SELECT u, $2::uuid, to_jsonb(v) FROM ( \
                               SELECT {RESOLVE} AS u, s.v FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text, v text) \
                             ) r WHERE r.u IS NOT NULL AND r.v IS NOT NULL AND {check} \
                             ON CONFLICT DO NOTHING",
                            check = match *name {
                                "username" => "r.v ~ '^[a-z0-9_]{3,30}$'",
                                "locale" => "r.v IN ('id', 'en')",
                                _ => "char_length(r.v) <= 32",
                            }
                        ),
                        crate::params![rows, attribute],
                    )
                    .await
                    .map_err(ws_error)?;
            }
        }
        if !full {
            break;
        }
    }
    Ok(json!({ "inserted": inserted, "existing": existing, "linked": linked, "skipped": skipped,
               "google_identities": identities, "attribute_values": values, "unconfirmed": unconfirmed,
               "notes": notes }))
}

// ------------------------------------------------------------------ consents and sign-in settings

pub async fn write_consents(
    src: &mut SourceConn,
    ws: &mut wsdb::Conn,
    prefix: &str,
    project_id: Uuid,
    lease: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<u64, JobError> {
    if !exists(src, "account.oidc_consents").await? {
        return Ok(0);
    }
    let client = client_id(prefix);
    let mut after = Uuid::nil();
    let mut written = 0;
    loop {
        lease()?;
        let batch: Vec<Value> = rows_with(
            src,
            "SELECT jsonb_build_object('id', c.platform_user_id, 'email', lower(u.email::text), 'granted_at', c.granted_at) \
               FROM account.oidc_consents c JOIN account.platform_users u ON u.id = c.platform_user_id \
              WHERE c.client_id = $2 AND c.status = 'granted' AND u.status <> 'deleted' AND c.platform_user_id > $1::uuid \
              ORDER BY c.platform_user_id LIMIT 500",
            vec![p(after), p(&client)],
        )
        .await?;
        let Some(last) = batch.last() else { break };
        after = last["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or(Uuid::max());
        let full = batch.len() == BATCH;
        written += ws
            .execute(
                &format!(
                    "INSERT INTO auth.consents (user_id, project_id, granted_at, scopes) \
                     SELECT u, $2::uuid, coalesce(g, now()), ARRAY['openid', 'profile', 'email'] FROM ( \
                       SELECT {RESOLVE} AS u, s.granted_at AS g \
                         FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text, granted_at timestamptz)) r \
                     WHERE r.u IS NOT NULL ON CONFLICT DO NOTHING"
                ),
                crate::params![Value::Array(batch).to_string(), project_id],
            )
            .await
            .map_err(ws_error)?;
        if !full {
            break;
        }
    }
    Ok(written)
}

/// The Aplikasi's name, logo and redirect URIs onto the project's sign-in
/// settings: added to what is there, never replacing a value.
pub async fn apply_app(state: &crate::state::AppState, project_id: Uuid, app: &AppConfig) -> Result<Value, JobError> {
    let mut tx = state.db.begin().await?;
    crate::repo::projects::lock(&mut tx, project_id).await?;
    let mut row = crate::repo::enduser::project_settings(&mut *tx, project_id)
        .await?
        .ok_or_else(|| JobError::internal("project vanished"))?;
    let mut refused = Vec::new();
    let (mut added, mut set) = (0, Vec::new());
    for (list, wanted) in [
        (&mut row.redirect_uris, &app.redirect_uris),
        (&mut row.post_logout_redirect_uris, &app.post_logout_redirect_uris),
    ] {
        for uri in wanted {
            if list.contains(uri) {
                continue;
            }
            if !crate::enduser::clients::is_registrable_uri(uri) || list.len() >= 20 {
                refused.push(uri.clone());
                continue;
            }
            list.push(uri.clone());
            added += 1;
        }
    }
    if row.app_name.is_none() && !app.name.trim().is_empty() {
        row.app_name = Some(app.name.trim().chars().take(60).collect());
        set.push("app_name");
    }
    if row.logo_url.is_none()
        && let Some(logo) = app.logo_url.as_ref().filter(|l| l.starts_with("https://") && l.len() <= 500)
    {
        row.logo_url = Some(logo.clone());
        set.push("logo_url");
    }
    crate::repo::enduser::put_project_settings(&mut *tx, &row).await?;
    tx.commit().await?;
    Ok(json!({ "uris_added": added, "uris_refused": refused, "set": set }))
}

// ------------------------------------------------------------------ ledger

/// The ledger the balances go to: created when missing (IDR, scale 0,
/// workspace scope, may go negative); refused when it holds entries this
/// import did not write, or has another unit, scale or scope.
pub async fn ensure_ledger(
    state: &crate::state::AppState,
    workspace_id: Uuid,
    ws: &mut wsdb::Conn,
    name: &str,
    actor: &str,
) -> Result<bool, JobError> {
    if crate::billing::ensure_ledger(state).is_err() {
        return Err(JobError::new("ledger_not_enabled", "Balances are off on this instance (LEDGER=off)."));
    }
    let created = match crate::repo::ledgers::get(&state.db, workspace_id, name).await? {
        Some(l) if l.unit == "IDR" && l.scale == 0 && l.scope == "workspace" => false,
        Some(_) => {
            return Err(JobError::new(
                "target_not_empty",
                &format!("The ledger {name} exists with another unit, scale or scope."),
            ));
        }
        None => {
            crate::billing::ledger::put_definition(ws, name, "workspace", None).await.map_err(ws_error)?;
            let new = crate::repo::ledgers::NewLedger {
                workspace_id,
                name,
                unit: "IDR",
                scale: 0,
                scope: "workspace",
                project_id: None,
                allow_negative: true,
                min_balance: i64::MIN,
                credit_by: "admins",
            };
            let row = crate::repo::ledgers::insert(&state.db, &new).await?;
            crate::repo::audit::insert(
                &state.db,
                &crate::service::AuditCtx::system()
                    .event(Some(workspace_id), "ledger.created")
                    .resource(crate::repo::audit::Resource::new("ledger", row.id, &row.name))
                    .meta(json!({ "unit": "IDR", "scale": 0, "scope": "workspace", "allow_negative": true,
                                  "source": "biome" })),
            )
            .await?;
            state.billing.forget_ledger(workspace_id, name);
            true
        }
    };
    let foreign: Value = ws
        .query_one(
            "SELECT jsonb_build_object('n', count(*)) FROM ledger.entries WHERE ledger = $1 AND actor <> $2",
            crate::params![name, actor],
        )
        .await
        .map_err(ws_error)?;
    if foreign["n"].as_i64().unwrap_or(0) > 0 {
        return Err(JobError::new(
            "target_not_empty",
            &format!("The ledger {name} already has entries that this import did not write."),
        ));
    }
    Ok(created)
}

#[derive(Debug, Deserialize)]
struct Entry {
    id: Uuid,
    amount: i64,
    kind: String,
    reference: String,
    description: String,
    created_at: String,
}

/// Writes every imported account's wallet entries, oldest first, sets the
/// balances and compares each with Biome's sum.
pub async fn write_ledger(
    src: &mut SourceConn,
    ws: &mut wsdb::Conn,
    ledger: &str,
    actor: &str,
    lease: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    let (mut entries, mut accounts, mut total, mut mismatched) = (0u64, 0u64, 0i64, Vec::new());
    let mut after = Uuid::nil();
    loop {
        lease()?;
        // Accounts with entries that are imported (not deleted, a valid email).
        let owners: Vec<Value> = rows_with(
            src,
            "SELECT jsonb_build_object('id', u.id, 'email', lower(u.email::text)) FROM account.platform_users u \
              WHERE u.id > $1::uuid AND u.status <> 'deleted' \
                AND u.email::text ~ '^[^@\\s]+@[^@\\s]+$' AND char_length(u.email::text) BETWEEN 3 AND 254 \
                AND EXISTS (SELECT 1 FROM account.wallet_entries e WHERE e.platform_user_id = u.id) \
              ORDER BY u.id LIMIT 500",
            vec![p(after)],
        )
        .await?;
        let Some(last) = owners.last() else { break };
        after = last["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or(Uuid::max());
        let full = owners.len() == BATCH;
        for owner in &owners {
            let (Some(id), Some(email)) =
                (owner["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()), owner["email"].as_str())
            else {
                continue;
            };
            let resolved: Option<Value> = ws
                .query_opt(
                    &format!(
                        "SELECT jsonb_build_object('id', {RESOLVE}) FROM (SELECT $1::uuid AS id, $2::text AS email) s"
                    ),
                    crate::params![id, email],
                )
                .await
                .map_err(ws_error)?;
            let Some(user) = resolved.and_then(|r| r["id"].as_str().and_then(|s| Uuid::try_parse(s).ok())) else {
                mismatched.push(format!("{id}: not in the workspace"));
                continue;
            };
            let (mut balance, mut cursor) = (0i64, None::<(String, Uuid)>);
            loop {
                lease()?;
                let page: Vec<Entry> = match &cursor {
                    None => rows_with(
                        src,
                        "SELECT jsonb_build_object('id', id, 'amount', amount, 'kind', kind, 'reference', reference, \
                                    'description', description, 'created_at', created_at) \
                               FROM account.wallet_entries WHERE platform_user_id = $1::uuid \
                              ORDER BY created_at, id LIMIT 1000",
                        vec![p(id)],
                    )
                    .await?,
                    Some((at, last)) => rows_with(
                        src,
                        "SELECT jsonb_build_object('id', id, 'amount', amount, 'kind', kind, 'reference', reference, \
                                    'description', description, 'created_at', created_at) \
                               FROM account.wallet_entries WHERE platform_user_id = $1::uuid \
                                AND (created_at, id) > ($2::timestamptz, $3::uuid) \
                              ORDER BY created_at, id LIMIT 1000",
                        vec![p(id), p(at), p(last)],
                    )
                    .await?,
                };
                let Some(tail) = page.last() else { break };
                cursor = Some((tail.created_at.clone(), tail.id));
                let more = page.len() == ENTRIES;
                let mut list = Vec::with_capacity(page.len());
                for e in &page {
                    balance += e.amount;
                    let reason = if e.description.trim().is_empty() { e.kind.clone() } else { e.description.clone() };
                    list.push(json!({
                        "key": format!("biome:{}", e.id),
                        "direction": if e.amount > 0 { "credit" } else { "debit" },
                        "amount": e.amount.unsigned_abs(),
                        "balance_after": balance,
                        "reason": reason.chars().take(200).collect::<String>(),
                        "reference": e.reference.chars().take(100).collect::<String>(),
                        "created_at": e.created_at,
                    }));
                }
                entries += ws
                    .execute(
                        "INSERT INTO ledger.entries (id, ledger, user_id, direction, amount, balance_after, idempotency_key, \
                                                     request_hash, reason, reference, actor, forced, created_at) \
                         SELECT uuidv7(s.created_at - clock_timestamp()), $2, $3::uuid, s.direction, s.amount, \
                                s.balance_after, s.key, sha256(convert_to(s.key || ':' || s.amount, 'UTF8')), \
                                s.reason, s.reference, $4, false, s.created_at \
                           FROM jsonb_to_recordset($1::jsonb) AS s(key text, direction text, amount bigint, \
                                balance_after bigint, reason text, reference text, created_at timestamptz) \
                         ON CONFLICT (idempotency_key) DO NOTHING",
                        crate::params![Value::Array(list).to_string(), ledger, user, actor],
                    )
                    .await
                    .map_err(ws_error)?;
                if !more {
                    break;
                }
            }
            let set: Value = ws
                .query_one(
                    "WITH b AS (SELECT coalesce(sum(CASE WHEN direction = 'credit' THEN amount ELSE -amount END), 0)::bigint AS v \
                                  FROM ledger.entries WHERE ledger = $1 AND user_id = $2::uuid), \
                          up AS (INSERT INTO ledger.accounts (ledger, user_id, balance) SELECT $1, $2::uuid, v FROM b \
                                 ON CONFLICT (ledger, user_id) DO UPDATE SET balance = EXCLUDED.balance, updated_at = now() \
                                 RETURNING balance) \
                     SELECT jsonb_build_object('balance', (SELECT balance FROM up))",
                    crate::params![ledger, user],
                )
                .await
                .map_err(ws_error)?;
            let written = set["balance"].as_i64().unwrap_or(i64::MIN);
            accounts += 1;
            total += written;
            if written != balance {
                mismatched.push(format!("{id}: Biome {balance}, written {written}"));
            }
        }
        if !full {
            break;
        }
    }
    if !mismatched.is_empty() {
        let named: Vec<&String> = mismatched.iter().take(MISMATCH_NAMED).collect();
        return Err(JobError::new(
            "balance_mismatch",
            &format!(
                "{} balances differ from Biome: {}",
                mismatched.len(),
                named.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("; ")
            ),
        ));
    }
    Ok(json!({ "ledger": ledger, "entries": entries, "accounts": accounts, "total": total }))
}

// ------------------------------------------------------------------ entitlements

/// Every running tier of the Aplikasi's plan group, as an entitlement of
/// the project's production environment until the plan's end.
pub async fn write_entitlements(
    src: &mut SourceConn,
    ws: &mut wsdb::Conn,
    group: &str,
    project_id: Uuid,
    environment_id: Uuid,
    lease: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    if !exists(src, "account.plans").await? {
        return Ok(json!({ "written": 0 }));
    }
    let prefix = format!("plan_{}", group.replace('-', "_"));
    let mut after = (Uuid::nil(), 0i64);
    let mut written = 0;
    loop {
        lease()?;
        let batch: Vec<Value> = rows_with(
            src,
            "SELECT jsonb_build_object('id', pl.platform_user_id, 'email', lower(u.email::text), 'tier', pl.tier, \
                    'until', pl.until) \
               FROM account.plans pl JOIN account.platform_users u ON u.id = pl.platform_user_id \
              WHERE pl.plan_group = $1 AND pl.until > now() AND u.status <> 'deleted' \
                AND (pl.platform_user_id, pl.tier) > ($2::uuid, $3::smallint) \
              ORDER BY pl.platform_user_id, pl.tier LIMIT 500",
            vec![p(group), p(after.0), p(after.1)],
        )
        .await?;
        let Some(last) = batch.last() else { break };
        after = (
            last["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or(Uuid::max()),
            last["tier"].as_i64().unwrap_or(9),
        );
        let full = batch.len() == BATCH;
        written += ws
            .execute(
                &format!(
                    "INSERT INTO billing.entitlements (id, project_id, environment_id, user_id, entitlement, source, \
                                                      source_id, expires_at, reason) \
                     SELECT uuidv7(), $2::uuid, $3::uuid, r.u, left($4 || '_' || r.tier, 40), 'manual', \
                            md5('biome:' || r.bid || ':' || $4 || ':' || r.tier)::uuid, r.until, 'Imported from Biome' \
                       FROM (SELECT {RESOLVE} AS u, s.id AS bid, s.tier, s.until \
                               FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text, tier int, until timestamptz)) r \
                      WHERE r.u IS NOT NULL \
                     ON CONFLICT DO NOTHING"
                ),
                crate::params![Value::Array(batch).to_string(), project_id, environment_id, prefix],
            )
            .await
            .map_err(ws_error)?;
        if !full {
            break;
        }
    }
    Ok(json!({ "written": written, "prefix": prefix }))
}

// ------------------------------------------------------------------ history

const HISTORY_DDL: [&str; 6] = [
    "CREATE SCHEMA IF NOT EXISTS biome",
    "CREATE TABLE IF NOT EXISTS biome.payments (id uuid PRIMARY KEY, reference text NOT NULL, amount bigint NOT NULL, \
       method text NOT NULL, status text NOT NULL, description text NOT NULL DEFAULT '', user_id uuid, \
       paid_at timestamptz, created_at timestamptz NOT NULL)",
    "CREATE INDEX IF NOT EXISTS payments_user_idx ON biome.payments (user_id, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS biome.plan_grants (id uuid PRIMARY KEY, user_id uuid NOT NULL, plan_group text NOT NULL, \
       tier smallint NOT NULL, days integer NOT NULL, reference text NOT NULL, payment_id uuid, \
       created_at timestamptz NOT NULL)",
    "CREATE INDEX IF NOT EXISTS plan_grants_user_idx ON biome.plan_grants (user_id, created_at DESC)",
    "CREATE TABLE IF NOT EXISTS biome.user_map (biome_id uuid PRIMARY KEY, user_id uuid NOT NULL)",
];

/// Maps Biome accounts to workspace users: by id, then by email; an
/// account not in the Workspace DB (or no Workspace DB yet) keeps its id,
/// which is what it gets at cutover.
async fn resolve(ws: Option<&mut wsdb::Conn>, pairs: &[(Uuid, String)]) -> Result<BTreeMap<Uuid, Uuid>, JobError> {
    let mut map: BTreeMap<Uuid, Uuid> = pairs.iter().map(|(id, _)| (*id, *id)).collect();
    let Some(ws) = ws else { return Ok(map) };
    if pairs.is_empty() {
        return Ok(map);
    }
    let data = Value::Array(pairs.iter().map(|(id, email)| json!({ "id": id, "email": email })).collect()).to_string();
    let found: Vec<Value> = ws
        .query(
            &format!(
                "SELECT jsonb_build_object('b', s.id, 'u', {RESOLVE}) FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, email text)"
            ),
            crate::params![data],
        )
        .await
        .map_err(ws_error)?;
    for f in found {
        if let (Some(b), Some(u)) = (
            f["b"].as_str().and_then(|s| Uuid::try_parse(s).ok()),
            f["u"].as_str().and_then(|s| Uuid::try_parse(s).ok()),
        ) {
            map.insert(b, u);
        }
    }
    Ok(map)
}

fn mapped(map: &BTreeMap<Uuid, Uuid>, raw: &Value) -> Value {
    raw.as_str().and_then(|s| Uuid::try_parse(s).ok()).and_then(|id| map.get(&id)).map_or(Value::Null, |u| json!(u))
}

async fn run_dst<T: super::source::Stream>(
    dst: &mut PgConn<T>,
    sql: &str,
    params: Vec<Option<String>>,
) -> Result<u64, JobError> {
    let results = dst.pipeline(&[Statement { sql, params }], 0).await.map_err(|e| {
        tracing::warn!(error = %e, "biome import: project database statement failed");
        JobError::new("internal", "Writing the history to the project database failed.")
    })?;
    Ok(results.first().and_then(|r| r.command_tag.rsplit(' ').next()).and_then(|n| n.parse().ok()).unwrap_or(0))
}

/// Writes `biome.payments`, `biome.plan_grants` and `biome.user_map` into a
/// project database (as `migration`). Idempotent by primary key.
pub async fn write_history<T: super::source::Stream>(
    src: &mut SourceConn,
    dst: &mut PgConn<T>,
    mut ws: Option<&mut wsdb::Conn>,
    app: &AppConfig,
    lease: &(dyn Fn() -> Result<(), JobError> + Sync),
) -> Result<Value, JobError> {
    for ddl in HISTORY_DDL {
        run_dst(dst, ddl, Vec::new()).await?;
    }
    let (mut users, mut payments, mut grants) = (0, 0, 0);

    let mut after = Uuid::nil();
    loop {
        lease()?;
        let batch: Vec<SourceUser> = rows_with(src, USERS, vec![p(after)]).await?;
        let Some(last) = batch.last() else { break };
        after = last.id;
        let full = batch.len() == BATCH;
        let pairs: Vec<(Uuid, String)> =
            batch.iter().filter(|u| user_row(u).is_some()).map(|u| (u.id, u.email.clone())).collect();
        let map = resolve(ws.as_deref_mut(), &pairs).await?;
        let rows = Value::Array(map.iter().map(|(b, u)| json!({ "b": b, "u": u })).collect()).to_string();
        users += run_dst(
            dst,
            "INSERT INTO biome.user_map (biome_id, user_id) SELECT b, u FROM jsonb_to_recordset($1::jsonb) AS s(b uuid, u uuid) \
             ON CONFLICT (biome_id) DO UPDATE SET user_id = EXCLUDED.user_id",
            vec![Some(rows)],
        )
        .await?;
        if !full {
            break;
        }
    }

    if exists(src, "platform.gateway_payments").await? {
        let mut after = Uuid::nil();
        loop {
            lease()?;
            let batch: Vec<Value> = rows_with(
                src,
                "SELECT jsonb_build_object('id', g.id, 'reference', g.reference, 'amount', g.amount, 'method', g.method, \
                        'status', g.status, 'description', g.description, 'user', g.platform_user_id, \
                        'email', lower(u.email::text), 'paid_at', g.paid_at, 'created_at', g.created_at) \
                   FROM platform.gateway_payments g LEFT JOIN account.platform_users u ON u.id = g.platform_user_id \
                  WHERE g.client_id = $2::uuid AND g.id > $1::uuid ORDER BY g.id LIMIT 500",
                vec![p(after), p(app.id)],
            )
            .await?;
            let Some(last) = batch.last() else { break };
            after = last["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or(Uuid::max());
            let full = batch.len() == BATCH;
            let pairs: Vec<(Uuid, String)> = batch
                .iter()
                .filter_map(|b| {
                    Some((b["user"].as_str().and_then(|s| Uuid::try_parse(s).ok())?, b["email"].as_str()?.to_owned()))
                })
                .collect();
            let map = resolve(ws.as_deref_mut(), &pairs).await?;
            let list: Vec<Value> = batch
                .into_iter()
                .map(|mut b| {
                    b["user_id"] = mapped(&map, &b["user"]);
                    b
                })
                .collect();
            payments += run_dst(
                dst,
                "INSERT INTO biome.payments (id, reference, amount, method, status, description, user_id, paid_at, created_at) \
                 SELECT id, reference, amount, method, status, coalesce(description, ''), user_id, paid_at, created_at \
                   FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, reference text, amount bigint, method text, status text, \
                        description text, user_id uuid, paid_at timestamptz, created_at timestamptz) \
                 ON CONFLICT (id) DO NOTHING",
                vec![Some(Value::Array(list).to_string())],
            )
            .await?;
            if !full {
                break;
            }
        }
    }

    if exists(src, "account.plan_grants").await? {
        let mut after = Uuid::nil();
        loop {
            lease()?;
            let batch: Vec<Value> = rows_with(
                src,
                "SELECT jsonb_build_object('id', g.id, 'user', g.platform_user_id, 'email', lower(u.email::text), \
                        'plan_group', g.plan_group, 'tier', g.tier, 'days', g.days, 'reference', g.reference, \
                        'payment_id', g.payment_id, 'created_at', g.created_at) \
                   FROM account.plan_grants g JOIN account.platform_users u ON u.id = g.platform_user_id \
                  WHERE g.client_id = $2::uuid AND g.id > $1::uuid ORDER BY g.id LIMIT 500",
                vec![p(after), p(app.id)],
            )
            .await?;
            let Some(last) = batch.last() else { break };
            after = last["id"].as_str().and_then(|s| Uuid::try_parse(s).ok()).unwrap_or(Uuid::max());
            let full = batch.len() == BATCH;
            let pairs: Vec<(Uuid, String)> = batch
                .iter()
                .filter_map(|b| {
                    Some((b["user"].as_str().and_then(|s| Uuid::try_parse(s).ok())?, b["email"].as_str()?.to_owned()))
                })
                .collect();
            let map = resolve(ws.as_deref_mut(), &pairs).await?;
            let list: Vec<Value> = batch
                .into_iter()
                .map(|mut b| {
                    b["user_id"] = mapped(&map, &b["user"]);
                    b
                })
                .collect();
            grants += run_dst(
                dst,
                "INSERT INTO biome.plan_grants (id, user_id, plan_group, tier, days, reference, payment_id, created_at) \
                 SELECT id, user_id, plan_group, tier, days, reference, payment_id, created_at \
                   FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, user_id uuid, plan_group text, tier smallint, \
                        days integer, reference text, payment_id uuid, created_at timestamptz) \
                  WHERE user_id IS NOT NULL \
                 ON CONFLICT (id) DO NOTHING",
                vec![Some(Value::Array(list).to_string())],
            )
            .await?;
            if !full {
                break;
            }
        }
    }
    Ok(json!({ "user_map": users, "payments": payments, "plan_grants": grants }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_prefixes_follow_biome() {
        assert!(valid_app("RINT"));
        assert!(valid_app("AU4I"));
        assert!(!valid_app("rint"));
        assert!(!valid_app("R"));
        assert!(!valid_app("4ABC"));
        assert!(!valid_app("ABCDEFGHI"));
        assert_eq!(client_id("AU4I"), "app-au4i");
    }

    fn user(status: &str, email: &str) -> SourceUser {
        SourceUser {
            id: Uuid::nil(),
            email: email.to_owned(),
            verified: true,
            name: Some("x".repeat(300)),
            avatar: Some("http://insecure.example/a.png".to_owned()),
            status: status.to_owned(),
            google: None,
            created_at: None,
            last_seen_at: None,
            username: None,
            locale: None,
            phone: None,
        }
    }

    #[test]
    fn accounts_are_checked() {
        assert!(user_row(&user("deleted", "a@b.c")).is_none());
        assert!(user_row(&user("active", "not-an-email")).is_none());
        assert!(user_row(&user("active", "a@@b")).is_none());
        let row = user_row(&user("suspended", "a@b.c")).unwrap();
        assert_eq!(row["banned"], true);
        assert_eq!(row["name"].as_str().unwrap().chars().count(), 200);
        assert_eq!(row["picture"], Value::Null, "only https pictures");
    }
}
