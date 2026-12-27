//! Control-plane tables of Unified Auth (auth.md "Where things are stored"):
//! settings, OIDC client settings, signing keys, secret keys. Users live in
//! the Workspace DB ([`crate::enduser::store`]).

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::Sealed;

#[derive(Clone, Debug, FromRow)]
pub struct WorkspaceAuthRow {
    pub workspace_id: Uuid,
    pub enabled: bool,
    pub signup: String,
    pub method_google: bool,
    pub method_email_code: bool,
    pub method_password: bool,
    pub method_passkey: bool,
    pub google_client_id: Option<String>,
    pub google_secret_key_id: Option<String>,
    pub google_secret_sealed: Option<Vec<u8>>,
    pub sender_from: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_username: Option<String>,
    pub smtp_password_key_id: Option<String>,
    pub smtp_password_sealed: Option<Vec<u8>>,
    pub users_total: i64,
    pub users_new_7d: i64,
    pub users_active_7d: i64,
    pub users_banned: i64,
    /// Mail users who sign in from a new browser (auth.md "Email").
    pub notify_new_device: bool,
}

impl WorkspaceAuthRow {
    /// What a workspace has before anyone saved settings.
    pub fn defaults(workspace_id: Uuid) -> Self {
        Self {
            workspace_id,
            enabled: false,
            signup: "open".to_owned(),
            method_google: false,
            method_email_code: true,
            method_password: false,
            method_passkey: false,
            google_client_id: None,
            google_secret_key_id: None,
            google_secret_sealed: None,
            sender_from: None,
            smtp_host: None,
            smtp_port: None,
            smtp_username: None,
            smtp_password_key_id: None,
            smtp_password_sealed: None,
            users_total: 0,
            users_new_7d: 0,
            users_active_7d: 0,
            users_banned: 0,
            notify_new_device: false,
        }
    }
}

/// A sign-in provider of a workspace other than Google (`auth_providers`,
/// auth.md "Sign-in providers"); secrets sealed.
#[derive(Clone, Debug, Default, FromRow, PartialEq, Eq)]
pub struct ProviderRow {
    pub workspace_id: Uuid,
    pub key: String,
    pub enabled: bool,
    pub client_id: Option<String>,
    pub secret_key_id: Option<String>,
    pub secret_sealed: Option<Vec<u8>>,
    pub apple_team_id: Option<String>,
    pub apple_key_id: Option<String>,
    pub apple_private_key_key_id: Option<String>,
    pub apple_private_key_sealed: Option<Vec<u8>>,
    pub microsoft_tenant: Option<String>,
    /// A custom record's fields (`providers::Custom` as JSON).
    pub custom: Option<serde_json::Value>,
}

/// What an app may ask of a provider (`auth_provider_app`); a row only
/// where something differs from the default.
#[derive(Clone, Debug, Default, PartialEq, Eq, sqlx::FromRow)]
pub struct ProviderAppRow {
    pub key: String,
    pub extra_client_ids: Vec<String>,
    pub id_token_without_nonce: bool,
    pub app_scopes: Vec<String>,
    pub app_tokens: bool,
}

impl ProviderAppRow {
    pub fn is_default(&self) -> bool {
        *self == Self { key: self.key.clone(), ..Self::default() }
    }
}

/// The workspace's [`ProviderAppRow`]s, by key.
pub async fn provider_apps(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<ProviderAppRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT key, extra_client_ids, id_token_without_nonce, app_scopes, app_tokens \
           FROM auth_provider_app WHERE workspace_id = $1 ORDER BY key",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await
}

/// Replaces the workspace's [`ProviderAppRow`]s; default ones are not stored.
pub async fn put_provider_apps(
    db: &mut PgConnection,
    workspace_id: Uuid,
    rows: &[ProviderAppRow],
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM auth_provider_app WHERE workspace_id = $1").bind(workspace_id).execute(&mut *db).await?;
    for row in rows.iter().filter(|r| !r.is_default()) {
        sqlx::query(
            "INSERT INTO auth_provider_app (workspace_id, key, extra_client_ids, id_token_without_nonce, app_scopes, \
                    app_tokens) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace_id)
        .bind(&row.key)
        .bind(&row.extra_client_ids)
        .bind(row.id_token_without_nonce)
        .bind(&row.app_scopes)
        .bind(row.app_tokens)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

const PROVIDER_COLUMNS: &str = "workspace_id, key, enabled, client_id, secret_key_id, secret_sealed, apple_team_id, \
    apple_key_id, apple_private_key_key_id, apple_private_key_sealed, microsoft_tenant, custom";

/// The workspace's providers besides Google, by key.
pub async fn providers(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Vec<ProviderRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PROVIDER_COLUMNS} FROM auth_providers WHERE workspace_id = $1 ORDER BY key"
    )))
    .bind(workspace_id)
    .fetch_all(db)
    .await
}

/// Replaces the workspace's providers besides Google with `rows`: one left
/// out goes with its sealed secrets.
pub async fn put_providers(db: &mut PgConnection, workspace_id: Uuid, rows: &[ProviderRow]) -> Result<(), sqlx::Error> {
    let keys: Vec<&str> = rows.iter().map(|r| r.key.as_str()).collect();
    sqlx::query("DELETE FROM auth_providers WHERE workspace_id = $1 AND NOT (key = ANY($2::text[]))")
        .bind(workspace_id)
        .bind(&keys)
        .execute(&mut *db)
        .await?;
    for row in rows {
        sqlx::query(
            "INSERT INTO auth_providers (workspace_id, key, enabled, client_id, secret_key_id, secret_sealed, \
                    apple_team_id, apple_key_id, apple_private_key_key_id, apple_private_key_sealed, \
                    microsoft_tenant, custom) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (workspace_id, key) DO UPDATE SET \
               enabled = EXCLUDED.enabled, client_id = EXCLUDED.client_id, secret_key_id = EXCLUDED.secret_key_id, \
               secret_sealed = EXCLUDED.secret_sealed, apple_team_id = EXCLUDED.apple_team_id, \
               apple_key_id = EXCLUDED.apple_key_id, apple_private_key_key_id = EXCLUDED.apple_private_key_key_id, \
               apple_private_key_sealed = EXCLUDED.apple_private_key_sealed, \
               microsoft_tenant = EXCLUDED.microsoft_tenant, custom = EXCLUDED.custom, updated_at = now()",
        )
        .bind(workspace_id)
        .bind(&row.key)
        .bind(row.enabled)
        .bind(&row.client_id)
        .bind(&row.secret_key_id)
        .bind(&row.secret_sealed)
        .bind(&row.apple_team_id)
        .bind(&row.apple_key_id)
        .bind(&row.apple_private_key_key_id)
        .bind(&row.apple_private_key_sealed)
        .bind(&row.microsoft_tenant)
        .bind(&row.custom)
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

const WORKSPACE_AUTH_COLUMNS: &str = "workspace_id, enabled, signup, method_google, method_email_code, \
    method_password, method_passkey, google_client_id, google_secret_key_id, google_secret_sealed, sender_from, \
    smtp_host, smtp_port, smtp_username, smtp_password_key_id, smtp_password_sealed, users_total, users_new_7d, \
    users_active_7d, users_banned, notify_new_device";

pub async fn settings(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<WorkspaceAuthRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {WORKSPACE_AUTH_COLUMNS} FROM workspace_auth WHERE workspace_id = $1"
    )))
    .bind(workspace_id)
    .fetch_optional(db)
    .await
}

/// Writes the whole settings row (the counters are kept).
pub async fn put_settings(db: impl PgExecutor<'_>, row: &WorkspaceAuthRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO workspace_auth (workspace_id, enabled, signup, method_google, method_email_code, \
                method_password, google_client_id, google_secret_key_id, google_secret_sealed, sender_from, \
                smtp_host, smtp_port, smtp_username, smtp_password_key_id, smtp_password_sealed, notify_new_device, \
                method_passkey) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
         ON CONFLICT (workspace_id) DO UPDATE SET \
           enabled = EXCLUDED.enabled, signup = EXCLUDED.signup, method_google = EXCLUDED.method_google, \
           method_email_code = EXCLUDED.method_email_code, method_password = EXCLUDED.method_password, \
           google_client_id = EXCLUDED.google_client_id, google_secret_key_id = EXCLUDED.google_secret_key_id, \
           google_secret_sealed = EXCLUDED.google_secret_sealed, sender_from = EXCLUDED.sender_from, \
           smtp_host = EXCLUDED.smtp_host, smtp_port = EXCLUDED.smtp_port, smtp_username = EXCLUDED.smtp_username, \
           smtp_password_key_id = EXCLUDED.smtp_password_key_id, \
           smtp_password_sealed = EXCLUDED.smtp_password_sealed, \
           notify_new_device = EXCLUDED.notify_new_device, method_passkey = EXCLUDED.method_passkey, \
           updated_at = now()",
    )
    .bind(row.workspace_id)
    .bind(row.enabled)
    .bind(&row.signup)
    .bind(row.method_google)
    .bind(row.method_email_code)
    .bind(row.method_password)
    .bind(&row.google_client_id)
    .bind(&row.google_secret_key_id)
    .bind(&row.google_secret_sealed)
    .bind(&row.sender_from)
    .bind(&row.smtp_host)
    .bind(row.smtp_port)
    .bind(&row.smtp_username)
    .bind(&row.smtp_password_key_id)
    .bind(&row.smtp_password_sealed)
    .bind(row.notify_new_device)
    .bind(row.method_passkey)
    .execute(db)
    .await
    .map(|_| ())
}

/// Whether end-user sign-in is enabled for the workspace.
pub async fn is_enabled(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM workspace_auth WHERE workspace_id = $1 AND enabled)")
        .bind(workspace_id)
        .fetch_one(db)
        .await
}

/// Records where an attribute definition lives, so `/v1/attributes/{id}`
/// finds its Workspace DB.
pub async fn index_attribute(
    db: impl PgExecutor<'_>,
    id: Uuid,
    workspace_id: Uuid,
    project_id: Option<Uuid>,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO end_user_attributes (id, workspace_id, project_id) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(workspace_id)
        .bind(project_id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn unindex_attribute(db: impl PgExecutor<'_>, id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM end_user_attributes WHERE id = $1").bind(id).execute(db).await.map(|_| ())
}

/// The workspace and project (none: workspace scope) of a definition.
pub async fn attribute_home(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<(Uuid, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as("SELECT workspace_id, project_id FROM end_user_attributes WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await
}

/// Changes a workspace's slug (unique on the instance).
pub async fn set_slug(db: impl PgExecutor<'_>, workspace_id: Uuid, slug: &str) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE workspaces SET slug = $2 WHERE id = $1")
        .bind(workspace_id)
        .bind(slug)
        .execute(db)
        .await
        .map(|_| ())
}

/// The workspace behind a sign-in host's first label, with sign-in enabled.
#[derive(Clone, Debug, FromRow)]
pub struct HostRow {
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub slug: String,
}

pub async fn host(db: impl PgExecutor<'_>, slug: &str) -> Result<Option<HostRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT w.id AS workspace_id, w.name AS workspace_name, w.slug \
           FROM workspaces w JOIN workspace_auth a ON a.workspace_id = w.id \
          WHERE w.slug = $1 AND a.enabled",
    )
    .bind(slug)
    .fetch_optional(db)
    .await
}

/// The API host labels of the projects whose workspace has sign-in on and
/// that are not suspended: each ref, and a label moved from Supabase.
pub async fn api_labels(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT l.label FROM projects p \
           JOIN workspace_auth a ON a.workspace_id = p.workspace_id AND a.enabled \
          CROSS JOIN LATERAL (VALUES (p.ref), (p.api_label)) AS l(label) \
          WHERE p.suspended_at IS NULL AND p.addon_of IS NULL AND l.label IS NOT NULL ORDER BY 1",
    )
    .fetch_all(db)
    .await
}

/// A project as its API host label names it.
#[derive(Clone, Debug, FromRow)]
pub struct ApiProjectRow {
    pub project_id: Uuid,
    pub project_ref: String,
    pub label: String,
    pub workspace_slug: String,
}

/// The project whose API host label is `label` (its `api_label`, or its ref
/// either way), unless it is suspended. A label moved from Supabase answers
/// to its old ref and to its own.
pub async fn api_project(db: impl PgExecutor<'_>, label: &str) -> Result<Option<ApiProjectRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.id AS project_id, p.ref AS project_ref, coalesce(p.api_label, p.ref) AS label, \
                w.slug AS workspace_slug \
           FROM projects p JOIN workspaces w ON w.id = p.workspace_id \
          WHERE (p.api_label = $1 OR p.ref = $1) AND p.suspended_at IS NULL AND p.addon_of IS NULL \
          LIMIT 1",
    )
    .bind(label)
    .fetch_optional(db)
    .await
}

/// A preview environment of the project by name, unless it is suspended.
pub async fn preview_environment(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    name: &str,
) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT id FROM environments \
          WHERE project_id = $1 AND name = $2 AND kind = 'preview' AND suspended_at IS NULL",
    )
    .bind(project_id)
    .bind(name)
    .fetch_optional(db)
    .await
}

// ------------------------------------------------------------------ projects (OIDC clients)

#[derive(Clone, Debug, FromRow)]
pub struct ProjectAuthRow {
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub project_name: String,
    pub project_ref: String,
    /// The first label of its API host: the ref, or one moved from Supabase.
    pub api_label: String,
    pub disabled_methods: Vec<String>,
    pub app_name: Option<String>,
    pub accent: Option<String>,
    pub logo_url: Option<String>,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
    pub redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
    /// The API host's settings (auth.md "Phase A client calls (A4)").
    pub signup: Option<String>,
    pub confirm_email: bool,
    pub anonymous: bool,
    pub manual_linking: bool,
    pub secure_password_change: bool,
    pub password_min_length: i32,
    pub email_link: Option<String>,
    /// Passkeys of its accounts, and the name that they are bound to (auth.md "Phase B: passkeys").
    pub passkeys: bool,
    pub passkeys_rp_id: Option<String>,
    pub users_total: i64,
    pub users_new_7d: i64,
    pub users_active_7d: i64,
    pub users_banned: i64,
}

const PROJECT_AUTH_SELECT: &str = "SELECT p.id AS project_id, p.workspace_id, p.name AS project_name, \
    p.ref AS project_ref, COALESCE(p.api_label, p.ref) AS api_label, \
    COALESCE(a.disabled_methods, '{}') AS disabled_methods, a.app_name, a.accent, a.logo_url, \
    a.terms_url, a.privacy_url, COALESCE(a.redirect_uris, '{}') AS redirect_uris, \
    COALESCE(a.post_logout_redirect_uris, '{}') AS post_logout_redirect_uris, a.signup, \
    COALESCE(a.confirm_email, true) AS confirm_email, COALESCE(a.anonymous, false) AS anonymous, \
    COALESCE(a.manual_linking, false) AS manual_linking, \
    COALESCE(a.secure_password_change, false) AS secure_password_change, \
    COALESCE(a.password_min_length, 10) AS password_min_length, a.email_link, \
    COALESCE(a.passkeys, false) AS passkeys, a.passkeys_rp_id, \
    COALESCE(a.users_total, 0) AS users_total, COALESCE(a.users_new_7d, 0) AS users_new_7d, \
    COALESCE(a.users_active_7d, 0) AS users_active_7d, COALESCE(a.users_banned, 0) AS users_banned \
    FROM projects p LEFT JOIN project_auth a ON a.project_id = p.id";

pub async fn project_settings(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
) -> Result<Option<ProjectAuthRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!("{PROJECT_AUTH_SELECT} WHERE p.id = $1")))
        .bind(project_id)
        .fetch_optional(db)
        .await
}

/// The OIDC client `client_id` (a project ref) of a workspace.
pub async fn client(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    client_id: &str,
) -> Result<Option<ProjectAuthRow>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{PROJECT_AUTH_SELECT} WHERE p.workspace_id = $1 AND p.ref = $2 AND p.addon_of IS NULL"
    )))
    .bind(workspace_id)
    .bind(client_id)
    .fetch_optional(db)
    .await
}

pub async fn put_project_settings(db: impl PgExecutor<'_>, row: &ProjectAuthRow) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO project_auth (project_id, workspace_id, disabled_methods, app_name, accent, logo_url, \
                terms_url, privacy_url, redirect_uris, post_logout_redirect_uris, signup, confirm_email, anonymous, \
                manual_linking, secure_password_change, password_min_length, email_link, passkeys, passkeys_rp_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19) \
         ON CONFLICT (project_id) DO UPDATE SET \
           disabled_methods = EXCLUDED.disabled_methods, app_name = EXCLUDED.app_name, accent = EXCLUDED.accent, \
           logo_url = EXCLUDED.logo_url, terms_url = EXCLUDED.terms_url, privacy_url = EXCLUDED.privacy_url, \
           redirect_uris = EXCLUDED.redirect_uris, \
           post_logout_redirect_uris = EXCLUDED.post_logout_redirect_uris, signup = EXCLUDED.signup, \
           confirm_email = EXCLUDED.confirm_email, anonymous = EXCLUDED.anonymous, \
           manual_linking = EXCLUDED.manual_linking, secure_password_change = EXCLUDED.secure_password_change, \
           password_min_length = EXCLUDED.password_min_length, email_link = EXCLUDED.email_link, \
           passkeys = EXCLUDED.passkeys, passkeys_rp_id = EXCLUDED.passkeys_rp_id, updated_at = now()",
    )
    .bind(row.project_id)
    .bind(row.workspace_id)
    .bind(&row.disabled_methods)
    .bind(&row.app_name)
    .bind(&row.accent)
    .bind(&row.logo_url)
    .bind(&row.terms_url)
    .bind(&row.privacy_url)
    .bind(&row.redirect_uris)
    .bind(&row.post_logout_redirect_uris)
    .bind(&row.signup)
    .bind(row.confirm_email)
    .bind(row.anonymous)
    .bind(row.manual_linking)
    .bind(row.secure_password_change)
    .bind(row.password_min_length)
    .bind(&row.email_link)
    .bind(row.passkeys)
    .bind(&row.passkeys_rp_id)
    .execute(db)
    .await
    .map(|_| ())
}

/// A hostname the project's own services answer on.
#[derive(Clone, Debug, FromRow)]
pub struct ServiceHostRow {
    pub environment_id: Uuid,
    pub environment_name: String,
    pub environment_kind: String,
    /// The first label of the hostname.
    pub label: String,
    /// Paths of the services mounted on this one (`mount = { service, path }`).
    pub mount_paths: Vec<String>,
}

/// Public routed services of every environment of the project.
pub async fn service_hosts(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<ServiceHostRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.id AS environment_id, e.name AS environment_name, e.kind AS environment_kind, r.label, \
                ARRAY(SELECT m.config->'mount'->>'path' FROM service_runtimes m \
                       WHERE m.environment_id = r.environment_id AND m.config->'mount'->>'service' = s.name \
                         AND m.config->'mount'->>'path' IS NOT NULL ORDER BY 1) AS mount_paths \
           FROM service_runtimes r JOIN services s ON s.id = r.service_id \
           JOIN environments e ON e.id = r.environment_id \
          WHERE e.project_id = $1 AND r.public AND s.kind IN ('web', 'api') \
          ORDER BY e.kind DESC, e.name, s.name LIMIT 500",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// An active custom domain of the project.
#[derive(Clone, Debug, FromRow)]
pub struct CustomHostRow {
    pub hostname: String,
    pub environment_id: Uuid,
    pub environment_name: String,
    pub environment_kind: String,
    /// Paths of the services mounted on the domain's service.
    pub mount_paths: Vec<String>,
}

pub async fn custom_hosts(db: impl PgExecutor<'_>, project_id: Uuid) -> Result<Vec<CustomHostRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.hostname, e.id AS environment_id, e.name AS environment_name, e.kind AS environment_kind, \
                ARRAY(SELECT m.config->'mount'->>'path' FROM service_runtimes m \
                       WHERE m.environment_id = d.environment_id AND m.config->'mount'->>'service' = s.name \
                         AND m.config->'mount'->>'path' IS NOT NULL ORDER BY 1) AS mount_paths \
           FROM domains d JOIN environments e ON e.id = d.environment_id JOIN services s ON s.id = d.service_id \
          WHERE d.project_id = $1 AND d.status = 'active' AND d.redirect_to IS NULL ORDER BY d.hostname LIMIT 500",
    )
    .bind(project_id)
    .fetch_all(db)
    .await
}

/// Whether a project has passkeys that are bound to `name`, and whether `host` is a hostname of its production, by the
/// rules of [`service_hosts`] and [`custom_hosts`]. `label`: the host's first label when it is below the apps' domain.
pub async fn passkeys_now(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    name: &str,
    host: &str,
    label: Option<&str>,
) -> Result<(bool, bool), sqlx::Error> {
    sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM project_auth WHERE project_id = $1 AND passkeys AND passkeys_rp_id = $2), \
                EXISTS (SELECT 1 FROM service_runtimes r JOIN services s ON s.id = r.service_id \
                          JOIN environments e ON e.id = r.environment_id \
                         WHERE r.label = $4 AND e.project_id = $1 AND e.kind = 'production' \
                           AND r.public AND s.kind IN ('web', 'api')) \
                OR EXISTS (SELECT 1 FROM domains d JOIN environments e ON e.id = d.environment_id \
                            WHERE d.hostname = $3 AND d.project_id = $1 AND e.kind = 'production' \
                              AND d.status = 'active' AND d.redirect_to IS NULL)",
    )
    .bind(project_id)
    .bind(name)
    .bind(host)
    .bind(label)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ signing keys

#[derive(Clone, Debug, FromRow)]
pub struct SigningKeyRow {
    pub id: Uuid,
    pub kid: String,
    pub public_key: Vec<u8>,
    pub private_key_id: String,
    pub private_sealed: Vec<u8>,
    pub created_at: OffsetDateTime,
    pub rotated_at: Option<OffsetDateTime>,
}

/// A key of a project (auth.md "Signing keys"): public from `created_at`,
/// signing from `signs_from`.
#[derive(Clone, Debug, FromRow)]
pub struct ProjectKeyRow {
    pub generation: i32,
    pub kid: String,
    pub public_key: Vec<u8>,
    pub private_key_id: String,
    pub private_sealed: Vec<u8>,
    pub signs_from: OffsetDateTime,
}

/// Every key of a project's `kind` (`production` or `preview`), the newest
/// generation first: all of them are public.
pub async fn project_signing_keys(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    kind: &str,
) -> Result<Vec<ProjectKeyRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT generation, kid, public_key, private_key_id, private_sealed, signs_from \
           FROM auth_project_signing_keys WHERE project_id = $1 AND kind = $2 ORDER BY generation DESC LIMIT 10",
    )
    .bind(project_id)
    .bind(kind)
    .fetch_all(db)
    .await
}

/// Adds a project's key of `generation`, signing from `signs_from`, unless
/// another replica added that generation first (`false`; read it then).
#[allow(clippy::too_many_arguments)]
pub async fn insert_project_signing_key(
    db: impl PgExecutor<'_>,
    project_id: Uuid,
    kind: &str,
    generation: i32,
    kid: &str,
    public_key: &[u8],
    private: &Sealed,
    signs_from: OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "INSERT INTO auth_project_signing_keys \
                (id, project_id, kind, generation, kid, public_key, private_key_id, private_sealed, signs_from) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::now_v7())
    .bind(project_id)
    .bind(kind)
    .bind(generation)
    .bind(kid)
    .bind(public_key)
    .bind(&private.key_id)
    .bind(&private.blob)
    .bind(signs_from)
    .execute(db)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Projects' newest keys that began to sign before `before`: (project, kind,
/// generation) whose successor is due.
pub async fn project_signing_keys_due(
    db: impl PgExecutor<'_>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<(Uuid, String, i32)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT k.project_id, k.kind, k.generation FROM auth_project_signing_keys k \
          WHERE k.signs_from < $1 \
            AND NOT EXISTS (SELECT 1 FROM auth_project_signing_keys n \
                             WHERE n.project_id = k.project_id AND n.kind = k.kind AND n.generation > k.generation) \
          ORDER BY k.signs_from LIMIT $2",
    )
    .bind(before)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Deletes the keys whose successor began to sign before `before`.
pub async fn delete_retired_project_signing_keys(
    db: impl PgExecutor<'_>,
    before: OffsetDateTime,
) -> Result<u64, sqlx::Error> {
    let done = sqlx::query(
        "DELETE FROM auth_project_signing_keys k \
          WHERE EXISTS (SELECT 1 FROM auth_project_signing_keys n \
                         WHERE n.project_id = k.project_id AND n.kind = k.kind AND n.generation > k.generation \
                           AND n.signs_from < $1)",
    )
    .bind(before)
    .execute(db)
    .await?;
    Ok(done.rows_affected())
}

pub async fn current_signing_key(db: impl PgExecutor<'_>, workspace_id: Uuid) -> Result<Option<Uuid>, sqlx::Error> {
    sqlx::query_scalar("SELECT id FROM auth_signing_keys WHERE workspace_id = $1 AND rotated_at IS NULL")
        .bind(workspace_id)
        .fetch_optional(db)
        .await
}

pub async fn insert_signing_key(
    db: impl PgExecutor<'_>,
    id: Uuid,
    workspace_id: Uuid,
    kid: &str,
    public_key: &[u8],
    private: &Sealed,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_signing_keys (id, workspace_id, kid, public_key, private_key_id, private_sealed) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(workspace_id)
    .bind(kid)
    .bind(public_key)
    .bind(&private.key_id)
    .bind(&private.blob)
    .execute(db)
    .await
    .map(|_| ())
}

/// The current key and the keys rotated after `overlap_since`, newest first.
pub async fn signing_keys(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    overlap_since: OffsetDateTime,
) -> Result<Vec<SigningKeyRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, kid, public_key, private_key_id, private_sealed, created_at, rotated_at \
           FROM auth_signing_keys \
          WHERE workspace_id = $1 AND (rotated_at IS NULL OR rotated_at > $2) ORDER BY created_at DESC, id DESC",
    )
    .bind(workspace_id)
    .bind(overlap_since)
    .fetch_all(db)
    .await
}

/// Current keys created before `before`: (workspace id, key id).
pub async fn signing_keys_due(
    db: impl PgExecutor<'_>,
    before: OffsetDateTime,
    limit: i64,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT workspace_id, id FROM auth_signing_keys WHERE rotated_at IS NULL AND created_at < $1 \
          ORDER BY created_at LIMIT $2",
    )
    .bind(before)
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Marks a current key rotated; `false` when another replica did it first.
pub async fn retire_signing_key(conn: &mut PgConnection, id: Uuid) -> Result<bool, sqlx::Error> {
    let done = sqlx::query("UPDATE auth_signing_keys SET rotated_at = now() WHERE id = $1 AND rotated_at IS NULL")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn delete_retired_signing_keys(db: impl PgExecutor<'_>, before: OffsetDateTime) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM auth_signing_keys WHERE rotated_at IS NOT NULL AND rotated_at < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

// ------------------------------------------------------------------ secret keys

/// An environment with what its addresses are made of.
#[derive(Clone, Debug, FromRow)]
pub struct Addressed {
    pub environment_id: Uuid,
    pub project_id: Uuid,
    pub workspace_id: Uuid,
    pub project_ref: String,
    /// The first label of the project's API host.
    pub api_label: String,
    /// A preview's name.
    pub preview: Option<String>,
    /// The first label of the workspace's sign-in host.
    pub slug: String,
}

macro_rules! addressed {
    ($rest:literal) => {
        concat!(
            "SELECT e.id AS environment_id, p.id AS project_id, w.id AS workspace_id, p.ref AS project_ref, \
                    COALESCE(p.api_label, p.ref) AS api_label, \
                    CASE e.kind WHEN 'preview' THEN e.name END AS preview, w.slug \
               FROM environments e JOIN projects p ON p.id = e.project_id \
               JOIN workspaces w ON w.id = p.workspace_id ",
            $rest
        )
    };
}

/// The environments of a workspace, or one of them.
pub async fn addressed(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    environment_id: Option<Uuid>,
) -> Result<Vec<Addressed>, sqlx::Error> {
    sqlx::query_as(addressed!(
        "WHERE p.workspace_id = $1 AND p.addon_of IS NULL AND ($2::uuid IS NULL OR e.id = $2) ORDER BY e.id"
    ))
    .bind(workspace_id)
    .bind(environment_id)
    .fetch_all(db)
    .await
}

/// Every environment that has the managed variable `key`, or those of `project`.
pub async fn addressed_with(
    db: impl PgExecutor<'_>,
    key: &str,
    project: Option<Uuid>,
) -> Result<Vec<Addressed>, sqlx::Error> {
    sqlx::query_as(addressed!(
        "WHERE ($2::uuid IS NULL OR p.id = $2) \
           AND EXISTS (SELECT 1 FROM variables o WHERE o.environment_id = e.id AND o.key = $1 AND o.managed) \
         ORDER BY e.id"
    ))
    .bind(key)
    .bind(project)
    .fetch_all(db)
    .await
}

/// The next environments after `after` that have the managed variable `key` and none of the name
/// of one of `others`, at most `limit`. Until the transaction ends none of them goes, and no
/// workspace of theirs gets another slug.
pub async fn addressed_without(
    db: impl PgExecutor<'_>,
    key: &str,
    others: &[&str],
    after: Uuid,
    limit: i64,
) -> Result<Vec<Addressed>, sqlx::Error> {
    sqlx::query_as(addressed!(
        "WHERE e.id > $3 \
           AND EXISTS (SELECT 1 FROM variables o WHERE o.environment_id = e.id AND o.key = $1 AND o.managed) \
           AND (SELECT count(*) FROM variables n WHERE n.environment_id = e.id AND n.key = ANY($2)) \
               < cardinality($2::text[]) \
         ORDER BY e.id LIMIT $4 FOR SHARE OF w FOR KEY SHARE OF e"
    ))
    .bind(key)
    .bind(others)
    .bind(after)
    .bind(limit)
    .fetch_all(db)
    .await
}

pub async fn has_secret_key(db: impl PgExecutor<'_>, environment_id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM auth_secret_keys WHERE environment_id = $1 AND expires_at IS NULL)",
    )
    .bind(environment_id)
    .fetch_one(db)
    .await
}

/// Gives the environment's current key an end; returns when it ends.
pub async fn expire_secret_key(
    conn: &mut PgConnection,
    environment_id: Uuid,
    at: OffsetDateTime,
) -> Result<Option<OffsetDateTime>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE auth_secret_keys SET expires_at = $2 WHERE environment_id = $1 AND expires_at IS NULL \
         RETURNING expires_at",
    )
    .bind(environment_id)
    .bind(at)
    .fetch_optional(conn)
    .await
}

pub async fn insert_secret_key(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    key_hash: &[u8; 32],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_secret_keys (id, workspace_id, project_id, environment_id, key_hash) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace_id)
    .bind(project_id)
    .bind(environment_id)
    .bind(&key_hash[..])
    .execute(db)
    .await
    .map(|_| ())
}

/// Whose key this is, if it is valid now.
#[derive(Clone, Debug, FromRow)]
pub struct SecretKeyOwner {
    /// The key's own id (an admin call's audit names it).
    pub key_id: Uuid,
    pub workspace_id: Uuid,
    pub project_id: Uuid,
    pub project_ref: String,
    pub environment_id: Uuid,
    pub environment_kind: String,
}

/// A credential made for one environment: a secret key, or an access token.
pub trait OfEnvironment {
    /// `production` or `preview`.
    fn environment_kind(&self) -> &str;

    /// A preview changes nothing that production reads, with its key or
    /// with a visitor's token: attributes and balances belong to the
    /// account, which production uses too, and a preview runs unreviewed
    /// branch code at an address open to anyone. `403 not_in_preview`
    /// before anything is read or written; anything but `production` is
    /// refused.
    fn writes_to_production(&self) -> crate::error::AppResult<()> {
        if self.environment_kind() == "production" { Ok(()) } else { Err(crate::error::AppError::not_in_preview()) }
    }
}

impl OfEnvironment for SecretKeyOwner {
    fn environment_kind(&self) -> &str {
        &self.environment_kind
    }
}

pub async fn secret_key_owner(
    db: impl PgExecutor<'_>,
    key_hash: &[u8; 32],
) -> Result<Option<SecretKeyOwner>, sqlx::Error> {
    sqlx::query_as(
        "SELECT k.id AS key_id, k.workspace_id, k.project_id, p.ref AS project_ref, k.environment_id, \
                e.kind AS environment_kind \
           FROM auth_secret_keys k JOIN projects p ON p.id = k.project_id \
           JOIN environments e ON e.id = k.environment_id \
          WHERE k.key_hash = $1 AND (k.expires_at IS NULL OR k.expires_at > now())",
    )
    .bind(&key_hash[..])
    .fetch_optional(db)
    .await
}

pub async fn delete_expired_secret_keys(db: impl PgExecutor<'_>) -> Result<u64, sqlx::Error> {
    let done = sqlx::query("DELETE FROM auth_secret_keys WHERE expires_at IS NOT NULL AND expires_at < now()")
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

// ------------------------------------------------------------------ counters

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct UserCounts {
    pub total: i64,
    pub new_7d: i64,
    pub active_7d: i64,
    pub banned: i64,
}

pub async fn set_workspace_counts(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    c: UserCounts,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE workspace_auth SET users_total = $2, users_new_7d = $3, users_active_7d = $4, users_banned = $5, \
                users_counted_at = now() WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .bind(c.total)
    .bind(c.new_7d)
    .bind(c.active_7d)
    .bind(c.banned)
    .execute(db)
    .await
    .map(|_| ())
}

pub async fn set_project_counts(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    project_id: Uuid,
    c: UserCounts,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO project_auth (project_id, workspace_id, users_total, users_new_7d, users_active_7d, users_banned) \
         SELECT p.id, p.workspace_id, $3, $4, $5, $6 FROM projects p WHERE p.id = $2 AND p.workspace_id = $1 \
         ON CONFLICT (project_id) DO UPDATE SET users_total = EXCLUDED.users_total, \
           users_new_7d = EXCLUDED.users_new_7d, users_active_7d = EXCLUDED.users_active_7d, \
           users_banned = EXCLUDED.users_banned",
    )
    .bind(workspace_id)
    .bind(project_id)
    .bind(c.total)
    .bind(c.new_7d)
    .bind(c.active_7d)
    .bind(c.banned)
    .execute(db)
    .await
    .map(|_| ())
}

/// What a project is called, and what its API address begins with.
#[derive(Debug, FromRow)]
pub struct ProjectName {
    pub id: Uuid,
    pub name: String,
    pub api_label: String,
}

/// The workspace's projects among `ids` (a user's used projects).
pub async fn project_names(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    ids: &[Uuid],
) -> Result<Vec<ProjectName>, sqlx::Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    sqlx::query_as(
        "SELECT id, name, coalesce(api_label, ref) AS api_label FROM projects WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ the Workspace DB

/// The workspace's Workspace DB: (ref, status, whether the system migration
/// `migration` is recorded).
pub async fn workspace_database(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    migration: &str,
) -> Result<Option<(String, String, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.ref, CASE WHEN d.revoke_sessions THEN 'revoking' ELSE d.status END, \
                EXISTS (SELECT 1 FROM database_system_migrations m \
                                          WHERE m.database_id = d.id AND m.name = $2) \
           FROM databases d WHERE d.workspace_id = $1 AND d.kind = 'workspace' AND d.status <> 'deleting'",
    )
    .bind(workspace_id)
    .bind(migration)
    .fetch_optional(db)
    .await
}

/// What sign-in readiness is made of (auth.md "Readiness"): the Workspace DB's
/// status and status message, whether `migration` (the sign-in schema) is in
/// it, and whether its latest system migration failed.
pub async fn sign_in_readiness(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
    migration: &str,
) -> Result<Option<(String, Option<String>, bool, bool)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT CASE WHEN d.revoke_sessions THEN 'revoking' ELSE d.status END, d.status_message, \
                EXISTS (SELECT 1 FROM database_system_migrations m WHERE m.database_id = d.id AND m.name = $2), \
                COALESCE((SELECT o.state = 'failed' FROM operations o \
                           WHERE o.database_id = d.id AND o.kind = 'postgres.system_migration' \
                           ORDER BY o.created_at DESC LIMIT 1), false) \
           FROM databases d WHERE d.workspace_id = $1 AND d.kind = 'workspace' AND d.status <> 'deleting'",
    )
    .bind(workspace_id)
    .bind(migration)
    .fetch_optional(db)
    .await
}

/// Restored Workspace DBs whose sign-in sessions are still to be deleted:
/// (workspace, database id, ref).
pub async fn restored_with_sessions(db: impl PgExecutor<'_>) -> Result<Vec<(Uuid, Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.workspace_id, d.id, d.ref FROM databases d \
          WHERE d.revoke_sessions AND d.kind = 'workspace' AND d.status = 'ready' LIMIT 100",
    )
    .fetch_all(db)
    .await
}

pub async fn sessions_revoked(db: impl PgExecutor<'_>, database_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE databases SET revoke_sessions = false WHERE id = $1").bind(database_id).execute(db).await?;
    Ok(())
}

/// A restored Workspace DB holds again what was deleted after its moment. The accounts of a deleted
/// project end once more ([`crate::enduser::project_end`]), and a deleted attribute is found by its
/// id again, to be used or deleted. Both are in the audit log, of which nothing is ever removed.
pub async fn deleted_came_back(conn: &mut PgConnection, workspace_id: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO auth_project_ends (project_id, workspace_id) \
         SELECT DISTINCT e.project_id, e.workspace_id FROM audit_events e \
          WHERE e.workspace_id = $1 AND e.action = 'project.deleted' AND e.project_id IS NOT NULL \
            AND NOT EXISTS (SELECT 1 FROM projects p WHERE p.id = e.project_id) \
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO end_user_attributes (id, workspace_id, project_id) \
         SELECT DISTINCT e.resource_id::uuid, e.workspace_id, p.id FROM audit_events e \
           LEFT JOIN projects p ON p.id = (e.metadata->>'project_id')::uuid \
          WHERE e.workspace_id = $1 AND e.action = 'attribute.deleted' AND e.resource_id IS NOT NULL \
            AND (p.id IS NOT NULL OR e.metadata->>'project_id' IS NULL) \
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace_id)
    .execute(&mut *conn)
    .await
    .map(|_| ())
}

/// Project roles of the workspace's Workspace DB: (role, project id, the
/// project's production environment).
pub async fn project_roles(
    db: impl PgExecutor<'_>,
    workspace_id: Uuid,
) -> Result<Vec<(String, Uuid, Option<Uuid>)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT c.role, c.project_id, e.id FROM database_credentials c JOIN databases d ON d.id = c.database_id \
           LEFT JOIN environments e ON e.project_id = c.project_id AND e.kind = 'production' \
          WHERE d.workspace_id = $1 AND d.kind = 'workspace' AND d.status <> 'deleting' AND c.project_id IS NOT NULL \
            AND c.role !~ '_preview$'",
    )
    .bind(workspace_id)
    .fetch_all(db)
    .await
}

/// The production environment of every project of a database's workspace:
/// (project id, environment id), what `views_0003_production` fills in.
pub async fn production_environments(
    db: impl PgExecutor<'_>,
    database_id: Uuid,
) -> Result<Vec<(Uuid, Uuid)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.project_id, e.id FROM environments e JOIN databases d ON d.workspace_id = e.workspace_id \
           JOIN projects p ON p.id = e.project_id \
          WHERE d.id = $1 AND e.kind = 'production' AND p.addon_of IS NULL ORDER BY e.project_id",
    )
    .bind(database_id)
    .fetch_all(db)
    .await
}

/// The slugs of workspaces with sign-in enabled (their sign-in hosts).
pub async fn sign_in_slugs(db: impl PgExecutor<'_>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT w.slug FROM workspace_auth a JOIN workspaces w ON w.id = a.workspace_id WHERE a.enabled ORDER BY 1",
    )
    .fetch_all(db)
    .await
}

/// Workspaces whose auth outbox the relay visits: sign-in enabled, the
/// Workspace DB ready with the sign-in schema and awake (a sleeping
/// database is not woken for it; its rows move when it wakes). Primary-key
/// order after `after`, `limit` at a time.
pub async fn relay_targets(
    db: impl PgExecutor<'_>,
    migration: &str,
    after: Option<Uuid>,
    limit: i64,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT a.workspace_id FROM workspace_auth a \
           JOIN databases d ON d.workspace_id = a.workspace_id AND d.kind = 'workspace' AND d.status = 'ready' \
           LEFT JOIN instances i ON i.id = d.instance_id \
          WHERE a.enabled AND ($2::uuid IS NULL OR a.workspace_id > $2) AND i.state IS DISTINCT FROM 'sleeping' \
            AND EXISTS (SELECT 1 FROM database_system_migrations m WHERE m.database_id = d.id AND m.name = $1) \
          ORDER BY a.workspace_id LIMIT $3",
    )
    .bind(migration)
    .bind(after)
    .bind(limit)
    .fetch_all(db)
    .await
}
