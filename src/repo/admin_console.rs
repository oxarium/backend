//! Reads and changes of the cloud admin console (contract admin.md) across all customers.

use sqlx::{FromRow, PgConnection, PgExecutor};
use time::OffsetDateTime;
use uuid::Uuid;

/// `%q%` for `ILIKE … ESCAPE '\'`: the operator's text matched literally.
pub fn contains_pattern(q: &str) -> String {
    let mut out = String::with_capacity(q.len() + 2);
    out.push('%');
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

#[derive(Debug, Clone, FromRow)]
pub struct AccountRow {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub operator: bool,
    pub mfa_enabled: bool,
    pub disabled_at: Option<OffsetDateTime>,
    pub workspaces: i64,
    pub last_seen_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

macro_rules! account_columns {
    () => {
        "a.id, a.email, a.name, \
         EXISTS (SELECT 1 FROM operators o WHERE o.account_id = a.id) AS operator, a.mfa_enabled, a.disabled_at, \
         (SELECT count(*) FROM memberships m WHERE m.account_id = a.id) AS workspaces, \
         (SELECT max(s.last_seen_at) FROM sessions s WHERE s.account_id = a.id) AS last_seen_at, a.created_at"
    };
}

pub struct AccountFilter<'a> {
    pub pattern: Option<&'a str>,
    pub disabled: Option<bool>,
    pub operator: Option<bool>,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_accounts(db: impl PgExecutor<'_>, f: &AccountFilter<'_>) -> Result<Vec<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        account_columns!(),
        " FROM accounts a \
          WHERE ($1::uuid IS NULL OR a.id < $1) \
            AND ($2::text IS NULL OR a.email ILIKE $2 ESCAPE '\\' OR a.name ILIKE $2 ESCAPE '\\') \
            AND ($3::boolean IS NULL OR (a.disabled_at IS NOT NULL) = $3) \
            AND ($4::boolean IS NULL OR EXISTS (SELECT 1 FROM operators o WHERE o.account_id = a.id) = $4) \
          ORDER BY a.id DESC LIMIT $5"
    ))
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.disabled)
    .bind(f.operator)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

pub async fn get_account(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<AccountRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", account_columns!(), " FROM accounts a WHERE a.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

#[derive(Debug, Clone, FromRow)]
pub struct AccountWorkspace {
    pub id: Uuid,
    pub name: String,
    pub role: String,
}

pub async fn account_workspaces(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<AccountWorkspace>, sqlx::Error> {
    sqlx::query_as(
        "SELECT w.id, w.name, m.role FROM memberships m JOIN workspaces w ON w.id = m.workspace_id \
          WHERE m.account_id = $1 ORDER BY w.name, w.id",
    )
    .bind(id)
    .fetch_all(db)
    .await
}

/// Live console sessions of an account.
pub async fn live_sessions(db: impl PgExecutor<'_>, id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT count(*) FROM sessions WHERE account_id = $1 AND expires_at > now() \
            AND last_seen_at > now() - make_interval(days => $2)",
    )
    .bind(id)
    .bind(super::sessions::IDLE_TTL_DAYS)
    .fetch_one(db)
    .await
}

/// Sets or clears `disabled_at`; false when it already had that state.
pub async fn set_disabled(conn: &mut PgConnection, id: Uuid, disabled: bool) -> Result<bool, sqlx::Error> {
    let done = sqlx::query(
        "UPDATE accounts SET disabled_at = CASE WHEN $2 THEN now() END, updated_at = now() \
          WHERE id = $1 AND (disabled_at IS NOT NULL) <> $2",
    )
    .bind(id)
    .bind(disabled)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

pub async fn is_disabled(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE id = $1 AND disabled_at IS NOT NULL)")
        .bind(id)
        .fetch_one(db)
        .await
}

/// Ends every console session of an account; the number ended.
pub async fn end_sessions(db: impl PgExecutor<'_>, id: Uuid) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query("DELETE FROM sessions WHERE account_id = $1").bind(id).execute(db).await?.rows_affected())
}

/// An `admin.viewed` event for this operator and target within the hour (one an hour is kept).
pub async fn viewed_recently(
    db: impl PgExecutor<'_>,
    operator_id: Uuid,
    resource_type: &str,
    resource_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE workspace_id IS NULL AND action = 'admin.viewed' \
            AND actor_id = $1 AND resource_type = $2 AND resource_id = $3 \
            AND occurred_at > now() - interval '1 hour')",
    )
    .bind(operator_id)
    .bind(resource_type)
    .bind(resource_id.to_string())
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ projects

#[derive(Debug, Clone, FromRow)]
pub struct ProjectRow {
    pub id: Uuid,
    pub r#ref: String,
    pub name: String,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub environments: i64,
    pub services: i64,
    pub databases: i64,
    pub suspended_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
}

macro_rules! project_columns {
    () => {
        "p.id, p.ref, p.name, w.id AS workspace_id, w.name AS workspace_name, \
         (SELECT count(*) FROM environments e WHERE e.project_id = p.id) AS environments, \
         (SELECT count(*) FROM services s WHERE s.project_id = p.id) AS services, \
         (SELECT count(*) FROM databases d WHERE d.project_id = p.id AND d.status <> 'deleting') AS databases, \
         p.suspended_at, p.created_at"
    };
}

pub struct ProjectFilter<'a> {
    pub pattern: Option<&'a str>,
    pub workspace_id: Option<Uuid>,
    pub suspended: Option<bool>,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_projects(db: impl PgExecutor<'_>, f: &ProjectFilter<'_>) -> Result<Vec<ProjectRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        project_columns!(),
        " FROM projects p JOIN workspaces w ON w.id = p.workspace_id \
          WHERE p.addon_of IS NULL AND ($1::uuid IS NULL OR p.id < $1) \
            AND ($2::text IS NULL OR p.name ILIKE $2 ESCAPE '\\' OR p.ref ILIKE $2 ESCAPE '\\') \
            AND ($3::uuid IS NULL OR p.workspace_id = $3) \
            AND ($4::boolean IS NULL OR (p.suspended_at IS NOT NULL) = $4) \
          ORDER BY p.id DESC LIMIT $5"
    ))
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.workspace_id)
    .bind(f.suspended)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

pub async fn get_project(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<ProjectRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        project_columns!(),
        " FROM projects p JOIN workspaces w ON w.id = p.workspace_id WHERE p.id = $1 AND p.addon_of IS NULL"
    ))
    .bind(id)
    .fetch_optional(db)
    .await
}

#[derive(Debug, Clone, FromRow)]
pub struct EnvironmentRow {
    pub id: Uuid,
    pub name: String,
    pub kind: String,
    pub suspended_at: Option<OffsetDateTime>,
}

pub async fn project_environments(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<EnvironmentRow>, sqlx::Error> {
    sqlx::query_as("SELECT id, name, kind, suspended_at FROM environments WHERE project_id = $1 ORDER BY name, id")
        .bind(id)
        .fetch_all(db)
        .await
}

/// Whether new deployments of the project are refused: an operator suspended it, or the one that this add-on is a part
/// of.
pub async fn project_suspended(db: impl PgExecutor<'_>, id: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM projects WHERE suspended_at IS NOT NULL AND (id = $1 OR id = ( \
           SELECT o.project_id FROM projects p JOIN environments o ON o.id = p.addon_of WHERE p.id = $1)))",
    )
    .bind(id)
    .fetch_one(db)
    .await
}

// ------------------------------------------------------------------ compute

/// A service in one environment (its runtime) or a database.
#[derive(Debug, Clone, FromRow)]
pub struct ComputeRow {
    pub kind: String,
    pub id: Uuid,
    pub service_id: Option<Uuid>,
    pub name: String,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub project_id: Option<Uuid>,
    pub project_name: Option<String>,
    pub project_ref: Option<String>,
    pub environment_id: Option<Uuid>,
    pub environment_name: Option<String>,
    pub cpu_millis: Option<i64>,
    pub memory_bytes: Option<i64>,
    /// The catalog size (migration 0074), null for one sized before the catalog.
    pub size: Option<String>,
    pub status: String,
}

pub struct ComputeFilter<'a> {
    pub pattern: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub workspace_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub node_id: Option<Uuid>,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_compute(db: impl PgExecutor<'_>, f: &ComputeFilter<'_>) -> Result<Vec<ComputeRow>, sqlx::Error> {
    sqlx::query_as(
        "WITH items AS ( \
             SELECT 'service' AS kind, r.id, s.id AS service_id, s.name, s.workspace_id, \
                    COALESCE(o.project_id, s.project_id) AS project_id, \
                    COALESCE(o.id, r.environment_id) AS environment_id, r.cpu_millis, r.memory_bytes, r.size, \
                    CASE WHEN EXISTS (SELECT 1 FROM instances i WHERE i.service_id = s.id \
                                         AND i.environment_id = r.environment_id AND i.state = 'running') \
                         THEN 'running' ELSE 'idle' END AS status, r.environment_id AS runs_in \
               FROM service_runtimes r JOIN services s ON s.id = r.service_id \
               JOIN projects q ON q.id = s.project_id LEFT JOIN environments o ON o.id = q.addon_of \
             UNION ALL \
             SELECT 'database', d.id, NULL, d.ref, d.workspace_id, d.project_id, d.environment_id, \
                    d.cpu_millis, d.memory_bytes, d.size, d.status, NULL \
               FROM databases d WHERE d.status <> 'deleting' AND d.workspace_id IS NOT NULL) \
         SELECT it.kind, it.id, it.service_id, it.name, it.workspace_id, w.name AS workspace_name, \
                it.project_id, p.name AS project_name, p.ref AS project_ref, \
                it.environment_id, e.name AS environment_name, it.cpu_millis, it.memory_bytes, it.size, it.status \
           FROM items it JOIN workspaces w ON w.id = it.workspace_id \
           LEFT JOIN projects p ON p.id = it.project_id LEFT JOIN environments e ON e.id = it.environment_id \
          WHERE ($1::uuid IS NULL OR it.id < $1) \
            AND ($2::text IS NULL OR it.name ILIKE $2 ESCAPE '\\' OR p.ref ILIKE $2 ESCAPE '\\' \
                 OR w.name ILIKE $2 ESCAPE '\\') \
            AND ($3::text IS NULL OR it.kind = $3) \
            AND ($4::uuid IS NULL OR it.workspace_id = $4) \
            AND ($5::uuid IS NULL OR it.project_id = $5) \
            AND ($6::uuid IS NULL OR EXISTS (SELECT 1 FROM instances i WHERE i.node_id = $6 \
                 AND ((it.kind = 'service' AND i.service_id = it.service_id AND i.environment_id = it.runs_in) \
                      OR (it.kind = 'database' AND i.database_id = it.id)))) \
          ORDER BY it.id DESC LIMIT $7",
    )
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.kind)
    .bind(f.workspace_id)
    .bind(f.project_id)
    .bind(f.node_id)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

#[derive(Debug, Clone, FromRow)]
pub struct ComputeInstance {
    pub id: Uuid,
    pub state: String,
    pub service_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub database_id: Option<Uuid>,
    pub node_id: Uuid,
    pub hostname: String,
    pub pool: String,
}

/// The instances (not builds, not stopped) of the listed services and databases, an add-on's in the environment that it
/// was added to.
pub async fn compute_instances(
    db: impl PgExecutor<'_>,
    service_ids: &[Uuid],
    database_ids: &[Uuid],
) -> Result<Vec<ComputeInstance>, sqlx::Error> {
    sqlx::query_as(
        "SELECT i.id, i.state, i.service_id, COALESCE(p.addon_of, i.environment_id) AS environment_id, i.database_id, \
                n.id AS node_id, n.hostname, n.pool \
           FROM instances i JOIN nodes n ON n.id = i.node_id \
           LEFT JOIN services s ON s.id = i.service_id LEFT JOIN projects p ON p.id = s.project_id \
          WHERE i.kind <> 'build' AND i.state <> 'stopped' \
            AND (i.service_id = ANY($1) OR i.database_id = ANY($2)) \
          ORDER BY i.id",
    )
    .bind(service_ids)
    .bind(database_ids)
    .fetch_all(db)
    .await
}

// ------------------------------------------------------------------ workspaces and money

#[derive(Debug, Clone, FromRow)]
pub struct WorkspaceRow {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    /// The plan in effect now (`free` without a period); the service says `self_host` when
    /// platform billing is off.
    pub plan: String,
    pub status: String,
    pub owner_id: Option<Uuid>,
    pub owner_email: Option<String>,
    pub owner_name: Option<String>,
    pub members: i64,
    pub projects: i64,
    pub period_end: Option<OffsetDateTime>,
    pub pending_plan: Option<String>,
    pub purge_at: Option<OffsetDateTime>,
    /// `IDR` or `USD`; NULL for a workspace made with platform billing off (billed as IDR).
    pub currency: Option<String>,
    /// Minor units of the workspace's currency, despite the column's name.
    pub credit_idr: i64,
    pub created_at: OffsetDateTime,
}

/// One workspace row with its current plan (`cp.plan`) and oldest owner (`o`) joined in.
macro_rules! workspace_from {
    () => {
        " FROM workspaces w \
          CROSS JOIN LATERAL (SELECT COALESCE((SELECT wp.plan FROM workspace_plans wp \
                WHERE wp.workspace_id = w.id AND wp.starts_at <= now() \
                  AND (wp.ends_at IS NULL OR wp.ends_at > now()) \
                ORDER BY wp.starts_at DESC LIMIT 1), 'free') AS plan) cp \
          LEFT JOIN LATERAL (SELECT a.id, a.email, a.name FROM memberships m JOIN accounts a ON a.id = m.account_id \
                WHERE m.workspace_id = w.id AND m.role = 'owner' ORDER BY m.joined_at, a.id LIMIT 1) o ON true"
    };
}

macro_rules! workspace_columns {
    () => {
        "w.id, w.name, w.slug, cp.plan, w.status, o.id AS owner_id, o.email AS owner_email, o.name AS owner_name, \
         (SELECT count(*) FROM memberships m WHERE m.workspace_id = w.id) AS members, \
         (SELECT count(*) FROM projects p WHERE p.workspace_id = w.id AND p.addon_of IS NULL) AS projects, \
         w.period_end, w.pending_plan, w.purge_at, w.currency, w.credit_idr, w.created_at"
    };
}

pub struct WorkspaceFilter<'a> {
    pub pattern: Option<&'a str>,
    pub plan: Option<&'a str>,
    pub status: Option<&'a str>,
    pub paid: bool,
    pub renewal_due: bool,
    pub credit: bool,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_workspaces(
    db: impl PgExecutor<'_>,
    f: &WorkspaceFilter<'_>,
) -> Result<Vec<WorkspaceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        workspace_columns!(),
        workspace_from!(),
        " WHERE ($1::uuid IS NULL OR w.id < $1) \
            AND ($2::text IS NULL OR w.name ILIKE $2 ESCAPE '\\' OR w.slug ILIKE $2 ESCAPE '\\' \
                 OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id \
                            WHERE m.workspace_id = w.id AND m.role = 'owner' AND a.email ILIKE $2 ESCAPE '\\')) \
            AND ($3::text IS NULL OR cp.plan = $3) \
            AND ($4::text IS NULL OR w.status = $4) \
            AND (NOT $5 OR cp.plan IN ('pro', 'team', 'enterprise')) \
            AND (NOT $6 OR w.status = 'grace' \
                 OR (w.status = 'active' AND w.period_end IS NOT NULL AND w.period_end <= now() + interval '7 days')) \
            AND (NOT $7 OR w.credit_idr > 0) \
          ORDER BY w.id DESC LIMIT $8"
    ))
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.plan)
    .bind(f.status)
    .bind(f.paid)
    .bind(f.renewal_due)
    .bind(f.credit)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

pub async fn get_workspace(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<WorkspaceRow>, sqlx::Error> {
    sqlx::query_as(concat!("SELECT ", workspace_columns!(), workspace_from!(), " WHERE w.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await
}

#[derive(Debug, Clone, FromRow)]
pub struct MemberRow {
    pub account_id: Uuid,
    pub email: String,
    pub name: String,
    pub role: String,
    pub disabled: bool,
}

pub async fn workspace_members(db: impl PgExecutor<'_>, id: Uuid) -> Result<Vec<MemberRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT a.id AS account_id, a.email, a.name, m.role, a.disabled_at IS NOT NULL AS disabled \
           FROM memberships m JOIN accounts a ON a.id = m.account_id \
          WHERE m.workspace_id = $1 \
          ORDER BY array_position(ARRAY['owner','admin','developer','viewer'], m.role), a.name, a.id",
    )
    .bind(id)
    .fetch_all(db)
    .await
}

macro_rules! invoice_columns {
    () => {
        "i.id, i.workspace_id, i.number, i.month, i.status, i.currency, i.total, i.total_idr, i.payment_id, i.seller, \
         i.customer, i.lines, i.issued_at, i.paid_at, i.voided_at, i.void_reason"
    };
}

#[derive(Debug, FromRow)]
pub struct InvoiceRow {
    #[sqlx(flatten)]
    pub invoice: crate::platform::service::Invoice,
    pub workspace_name: String,
}

pub struct InvoiceFilter<'a> {
    pub pattern: Option<&'a str>,
    pub workspace_id: Option<Uuid>,
    pub before: Option<Uuid>,
    pub limit: i64,
}

pub async fn list_invoices(db: impl PgExecutor<'_>, f: &InvoiceFilter<'_>) -> Result<Vec<InvoiceRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        "SELECT ",
        invoice_columns!(),
        ", i.workspace_name FROM platform_invoices i \
          WHERE ($1::uuid IS NULL OR i.id < $1) \
            AND ($2::text IS NULL OR i.number ILIKE $2 ESCAPE '\\' OR i.workspace_name ILIKE $2 ESCAPE '\\') \
            AND ($3::uuid IS NULL OR i.workspace_id = $3) \
          ORDER BY i.id DESC LIMIT $4"
    ))
    .bind(f.before)
    .bind(f.pattern)
    .bind(f.workspace_id)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

#[derive(Debug, Clone, FromRow)]
pub struct PaymentRow {
    pub id: Uuid,
    pub workspace_id: Uuid,
    pub workspace_name: String,
    pub kind: String,
    /// The plan it pays for (creation, renewal, upgrade), else NULL.
    pub plan: Option<String>,
    /// Minor units of `currency`, despite the column's name.
    pub amount_idr: i64,
    pub currency: String,
    /// The stored state: `open`, `applied`, `credited` (paid twice: added to credit) or `expired`.
    pub state: String,
    /// A transfer proof waits for an operator (`review_at` is set).
    pub review: bool,
    pub created_at: OffsetDateTime,
    pub settled_at: Option<OffsetDateTime>,
    pub expires_at: OffsetDateTime,
}

pub struct PaymentFilter {
    /// Stored states that match the asked status.
    pub states: Option<Vec<&'static str>>,
    pub kind: Option<&'static str>,
    pub workspace_id: Option<Uuid>,
    /// Only open payments whose proof waits for an operator: the review queue.
    pub review: bool,
    pub before: Option<Uuid>,
    pub limit: i64,
}

macro_rules! payment_select {
    () => {
        "SELECT pp.payment_id AS id, pp.workspace_id, COALESCE(w.name, '') AS workspace_name, pp.purpose AS kind, \
                pp.plan, pp.amount_idr, pp.currency, pp.status AS state, pp.review_at IS NOT NULL AS review, \
                pp.created_at, pp.settled_at, pp.expires_at \
           FROM platform_payments pp LEFT JOIN workspaces w ON w.id = pp.workspace_id "
    };
}

pub async fn get_payment(db: impl PgExecutor<'_>, id: Uuid) -> Result<Option<PaymentRow>, sqlx::Error> {
    sqlx::query_as(concat!(payment_select!(), "WHERE pp.payment_id = $1")).bind(id).fetch_optional(db).await
}

pub async fn list_payments(db: impl PgExecutor<'_>, f: &PaymentFilter) -> Result<Vec<PaymentRow>, sqlx::Error> {
    sqlx::query_as(concat!(
        payment_select!(),
        "WHERE ($1::uuid IS NULL OR pp.payment_id < $1) \
            AND ($2::text[] IS NULL OR pp.status = ANY($2)) \
            AND ($3::text IS NULL OR pp.purpose = $3) \
            AND ($4::uuid IS NULL OR pp.workspace_id = $4) \
            AND (NOT $5 OR (pp.status = 'open' AND pp.review_at IS NOT NULL)) \
          ORDER BY pp.payment_id DESC LIMIT $6"
    ))
    .bind(f.before)
    .bind(f.states.as_deref())
    .bind(f.kind)
    .bind(f.workspace_id)
    .bind(f.review)
    .bind(f.limit)
    .fetch_all(db)
    .await
}

#[cfg(test)]
mod tests {
    use super::contains_pattern;

    #[test]
    fn search_text_is_matched_literally() {
        assert_eq!(contains_pattern("ann"), "%ann%");
        assert_eq!(contains_pattern("50%_a\\b"), "%50\\%\\_a\\\\b%");
    }
}
