//! Central authorization policy.
//!
//! Every handler resolves an [`Access`] for the workspace that owns the
//! resource and then calls [`Access::require`] / [`Access::require_in_project`]
//! with an [`Action`]. The single [`rule`] table encodes the contract's role
//! matrix, token scopes and project restriction; nothing else in the code base
//! makes authorization decisions.
//!
//! Visibility comes first: a workspace the caller does not belong to (or a
//! project outside a restricted token) yields `404 not_found`, never `403`, so
//! the existence of foreign resources is not revealed. Only when the resource
//! is visible does an insufficient role or missing scope yield `403 forbidden`.

use std::sync::LazyLock;

use uuid::Uuid;

use crate::domain::{Role, Scope, ScopeSet};
use crate::error::{AppError, AppResult};
use crate::principal::Principal;
use crate::repo;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    WorkspaceRead,
    WorkspaceRename,
    WorkspaceDelete,
    WorkspaceSummaryRead,
    /// The platform's plan and usage of the workspace (platform-billing.md).
    PlanRead,
    PlanChange,
    PlatformInvoicesRead,
    MembersRead,
    /// Change roles / remove members below owner; read and manage invitations.
    MembersManage,
    /// Grant or revoke the owner role (including inviting owners).
    OwnersManage,
    ProjectsList,
    ProjectCreate,
    ProjectRead,
    ProjectUpdate,
    ProjectDelete,
    EnvironmentRead,
    EnvironmentWrite,
    VariableRead,
    VariableWrite,
    TokensManage,
    ApprovalsRead,
    ApprovalDecide,
    AuditRead,
    /// List/get databases, backups, schema, extensions (database.md "Permissions").
    DatabaseRead,
    /// Read-only console queries, `readonly` sessions, tunnels.
    DatabaseConnect,
    /// Create, write queries, `app`/`migration` sessions, restore, rotate,
    /// extensions, backup now. Tokens on production go through approval.
    DatabaseWrite,
    /// The same on production for humans (admin+).
    DatabaseWriteProduction,
    /// `PATCH` settings and delete: humans only.
    DatabaseAdmin,
    /// The Workspace DB and its access listing.
    WorkspaceDatabaseRead,
    /// Workspace DB create and access grants: humans only.
    WorkspaceDatabaseAdmin,
    /// List/get services, service runtimes, deployments, cron runs
    /// (compute.md "Permissions and approvals").
    ComputeRead,
    /// Create and update a service definition.
    ServiceWrite,
    /// Delete a service definition: humans only.
    ServiceDelete,
    /// Registry credentials, deploy settings, repository link: admins, humans only.
    ProjectSettingsWrite,
    /// GitHub installations of a workspace: admins, humans only.
    GithubManage,
    /// Read and tail logs.
    LogsRead,
    /// Add, verify or remove a custom domain on a preview environment.
    DomainWrite,
    /// The same on production: humans only.
    DomainWriteProduction,
    /// Deploy, cancel, promote, roll back, restart. Tokens deploying or
    /// promoting to production are held for approval after the plan.
    DeploymentWrite,
    /// Change replicas, resources, sleep, `public`; run a cron service now.
    /// Tokens on production go through approval.
    RuntimeWrite,
    /// The same settings on production for humans (admin+).
    RuntimeWriteProduction,
    /// Stop running a service in an environment (admin+).
    RuntimeRemove,
    /// Run a command in a service's container, or open a terminal in it: whoever may, reads every variable of the
    /// service. Tokens on production are held for approval, and get no terminal there.
    CommandRun,
    /// The same on production for humans (admin+), and what others have run there or anywhere.
    CommandRunProduction,
    /// See the sandboxes of a project: a token only those that it has made itself (sandboxes.md "Who").
    SandboxRead,
    /// Make one, and go into it. It has nothing of the project, so nobody is asked for it, on production neither.
    SandboxRun,
    /// Go into one that somebody else has made on production, or end it (admin+).
    SandboxRunProduction,
    /// Read the compose file of a project's app and how to sign in to it: humans only, because
    /// people paste passwords into such files.
    AppSourceRead,
    /// Delete a disk that the app no longer uses: admins, humans only.
    AppVolumeDelete,
    /// Add something of the catalogue to a project, such as Redis, and change or update it (addons.md). Tokens on
    /// production are held for approval.
    AddonWrite,
    /// The same on production for humans (admin+).
    AddonWriteProduction,
    /// Take an add-on away, or bring it back (admin+).
    AddonRemove,
    /// Read the variables that an add-on gives, with the passwords in them: admins, humans only.
    AddonSecretsRead,
    /// Read the workspace's end-user sign-in settings (auth.md "Permissions").
    WorkspaceAuthRead,
    /// Enable sign-in, methods, Google client, sender, sign-in host: admins, humans only.
    WorkspaceAuthWrite,
    /// Read a project's sign-in settings.
    ProjectAuthRead,
    /// Branding and the methods a project turns off.
    ProjectAuthWrite,
    /// Redirect and logout URIs: they decide where production users are sent
    /// ("prod settings: admin+").
    ProjectAuthWriteProduction,
    /// Rotate an environment's secret key: admins, humans only.
    AuthSecretKeyRotate,
    /// Read the project's Data API setting, what it opens and its advice.
    DataApiRead,
    /// Switch the Data API on or off, or change its settings: admins, humans only
    /// (docs/data-api.md section 3).
    DataApiWrite,
    /// List and read a project's end users (auth.md "Permissions": personal data).
    EndUserRead,
    /// The same for the whole workspace: the user list and one user's detail.
    WorkspaceEndUserRead,
    /// Set end users' attribute values.
    EndUserAttributesWrite,
    /// Define or change a workspace-scope attribute: every project sees it (admin+).
    WorkspaceAttributeWrite,
    /// Delete a project attribute and its values: humans only.
    AttributeDelete,
    /// Delete a workspace attribute and its values: admins, humans only.
    WorkspaceAttributeDelete,
    /// Ban, unban, sign out everywhere (admin+; a token's ban waits for approval).
    EndUserModerate,
    /// Erase or export an end user: admins, humans only.
    EndUserErase,
    /// Webhook endpoints, signing keys and the delivery log (auth.md "Permissions").
    WebhookRead,
    /// Create, change or delete an endpoint of a preview environment.
    WebhookWrite,
    /// The same on production: humans only.
    WebhookWriteProduction,
    /// Redeliver an event, send a test event.
    WebhookDeliver,
    /// Rotate a project's webhook signing key: humans only.
    WebhookKeyRotate,
    /// Billing summaries, connections (never credentials), products, ledger
    /// definitions (billing.md "Permissions").
    BillingRead,
    /// Payments, subscriptions, entitlements, balances, entries: personal data.
    BillingDataRead,
    /// The workspace's summary, default connections and ledger definitions.
    WorkspaceBillingRead,
    /// Balances and entries of the workspace's ledgers (personal data).
    WorkspaceBillingDataRead,
    /// Configure a payment connection of a project (admin+; a token's request
    /// waits for approval).
    BillingConnectionWrite,
    /// The same for the workspace's default connections.
    WorkspaceConnectionWrite,
    /// Remove a connection: humans only.
    BillingConnectionDelete,
    WorkspaceConnectionDelete,
    /// Create or change a product on a project without live payments.
    ProductWrite,
    /// The same once the project has live payments (admin+).
    ProductWriteLive,
    /// Delete or archive a product: humans only.
    ProductDelete,
    /// Review a manual transfer, mark refunded, cancel a subscription,
    /// billing settings: admins, humans only.
    BillingAdmin,
    /// Grant or revoke an entitlement by hand.
    EntitlementWrite,
    /// Define, change or delete a ledger: admins, humans only.
    LedgerAdmin,
    /// Credit or debit by hand.
    LedgerAdjust,
    /// Analytics numbers and settings, metrics (insights.md "Permissions").
    AnalyticsRead,
    /// The read-only analytics SQL console (insights.md "Read-only SQL console").
    AnalyticsSql,
    /// Metrics series of a service (OB-01).
    MetricsRead,
    /// A workspace's alerts and rule switches (OB-02).
    AlertRead,
    /// Alert channels and rules, acknowledging: admins, humans only.
    AlertAdmin,
    AnalyticsSettingsWrite,
    /// Erase a project's analytics counts: humans only.
    AnalyticsErase,
    /// Analytics digests, export destinations and exports (insights.md "Exports"): admins,
    /// humans only.
    AnalyticsDelivery,
    /// List and read a project's imports (migration.md "Permissions").
    ImportRead,
    /// Start or cancel an import, ask for its cutover (always held for
    /// approval). Tokens also need `variables:write` and `projects:write`,
    /// checked by the service.
    ImportWrite,
}

/// What API tokens may do for an action.
#[derive(Clone, Copy, Debug)]
enum TokenRule {
    /// Humans only.
    Denied,
    /// Any token of the workspace.
    Any,
    /// Tokens carrying this scope (after intersecting with the creator's role).
    Scope(Scope),
}

/// How a project-restricted token relates to an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    /// Concerns the whole workspace: forbidden for project-restricted tokens.
    Workspace,
    /// A listing that is filtered down to the token's project.
    Listing,
    /// Targets one project's resources: checked with `require_in_project`.
    Project,
}

struct Rule {
    min_role: Role,
    token: TokenRule,
    reach: Reach,
}

const fn r(min_role: Role, token: TokenRule, reach: Reach) -> Rule {
    Rule { min_role, token, reach }
}

/// The role matrix (contract README "Roles") plus token scopes.
fn rule(action: Action) -> Rule {
    use Action::*;
    use Reach::*;
    use Role::*;
    use TokenRule::{Any, Denied};
    match action {
        WorkspaceRead => r(Viewer, Any, Listing),
        WorkspaceRename => r(Owner, Denied, Workspace),
        WorkspaceDelete => r(Owner, Denied, Workspace),
        WorkspaceSummaryRead => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Workspace),
        PlanRead => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Workspace),
        PlanChange => r(Owner, Denied, Workspace),
        PlatformInvoicesRead => r(Admin, Denied, Workspace),
        MembersRead => r(Viewer, TokenRule::Scope(Scope::MembersRead), Workspace),
        MembersManage => r(Admin, Denied, Workspace),
        OwnersManage => r(Owner, Denied, Workspace),
        ProjectsList => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Listing),
        ProjectCreate => r(Developer, TokenRule::Scope(Scope::ProjectsWrite), Workspace),
        ProjectRead => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Project),
        ProjectUpdate => r(Developer, TokenRule::Scope(Scope::ProjectsWrite), Project),
        // Destructive and not covered by approvals in iteration 1: humans only.
        ProjectDelete => r(Admin, Denied, Project),
        EnvironmentRead => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Project),
        EnvironmentWrite => r(Developer, TokenRule::Scope(Scope::ProjectsWrite), Project),
        VariableRead => r(Viewer, TokenRule::Scope(Scope::VariablesRead), Project),
        VariableWrite => r(Developer, TokenRule::Scope(Scope::VariablesWrite), Project),
        TokensManage => r(Admin, Denied, Workspace),
        ApprovalsRead => r(Admin, TokenRule::Scope(Scope::ApprovalsRead), Listing),
        ApprovalDecide => r(Admin, Denied, Project),
        AuditRead => r(Admin, TokenRule::Scope(Scope::AuditRead), Listing),
        DatabaseRead => r(Viewer, TokenRule::Scope(Scope::DatabasesRead), Project),
        DatabaseConnect => r(Developer, TokenRule::Scope(Scope::DatabasesRead), Project),
        DatabaseWrite => r(Developer, TokenRule::Scope(Scope::DatabasesWrite), Project),
        DatabaseWriteProduction => r(Admin, TokenRule::Scope(Scope::DatabasesWrite), Project),
        DatabaseAdmin => r(Admin, Denied, Project),
        WorkspaceDatabaseRead => r(Viewer, TokenRule::Scope(Scope::DatabasesRead), Workspace),
        WorkspaceDatabaseAdmin => r(Admin, Denied, Workspace),
        ComputeRead => r(Viewer, TokenRule::Scope(Scope::DeploymentsRead), Project),
        ServiceWrite => r(Developer, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        ServiceDelete => r(Admin, Denied, Project),
        ProjectSettingsWrite => r(Admin, Denied, Project),
        GithubManage => r(Admin, Denied, Workspace),
        LogsRead => r(Developer, TokenRule::Scope(Scope::LogsRead), Project),
        DomainWrite => r(Admin, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        DomainWriteProduction => r(Admin, Denied, Project),
        DeploymentWrite => r(Developer, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        RuntimeWrite => r(Developer, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        RuntimeWriteProduction => r(Admin, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        RuntimeRemove => r(Admin, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        CommandRun => r(Developer, TokenRule::Scope(Scope::ServicesExec), Project),
        CommandRunProduction => r(Admin, TokenRule::Scope(Scope::ServicesExec), Project),
        SandboxRead => r(Viewer, TokenRule::Scope(Scope::SandboxesRun), Project),
        SandboxRun => r(Developer, TokenRule::Scope(Scope::SandboxesRun), Project),
        SandboxRunProduction => r(Admin, Denied, Project),
        AppSourceRead => r(Developer, Denied, Project),
        AppVolumeDelete => r(Admin, Denied, Project),
        AddonWrite => r(Developer, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        AddonWriteProduction => r(Admin, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        AddonRemove => r(Admin, TokenRule::Scope(Scope::DeploymentsWrite), Project),
        AddonSecretsRead => r(Admin, Denied, Project),
        WorkspaceAuthRead => r(Viewer, TokenRule::Scope(Scope::AuthRead), Workspace),
        WorkspaceAuthWrite => r(Admin, Denied, Workspace),
        ProjectAuthRead => r(Viewer, TokenRule::Scope(Scope::AuthRead), Project),
        ProjectAuthWrite => r(Developer, TokenRule::Scope(Scope::AuthWrite), Project),
        ProjectAuthWriteProduction => r(Admin, TokenRule::Scope(Scope::AuthWrite), Project),
        AuthSecretKeyRotate => r(Admin, Denied, Project),
        DataApiRead => r(Viewer, TokenRule::Scope(Scope::DatabasesRead), Project),
        DataApiWrite => r(Admin, Denied, Project),
        EndUserRead => r(Developer, TokenRule::Scope(Scope::AuthRead), Project),
        WorkspaceEndUserRead => r(Developer, TokenRule::Scope(Scope::AuthRead), Workspace),
        EndUserAttributesWrite => r(Developer, TokenRule::Scope(Scope::AuthWrite), Workspace),
        WorkspaceAttributeWrite => r(Admin, TokenRule::Scope(Scope::AuthWrite), Workspace),
        AttributeDelete => r(Developer, Denied, Project),
        WorkspaceAttributeDelete => r(Admin, Denied, Workspace),
        EndUserModerate => r(Admin, TokenRule::Scope(Scope::AuthWrite), Workspace),
        EndUserErase => r(Admin, Denied, Workspace),
        WebhookRead => r(Developer, TokenRule::Scope(Scope::AuthRead), Project),
        WebhookWrite => r(Developer, TokenRule::Scope(Scope::AuthWrite), Project),
        WebhookWriteProduction => r(Admin, Denied, Project),
        WebhookDeliver => r(Developer, TokenRule::Scope(Scope::AuthWrite), Project),
        WebhookKeyRotate => r(Admin, Denied, Project),
        BillingRead => r(Viewer, TokenRule::Scope(Scope::BillingRead), Project),
        BillingDataRead => r(Developer, TokenRule::Scope(Scope::BillingRead), Project),
        WorkspaceBillingRead => r(Viewer, TokenRule::Scope(Scope::BillingRead), Workspace),
        WorkspaceBillingDataRead => r(Developer, TokenRule::Scope(Scope::BillingRead), Workspace),
        BillingConnectionWrite => r(Admin, TokenRule::Scope(Scope::BillingWrite), Project),
        WorkspaceConnectionWrite => r(Admin, TokenRule::Scope(Scope::BillingWrite), Workspace),
        BillingConnectionDelete => r(Admin, Denied, Project),
        WorkspaceConnectionDelete => r(Admin, Denied, Workspace),
        ProductWrite => r(Developer, TokenRule::Scope(Scope::BillingWrite), Project),
        ProductWriteLive => r(Admin, TokenRule::Scope(Scope::BillingWrite), Project),
        ProductDelete => r(Admin, Denied, Project),
        BillingAdmin => r(Admin, Denied, Project),
        EntitlementWrite => r(Admin, TokenRule::Scope(Scope::BillingWrite), Project),
        LedgerAdmin => r(Admin, Denied, Workspace),
        LedgerAdjust => r(Admin, TokenRule::Scope(Scope::BillingWrite), Workspace),
        AnalyticsRead => r(Viewer, TokenRule::Scope(Scope::MetricsRead), Project),
        AnalyticsSql => r(Developer, TokenRule::Scope(Scope::MetricsRead), Project),
        MetricsRead => r(Viewer, TokenRule::Scope(Scope::MetricsRead), Project),
        AlertRead => r(Viewer, TokenRule::Scope(Scope::MetricsRead), Workspace),
        AlertAdmin => r(Admin, Denied, Workspace),
        AnalyticsSettingsWrite => r(Developer, TokenRule::Scope(Scope::ProjectsWrite), Project),
        AnalyticsErase => r(Admin, Denied, Project),
        AnalyticsDelivery => r(Admin, Denied, Project),
        ImportRead => r(Viewer, TokenRule::Scope(Scope::ProjectsRead), Project),
        ImportWrite => r(Developer, TokenRule::Scope(Scope::DatabasesWrite), Project),
    }
}

#[derive(Clone, Debug)]
enum Grant {
    Account { account_id: Uuid },
    Token { scopes: ScopeSet, creator_role: Role, project_id: Option<Uuid> },
}

/// A caller's resolved access to one workspace.
#[derive(Clone, Debug)]
pub struct Access {
    pub workspace_id: Uuid,
    /// The caller's role as reported to clients (for tokens: what the scopes map to).
    pub role: Role,
    grant: Grant,
}

impl Access {
    pub fn for_account(workspace_id: Uuid, account_id: Uuid, role: Role) -> Self {
        Self { workspace_id, role, grant: Grant::Account { account_id } }
    }

    pub fn for_token(workspace_id: Uuid, scopes: ScopeSet, creator_role: Role, project_id: Option<Uuid>) -> Self {
        Self { workspace_id, role: scopes.implied_role(), grant: Grant::Token { scopes, creator_role, project_id } }
    }

    pub fn account_id(&self) -> Option<Uuid> {
        match self.grant {
            Grant::Account { account_id } => Some(account_id),
            Grant::Token { .. } => None,
        }
    }

    pub fn is_token(&self) -> bool {
        matches!(self.grant, Grant::Token { .. })
    }

    /// Project a restricted token is pinned to; listings must filter by it.
    pub fn project_filter(&self) -> Option<Uuid> {
        match self.grant {
            Grant::Token { project_id, .. } => project_id,
            Grant::Account { .. } => None,
        }
    }

    /// The same access, for a project that is a part of the one that the caller has been let into: an add-on's.
    #[must_use]
    pub fn within(mut self, id: Uuid) -> Self {
        if let Grant::Token { project_id: Some(pinned), .. } = &mut self.grant {
            *pinned = id;
        }
        self
    }

    /// Checks a workspace-level action (`403 forbidden` when not allowed).
    pub fn require(&self, action: Action) -> AppResult<()> {
        let rule = rule(action);
        match &self.grant {
            Grant::Account { .. } => {
                if self.role.at_least(rule.min_role) {
                    Ok(())
                } else {
                    Err(AppError::forbidden())
                }
            }
            Grant::Token { scopes, creator_role, project_id } => {
                let scope_ok = match rule.token {
                    TokenRule::Denied => false,
                    TokenRule::Any => true,
                    TokenRule::Scope(scope) => scopes.contains(scope) && creator_role.at_least(rule.min_role),
                };
                let reach_ok = project_id.is_none() || rule.reach != Reach::Workspace;
                if scope_ok && reach_ok { Ok(()) } else { Err(AppError::forbidden()) }
            }
        }
    }

    /// [`Self::require`] as a question (what a summary may include).
    pub fn allows(&self, action: Action) -> bool {
        self.require(action).is_ok()
    }

    pub fn allows_in_project(&self, action: Action, project_id: Uuid) -> bool {
        self.require_in_project(action, project_id).is_ok()
    }

    /// Checks an action on a resource of `project_id`: `404` if a restricted
    /// token cannot see that project, then the same checks as [`Self::require`].
    pub fn require_in_project(&self, action: Action, project_id: Uuid) -> AppResult<()> {
        self.ensure_project_visible(project_id)?;
        self.require(action)
    }

    pub fn ensure_project_visible(&self, project_id: Uuid) -> AppResult<()> {
        match self.project_filter() {
            Some(pinned) if pinned != project_id => Err(AppError::not_found()),
            _ => Ok(()),
        }
    }
}

/// Resolves the caller's access to `workspace_id`, or `404` if the workspace
/// does not exist or is not visible to the caller.
pub async fn workspace_access(db: &crate::pool::Db, principal: &Principal, workspace_id: Uuid) -> AppResult<Access> {
    match principal {
        Principal::Account(account) => {
            let role = role_of(db, workspace_id, account.account_id).await?;
            role.map(|role| Access::for_account(workspace_id, account.account_id, role)).ok_or_else(AppError::not_found)
        }
        Principal::Token(token) => {
            if token.workspace_id == workspace_id {
                Ok(Access::for_token(workspace_id, token.scopes, token.creator_role, token.project_id))
            } else {
                Err(AppError::not_found())
            }
        }
    }
}

/// Members' roles by (workspace, account), cached like sessions and tokens
/// ([`crate::state::AUTH_CACHE_TTL`], `cache.rs`): every authorized request
/// needs one, and reads should not wait on the pool for it. Only roles are
/// cached, not their absence; every change of a membership forgets them all
/// ([`forget_roles`]), so a change is seen at once on this replica and
/// within the TTL on others.
static ROLES: LazyLock<crate::cache::TtlCache<(Uuid, Uuid), Role>> =
    LazyLock::new(|| crate::cache::TtlCache::new(crate::state::AUTH_CACHE_TTL, 10_000));

async fn role_of(db: &crate::pool::Db, workspace_id: Uuid, account_id: Uuid) -> AppResult<Option<Role>> {
    let key = (workspace_id, account_id);
    if let Some(role) = ROLES.get(&key) {
        return Ok(Some(role));
    }
    let epoch = ROLES.epoch();
    let role = repo::members::role_of(db, workspace_id, account_id).await?;
    if let Some(role) = role {
        ROLES.insert_if_epoch(epoch, key, role);
    }
    Ok(role)
}

/// Drops the cached roles (a membership changed or went).
pub fn forget_roles() {
    ROLES.remove_where(|_| true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use Action::*;

    fn ok(access: &Access, action: Action) -> bool {
        access.require(action).is_ok()
    }

    #[test]
    fn human_role_matrix() {
        let ws = Uuid::now_v7();
        let viewer = Access::for_account(ws, Uuid::now_v7(), Role::Viewer);
        let dev = Access::for_account(ws, Uuid::now_v7(), Role::Developer);
        let admin = Access::for_account(ws, Uuid::now_v7(), Role::Admin);
        let owner = Access::for_account(ws, Uuid::now_v7(), Role::Owner);

        // Read workspace, projects, environments, variable keys, members: everyone.
        for a in
            [WorkspaceRead, WorkspaceSummaryRead, ProjectsList, ProjectRead, EnvironmentRead, VariableRead, MembersRead]
        {
            assert!(ok(&viewer, a) && ok(&dev, a) && ok(&admin, a) && ok(&owner, a), "{a:?}");
        }
        // Create/update projects, environments, variables: developer+.
        for a in [ProjectCreate, ProjectUpdate, EnvironmentWrite, VariableWrite] {
            assert!(!ok(&viewer, a) && ok(&dev, a) && ok(&admin, a) && ok(&owner, a), "{a:?}");
        }
        // Delete projects; invitations, members, tokens, approvals, audit: admin+.
        for a in [ProjectDelete, MembersManage, TokensManage, ApprovalsRead, ApprovalDecide, AuditRead] {
            assert!(!ok(&viewer, a) && !ok(&dev, a) && ok(&admin, a) && ok(&owner, a), "{a:?}");
        }
        // Rename/delete workspace, grant or revoke owner: owner only.
        for a in [WorkspaceRename, WorkspaceDelete, OwnersManage] {
            assert!(!ok(&viewer, a) && !ok(&dev, a) && !ok(&admin, a) && ok(&owner, a), "{a:?}");
        }
    }

    #[test]
    fn end_users_are_personal_data() {
        let ws = Uuid::now_v7();
        let viewer = Access::for_account(ws, Uuid::now_v7(), Role::Viewer);
        let dev = Access::for_account(ws, Uuid::now_v7(), Role::Developer);
        let admin = Access::for_account(ws, Uuid::now_v7(), Role::Admin);
        for a in [EndUserRead, WorkspaceEndUserRead, EndUserAttributesWrite] {
            assert!(!ok(&viewer, a) && ok(&dev, a) && ok(&admin, a), "{a:?}");
        }
        for a in [EndUserModerate, EndUserErase] {
            assert!(!ok(&dev, a) && ok(&admin, a), "{a:?}");
        }
        let token = Access::for_token(ws, ScopeSet::all(), Role::Owner, None);
        assert!(ok(&token, EndUserRead) && ok(&token, EndUserModerate));
        assert!(!ok(&token, EndUserErase), "erase and export: humans only");
        let pinned = Access::for_token(ws, ScopeSet::all(), Role::Owner, Some(Uuid::now_v7()));
        assert!(!ok(&pinned, WorkspaceEndUserRead), "a project token never lists the workspace");
    }

    #[test]
    fn token_scopes_and_creator_role() {
        let ws = Uuid::now_v7();
        let all = Access::for_token(ws, ScopeSet::all(), Role::Owner, None);
        for a in [
            WorkspaceRead,
            WorkspaceSummaryRead,
            ProjectsList,
            ProjectCreate,
            ProjectRead,
            ProjectUpdate,
            EnvironmentRead,
            EnvironmentWrite,
            VariableRead,
            VariableWrite,
            ApprovalsRead,
            AuditRead,
            MembersRead,
        ] {
            assert!(ok(&all, a), "{a:?}");
        }
        // Humans-only actions stay forbidden whatever the scopes.
        for a in
            [WorkspaceRename, WorkspaceDelete, MembersManage, OwnersManage, ProjectDelete, TokensManage, ApprovalDecide]
        {
            assert_eq!(all.require(a).err().map(|e| e.code()), Some(ErrorCode::Forbidden), "{a:?}");
        }
        let read_only = Access::for_token(ws, [Scope::ProjectsRead].into_iter().collect(), Role::Admin, None);
        assert!(ok(&read_only, ProjectRead));
        assert!(!ok(&read_only, ProjectUpdate));
        assert!(!ok(&read_only, VariableRead));
        // A token whose creator was demoted loses what the new role cannot do.
        let demoted =
            Access::for_token(ws, ScopeSet::all().intersect(Role::Viewer.grantable_scopes()), Role::Viewer, None);
        assert!(ok(&demoted, VariableRead));
        assert!(!ok(&demoted, VariableWrite));
        assert!(!ok(&demoted, AuditRead));
    }

    #[test]
    fn project_restriction() {
        let ws = Uuid::now_v7();
        let pinned = Uuid::now_v7();
        let token = Access::for_token(ws, ScopeSet::all(), Role::Admin, Some(pinned));
        assert!(token.require_in_project(VariableWrite, pinned).is_ok());
        assert_eq!(
            token.require_in_project(VariableRead, Uuid::now_v7()).err().map(|e| e.code()),
            Some(ErrorCode::NotFound)
        );
        assert!(!ok(&token, ProjectCreate));
        assert!(!ok(&token, WorkspaceSummaryRead));
        assert!(ok(&token, ProjectsList));
        assert_eq!(token.project_filter(), Some(pinned));
        let human = Access::for_account(ws, Uuid::now_v7(), Role::Viewer);
        assert!(human.require_in_project(ProjectRead, Uuid::now_v7()).is_ok());
    }

    /// database.md "Permissions and approvals", row by row.
    #[test]
    fn database_matrix() {
        let ws = Uuid::now_v7();
        let viewer = Access::for_account(ws, Uuid::now_v7(), Role::Viewer);
        let dev = Access::for_account(ws, Uuid::now_v7(), Role::Developer);
        let admin = Access::for_account(ws, Uuid::now_v7(), Role::Admin);
        let owner = Access::for_account(ws, Uuid::now_v7(), Role::Owner);
        let humans = |a: Action| [ok(&viewer, a), ok(&dev, a), ok(&admin, a), ok(&owner, a)];
        assert_eq!(humans(DatabaseRead), [true, true, true, true]);
        assert_eq!(humans(WorkspaceDatabaseRead), [true, true, true, true]);
        assert_eq!(humans(DatabaseConnect), [false, true, true, true]);
        assert_eq!(humans(DatabaseWrite), [false, true, true, true]);
        assert_eq!(humans(DatabaseWriteProduction), [false, false, true, true]);
        assert_eq!(humans(DatabaseAdmin), [false, false, true, true]);
        assert_eq!(humans(WorkspaceDatabaseAdmin), [false, false, true, true]);

        let read = Access::for_token(ws, [Scope::DatabasesRead].into_iter().collect(), Role::Developer, None);
        let write = Access::for_token(ws, [Scope::DatabasesWrite].into_iter().collect(), Role::Developer, None);
        let all = Access::for_token(ws, ScopeSet::all(), Role::Owner, None);
        assert!(ok(&read, DatabaseRead) && ok(&read, DatabaseConnect) && !ok(&read, DatabaseWrite));
        assert!(ok(&write, DatabaseWrite) && !ok(&write, DatabaseRead));
        // Tokens on production are held for approval, not refused: the
        // service checks `DatabaseWrite` for them.
        for a in [DatabaseAdmin, WorkspaceDatabaseAdmin] {
            assert_eq!(all.require(a).err().map(|e| e.code()), Some(ErrorCode::Forbidden), "{a:?}");
        }
        // A viewer's token may read but not connect (creator role check).
        let viewer_token = Access::for_token(ws, [Scope::DatabasesRead].into_iter().collect(), Role::Viewer, None);
        assert!(ok(&viewer_token, DatabaseRead) && !ok(&viewer_token, DatabaseConnect));
        // Project-pinned tokens do not reach the Workspace DB.
        let pinned = Access::for_token(ws, ScopeSet::all(), Role::Owner, Some(Uuid::now_v7()));
        assert!(!ok(&pinned, WorkspaceDatabaseRead));
    }

    /// compute.md "Permissions and approvals", the rows of slice 1.
    #[test]
    fn compute_matrix() {
        let ws = Uuid::now_v7();
        let viewer = Access::for_account(ws, Uuid::now_v7(), Role::Viewer);
        let dev = Access::for_account(ws, Uuid::now_v7(), Role::Developer);
        let admin = Access::for_account(ws, Uuid::now_v7(), Role::Admin);
        let owner = Access::for_account(ws, Uuid::now_v7(), Role::Owner);
        let humans = |a: Action| [ok(&viewer, a), ok(&dev, a), ok(&admin, a), ok(&owner, a)];
        assert_eq!(humans(ComputeRead), [true, true, true, true]);
        assert_eq!(humans(ServiceWrite), [false, true, true, true]);
        assert_eq!(humans(ServiceDelete), [false, false, true, true]);
        assert_eq!(humans(DeploymentWrite), [false, true, true, true]);
        assert_eq!(humans(RuntimeWrite), [false, true, true, true]);
        assert_eq!(humans(RuntimeWriteProduction), [false, false, true, true]);
        assert_eq!(humans(RuntimeRemove), [false, false, true, true]);
        assert_eq!(humans(CommandRun), [false, true, true, true]);
        assert_eq!(humans(CommandRunProduction), [false, false, true, true]);
        assert_eq!(humans(SandboxRead), [true, true, true, true]);
        assert_eq!(humans(SandboxRun), [false, true, true, true]);
        assert_eq!(humans(SandboxRunProduction), [false, false, true, true]);
        assert_eq!(humans(AppSourceRead), [false, true, true, true]);
        assert_eq!(humans(AppVolumeDelete), [false, false, true, true]);
        assert_eq!(humans(AddonWrite), [false, true, true, true]);
        for a in [AddonWriteProduction, AddonRemove, AddonSecretsRead] {
            assert_eq!(humans(a), [false, false, true, true], "{a:?}");
        }

        let read = Access::for_token(ws, [Scope::DeploymentsRead].into_iter().collect(), Role::Developer, None);
        let write = Access::for_token(ws, [Scope::DeploymentsWrite].into_iter().collect(), Role::Developer, None);
        let logs = Access::for_token(ws, [Scope::LogsRead].into_iter().collect(), Role::Developer, None);
        assert!(ok(&read, ComputeRead) && !ok(&read, DeploymentWrite) && !ok(&read, ServiceWrite));
        assert!(ok(&write, DeploymentWrite) && ok(&write, ServiceWrite) && ok(&write, RuntimeWrite));
        // On production the service asks for no more than this and holds what the token wants.
        assert!(ok(&write, AddonWrite) && !ok(&write, AddonRemove) && !ok(&read, AddonWrite));
        assert!(!ok(&write, ComputeRead), "write does not imply read");
        assert!(!ok(&logs, ComputeRead) && !ok(&logs, DeploymentWrite));
        // No other scope runs a command, and that one does nothing else.
        let exec = Access::for_token(ws, [Scope::ServicesExec].into_iter().collect(), Role::Developer, None);
        assert!(ok(&exec, CommandRun) && !ok(&exec, ComputeRead) && !ok(&exec, RuntimeWrite));
        assert!(!ok(&write, CommandRun) && !ok(&logs, CommandRun));
        // The same is true of sandboxes, and running a command in a service is none of it.
        let boxes = Access::for_token(ws, [Scope::SandboxesRun].into_iter().collect(), Role::Developer, None);
        assert!(ok(&boxes, SandboxRun) && ok(&boxes, SandboxRead) && !ok(&boxes, SandboxRunProduction));
        assert!(!ok(&boxes, ComputeRead) && !ok(&boxes, CommandRun) && !ok(&boxes, DeploymentWrite));
        assert!(!ok(&exec, SandboxRun) && !ok(&write, SandboxRun) && !ok(&read, SandboxRead));
        // Deleting a service definition is human-only, and so are an app's file and its disks, and passwords.
        let all = Access::for_token(ws, ScopeSet::all(), Role::Owner, None);
        for a in [ServiceDelete, AppSourceRead, AppVolumeDelete, AddonSecretsRead] {
            assert_eq!(all.require(a).err().map(|e| e.code()), Some(ErrorCode::Forbidden), "{a:?}");
        }
        // A token never has more than its creator: a viewer's token cannot deploy.
        let viewer_token = Access::for_token(ws, ScopeSet::all(), Role::Viewer, None);
        assert!(ok(&viewer_token, ComputeRead) && !ok(&viewer_token, DeploymentWrite));
        // A pinned token reaches its project's compute and nothing else's.
        let project = Uuid::now_v7();
        let pinned = Access::for_token(ws, ScopeSet::all(), Role::Owner, Some(project));
        assert!(pinned.require_in_project(DeploymentWrite, project).is_ok());
        assert_eq!(
            pinned.require_in_project(DeploymentWrite, Uuid::now_v7()).err().map(|e| e.code()),
            Some(ErrorCode::NotFound)
        );
        assert!(pinned.allows_in_project(ComputeRead, project) && !pinned.allows_in_project(ComputeRead, ws));
        // Within an add-on of that project it has the same rights, and it is a token of no more than one project still.
        let addon = Uuid::now_v7();
        let within = pinned.clone().within(addon);
        assert!(within.allows_in_project(DeploymentWrite, addon) && !within.allows_in_project(ComputeRead, project));
        assert!(!within.allows(PlanRead) && read.clone().within(addon).allows_in_project(ComputeRead, project));
    }
}
