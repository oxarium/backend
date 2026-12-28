//! Control-plane API of Unified Auth (auth.md "Control-plane API"): the
//! workspace's sign-in settings, each project's OIDC client settings, and
//! the secret keys of project backends.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgConnection;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::compute::spec;
use crate::config::{Config, is_domain_name, is_mail_from};
use crate::crypto::{Aad, Keyring, new_secret_key, sha256};
use crate::effects::Effects;
use crate::enduser::{self, Method, passkeys};
use crate::error::{AppError, AppResult, ErrorCode, FieldError, unique_violation};
use crate::policy::{Action, workspace_access};
use crate::principal::Caller;
use crate::reach::Unavailable;
use crate::repo::enduser::{
    Addressed, AddressedAs, ProjectAuthRow, ProviderAppRow, ProviderRow, UserCounts, WorkspaceAuthRow,
};
use crate::repo::{self, audit::Resource};
use crate::service::AuditCtx;
use crate::service::enduser_providers::{self, ProviderUpdate};
use crate::service::environments::environment_access;
use crate::service::project_passkeys::{self, ProjectPasskeys, ProjectPasskeysUpdate, Renaming};
use crate::service::projects::project_access;
use crate::service::variables::{Outcome, count_if_told, is_told};
use crate::state::AppState;

/// A rotated secret key stays valid this long.
pub const SECRET_KEY_OVERLAP: Duration = Duration::hours(24);
pub const DEFAULT_ACCENT: &str = "#1f2328";
const URI_MAX: usize = 500;
const URIS_MAX: usize = 20;

pub const VAR_SECRET_KEY: &str = "OXARIUM_SECRET_KEY";
pub const VAR_ISSUER: &str = "OXARIUM_AUTH_ISSUER";
pub const VAR_CLIENT_ID: &str = "OXARIUM_CLIENT_ID";
pub const VAR_API_URL: &str = "OXARIUM_API_URL";
pub const VAR_PUBLISHABLE_KEY: &str = "OXARIUM_PUBLISHABLE_KEY";
pub const VAR_SIGN_IN_URL: &str = "OXARIUM_SIGN_IN_URL";
/// Those that 0.1.0-rc.4 brought.
const NEW_ADDRESSES: [&str; 3] = [VAR_API_URL, VAR_PUBLISHABLE_KEY, VAR_SIGN_IN_URL];
/// An environment with one of these has addresses: the first since it has sign-in, the second also when only its own
/// code calls this server.
const ADDRESSED: [&str; 2] = [VAR_ISSUER, VAR_API_URL];

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
pub struct Methods {
    pub google: bool,
    pub email_code: bool,
    pub password: bool,
    pub passkey: bool,
}

impl Methods {
    /// Those that are on. Passkeys only where the sign-in pages can have some, whatever `row` says: the server may have
    /// had another domain when they were switched on.
    pub fn of(config: &Config, row: &WorkspaceAuthRow) -> Self {
        Self {
            google: row.method_google,
            email_code: row.method_email_code,
            password: row.method_password,
            passkey: row.method_passkey && passkeys::on_pages(config),
        }
    }

    pub fn has(self, method: Method) -> bool {
        match method {
            Method::Google => self.google,
            Method::EmailCode => self.email_code,
            Method::Password => self.password,
            Method::Passkey => self.passkey,
        }
    }

    /// What a project shows: the workspace's methods minus the ones it turned off.
    pub fn without(self, disabled: &[String]) -> Self {
        let off = |m: Method| disabled.iter().any(|d| d == m.as_str());
        Self {
            google: self.google && !off(Method::Google),
            email_code: self.email_code && !off(Method::EmailCode),
            password: self.password && !off(Method::Password),
            passkey: self.passkey && !off(Method::Passkey),
        }
    }

    /// A way in for somebody new. A passkey is none: whoever adds one has signed in before.
    pub fn any(self) -> bool {
        self.google || self.email_code || self.password
    }
}

#[derive(Debug, Serialize)]
pub struct GoogleView {
    pub client_id: Option<String>,
    pub has_client_secret: bool,
    pub redirect_uri: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SenderView {
    pub source: &'static str,
    pub from: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_username: Option<String>,
    pub has_smtp_password: bool,
}

#[derive(Debug, Serialize)]
pub struct WorkspaceAuth {
    pub workspace_id: Uuid,
    pub enabled: bool,
    pub slug: String,
    /// Where the sign-in pages are. It issued tokens before 0.2.0.
    pub issuer: Option<String>,
    pub login_url: Option<String>,
    /// Custom sign-in domains are not part of this slice: always `null`.
    pub custom_domain: Option<Value>,
    pub signup: String,
    pub methods: Methods,
    pub google: GoogleView,
    /// auth.md "Sign-in providers": Google first, then the others by key.
    pub providers: Vec<Value>,
    pub sender: SenderView,
    /// Mail users who sign in from a new browser.
    pub notify_new_device: bool,
    pub users: UserCounts,
    /// auth.md "Readiness": `preparing`, `ready` or `failed`; `None` while off.
    pub state: Option<&'static str>,
    pub state_reason: Option<&'static str>,
    /// Ready, and nobody can sign in all the same: the Workspace DB does not answer.
    pub unavailable: Option<Unavailable>,
}

#[derive(Debug, Default, Deserialize)]
pub struct MethodsUpdate {
    pub google: Option<bool>,
    pub email_code: Option<bool>,
    pub password: Option<bool>,
    /// Left out, it stays as it is: a client from before passkeys must not take away a way in.
    pub passkey: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct GoogleUpdate {
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SenderUpdate {
    pub from: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i64>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
}

/// The whole document: a field left out returns to its default, except those
/// that say otherwise and the write-only secrets, which are kept.
#[derive(Debug, Default, Deserialize)]
pub struct WorkspaceAuthUpdate {
    pub enabled: Option<bool>,
    pub slug: Option<String>,
    pub custom_domain: Option<String>,
    pub signup: Option<String>,
    pub methods: Option<MethodsUpdate>,
    pub google: Option<GoogleUpdate>,
    pub sender: Option<SenderUpdate>,
    /// Left out, it stays: a client that does not know it must not turn a
    /// security mail off.
    pub notify_new_device: Option<bool>,
    /// The list replaces the stored one; left out, the stored one stays
    /// (older clients do not send it).
    #[serde(default, deserialize_with = "enduser_providers::updates")]
    pub providers: Option<Vec<ProviderUpdate>>,
}

fn ensure_ready(state: &AppState) -> AppResult<()> {
    if state.config.auth_enabled() { Ok(()) } else { Err(AppError::auth_not_ready()) }
}

/// The longest `disabled_methods`: the methods and every preset, with
/// room for custom providers.
const LIST_MAX: usize = 32;

/// auth.md "Readiness" of sign-in on a workspace: nothing while it is off.
#[derive(Default)]
struct Readiness {
    state: Option<&'static str>,
    reason: Option<&'static str>,
    unavailable: Option<Unavailable>,
}

async fn readiness(state: &AppState, workspace_id: Uuid, enabled: bool) -> AppResult<Readiness> {
    if !enabled {
        return Ok(Readiness::default());
    }
    let row = repo::enduser::sign_in_readiness(&state.db, workspace_id, enduser::schema::LATEST).await?;
    let (name, reason) = match row {
        None => ("preparing", Some("creating_database")),
        Some((status, message, schema, last_failed)) => match status.as_str() {
            "ready" if schema => ("ready", None),
            "ready" if last_failed => ("failed", Some("schema_failed")),
            "ready" => ("preparing", Some("applying_schema")),
            "failed" => ("failed", Some("database_failed")),
            "restoring" | "moving" => ("preparing", Some("database_busy")),
            // No database node has room: it waits for one (database.md).
            "provisioning" if message.as_deref() == Some("unschedulable") => ("preparing", Some("unschedulable")),
            _ => ("preparing", Some("creating_database")),
        },
    };
    let unavailable = if name == "ready" { crate::reach::unavailable(state, workspace_id).await? } else { None };
    Ok(Readiness { state: Some(name), reason, unavailable })
}

fn workspace_view(
    state: &AppState,
    slug: &str,
    row: &WorkspaceAuthRow,
    providers: (&[ProviderRow], &[ProviderAppRow]),
    readiness: Readiness,
) -> WorkspaceAuth {
    let pages = row.enabled.then(|| enduser::sign_in_url(&state.config, slug)).flatten();
    let own_sender = row.smtp_host.is_some();
    // `none`: no mail can be sent, so sign-in cannot be turned on yet.
    let source = match (own_sender, state.config.auth.mail.is_some()) {
        (true, _) => "workspace",
        (false, true) => "instance",
        (false, false) => "none",
    };
    WorkspaceAuth {
        workspace_id: row.workspace_id,
        enabled: row.enabled,
        slug: slug.to_owned(),
        login_url: pages.as_deref().map(enduser::workspace_login_url),
        google: GoogleView {
            client_id: row.google_client_id.clone(),
            has_client_secret: row.google_secret_sealed.is_some(),
            redirect_uri: pages.as_deref().map(enduser::google_redirect_uri),
        },
        providers: enduser_providers::views(pages.as_deref(), row, providers.0, providers.1),
        issuer: pages,
        custom_domain: None,
        signup: row.signup.clone(),
        methods: Methods::of(&state.config, row),
        sender: SenderView {
            source,
            from: match source {
                "workspace" => row.sender_from.clone(),
                "instance" => state.config.auth.mail_from.clone(),
                _ => None,
            },
            smtp_host: row.smtp_host.clone(),
            smtp_port: row.smtp_port,
            smtp_username: row.smtp_username.clone(),
            has_smtp_password: row.smtp_password_sealed.is_some(),
        },
        notify_new_device: row.notify_new_device,
        users: UserCounts {
            total: row.users_total,
            new_7d: row.users_new_7d,
            active_7d: row.users_active_7d,
            banned: row.users_banned,
        },
        state: readiness.state,
        state_reason: readiness.reason,
        unavailable: readiness.unavailable,
    }
}

pub async fn get_workspace(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<WorkspaceAuth> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceAuthRead)?;
    ensure_ready(state)?;
    let workspace = repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let row = repo::enduser::settings(&state.db, workspace_id)
        .await?
        .unwrap_or_else(|| WorkspaceAuthRow::defaults(workspace_id));
    let providers = repo::enduser::providers(&state.db, workspace_id).await?;
    let apps = repo::enduser::provider_apps(&state.db, workspace_id).await?;
    let ready = readiness(state, workspace_id, row.enabled).await?;
    Ok(workspace_view(state, &workspace.slug, &row, (&providers, &apps), ready))
}

/// The sender domain's records (auth.md "Sender domain check").
#[derive(Debug, Serialize)]
pub struct SenderDns {
    pub domain: Option<String>,
    pub spf: Option<DnsCheck>,
    pub dmarc: Option<DnsCheck>,
}

#[derive(Debug, Serialize)]
pub struct DnsCheck {
    pub name: String,
    pub status: &'static str,
    pub records: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

/// The domain of `Name <user@domain>` or `user@domain`, lower-case.
fn mail_domain(from: &str) -> Option<String> {
    let address = match (from.rfind('<'), from.rfind('>')) {
        (Some(open), Some(close)) if open < close => &from[open + 1..close],
        _ => from,
    };
    let domain = address.trim().rsplit_once('@')?.1.trim_end_matches('.').to_ascii_lowercase();
    is_domain_name(&domain).then_some(domain)
}

/// The TXT records at `name` that start with `tag` (case ignored), judged.
fn judge(name: String, found: Result<Vec<String>, String>, tag: &str) -> DnsCheck {
    let records: Vec<String> = match found {
        Ok(all) => all.into_iter().filter(|r| has_version_tag(r, tag)).collect(),
        Err(reason) => {
            tracing::debug!(%name, %reason, "sender TXT lookup failed");
            return DnsCheck { name, status: "unknown", records: Vec::new(), policy: None };
        }
    };
    let status = match records.len() {
        0 => "missing",
        1 => "ok",
        _ => "invalid",
    };
    // The domain owner's text: bounded before it is returned.
    let records = records.into_iter().take(RECORDS_SHOWN).map(|r| cut(r, RECORD_BYTES)).collect();
    DnsCheck { name, status, records, policy: None }
}

const RECORDS_SHOWN: usize = 5;
const RECORD_BYTES: usize = 512;

/// `tag` (case ignored) followed by a space, `;` or the end (RFC 7208
/// 4.5: `v=spf10` is not SPF).
fn has_version_tag(record: &str, tag: &str) -> bool {
    let record = record.trim_start();
    record.get(..tag.len()).is_some_and(|head| head.eq_ignore_ascii_case(tag))
        && matches!(record.as_bytes().get(tag.len()), None | Some(b' ' | b';'))
}

/// At most `max` bytes, on a character boundary.
fn cut(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// The `p=` tag of a DMARC record.
fn dmarc_policy(record: &str) -> Option<String> {
    record.split(';').find_map(|tag| {
        let (key, value) = tag.split_once('=')?;
        let value = value.trim().to_ascii_lowercase();
        (key.trim().eq_ignore_ascii_case("p") && ["none", "quarantine", "reject"].contains(&value.as_str()))
            .then_some(value)
    })
}

pub async fn sender_dns(state: &AppState, caller: &Caller, workspace_id: Uuid) -> AppResult<SenderDns> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceAuthRead)?;
    ensure_ready(state)?;
    state.limits.sender_dns_workspace.check(&workspace_id)?;
    let row = repo::enduser::settings(&state.db, workspace_id).await?;
    let from = match row.as_ref().filter(|r| r.smtp_host.is_some()) {
        Some(row) => row.sender_from.clone(),
        None => state.config.auth.mail.is_some().then(|| state.config.auth.mail_from.clone()).flatten(),
    };
    let Some(domain) = from.as_deref().and_then(mail_domain) else {
        return Ok(SenderDns { domain: None, spf: None, dmarc: None });
    };
    let resolver = state.compute.domains.resolver()?;
    let dmarc_name = format!("_dmarc.{domain}");
    let (spf, dmarc) = tokio::join!(resolver.lookup(state, &domain, "TXT"), resolver.lookup(state, &dmarc_name, "TXT"));
    let spf = judge(domain.clone(), spf, "v=spf1");
    let mut dmarc = judge(dmarc_name, dmarc, "v=DMARC1");
    if dmarc.status == "ok" {
        dmarc.policy = dmarc.records.first().and_then(|r| dmarc_policy(r));
    }
    Ok(SenderDns { domain: Some(domain), spf: Some(spf), dmarc: Some(dmarc) })
}

#[cfg(test)]
mod sender_dns_tests {
    use super::{cut, has_version_tag, mail_domain};

    #[test]
    fn version_tags_are_exact() {
        assert!(has_version_tag("v=spf1 -all", "v=spf1"));
        assert!(has_version_tag("V=SPF1", "v=spf1"));
        assert!(!has_version_tag("v=spf10 -all", "v=spf1"));
        assert!(has_version_tag("v=DMARC1;p=none", "v=DMARC1"));
        assert!(!has_version_tag("v=DMARC10; p=none", "v=DMARC1"));
    }

    #[test]
    fn records_are_cut_on_a_character_boundary() {
        assert_eq!(cut("ab\u{e9}".to_owned(), 3), "ab");
        assert_eq!(cut("abc".to_owned(), 512), "abc");
    }

    #[test]
    fn the_domain_comes_from_the_address() {
        assert_eq!(mail_domain("Kopi <login@Kopi.example>").as_deref(), Some("kopi.example"));
        assert_eq!(mail_domain("login@kopi.example").as_deref(), Some("kopi.example"));
        assert_eq!(mail_domain("nobody"), None);
    }
}

/// A DNS name (not an address literal: the last label has a letter).
fn is_smtp_host(host: &str) -> bool {
    host.len() <= 253
        && is_domain_name(host)
        && host.rsplit('.').next().is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_lowercase()))
}

/// `#rrggbb` (either case; stored lowercase).
fn is_accent(value: &str) -> bool {
    value.len() == 7 && value.starts_with('#') && value[1..].bytes().all(|b| b.is_ascii_hexdigit())
}

fn no_control(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

/// Applies the request to the stored row. Secrets come back separately:
/// they are sealed by the caller.
fn apply_update(
    state: &AppState,
    current: &WorkspaceAuthRow,
    req: &WorkspaceAuthUpdate,
) -> AppResult<(WorkspaceAuthRow, Option<String>, Option<String>)> {
    let mut errors = Vec::new();
    let mut err = |field: &str, code: &'static str| errors.push(FieldError::new(field, code));
    let mut row = WorkspaceAuthRow::defaults(current.workspace_id);
    // Counters and the write-only secrets are kept.
    row.users_total = current.users_total;
    row.users_new_7d = current.users_new_7d;
    row.users_active_7d = current.users_active_7d;
    row.users_banned = current.users_banned;
    row.google_secret_key_id.clone_from(&current.google_secret_key_id);
    row.google_secret_sealed.clone_from(&current.google_secret_sealed);

    row.enabled = req.enabled.unwrap_or(false);
    row.notify_new_device = req.notify_new_device.unwrap_or(current.notify_new_device);
    row.method_passkey = current.method_passkey;
    if req.custom_domain.is_some() {
        // The domain flow of a sign-in host is not built yet.
        err("custom_domain", "not_supported");
    }
    match req.signup.as_deref() {
        None | Some("open") => {}
        Some("invite_only") => row.signup = "invite_only".to_owned(),
        Some(_) => err("signup", "invalid_value"),
    }
    if let Some(methods) = &req.methods {
        row.method_google = methods.google.unwrap_or(false);
        row.method_email_code = methods.email_code.unwrap_or(true);
        row.method_password = methods.password.unwrap_or(false);
        if methods.passkey == Some(true) && !passkeys::on_pages(&state.config) {
            err("methods.passkey", "needs_domain");
        }
        row.method_passkey = methods.passkey.unwrap_or(current.method_passkey);
    }
    let mut google_secret = None;
    if let Some(google) = &req.google {
        match google.client_id.as_deref().map(str::trim) {
            Some(id) if id.is_empty() || id.len() > 200 || !no_control(id) => err("google.client_id", "invalid_format"),
            Some(id) => row.google_client_id = Some(id.to_owned()),
            None => {}
        }
        match google.client_secret.as_deref() {
            Some(secret) if secret.is_empty() || secret.len() > 200 || !no_control(secret) => {
                err("google.client_secret", "invalid_format");
            }
            Some(secret) => google_secret = Some(secret.to_owned()),
            None => {}
        }
    }
    let mut smtp_password = None;
    if let Some(sender) = &req.sender {
        match sender.from.as_deref().map(str::trim) {
            Some(from) if is_mail_from(from) => row.sender_from = Some(from.to_owned()),
            Some(_) => err("sender.from", "invalid_format"),
            None => err("sender.from", "required"),
        }
        match sender.smtp_host.as_deref().map(|h| h.trim().to_ascii_lowercase()) {
            Some(host) if is_smtp_host(&host) => row.smtp_host = Some(host),
            Some(_) => err("sender.smtp_host", "invalid_format"),
            None => err("sender.smtp_host", "required"),
        }
        match sender.smtp_port {
            Some(port @ (465 | 587 | 2525)) => row.smtp_port = i32::try_from(port).ok(),
            Some(_) => err("sender.smtp_port", "invalid_value"),
            None => err("sender.smtp_port", "required"),
        }
        match sender.smtp_username.as_deref() {
            Some(user) if user.is_empty() || user.len() > 200 || !no_control(user) => {
                err("sender.smtp_username", "invalid_format");
            }
            Some(user) => row.smtp_username = Some(user.to_owned()),
            None => {}
        }
        // The stored password stays with the workspace's own sender.
        row.smtp_password_key_id.clone_from(&current.smtp_password_key_id);
        row.smtp_password_sealed.clone_from(&current.smtp_password_sealed);
        match sender.smtp_password.as_deref() {
            Some(pw) if pw.is_empty() || pw.len() > 500 || !no_control(pw) => {
                err("sender.smtp_password", "invalid_format");
            }
            Some(pw) => smtp_password = Some(pw.to_owned()),
            None => {}
        }
    }
    let can_send = row.smtp_host.is_some() || state.config.auth.mail.is_some();
    let methods = Methods::of(&state.config, &row);
    let before = Methods::of(&state.config, current);
    // Codes, sign-up with a password and recovery all need email. With
    // `sender.source: none`, turning such a method on fails even while
    // sign-in is off (auth.md "Failure mapping").
    let turned_on = (methods.email_code && !before.email_code) || (methods.password && !before.password);
    let mails = methods.email_code || methods.password;
    if !can_send && (turned_on || (row.enabled && mails)) {
        err("sender", "required");
    }
    if row.enabled {
        if !methods.any() {
            err("methods", "required");
        }
        if methods.google
            && (row.google_client_id.is_none() || (row.google_secret_sealed.is_none() && google_secret.is_none()))
        {
            err("google", "required");
        }
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    Ok((row, google_secret, smtp_password))
}

/// Whether the workspace has users: its issuer may not change then.
///
/// Answered from the counter the control plane keeps (`users_total`). The
/// Workspace DB is not asked: the control plane reaches it as `platform`
/// only once the DB routers support `trusted` mode (see the README,
/// "Unified Auth"); until then no end user can exist, so the counter is exact.
fn has_users(row: &WorkspaceAuthRow) -> bool {
    row.users_total > 0
}

async fn write_managed(
    conn: &mut PgConnection,
    keyring: &Keyring,
    environment_id: Uuid,
    key: &str,
    value: &str,
) -> AppResult<()> {
    let sealed = keyring.seal(value.as_bytes(), Aad::Variable { environment_id, key })?;
    repo::variables::upsert_managed(conn, environment_id, key, &sealed).await?;
    Ok(())
}

/// A new secret key for the environment: stored hashed, written to
/// `OXARIUM_SECRET_KEY`. Returns the key (shown once by the rotate call).
async fn issue_secret_key(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> AppResult<String> {
    let key = new_secret_key()?;
    repo::enduser::insert_secret_key(&mut *conn, workspace_id, project_id, environment_id, &sha256(key.as_bytes()))
        .await?;
    write_managed(conn, &state.keyring, environment_id, VAR_SECRET_KEY, &key).await?;
    Ok(key)
}

/// What an environment's apps are told of its sign-in (auth.md "The project's API host"): its
/// managed variables without the secret key, those that the server has an address for.
fn addresses(config: &Config, env: &Addressed) -> Vec<(&'static str, String)> {
    let (label, preview) = (&env.api_label, env.preview.as_deref());
    let all = [
        (VAR_API_URL, enduser::environment_url(config, label, preview)),
        (VAR_PUBLISHABLE_KEY, Some(env.project_ref.clone())),
        (VAR_SIGN_IN_URL, enduser::sign_in_url(config, &env.slug)),
        (VAR_CLIENT_ID, Some(env.project_ref.clone())),
        (VAR_ISSUER, enduser::environment_issuer(config, label, preview)),
    ];
    all.into_iter().filter_map(|(key, value)| Some((key, value?))).collect()
}

/// Writes those of the environment's addresses that say another one than they should, and with
/// `sign_in` all of them where sign-in is new. What is right stays untouched, because every variable
/// that is written shows the environment's apps as behind; so one that an earlier release did not
/// know is left to [`add_new_addresses`]. Returns what was written.
async fn put_addresses(
    conn: &mut PgConnection,
    config: &Config,
    keyring: &Keyring,
    env: &Addressed,
    sign_in: bool,
) -> AppResult<Vec<(&'static str, String)>> {
    let environment_id = env.environment_id;
    let has = repo::compute::sealed_managed_variables(&mut *conn, environment_id).await?;
    let new_here = sign_in && !has.iter().any(|(key, ..)| key == VAR_ISSUER);
    let mut written = Vec::new();
    for (key, value) in addresses(config, env) {
        let right = match has.iter().find(|(name, ..)| name == key) {
            Some((_, key_id, blob)) => {
                keyring.open(key_id, blob, Aad::Variable { environment_id, key })? == value.as_bytes()
            }
            None => !new_here,
        };
        if !right {
            write_managed(conn, keyring, environment_id, key, &value).await?;
            written.push((key, value));
        }
    }
    Ok(written)
}

/// The managed variables of an environment (auth.md "Server API for project backends"): its
/// addresses, and a secret key when it has none. Returns the names of those that were written.
async fn provision_environment(
    conn: &mut PgConnection,
    state: &AppState,
    env: &Addressed,
) -> AppResult<Vec<&'static str>> {
    let addresses = put_addresses(conn, &state.config, &state.keyring, env, true).await?;
    let mut written: Vec<_> = addresses.into_iter().map(|(key, _)| key).collect();
    written.extend(give_secret_key(conn, state, env).await?);
    Ok(written)
}

/// A secret key for an environment that has none.
async fn give_secret_key(
    conn: &mut PgConnection,
    state: &AppState,
    env: &Addressed,
) -> AppResult<Option<&'static str>> {
    if repo::enduser::has_secret_key(&mut *conn, env.environment_id).await? {
        return Ok(None);
    }
    issue_secret_key(conn, state, env.workspace_id, env.project_id, env.environment_id).await?;
    Ok(Some(VAR_SECRET_KEY))
}

/// What a project's own code calls this server with, in a workspace without sign-in too (sandboxes.md "From an app"):
/// the environment's address and its secret key, where they are missing. Everything else comes with sign-in. Returns
/// the names of those that were written.
async fn provision_calls(conn: &mut PgConnection, state: &AppState, env: &Addressed) -> AppResult<Vec<&'static str>> {
    let mut written = Vec::new();
    let has = repo::compute::sealed_managed_variables(&mut *conn, env.environment_id).await?;
    let url = enduser::environment_url(&state.config, &env.api_label, env.preview.as_deref());
    if let Some(url) = url.filter(|_| !has.iter().any(|(key, ..)| key == VAR_API_URL)) {
        write_managed(conn, &state.keyring, env.environment_id, VAR_API_URL, &url).await?;
        written.push(VAR_API_URL);
    }
    written.extend(give_secret_key(conn, state, env).await?);
    Ok(written)
}

/// The project's own code may make sandboxes from now on: every environment of it gets what that takes. The caller
/// has the project locked, so that none is made meanwhile.
pub async fn on_sandboxes_for_apps(conn: &mut PgConnection, state: &AppState, project_id: Uuid) -> AppResult<()> {
    for env in repo::enduser::addressed_of(&mut *conn, project_id).await? {
        let written = provision_calls(&mut *conn, state, &env).await?;
        count_if_told(&mut *conn, &state.keyring, project_id, env.environment_id, &written).await?;
    }
    Ok(())
}

/// What the apps do when the server's names change ([`rename_issuers`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Running {
    /// No app runs (a restore): what the releases took is rewritten, and they start with it.
    Nothing,
    /// The apps run, and take the variable when they start again. What they took stays: the agent
    /// would make their containers anew at once for a changed copy.
    StartsAgain,
}

/// The server's names changed: the variables of every environment say its new addresses. Returns
/// how many environments changed.
pub async fn rename_issuers(
    conn: &mut PgConnection,
    config: &Config,
    keyring: &Keyring,
    running: Running,
) -> AppResult<usize> {
    let mut renamed = 0;
    for env in repo::enduser::addressed_with(&mut *conn, &ADDRESSED, None).await? {
        let environment_id = env.environment_id;
        let written = put_addresses(&mut *conn, config, keyring, &env, false).await?;
        if written.is_empty() {
            continue;
        }
        renamed += 1;
        if running == Running::StartsAgain {
            continue;
        }
        for (deployment_id, key_id, blob) in repo::compute::running_envs(&mut *conn, environment_id).await? {
            let mut plain = keyring.open(&key_id, &blob, Aad::DeploymentEnv { deployment_id })?;
            let taken = serde_json::from_slice::<BTreeMap<String, String>>(&plain);
            plain.fill(0);
            let mut taken = taken.map_err(AppError::internal)?;
            let mut changed = false;
            for (key, value) in &written {
                if let Some(was) = taken.get_mut(*key) {
                    was.clone_from(value);
                    changed = true;
                }
            }
            if changed {
                let sealed = spec::seal_env(keyring, deployment_id, &taken)?;
                repo::compute::put_deployment_env(&mut *conn, deployment_id, &sealed).await?;
            }
        }
        repo::compute::variables_followed(&mut *conn, environment_id, written.len()).await?;
    }
    Ok(renamed)
}

/// Names the API host of a project that moved here `label`, as it was at the source (auth.md "The label of a project
/// moved from Supabase"); `false`: another project has that name. Its issuer changes with it, so only before it has an
/// account. Its environments' variables say the new address; the host that it had answers too.
pub async fn take_api_label(state: &AppState, project_id: Uuid, label: &str) -> AppResult<bool> {
    let mut tx = state.db.begin().await?;
    if !repo::projects::take_api_label(&mut tx, project_id, label).await? {
        return Ok(false);
    }
    for env in repo::enduser::addressed_with(&mut *tx, &ADDRESSED, Some(project_id)).await? {
        put_addresses(&mut tx, &state.config, &state.keyring, &env, false).await?;
    }
    repo::compute::bump_http_routes(&mut tx).await?;
    tx.commit().await?;
    Ok(true)
}

/// Environments that [`add_new_addresses`] takes in one transaction, and its pause after one.
const ADD_AT_ONCE: i64 = 50;
const ADD_PAUSE: std::time::Duration = std::time::Duration::from_millis(50);
const ADD_AGAIN: std::time::Duration = std::time::Duration::from_secs(30);
/// Environments that [`correct_issuers`] reads at once.
const READ_AT_ONCE: i64 = 500;

/// After the start: the environments of earlier releases get the addresses that are new, and their
/// project's issuer.
pub fn spawn_new_addresses(state: &AppState) {
    if !state.config.auth_enabled() {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        while let Err(err) = add_new_addresses(&state).await {
            tracing::warn!(error = ?err, "giving the environments their new addresses; again in 30 s");
            tokio::time::sleep(ADD_AGAIN).await;
        }
        while let Err(err) = correct_issuers(&state).await {
            tracing::warn!(error = ?err, "giving the environments their project's issuer; again in 30 s");
            tokio::time::sleep(ADD_AGAIN).await;
        }
    });
}

/// Every environment with sign-in gets the variables of [`NEW_ADDRESSES`] that it lacks. An app
/// has them from its next deployment on; until then it is not behind on their account and does
/// not start again, because what runs knows nothing of them.
pub async fn add_new_addresses(state: &AppState) -> AppResult<()> {
    let mut after = Uuid::nil();
    loop {
        let mut tx = state.db.begin().await?;
        let envs = repo::enduser::addressed_without(&mut *tx, VAR_ISSUER, &NEW_ADDRESSES, after, ADD_AT_ONCE).await?;
        let Some(last) = envs.last() else { return Ok(()) };
        after = last.environment_id;
        let mut new = Vec::new();
        for env in &envs {
            let environment_id = env.environment_id;
            for (key, value) in addresses(&state.config, env) {
                if NEW_ADDRESSES.contains(&key) {
                    let sealed = state.keyring.seal(value.as_bytes(), Aad::Variable { environment_id, key })?;
                    new.push((environment_id, key, sealed));
                }
            }
        }
        repo::variables::add_managed_uncounted(&mut tx, &new).await?;
        tx.commit().await?;
        tokio::time::sleep(ADD_PAUSE).await;
    }
}

/// Before 0.2.0 `OXARIUM_AUTH_ISSUER` was the sign-in host, where nobody issues tokens any more.
/// Each start looks for environments that still have it so (a server that went back to 0.1 for a
/// while may have some again) and gives them their project's. What runs keeps what it took and, if
/// it is told this variable, is behind by it until somebody restarts or deploys it. Returns how many
/// environments changed.
pub async fn correct_issuers(state: &AppState) -> AppResult<usize> {
    let (mut after, mut corrected, mut unread) = (Uuid::nil(), 0, 0);
    loop {
        let found = repo::enduser::addressed_as(&state.db, VAR_ISSUER, after, READ_AT_ONCE).await?;
        let Some(last) = found.last() else { break };
        after = last.env.environment_id;
        for AddressedAs { env, key_id, sealed } in &found {
            let (environment_id, preview) = (env.environment_id, env.preview.as_deref());
            let Some(issuer) = enduser::environment_issuer(&state.config, &env.api_label, preview) else { continue };
            let aad = || Aad::Variable { environment_id, key: VAR_ISSUER };
            match state.keyring.open(key_id, sealed, aad()) {
                Ok(says) if says == issuer.as_bytes() => continue,
                Ok(_) => {}
                // Not to be overwritten: perhaps this server has the wrong key.
                Err(_) => {
                    unread += 1;
                    continue;
                }
            }
            let new = state.keyring.seal(issuer.as_bytes(), aad())?;
            // Each one by itself: nobody waits for this, and a change that comes in between wins.
            let mut tx = state.db.begin().await?;
            let counts = is_told(&mut tx, &state.keyring, env.project_id, environment_id, &[VAR_ISSUER]).await?;
            if repo::variables::replace_managed(&mut tx, environment_id, VAR_ISSUER, sealed, &new, counts).await? {
                corrected += 1;
            }
            tx.commit().await?;
        }
        tokio::time::sleep(ADD_PAUSE).await;
    }
    if corrected > 0 {
        tracing::info!(environments = corrected, "OXARIUM_AUTH_ISSUER names the project's issuer now");
    }
    if unread > 0 {
        tracing::warn!(environments = unread, "OXARIUM_AUTH_ISSUER cannot be opened with this ENCRYPTION_KEY");
    }
    Ok(corrected)
}

/// Google's entry of `providers` is the old `methods.google` and `google`:
/// sent both ways with different values is `422 validation_failed`.
fn take_google_entry(
    req: &mut WorkspaceAuthUpdate,
    entry: &enduser_providers::GoogleEntry,
    errors: &mut Vec<FieldError>,
) {
    let methods = req.methods.get_or_insert_with(MethodsUpdate::default);
    match methods.google {
        Some(google) if google != entry.enabled => errors.push(FieldError::new("providers", "conflict")),
        _ => methods.google = Some(entry.enabled),
    }
    let google = req.google.get_or_insert_with(GoogleUpdate::default);
    for (old, new) in [(&mut google.client_id, &entry.client_id), (&mut google.client_secret, &entry.client_secret)] {
        match (old.as_ref(), new) {
            (Some(o), Some(n)) if o != n => errors.push(FieldError::new("providers", "conflict")),
            (None, Some(n)) => *old = Some(n.clone()),
            _ => {}
        }
    }
}

/// A provider (a method, the Google client), the sender (address and mail server) or the sign-in
/// domain changes, or a new secret comes. Not the sign-up mode or the notifications.
fn changes_ways_in(current: &WorkspaceAuthRow, next: &WorkspaceAuthRow, new_secret: bool, slug_changes: bool) -> bool {
    new_secret
        || slug_changes
        || current.method_google != next.method_google
        || current.method_email_code != next.method_email_code
        || current.method_password != next.method_password
        || current.method_passkey != next.method_passkey
        || current.google_client_id != next.google_client_id
        || current.sender_from != next.sender_from
        || current.smtp_host != next.smtp_host
        || current.smtp_port != next.smtp_port
        || current.smtp_username != next.smtp_username
}

pub async fn put_workspace(
    state: &AppState,
    caller: &Caller,
    workspace_id: Uuid,
    mut req: WorkspaceAuthUpdate,
) -> AppResult<WorkspaceAuth> {
    let access = workspace_access(&state.db, &caller.principal, workspace_id).await?;
    access.require(Action::WorkspaceAuthWrite)?;
    ensure_ready(state)?;
    let audit = AuditCtx::from_caller(caller);
    let slug_request = req.slug.as_deref().map(str::trim).map(str::to_owned);
    if let Some(slug) = slug_request.as_deref()
        && !enduser::is_sign_in_label(slug)
    {
        return Err(AppError::field("slug", "invalid_format"));
    }
    // Asked before the transaction: it may have to wake the Workspace DB.
    let stored = repo::enduser::settings(&state.db, workspace_id).await?;
    let workspace = repo::workspaces::get(&state.db, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let slug_changes = slug_request.as_deref().is_some_and(|slug| slug != workspace.slug);
    if slug_changes
        && let Some(row) = stored.as_ref()
        && has_users(row)
    {
        return Err(AppError::issuer_in_use());
    }
    // Asked here as well, and only heeded below: the transaction holds a connection already.
    let recent = caller.recent(state).await;

    let mut tx = state.db.begin().await?;
    let workspace = repo::workspaces::lock(&mut tx, workspace_id).await?.ok_or_else(AppError::not_found)?;
    let current = repo::enduser::settings(&mut *tx, workspace_id)
        .await?
        .unwrap_or_else(|| WorkspaceAuthRow::defaults(workspace_id));
    let stored_providers = repo::enduser::providers(&mut *tx, workspace_id).await?;
    let stored_apps = repo::enduser::provider_apps(&mut *tx, workspace_id).await?;
    let mut planned = match req.providers.take() {
        Some(list) => {
            let mut errors = Vec::new();
            let planned = enduser_providers::plan(workspace_id, &stored_providers, &list, &mut errors);
            if let Some(google) = &planned.google {
                take_google_entry(&mut req, google, &mut errors);
            }
            if !errors.is_empty() {
                return Err(AppError::validation(errors));
            }
            Some(planned)
        }
        None => None,
    };
    let (mut row, google_secret, smtp_password) = apply_update(state, &current, &req)?;
    // What an app may ask counts too: `app_tokens` gives the provider's tokens away.
    let providers_change = planned.as_ref().is_some_and(|p| {
        let apps: Vec<&ProviderAppRow> = p.apps.iter().filter(|a| !a.is_default()).collect();
        !p.secrets.is_empty() || p.rows != stored_providers || apps != stored_apps.iter().collect::<Vec<_>>()
    });
    // The whole document comes each time: ask for a recent sign-in only when it really changes who
    // can sign in as the users (README "Recent sign-in").
    if providers_change
        || changes_ways_in(&current, &row, google_secret.is_some() || smtp_password.is_some(), slug_changes)
    {
        recent?;
    }
    if let Some(secret) = google_secret {
        let sealed =
            state.keyring.seal(secret.as_bytes(), Aad::AuthSecret { workspace_id, name: "google_client_secret" })?;
        row.google_secret_key_id = Some(sealed.key_id);
        row.google_secret_sealed = Some(sealed.blob);
    }
    if let Some(password) = smtp_password {
        let sealed =
            state.keyring.seal(password.as_bytes(), Aad::AuthSecret { workspace_id, name: "smtp_password" })?;
        row.smtp_password_key_id = Some(sealed.key_id);
        row.smtp_password_sealed = Some(sealed.blob);
    }
    let slug = match slug_request {
        Some(slug) if slug != workspace.slug => {
            match repo::enduser::set_slug(&mut *tx, workspace_id, &slug).await {
                Ok(()) => {}
                Err(err) if unique_violation(&err).is_some() => {
                    return Err(AppError::conflict(ErrorCode::NameTaken, "Another workspace uses this slug."));
                }
                Err(err) => return Err(err.into()),
            }
            slug
        }
        _ => workspace.slug.clone(),
    };
    if row.enabled && !enduser::is_sign_in_label(&slug) {
        // The workspace's own slug cannot be a sign-in host: send `slug`.
        return Err(AppError::field("slug", "invalid_format"));
    }
    repo::enduser::put_settings(&mut *tx, &row).await?;
    let (providers, apps) = match planned.as_mut() {
        Some(planned) => {
            enduser_providers::seal(state, workspace_id, planned)?;
            repo::enduser::put_providers(&mut tx, workspace_id, &planned.rows).await?;
            repo::enduser::put_provider_apps(&mut tx, workspace_id, &planned.apps).await?;
            planned.apps.retain(|a| !a.is_default());
            (std::mem::take(&mut planned.rows), std::mem::take(&mut planned.apps))
        }
        None => (stored_providers, stored_apps),
    };

    let mut effects = Effects::default();
    if row.enabled {
        let database_id = match repo::databases::lock_workspace_database(&mut tx, workspace_id).await? {
            Some(id) => id,
            None => {
                effects.kick = true;
                crate::service::databases::create_workspace_database_locked(&mut tx, state, &audit, workspace_id)
                    .await?
            }
        };
        if crate::service::databases::ensure_platform_credential(&mut tx, state, database_id).await? {
            effects.routes_changed = true;
        }
        effects.routes_changed |= effects.kick;
        for env in repo::enduser::addressed(&mut *tx, workspace_id, None).await? {
            let written = provision_environment(&mut tx, state, &env).await?;
            count_if_told(&mut tx, &state.keyring, env.project_id, env.environment_id, &written).await?;
        }
    }
    let provider_keys: Vec<Value> = providers.iter().map(|p| json!({ "key": p.key, "enabled": p.enabled })).collect();
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(workspace_id), "auth.settings_updated")
            .resource(Resource::new("workspace", workspace_id, &workspace.name))
            .meta(json!({
                "enabled": { "from": current.enabled, "to": row.enabled },
                "slug": slug,
                "signup": row.signup,
                "methods": Methods::of(&state.config, &row),
                "sender": if row.smtp_host.is_some() { "workspace" } else { "instance" },
                "google_client": row.google_client_id.is_some(),
                "providers": provider_keys,
            })),
    )
    .await?;
    // The sign-in host appears, moves or goes away with the HTTP routes.
    let sign_in_host_changed = current.enabled != row.enabled || (row.enabled && slug != workspace.slug);
    effects.commit(state, tx).await?;
    if sign_in_host_changed {
        crate::compute::routes::changed(state).await;
    }
    state.enduser.forget_workspace(workspace_id);
    state.enduser.forget_host(&workspace.slug);
    state.enduser.forget_host(&slug);
    let ready = readiness(state, workspace_id, row.enabled).await?;
    Ok(workspace_view(state, &slug, &row, (&providers, &apps), ready))
}

/// Hook (inside the environment-create transaction, also for a new
/// project's production environment): the managed variables.
pub async fn on_environment_created(
    conn: &mut PgConnection,
    state: &AppState,
    workspace_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
) -> AppResult<()> {
    let signs_in = state.config.auth_enabled() && repo::enduser::is_enabled(&mut *conn, workspace_id).await?;
    if !signs_in && !repo::sandboxes::for_apps(&mut *conn, project_id).await? {
        return Ok(());
    }
    for env in repo::enduser::addressed(&mut *conn, workspace_id, Some(environment_id)).await? {
        if signs_in {
            provision_environment(&mut *conn, state, &env).await?;
        } else {
            provision_calls(&mut *conn, state, &env).await?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ projects

#[derive(Debug, Serialize)]
pub struct Branding {
    pub app_name: String,
    pub accent: String,
    pub logo_url: Option<String>,
    pub terms_url: Option<String>,
    pub privacy_url: Option<String>,
}

impl Branding {
    pub fn of(row: &ProjectAuthRow) -> Self {
        Self {
            app_name: row.app_name.clone().unwrap_or_else(|| row.project_name.clone()),
            accent: row.accent.clone().unwrap_or_else(|| DEFAULT_ACCENT.to_owned()),
            logo_url: row.logo_url.clone(),
            terms_url: row.terms_url.clone(),
            privacy_url: row.privacy_url.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct OidcView {
    pub issuer: Option<String>,
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub automatic_redirect_uris: Vec<String>,
    pub post_logout_redirect_uris: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct ProjectAuth {
    pub project_id: Uuid,
    pub enabled: bool,
    pub login_url: Option<String>,
    pub api: ProjectApi,
    pub methods: Methods,
    pub disabled_methods: Vec<String>,
    pub branding: Branding,
    pub oidc: OidcView,
    pub users: UserCounts,
    /// The workspace's sign-in readiness (`WorkspaceAuth.state`), so the
    /// dashboard can skip the project's users and billing while preparing.
    pub state: Option<&'static str>,
    pub state_reason: Option<&'static str>,
    /// `WorkspaceAuth.unavailable`.
    pub unavailable: Option<Unavailable>,
    pub api_auth: ProjectApiAuth,
}

/// What an app gives supabase-js: `createClient(url, publishable_key)`.
#[derive(Debug, Serialize)]
pub struct ProjectApi {
    /// Production's API host; null while it is not served.
    pub url: Option<String>,
    pub publishable_key: String,
}

/// What the project's API host allows (auth.md "Phase A client calls (A4)").
#[derive(Debug, Serialize)]
pub struct ProjectApiAuth {
    /// `open`, `closed`, or null: the workspace's setting.
    pub signup: Option<String>,
    pub confirm_email: bool,
    pub anonymous: bool,
    pub manual_linking: bool,
    pub secure_password_change: bool,
    pub password_min_length: i32,
    pub email_link: Option<String>,
    pub passkeys: ProjectPasskeys,
}

impl ProjectApiAuth {
    fn of(row: &ProjectAuthRow, rp_ids: Option<Vec<String>>, stopped: Option<i64>) -> Self {
        Self {
            signup: row.signup.clone(),
            confirm_email: row.confirm_email,
            anonymous: row.anonymous,
            manual_linking: row.manual_linking,
            secure_password_change: row.secure_password_change,
            password_min_length: row.password_min_length,
            email_link: row.email_link.clone(),
            passkeys: ProjectPasskeys { enabled: row.passkeys, rp_id: row.passkeys_rp_id.clone(), rp_ids, stopped },
        }
    }
}

#[derive(Debug, Default, PartialEq, Deserialize)]
pub struct ProjectApiAuthUpdate {
    #[serde(default, deserialize_with = "double_option")]
    pub signup: Option<Option<String>>,
    pub confirm_email: Option<bool>,
    pub anonymous: Option<bool>,
    pub manual_linking: Option<bool>,
    pub secure_password_change: Option<bool>,
    pub password_min_length: Option<i32>,
    #[serde(default, deserialize_with = "double_option")]
    pub email_link: Option<Option<String>>,
    pub passkeys: Option<ProjectPasskeysUpdate>,
}

#[derive(Debug, Default, PartialEq, Deserialize)]
pub struct BrandingUpdate {
    pub app_name: Option<String>,
    pub accent: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    pub logo_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub terms_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "double_option")]
    pub privacy_url: Option<Option<String>>,
}

fn double_option<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(de).map(Some)
}

#[derive(Debug, Default, PartialEq, Deserialize)]
pub struct ProjectAuthUpdate {
    pub disabled_methods: Option<Vec<String>>,
    pub branding: Option<BrandingUpdate>,
    pub redirect_uris: Option<Vec<String>>,
    pub post_logout_redirect_uris: Option<Vec<String>>,
    pub api_auth: Option<ProjectApiAuthUpdate>,
}

impl ProjectAuthUpdate {
    /// The name that it asks for the passkeys.
    fn passkeys_name(&self) -> Option<&str> {
        self.api_auth.as_ref()?.passkeys.as_ref()?.rp_id.as_deref()
    }

    /// It asks for nothing else.
    fn only_passkeys_name(&self) -> bool {
        let passkeys = ProjectPasskeysUpdate { enabled: None, rp_id: self.passkeys_name().map(str::to_owned) };
        let api_auth = ProjectApiAuthUpdate { passkeys: Some(passkeys), ..Default::default() };
        *self == Self { api_auth: Some(api_auth), ..Self::default() }
    }
}

/// Applies `update` to `row`; `email_link` must be one of the redirect URIs
/// as they are after this request. The name of the passkeys is there already
/// ([`Renaming`]).
fn api_auth_update(row: &mut ProjectAuthRow, update: &ProjectApiAuthUpdate, errors: &mut Vec<FieldError>) {
    match update.signup.as_ref().map(Option::as_deref) {
        Some(Some(v @ ("open" | "closed"))) => row.signup = Some(v.to_owned()),
        Some(Some(_)) => errors.push(FieldError::new("api_auth.signup", "invalid_value")),
        Some(None) => row.signup = None,
        None => {}
    }
    for (value, slot) in [
        (update.confirm_email, &mut row.confirm_email),
        (update.anonymous, &mut row.anonymous),
        (update.manual_linking, &mut row.manual_linking),
        (update.secure_password_change, &mut row.secure_password_change),
    ] {
        if let Some(value) = value {
            *slot = value;
        }
    }
    if let Some(n) = update.password_min_length {
        if (10..=128).contains(&n) {
            row.password_min_length = n;
        } else {
            errors.push(FieldError::new("api_auth.password_min_length", "out_of_range"));
        }
    }
    match &update.email_link {
        Some(Some(link)) if row.redirect_uris.iter().any(|u| u == link) => row.email_link = Some(link.clone()),
        Some(Some(_)) => errors.push(FieldError::new("api_auth.email_link", "not_a_redirect_uri")),
        Some(None) => row.email_link = None,
        None => {}
    }
    if let Some(passkeys) = &update.passkeys {
        row.passkeys = passkeys.enabled.unwrap_or(row.passkeys);
        if row.passkeys && row.passkeys_rp_id.is_none() && passkeys.rp_id.is_none() {
            errors.push(FieldError::new(project_passkeys::NAME, "required"));
        }
    }
}

/// What the audit log keeps of a change of a project's settings.
pub(super) fn settings_told(row: &ProjectAuthRow, changed: &[&str], stopped: Option<i64>) -> Value {
    json!({
        "changed": changed,
        "redirect_uris": row.redirect_uris,
        "post_logout_redirect_uris": row.post_logout_redirect_uris,
        "disabled_methods": row.disabled_methods,
        "api_auth": ProjectApiAuth::of(row, None, stopped),
    })
}

/// `stopped`: as many passkeys were bound to the name that they had before this request.
async fn project_view(state: &AppState, row: &ProjectAuthRow, stopped: Option<i64>) -> AppResult<ProjectAuth> {
    let settings = repo::enduser::settings(&state.db, row.workspace_id)
        .await?
        .unwrap_or_else(|| WorkspaceAuthRow::defaults(row.workspace_id));
    let workspace = repo::workspaces::get(&state.db, row.workspace_id).await?.ok_or_else(AppError::not_found)?;
    let pages = settings.enabled.then(|| enduser::sign_in_url(&state.config, &workspace.slug)).flatten();
    let automatic = enduser::clients::automatic_uris(state, row).await?;
    let ready = readiness(state, row.workspace_id, settings.enabled).await?;
    let api_label = repo::data_api::api_label(&state.db, row.project_id).await?;
    let rp_ids = automatic.production().filter(|host| passkeys::bindable(host)).map(str::to_owned).collect();
    Ok(ProjectAuth {
        project_id: row.project_id,
        enabled: settings.enabled,
        login_url: pages.as_deref().map(|pages| enduser::project_login_url(pages, &row.project_ref)),
        api: ProjectApi {
            url: api_label.as_deref().and_then(|label| enduser::api_url(&state.config, label)),
            publishable_key: row.project_ref.clone(),
        },
        methods: Methods::of(&state.config, &settings).without(&row.disabled_methods),
        disabled_methods: row.disabled_methods.clone(),
        branding: Branding::of(row),
        oidc: OidcView {
            issuer: api_label.as_deref().and_then(|label| enduser::environment_issuer(&state.config, label, None)),
            client_id: row.project_ref.clone(),
            redirect_uris: row.redirect_uris.clone(),
            automatic_redirect_uris: automatic.redirect.into_iter().map(|u| u.uri).collect(),
            post_logout_redirect_uris: row.post_logout_redirect_uris.clone(),
        },
        users: UserCounts {
            total: row.users_total,
            new_7d: row.users_new_7d,
            active_7d: row.users_active_7d,
            banned: row.users_banned,
        },
        state: ready.state,
        state_reason: ready.reason,
        unavailable: ready.unavailable,
        api_auth: ProjectApiAuth::of(row, Some(rp_ids), stopped),
    })
}

pub async fn get_project(state: &AppState, caller: &Caller, project_id: Uuid) -> AppResult<ProjectAuth> {
    let (project, access) = project_access(state, caller, project_id).await?;
    access.require_in_project(Action::ProjectAuthRead, project.id)?;
    ensure_ready(state)?;
    let row = repo::enduser::project_settings(&state.db, project.id).await?.ok_or_else(AppError::not_found)?;
    project_view(state, &row, None).await
}

/// An https URL shown on the sign-in pages (logo, terms, privacy).
fn page_url(field: &str, value: &str, errors: &mut Vec<FieldError>) -> Option<String> {
    let ok = value.len() <= URI_MAX
        && url::Url::parse(value).is_ok_and(|u| {
            u.scheme() == "https" && u.host_str().is_some() && u.username().is_empty() && u.password().is_none()
        });
    if !ok {
        errors.push(FieldError::new(field, "invalid_format"));
        return None;
    }
    Some(value.to_owned())
}

fn uri_list(field: &str, values: &[String], errors: &mut Vec<FieldError>) -> Vec<String> {
    if values.len() > URIS_MAX {
        errors.push(FieldError::new(field, "too_many"));
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for (i, value) in values.iter().enumerate() {
        if !enduser::clients::is_registrable_uri(value) {
            errors.push(FieldError::new(format!("{field}[{i}]"), "invalid_format"));
        } else if !out.contains(value) {
            out.push(value.clone());
        }
    }
    out
}

pub async fn patch_project(
    state: &AppState,
    caller: &Caller,
    project_id: Uuid,
    req: ProjectAuthUpdate,
) -> AppResult<Outcome<ProjectAuth>> {
    let (project, access) = project_access(state, caller, project_id).await?;
    // Where production users are sent, and who may get in through the API,
    // are production settings (admin+).
    let action = if req.redirect_uris.is_some() || req.post_logout_redirect_uris.is_some() || req.api_auth.is_some() {
        Action::ProjectAuthWriteProduction
    } else {
        Action::ProjectAuthWrite
    };
    access.require_in_project(action, project.id)?;
    ensure_ready(state)?;
    let audit = AuditCtx::from_caller(caller);
    let mut errors = Vec::new();
    // Another name stops the passkeys that there are.
    let renaming = match req.passkeys_name() {
        Some(name) => Renaming::of(state, &project, name, &mut errors).await?,
        None => None,
    };
    if let Some(renaming) = renaming.as_ref().filter(|renaming| renaming.stopped > 0) {
        if access.is_token() {
            if !req.only_passkeys_name() {
                return Err(AppError::field(project_passkeys::NAME, "not_alone"));
            }
            let approval = renaming.hold(state, caller, &project).await?;
            return Ok(Outcome::HeldForApproval(Box::new(approval)));
        }
        caller.recent(state).await?;
    }
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let mut row = repo::enduser::project_settings(&mut *tx, project.id).await?.ok_or_else(AppError::not_found)?;
    let mut changed = Vec::new();
    if let Some(disabled) = &req.disabled_methods {
        // The methods, and any provider's key (auth.md "Sign-in providers": a project
        // turns a provider off for itself, never on).
        let mut list: Vec<String> = Vec::new();
        for (i, name) in disabled.iter().take(LIST_MAX).enumerate() {
            let parsed = Method::parse(name)
                .map(|m| m.as_str())
                .or_else(|| crate::enduser::providers::is_key(name).then_some(name.as_str()));
            match parsed {
                Some(key) if !list.iter().any(|m| m == key) => list.push(key.to_owned()),
                Some(_) => {}
                None => errors.push(FieldError::new(format!("disabled_methods[{i}]"), "invalid_value")),
            }
        }
        if disabled.len() > LIST_MAX {
            errors.push(FieldError::new("disabled_methods", "too_long"));
        }
        let settings = repo::enduser::settings(&mut *tx, project.workspace_id).await?;
        let providers = repo::enduser::providers(&mut *tx, project.workspace_id).await?;
        // A provider still shown: on, with a client, and not in the list.
        let provider_left =
            providers.iter().any(|p| p.enabled && p.client_id.is_some() && p.key != "google" && !list.contains(&p.key));
        if let Some(settings) = settings
            && settings.enabled
            && !Methods::of(&state.config, &settings).without(&list).any()
            && !provider_left
        {
            // The project would have no way to sign in.
            errors.push(FieldError::new("disabled_methods", "last_method"));
        }
        row.disabled_methods = list;
        changed.push("disabled_methods");
    }
    if let Some(branding) = &req.branding {
        if let Some(name) = branding.app_name.as_deref().map(str::trim) {
            if name.is_empty() || name.chars().count() > 60 || !no_control(name) {
                errors.push(FieldError::new("branding.app_name", "invalid_format"));
            } else {
                row.app_name = Some(name.to_owned());
            }
        }
        if let Some(accent) = branding.accent.as_deref() {
            if is_accent(accent) {
                row.accent = Some(accent.to_ascii_lowercase());
            } else {
                errors.push(FieldError::new("branding.accent", "invalid_format"));
            }
        }
        for (field, value, slot) in [
            ("branding.logo_url", &branding.logo_url, &mut row.logo_url),
            ("branding.terms_url", &branding.terms_url, &mut row.terms_url),
            ("branding.privacy_url", &branding.privacy_url, &mut row.privacy_url),
        ] {
            match value {
                Some(Some(url)) => *slot = page_url(field, url, &mut errors),
                Some(None) => *slot = None,
                None => {}
            }
        }
        changed.push("branding");
    }
    if let Some(uris) = &req.redirect_uris {
        row.redirect_uris = uri_list("redirect_uris", uris, &mut errors);
        changed.push("redirect_uris");
    }
    if let Some(uris) = &req.post_logout_redirect_uris {
        row.post_logout_redirect_uris = uri_list("post_logout_redirect_uris", uris, &mut errors);
        changed.push("post_logout_redirect_uris");
    }
    if let Some(update) = &req.api_auth {
        if let Some(renaming) = &renaming {
            renaming.apply(&mut row)?;
        }
        api_auth_update(&mut row, update, &mut errors);
        changed.push("api_auth");
    } else if row.email_link.as_ref().is_some_and(|link| !row.redirect_uris.contains(link)) {
        // The redirect URIs changed: the mailed links' address must stay one of them.
        errors.push(FieldError::new("redirect_uris", "email_link_removed"));
    }
    if !errors.is_empty() {
        return Err(AppError::validation(errors));
    }
    let stopped = renaming.and_then(|renaming| renaming.from.map(|_| renaming.stopped));
    repo::enduser::put_project_settings(&mut *tx, &row).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(project.workspace_id), "auth.settings_updated")
            .resource(Resource::new("project", project.id, &project.name))
            .project(project.id)
            .meta(settings_told(&row, &changed, stopped)),
    )
    .await?;
    tx.commit().await?;
    state.enduser.forget_workspace(project.workspace_id);
    project_view(state, &row, stopped).await.map(Outcome::Applied)
}

// ------------------------------------------------------------------ secret keys

#[derive(Debug, Serialize)]
pub struct RotatedSecretKey {
    pub secret_key: String,
    #[serde(with = "crate::domain::rfc3339::option")]
    pub previous_valid_until: Option<OffsetDateTime>,
}

pub async fn rotate_secret_key(state: &AppState, caller: &Caller, environment_id: Uuid) -> AppResult<RotatedSecretKey> {
    let (env, access) = environment_access(state, caller, environment_id).await?;
    access.require_in_project(Action::AuthSecretKeyRotate, env.project_id)?;
    let audit = AuditCtx::from_caller(caller);
    let mut tx = state.db.begin().await?;
    repo::projects::lock(&mut tx, env.project_id).await?.ok_or_else(AppError::not_found)?;
    // The key of a project whose own code makes sandboxes is one without sign-in as well.
    if !repo::sandboxes::for_apps(&mut *tx, env.project_id).await? {
        ensure_ready(state)?;
        if !repo::enduser::is_enabled(&mut *tx, env.workspace_id).await? {
            return Err(AppError::auth_disabled());
        }
    }
    let until = OffsetDateTime::now_utc() + SECRET_KEY_OVERLAP;
    let previous_valid_until = repo::enduser::expire_secret_key(&mut tx, env.id, until).await?;
    let secret_key = issue_secret_key(&mut tx, state, env.workspace_id, env.project_id, env.id).await?;
    repo::audit::insert(
        &mut *tx,
        &audit
            .event(Some(env.workspace_id), "auth.secret_key_rotated")
            .resource(Resource::new("environment", env.id, &env.name))
            .project(env.project_id)
            .meta(json!({ "previous_valid_until": previous_valid_until.map(|t| t.unix_timestamp()) })),
    )
    .await?;
    // The environment's services read the old key until they restart.
    Effects { restart: vec![env.id], ..Effects::default() }.commit(state, tx).await?;
    Ok(RotatedSecretKey { secret_key, previous_valid_until })
}
