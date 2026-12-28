//! The import's report (migration.md, `ImportReport` in openapi.yaml):
//! what was read, what was written, and everything that was not carried
//! over with a reason. Lists are capped so the stored JSON stays small.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::imports::FollowState;

/// Entries kept per list (tables, failures, policies, variables …).
pub const LIST_MAX: usize = 1_000;
/// Characters kept of one server message or definition in the report.
pub const TEXT_MAX: usize = 300;
/// Names kept in one entry of a list (the tables that call a function).
pub const NAMES_MAX: usize = 20;

pub fn clip(text: &str) -> String {
    if text.chars().count() <= TEXT_MAX {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(TEXT_MAX - 1).collect();
    out.push('…');
    out
}

/// Pushes onto a capped list; sets `truncated` when full.
pub fn push<T>(list: &mut Vec<T>, truncated: &mut bool, item: T) {
    if list.len() < LIST_MAX {
        list.push(item);
    } else {
        *truncated = true;
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Report {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<DatabaseReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vercel: Option<VercelReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome: Option<super::biome::BiomeReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Verification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutover: Option<CutoverReport>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DatabaseReport {
    pub schemas: Vec<String>,
    pub tables: Vec<TableReport>,
    /// Restored objects per kind.
    pub objects: BTreeMap<String, u64>,
    pub extensions: Vec<ExtensionReport>,
    pub rls: RlsReport,
    /// Where a request may take longer at the source. Nothing while the project's Data API is off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub time_limits: Vec<LongerLimit>,
    pub roles: Vec<RoleReport>,
    /// What came and does not work here without a change.
    #[serde(default)]
    pub unmet: Vec<Unmet>,
    pub skipped: Vec<Skipped>,
    pub failed: Vec<Failed>,
    #[serde(default)]
    pub truncated: bool,
    /// The restore committed (a job taken over skips it).
    #[serde(default)]
    pub restored: bool,
    /// Stored just before the commit: a job taken over that finds the
    /// tables knows the commit went through and keeps these counts instead
    /// of restoring twice.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub committing: bool,
}

impl DatabaseReport {
    pub fn skip(&mut self, kind: &str, name: impl Into<String>, reason: impl Into<String>) {
        let item = Skipped { kind: kind.to_owned(), name: name.into(), reason: reason.into() };
        push(&mut self.skipped, &mut self.truncated, item);
    }

    pub fn fail(&mut self, kind: &str, name: impl Into<String>, error: &str) {
        let item = Failed { kind: kind.to_owned(), name: name.into(), error: clip(error) };
        push(&mut self.failed, &mut self.truncated, item);
    }

    pub fn count(&mut self, kind: &str) {
        *self.objects.entry(kind.to_owned()).or_default() += 1;
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TableReport {
    pub schema: String,
    pub name: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_read: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionReport {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub status: String,
    #[serde(default)]
    pub supabase: bool,
}

/// How long a request may take at the source, where it is longer than here ([`super::limits`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LongerLimit {
    /// `role`, or `function` for one with a limit of its own.
    pub kind: String,
    pub name: String,
    /// `None`: as long as it likes.
    pub source_ms: Option<u64>,
    pub here_ms: u64,
}

/// The rules for visitors (migration.md): how they are at the source, and what came of them.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RlsReport {
    pub lost: Lost,
    /// They came over. Not while the project's Data API is off: then they are only listed.
    pub carried: bool,
    /// The schemas that the Data API exposed at the restore, or would expose.
    pub exposed: Vec<String>,
    pub tables: Vec<String>,
    pub forced: Vec<String>,
    /// All of them, however many the list below holds.
    pub policy_counts: PolicyCounts,
    pub policies: Vec<Policy>,
    pub closed: Vec<Closed>,
    pub waiting: Vec<Waiting>,
    pub functions: Vec<VisitorFunction>,
    pub schemas_closed: Vec<String>,
    /// What came and is closed to the app's own server (`service_role`), in whole or in part.
    pub server: Vec<ServerClosed>,
}

/// What visitors reached at the source and do not reach here, and how many the app's own server does not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lost {
    pub tables: u64,
    pub functions: u64,
    pub server: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyCounts {
    pub total: u64,
    pub created: u64,
    pub failed: u64,
    pub not_needed: u64,
}

/// A table or view that visitors reached at the source and that is closed to them here, in whole or in part.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Closed {
    pub schema: String,
    pub name: String,
    pub kind: String,
    pub reason: String,
    /// What each could do there.
    pub anon: Vec<String>,
    pub authenticated: Vec<String>,
    /// The SQL that opens it as it was.
    pub open_with: Option<String>,
}

/// A table or view that is open and answers with an error until what it needs is open too.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Waiting {
    pub schema: String,
    pub name: String,
    pub needs: Vec<String>,
}

/// A function that visitors could call at the source.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VisitorFunction {
    pub schema: String,
    pub name: String,
    pub signature: String,
    /// `on` or `off`.
    pub state: String,
    pub reason: Option<String>,
    pub security_definer: bool,
    pub used_by: Vec<String>,
    pub open_with: Option<String>,
}

/// Something that came and that the app's own server may use less than at the source.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerClosed {
    /// `schema.name`, a function's with the types of its arguments.
    pub name: String,
    pub kind: String,
    pub reason: String,
    /// What it could do there and cannot here.
    pub privileges: Vec<String>,
}

/// `2 tables`, `1 function`, `15 policies`.
fn counted(n: u64, one: &str, more: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {more}") }
}

impl RlsReport {
    fn losses(&self) -> Vec<String> {
        [(self.lost.tables, "table", "tables"), (self.lost.functions, "function", "functions")]
            .into_iter()
            .filter(|(n, ..)| *n > 0)
            .map(|(n, one, more)| counted(n, one, more))
            .collect()
    }

    /// What stands behind the visitors' losses, where there is some: `; closed to the app's own server: 1; 14 of 15
    /// policies`.
    fn rest_told(&self) -> String {
        let mut told = String::new();
        if self.lost.server > 0 {
            told.push_str(&format!("; closed to the app's own server: {}", self.lost.server));
        }
        let counts = self.policy_counts;
        let of = counts.created + counts.failed;
        if of > 0 {
            told.push_str(&format!("; {} of {}", counts.created, counted(of, "policy", "policies")));
        }
        told
    }

    /// What visitors lose, for whoever approves the cutover.
    pub fn told(&self) -> String {
        let lost = self.losses();
        let lost = if lost.is_empty() { "nothing".to_owned() } else { lost.join(", ") };
        format!("closed here, reached by visitors at the source: {lost}{}", self.rest_told())
    }

    /// The check `rls`: its status and its detail, which begins with what visitors lose.
    pub fn check(&self) -> (&'static str, String) {
        let lost = self.losses();
        let said = if lost.is_empty() {
            "nothing that visitors reached at the source is closed here".to_owned()
        } else {
            let are = if self.lost.tables + self.lost.functions == 1 { "is" } else { "are" };
            format!("{} that visitors reached at the source {are} closed here", lost.join(" and "))
        };
        let left = self.policy_counts.total > 0 || !self.tables.is_empty();
        if !self.carried && (left || !lost.is_empty()) {
            let left = match self.policy_counts.total {
                _ if !left => String::new(),
                0 => ", so row level security did not come".to_owned(),
                n => format!(", so {} and row level security did not come", counted(n, "policy", "policies")),
            };
            return (
                "warning",
                format!("{said}. The project's Data API is off{left}: switch it on, then import again"),
            );
        }
        let clean = self.lost == Lost::default() && self.policy_counts.failed == 0;
        (if clean { "passed" } else { "warning" }, format!("{said}{}", self.rest_told()))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Policy {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub command: String,
    pub permissive: bool,
    pub roles: Vec<String>,
    pub using: Option<String>,
    pub with_check: Option<String>,
    /// `created`, `failed` or `not_needed`, once the rules came over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoleReport {
    pub source: String,
    pub mapped_to: String,
    pub grants: u64,
}

/// Something that came and does not work here without a change, although no statement failed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Unmet {
    /// `auth_trigger` (a trigger on `auth.users`, which nothing would call here), `function`, or `realtime_off` (while
    /// the project has Realtime off: the publication with the tables whose changes nobody hears of, or
    /// `realtime.messages`, whose policies let nobody into a channel).
    pub kind: String,
    pub name: String,
    /// The function that the trigger called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calls: Option<String>,
    /// What is not here; the tables of `realtime_off`.
    pub names: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Skipped {
    pub kind: String,
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Failed {
    pub kind: String,
    pub name: String,
    pub error: String,
}

/// The source's users, counted ([`super::users`]). Providers have the names of the source.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AuthReport {
    pub users: u64,
    /// Who comes.
    pub importable: u64,
    pub with_password: u64,
    /// Users with a login of each provider, whether it comes or not.
    pub providers: BTreeMap<String, u64>,
    /// Logins that come, and those that do not because the provider is not one of ours.
    pub logins: BTreeMap<String, u64>,
    pub unsupported_providers: BTreeMap<String, u64>,
    pub skipped: BTreeMap<String, u64>,
    pub unsupported_hash: u64,
    /// Who does not come, without those whom the source had deleted: the rows that name them belong to nobody here.
    pub not_imported: u64,
    /// Who has an account in the project already: it stays as it is.
    pub existing: u64,
    /// Whose address or number an account of somebody else in the project has: they do not come.
    pub address_taken: u64,
    /// Some of these addresses, for who may read the project's users, until the import ends.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taken_addresses: Vec<String>,
    /// Logins that belong to an account of the project already, and stay there.
    pub login_taken: u64,
    /// The Workspace DB did not answer: what the project has already is not in this report.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub not_compared: bool,
    /// Come without password and login: who confirmed nothing at the source, who signed in there with a SAML provider,
    /// and of whose second steps none can come along.
    pub unconfirmed: u64,
    pub sso: u64,
    pub second_step_left: u64,
    /// Who had a second step, and how many of these stay behind beside one that comes.
    pub with_second_step: u64,
    pub factors_left: u64,
    /// The source dates their address without a proof: password and login come, and end when somebody proves it here.
    pub confirmed_without_proof: u64,
    /// Who comes with a passkey, and how many of these stay behind.
    pub with_passkey: u64,
    pub passkeys_left: u64,
    /// The import's role may not read who has a passkey.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub passkeys_unread: bool,
    pub anonymous: u64,
    pub open_invitations: u64,
    /// Who comes with a phone number, who has nothing but that, and whose number is not one.
    pub phones: u64,
    pub only_phone: u64,
    pub phone_left: u64,
    /// Without their `user_metadata` (over 256 KiB), and with more of it than a user may write here (16 KiB).
    pub user_metadata_left: u64,
    pub user_metadata_long: u64,
    /// Without their `app_metadata` (over 1 KiB): closed, because something may be missing now that kept them out.
    pub app_metadata_left: u64,
    /// Some of these accounts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub closed_users: Vec<Uuid>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub providers_to_set_up: Vec<ProviderToSetUp>,
    /// The API host that the project gets, where the source has a name to keep.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_host: Option<ApiHost>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions: Option<SessionsReport>,
}

/// The sessions of those who come ([`super::sessions`]).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SessionsReport {
    /// Who has a session that comes, and how many of these there are.
    pub users: u64,
    pub importable: u64,
    /// Sessions that stay behind: of other apps to which the source signs its users in (`other_apps`), older ones than
    /// an account or an import brings along ([`super::sessions::Limits`], `too_many`), opened without the second step
    /// of a user whose second step cannot come (`second_step`), whose key the source encrypted (`encrypted`), and
    /// tokens from before the source had sessions (`older`).
    pub left: BTreeMap<String, u64>,
    /// The import's role may not read them, or the source is from before it had any: none comes.
    pub unread: bool,
}

/// The name of a project's API host from the source on (auth.md "The label of a project moved from Supabase"):
/// supabase-js keeps a session in the browser under the first label of the address that the app calls.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiHost {
    pub label: String,
    pub url: String,
    /// `free` (comes with the cutover), `set` (the project has it), `taken` (another project of this server has it) or
    /// `in_use` (the project has accounts, whose tokens name the host that it has).
    pub state: String,
}

/// A provider of the source's users that the workspace has not switched on.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderToSetUp {
    pub provider: String,
    /// The callback to add at the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback: Option<String>,
}

/// `a 3, b 1`.
fn listed<'a>(counts: impl IntoIterator<Item = (&'a String, &'a u64)>) -> String {
    counts.into_iter().map(|(name, n)| format!("{name} {n}")).collect::<Vec<_>>().join(", ")
}

impl AuthReport {
    /// What does not come, or comes with less, one sentence each: the check `users` before the cutover, and nobody
    /// hears it only afterwards.
    pub fn told(&self) -> Vec<String> {
        let mut told = Vec::new();
        let reasons = listed(self.skipped.iter().filter(|(why, _)| *why != "deleted"));
        if !reasons.is_empty() {
            told.push(format!("skipped: {reasons}"));
        }
        let mut say = |n: u64, text: &str| {
            if n > 0 {
                told.push(format!("{n} {text}"));
            }
        };
        say(
            self.not_imported,
            "do not come: rows of the project that name them belong to nobody afterwards (auth.uid())",
        );
        say(
            self.address_taken,
            "of these because an account of the project has their address or number already: delete that account \
             before the cutover, which looks again, and they come",
        );
        say(self.existing, "have an account in the project already, which stays as it is");
        say(self.login_taken, "logins belong to another account of the project and stay there");
        say(self.unsupported_hash, "come without their password: its hash is not bcrypt or Argon2id of a usual cost");
        say(
            self.second_step_left,
            "have a second step that cannot come along (a phone number, a security key, or a secret that the source \
             encrypted): they come without password and login, and sign in with a mailed code or set a password by \
             mail",
        );
        say(
            self.factors_left,
            "second steps stay behind, of users whose authenticator comes along (phone numbers, security keys, \
             recovery codes)",
        );
        say(
            self.with_passkey,
            "come with passkeys. These open the app once the project has passkeys on, for the name that they had at \
             the source: its settings say it (the relying party's id), its database does not",
        );
        say(
            self.passkeys_left,
            "passkeys stay behind: of users who come without password and login, more than ten of a user, or with a \
             key that cannot be read",
        );
        say(
            self.unconfirmed,
            "never confirmed their address or number: they come without password and login, and a mailed code opens \
             the account",
        );
        say(self.sso, "signed in with a SAML provider of the source: they come without password and login");
        say(
            self.confirmed_without_proof,
            "have a confirmed address and no mail or provider that proved it: they keep password and logins until \
             somebody proves the address here",
        );
        say(self.open_invitations, "are invited and have not answered: the link in their mail opens nothing here");
        say(self.anonymous, "are anonymous: a browser that has their session opens the account, and nothing else does");
        say(
            self.only_phone,
            "have only a phone number, which opens nothing here: the account is theirs as long as they stay signed in",
        );
        say(self.phone_left, "come without their phone number, which is not one of 6 to 15 digits");
        say(self.user_metadata_left, "come without their user_metadata, which is over 256 KiB");
        say(
            self.user_metadata_long,
            "have more than 16 KiB of user_metadata: it comes whole, and can only get smaller",
        );
        if !self.unsupported_providers.is_empty() {
            told.push(format!("logins that do not come: {}", listed(&self.unsupported_providers)));
        }
        if !self.providers_to_set_up.is_empty() {
            let names: Vec<&str> = self.providers_to_set_up.iter().map(|p| p.provider.as_str()).collect();
            told.push(format!(
                "to switch on before the cutover, with the client id that the source has: {}",
                names.join(", ")
            ));
        }
        if self.passkeys_unread {
            told.push(
                "how many have passkeys is not known, because the source's role may not read them: they do not come \
                 along"
                    .to_owned(),
            );
        }
        if self.not_compared {
            told.push("the project's own users could not be looked at: import again when sign-in is ready".to_owned());
        }
        told
    }

    /// Who stays signed in, and what the app has to do for it: the check `sessions`.
    pub fn signed_in(&self) -> (&'static str, String) {
        let none = SessionsReport { unread: true, ..SessionsReport::default() };
        let sessions = self.sessions.as_ref().unwrap_or(&none);
        if sessions.unread {
            let text = "everybody signs in again: the source's role may not read its sessions and refresh tokens, or \
                        the source is from before it had sessions (August 2022).";
            return ("warning", text.to_owned());
        }
        let mut told = Vec::new();
        for (why, text) in [
            ("too_many", "stay behind: only the newest 200 of an account come, and the newest 1000000 of all"),
            (
                "second_step",
                "stay behind: they were opened without the second step of a user whose second step cannot come along",
            ),
            ("encrypted", "stay behind: the source encrypted the key of their tokens"),
            ("other_apps", "stay behind that other apps have, to which the source signs its users in"),
            ("older", "stay behind that nobody used since the source has sessions (August 2022)"),
        ] {
            if let Some(n) = sessions.left.get(why).filter(|n| **n > 0) {
                told.push(format!("{n} {text}"));
            }
        }
        if self.existing > 0 {
            told.push(format!("none comes of the {} who have an account in the project already", self.existing));
        }
        let whole = told.is_empty();
        let comes = format!("{} sessions of {} users come along", sessions.importable, sessions.users);
        if sessions.importable == 0 {
            told.insert(0, comes);
            return (if whole { "passed" } else { "warning" }, format!("{}.", told.join(". ")));
        }
        told.insert(0, format!("{comes}, and each opens once with the refresh token that the browser has"));
        let (found, address) = self.found_again();
        told.push(address);
        if self.with_second_step > self.second_step_left {
            told.push("Whoever has a second step passes it once more".to_owned());
        }
        told.push(
            "A browser that comes back within an hour still has an access token of the source: where getUser() answers \
             403 the app calls refreshSession(). A page that stays open with the app's old code can sign its whole \
             browser out: let open pages load again when the app moves"
                .to_owned(),
        );
        told.push(
            "What the source's dashboard sets for sessions (a time box, an end without use, one session for each \
             user) is not known here and does not go on"
                .to_owned(),
        );
        told.push(
            "For up to 24 hours after the cutover the import looks at the source once a minute, and keeps the \
             connection sealed for that: a session that nobody has used here yet gets the token that its browser has \
             there by then, and ends when somebody signs out there, is banned or deleted. The connection is erased \
             before that when no session waits any more, when the source has not answered for ten minutes, or when \
             you say so (DELETE /v1/imports/<id>/source). Do not empty the source meanwhile, pause it"
                .to_owned(),
        );
        (if whole { found } else { "warning" }, format!("{}.", told.join(". ")))
    }

    /// Whether browsers find the sessions that they have, and what the app has to do for it.
    fn found_again(&self) -> (&'static str, String) {
        let key = |label: &str| format!("auth: {{ storageKey: 'sb-{label}-auth-token' }}");
        match &self.api_host {
            Some(ApiHost { url, state, .. }) if matches!(state.as_str(), "free" | "set") => (
                "passed",
                format!(
                    "The project's API host becomes {url}, so browsers look for their session under the same name as \
                     before. An app that called the source under a domain of its own creates its client with {}",
                    key("<first part of that domain>")
                ),
            ),
            Some(ApiHost { label, state, .. }) => {
                let why = if state == "taken" {
                    "Another project of this server has the source's name"
                } else {
                    "The project has accounts already, so its API host keeps its name"
                };
                ("warning", format!("{why}: browsers find their session only when the app has {}", key(label)))
            }
            None => (
                "warning",
                format!(
                    "The source does not say under which address the app called it: browsers find their session only \
                     when the app has {}",
                    key("<first part of that address's host>")
                ),
            ),
        }
    }

    /// What it means that accounts come without their `app_metadata`, and the ways out.
    pub fn closed(&self) -> Option<String> {
        if self.app_metadata_left == 0 {
            return None;
        }
        let ids: Vec<String> = self.closed_users.iter().map(Uuid::to_string).collect();
        let more = self.app_metadata_left.saturating_sub(ids.len() as u64);
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        Some(format!(
            "{} have more than 1 KiB of app_metadata. A policy may ask for something that has to be missing there, so \
             without it an account could do more than before: they come closed, and nobody signs in to them. Make it \
             smaller at the source before the cutover, or open each account afterwards with updateUserById, a new \
             app_metadata and ban_duration 'none': {}{more}",
            self.app_metadata_left,
            ids.join(", "),
        ))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VercelReport {
    pub project: Value,
    pub service: Value,
    pub variables: Vec<VariableReport>,
    pub domains: Vec<DomainReport>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VariableReport {
    pub key: String,
    pub targets: Vec<String>,
    pub status: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainReport {
    pub name: String,
    pub redirect: Option<String>,
    pub status: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Verification {
    pub passed: bool,
    pub checks: Vec<Check>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}

/// The looks at the source after the cutover ([`super::follow`]): `cutover.sessions.looks`.
#[derive(Debug, Serialize)]
pub struct Looks {
    /// The connection to the source is kept sealed until then at the latest, or was erased then.
    #[serde(with = "time::serde::rfc3339::option")]
    source_kept_until: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    source_erased_at: Option<OffsetDateTime>,
    /// What ended the looks: `done` (no session waits any more), `time` (the 24 hours), `source` (it did not answer for
    /// ten minutes), `admin`, or `recovery` (this server came back from a backup, which does not hold the connection:
    /// [`crate::repo::imports::follows_lost`]).
    ended_by: Option<&'static str>,
    /// The source has not answered since.
    #[serde(with = "time::serde::rfc3339::option")]
    silent_since: Option<OffsetDateTime>,
    /// Sessions that got a newer token, and that ended at the source before anybody used them here.
    renewed: i64,
    ended: i64,
}

impl Looks {
    /// `ended`: when the looks ended, and by what.
    pub fn new(state: &FollowState, ended: Option<(OffsetDateTime, &'static str)>) -> Self {
        Self {
            source_kept_until: ended.is_none().then_some(state.until),
            source_erased_at: ended.map(|(at, _)| at),
            ended_by: ended.map(|(_, by)| by),
            silent_since: state.silent_since,
            renewed: state.renewed,
            ended: state.ended,
        }
    }
}

/// The accounts of a cutover that ended without its database.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct TakenBack {
    /// How many are gone again.
    pub accounts: u64,
    /// Those that an import wrote and the project still has: somebody used or changed them here.
    pub still_here: u64,
}

/// Steps of a cutover already done (a retried job skips them).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CutoverReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_host: Option<ApiHost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub users: Option<Value>,
    /// Accounts may be there that `users` does not count yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub writing_users: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_back: Option<TakenBack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variables: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<Value>,
    /// Between the step `sessions` and the end of the cutover: the token of the source after which the looks at it
    /// begin ([`super::follow`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub follow_after: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub biome_users: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consents: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<Value>,
}

impl CutoverReport {
    /// The database is restored and committed. Without `committing` next to its counts, that is: with it nobody knows yet.
    pub fn database_done(&self) -> bool {
        self.database.as_ref().is_some_and(|done| done.get("committing").is_none())
    }

    /// Accounts are there, or some may be, and nothing says that their rows are.
    pub fn accounts_alone(&self) -> bool {
        !self.database_done() && (self.writing_users || self.users.is_some())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Nothing is dropped without a word before the cutover: a count that is added later has to have its sentence too.
    #[test]
    fn what_visitors_lose_comes_first() {
        let mut rls = RlsReport { carried: true, ..RlsReport::default() };
        assert_eq!(rls.check(), ("passed", "nothing that visitors reached at the source is closed here".to_owned()));
        assert_eq!(rls.told(), "closed here, reached by visitors at the source: nothing");
        rls.policy_counts = PolicyCounts { total: 16, created: 14, failed: 1, not_needed: 1 };
        rls.lost = Lost { tables: 2, functions: 3, server: 0 };
        let said = "2 tables and 3 functions that visitors reached at the source are closed here; 14 of 15 policies";
        assert_eq!(rls.check(), ("warning", said.to_owned()));
        let said = "closed here, reached by visitors at the source: 2 tables, 3 functions; 14 of 15 policies";
        assert_eq!(rls.told(), said);
        rls.lost = Lost { functions: 1, ..Lost::default() };
        rls.policy_counts = PolicyCounts { total: 1, created: 1, ..PolicyCounts::default() };
        let said = "1 function that visitors reached at the source is closed here; 1 of 1 policy";
        assert_eq!(rls.check(), ("warning", said.to_owned()));
        // The app's own server stands behind them, and is a warning by itself.
        rls.lost = Lost { server: 2, ..Lost::default() };
        let said = "nothing that visitors reached at the source is closed here; closed to the app's own server: 2; 1 of 1 policy";
        assert_eq!(rls.check(), ("warning", said.to_owned()));
        let said =
            "closed here, reached by visitors at the source: nothing; closed to the app's own server: 2; 1 of 1 policy";
        assert_eq!(rls.told(), said);
        // Every policy came and nothing is closed; one that failed is a warning also when nothing is closed for it.
        rls.lost = Lost::default();
        assert_eq!(rls.check().0, "passed");
        rls.policy_counts = PolicyCounts { total: 1, failed: 1, ..PolicyCounts::default() };
        assert_eq!(rls.check().0, "warning");
        // The Data API is off: nothing came, and what to do stands there.
        rls = RlsReport { policy_counts: PolicyCounts { total: 1, ..PolicyCounts::default() }, ..RlsReport::default() };
        rls.lost.tables = 1;
        let said = "1 table that visitors reached at the source is closed here. The project's Data API is off, so 1 policy \
                    and row level security did not come: switch it on, then import again";
        assert_eq!(rls.check(), ("warning", said.to_owned()));
        assert_eq!(RlsReport::default().check().0, "passed", "a source without visitors");
        // A report of an import that knew nothing of all this.
        let old: RlsReport = serde_json::from_value(json!({ "tables": ["public.a"], "policies": [] })).unwrap();
        assert!(!old.carried && old.check().0 == "warning");
    }

    #[test]
    fn whatever_comes_with_less_is_told() {
        let clean = AuthReport::default();
        assert!(clean.told().is_empty() && clean.closed().is_none());
        let whole = ["users", "importable", "with_password", "with_second_step", "providers", "logins", "phones"];
        let fields = serde_json::to_value(&clean).unwrap();
        let mut told = 0;
        for (name, value) in fields.as_object().unwrap().iter().filter(|(name, _)| !whole.contains(&name.as_str())) {
            let one = if value.is_object() { json!({ "some": 1 }) } else { json!(1) };
            let report: AuthReport = serde_json::from_value(json!({ name: one })).unwrap();
            assert!(!report.told().is_empty() || report.closed().is_some(), "{name} has no sentence");
            told += 1;
        }
        assert!(told >= 19, "{told}");
        let deleted: AuthReport = serde_json::from_value(json!({ "skipped": { "deleted": 3 } })).unwrap();
        assert!(deleted.told().is_empty(), "who was deleted there is missed by nobody");
        assert_eq!(AuthReport { not_compared: true, ..clean.clone() }.told().len(), 1);
        assert_eq!(AuthReport { passkeys_unread: true, ..clean }.told().len(), 1);
    }

    #[test]
    fn an_app_is_told_how_browsers_find_their_session() {
        let label = "abcdefghijklmnopqrst";
        let sessions = SessionsReport { users: 2, importable: 3, ..SessionsReport::default() };
        let said = |state: Option<&str>| {
            let host = |state: &str| ApiHost {
                label: label.to_owned(),
                url: format!("https://{label}.apps.example.com"),
                state: state.to_owned(),
            };
            let sessions = Some(sessions.clone());
            let (status, text) =
                AuthReport { api_host: state.map(host), sessions, ..AuthReport::default() }.signed_in();
            assert!(text.starts_with("3 sessions of 2 users come along"), "{text}");
            assert!(text.contains("refreshSession()"), "{text}");
            (status, text)
        };
        for comes in ["free", "set"] {
            let (status, text) = said(Some(comes));
            assert!(status == "passed" && text.contains("https://abcdefghijklmnopqrst.apps.example.com"), "{text}");
        }
        for stays in ["taken", "in_use"] {
            let (status, text) = said(Some(stays));
            assert!(status == "warning" && text.contains("storageKey: 'sb-abcdefghijklmnopqrst-auth-token'"), "{text}");
        }
        assert_ne!(said(Some("taken")).1, said(Some("in_use")).1);
        let (status, text) = said(None);
        assert!(status == "warning" && text.contains("storageKey: 'sb-<first part"), "{text}");
    }

    #[test]
    fn sessions_that_stay_behind_are_told_with_their_reason() {
        let host = ApiHost { label: String::new(), url: String::new(), state: "free".to_owned() };
        let said = |sessions: SessionsReport| {
            AuthReport { api_host: Some(host.clone()), sessions: Some(sessions), ..AuthReport::default() }.signed_in()
        };
        let some = SessionsReport { users: 1, importable: 1, ..SessionsReport::default() };
        assert_eq!(said(some.clone()).0, "passed");
        for why in ["other_apps", "too_many", "second_step", "encrypted", "older"] {
            for comes in [&some, &SessionsReport::default()] {
                let left = BTreeMap::from([(why.to_owned(), 41)]);
                let (status, text) = said(SessionsReport { left, ..comes.clone() });
                assert!(status == "warning" && text.contains(". 41 "), "{why}: {text}");
            }
        }
        assert_eq!(said(SessionsReport::default()), ("passed", "0 sessions of 0 users come along.".to_owned()));
        // The connection to the source is kept where a session comes along, and it is said before.
        let (_, text) = said(some.clone());
        assert!(text.contains("up to 24 hours after the cutover") && text.contains("/source)"), "{text}");
        for (status, text) in [
            said(SessionsReport { unread: true, ..some }),
            AuthReport { existing: 1, ..AuthReport::default() }.signed_in(),
        ] {
            assert!(status == "warning" && text.starts_with("everybody signs in again"), "{text}");
        }
    }

    #[test]
    fn closed_accounts_are_named_up_to_the_limit() {
        let ids: Vec<Uuid> = (0..20).map(Uuid::from_u128).collect();
        let report = AuthReport { app_metadata_left: 21, closed_users: ids, ..AuthReport::default() };
        let told = report.closed().unwrap();
        assert!(told.contains("00000000-0000-0000-0000-000000000013 and 1 more"), "{told}");
        assert!(told.contains("updateUserById") && told.contains("ban_duration 'none'"), "{told}");
    }
}
