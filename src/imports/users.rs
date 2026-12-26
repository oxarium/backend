//! Supabase auth users (migration.md "Auth users"): read from the source's
//! `auth.users` and `auth.identities` in batches, checked one by one, counted
//! for the report at import time and written to the Workspace DB at cutover.
//! A batch is at most [`BATCH`] users; nothing holds more than one batch.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use super::JobError;
use super::catalog;
use super::report::AuthReport;
use super::source::SourceConn;
use crate::crypto::sha256;
use crate::password::is_bcrypt;
use crate::wsdb;

pub const BATCH: usize = 500;
/// Emails remembered to find duplicates (a source with more users than this
/// leaves later duplicates to the Workspace DB's unique index).
const SEEN_MAX: usize = 200_000;
/// Providers named in the counts; those of a source that has more are "other".
const PROVIDERS_MAX: usize = 100;

#[derive(Debug, Deserialize)]
struct Identity {
    provider: String,
    sub: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SourceUser {
    id: Uuid,
    email: Option<String>,
    hash: Option<String>,
    confirmed: bool,
    created_at: Option<String>,
    name: Option<String>,
    avatar: Option<String>,
    banned: bool,
    deleted: bool,
    anonymous: bool,
    /// A second step (a verified factor) guards the account at the source.
    second_step: bool,
    #[serde(default)]
    identities: Vec<Identity>,
}

/// One user as written to `auth.users` (and its password and Google link).
#[derive(Debug, Serialize)]
pub struct NewUser {
    id: Uuid,
    email: String,
    email_verified: bool,
    name: Option<String>,
    picture_url: Option<String>,
    created_at: Option<String>,
    status: &'static str,
    hash: Option<String>,
    google: Option<String>,
}

/// The address was proven at the source (docs/auth-parity.md section 7): a
/// date of confirmation alone proves nothing (a source with confirmations
/// off dates every address typed in); a mail sent before it, or a provider
/// that says the same address is verified, does.
macro_rules! confirmed {
    () => {
        // A comparison with a missing date is NULL: `coalesce` makes it no proof.
        "coalesce(u.email_confirmed_at IS NOT NULL \
          AND ((to_jsonb(u)->>'confirmation_sent_at')::timestamptz <= u.email_confirmed_at \
               OR (to_jsonb(u)->>'invited_at')::timestamptz <= u.email_confirmed_at \
               OR EXISTS (SELECT 1 FROM auth.identities v WHERE v.user_id = u.id \
                           AND v.provider NOT IN ('email', 'phone') \
                           AND lower(v.identity_data->>'email') = lower(u.email) \
                           AND v.identity_data->>'email_verified' IN ('true', 't'))), false)"
    };
}

/// A factor that was only begun (`unverified`) guards nothing.
const SECOND_STEP: &str =
    "EXISTS (SELECT 1 FROM auth.mfa_factors f WHERE f.user_id = u.id AND f.status::text = 'verified')";

/// `{second_step}` is [`SECOND_STEP`], or `false` without that table. A value comes no longer than [`check`] needs to
/// see that it is too long: metadata holds whole pictures in some projects.
const QUERY: &str = concat!(
    "SELECT jsonb_build_object('id', u.id, 'email', u.email, 'hash', u.encrypted_password, \
       'confirmed', ",
    confirmed!(),
    ", 'created_at', u.created_at, \
       'name', left(btrim(coalesce(u.raw_user_meta_data->>'full_name', u.raw_user_meta_data->>'name')), 200), \
       'avatar', left(u.raw_user_meta_data->>'avatar_url', 2001), \
       'banned', coalesce((to_jsonb(u)->>'banned_until')::timestamptz > now(), false), \
       'deleted', to_jsonb(u)->>'deleted_at' IS NOT NULL, \
       'anonymous', coalesce((to_jsonb(u)->>'is_anonymous')::boolean, false), \
       'second_step', {second_step}, \
       'identities', (SELECT coalesce(jsonb_agg(jsonb_build_object('provider', i.provider, \
                                                                   'sub', left(i.identity_data->>'sub', 256))), \
                                       '[]'::jsonb) \
                      FROM auth.identities i WHERE i.user_id = u.id)) \
     FROM auth.users u WHERE u.id > $1::uuid ORDER BY u.id LIMIT 500"
);

/// Reads users batch by batch (keyset on `id`, inside the caller's
/// snapshot) and keeps the counts.
pub struct Reader {
    pub report: AuthReport,
    query: String,
    /// The hashes of the emails.
    seen: HashSet<[u8; 32]>,
    after: Uuid,
    done: bool,
}

impl Reader {
    /// Without `auth.users` (not a Supabase project) there is nothing to
    /// read and the counts stay zero.
    pub async fn new(conn: &mut SourceConn) -> Result<Self, JobError> {
        let found: Vec<(bool, bool)> = catalog::rows(
            conn,
            "SELECT jsonb_build_array(to_regclass('auth.users') IS NOT NULL \
                                        AND to_regclass('auth.identities') IS NOT NULL, \
                                      to_regclass('auth.mfa_factors') IS NOT NULL)",
        )
        .await?;
        let (users, factors) = found.first().copied().unwrap_or_default();
        // A source from before second steps has no table of them.
        let second_step = if factors { SECOND_STEP } else { "false" };
        Ok(Self {
            report: AuthReport::default(),
            query: QUERY.replace("{second_step}", second_step),
            seen: HashSet::new(),
            after: Uuid::nil(),
            done: !users,
        })
    }

    /// The importable users of the next batch (possibly empty), or `None`
    /// at the end.
    pub async fn next(&mut self, conn: &mut SourceConn) -> Result<Option<Vec<NewUser>>, JobError> {
        if self.done {
            return Ok(None);
        }
        let batch: Vec<SourceUser> = catalog::rows_with(conn, &self.query, vec![Some(self.after.to_string())]).await?;
        self.done = batch.len() < BATCH;
        let Some(last) = batch.last() else { return Ok(None) };
        self.after = last.id;
        let mut out = Vec::with_capacity(batch.len());
        for user in batch {
            if let Some(user) = check(user, &mut self.report, &mut self.seen) {
                out.push(user);
            }
        }
        Ok(Some(out))
    }

    /// Reads to the end, counting only.
    pub async fn count(mut self, conn: &mut SourceConn) -> Result<AuthReport, JobError> {
        while self.next(conn).await?.is_some() {}
        Ok(self.report)
    }
}

fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    *map.entry(key.to_owned()).or_default() += 1;
}

/// Counts `user` and returns it when it can be imported.
fn check(user: SourceUser, report: &mut AuthReport, seen: &mut HashSet<[u8; 32]>) -> Option<NewUser> {
    report.users += 1;
    let mut providers: Vec<&str> = user.identities.iter().map(|i| i.provider.as_str()).collect();
    providers.sort_unstable();
    providers.dedup();
    for provider in providers {
        let named = report.providers.len() < PROVIDERS_MAX || report.providers.contains_key(provider);
        let provider = if provider.len() <= 40 && named { provider } else { "other" };
        bump(&mut report.providers, provider);
        if !matches!(provider, "email" | "google") {
            bump(&mut report.unsupported_providers, provider);
        }
    }
    let skip = |report: &mut AuthReport, why: &str| {
        bump(&mut report.skipped, why);
        None
    };
    if user.deleted {
        return skip(report, "deleted");
    }
    if user.anonymous {
        return skip(report, "anonymous");
    }
    let Some(email) = user.email.as_deref().map(str::trim).filter(|e| !e.is_empty()) else {
        return skip(report, "no_email");
    };
    let email = email.to_lowercase();
    if !valid_email(&email) {
        return skip(report, "invalid_email");
    }
    if seen.len() < SEEN_MAX && !seen.insert(sha256(email.as_bytes())) {
        return skip(report, "duplicate_email");
    }
    let hash = match user.hash.as_deref().filter(|h| !h.is_empty()) {
        None => None,
        Some(h) if is_bcrypt(h) => Some(h.to_owned()),
        Some(_) => {
            report.unsupported_hash += 1;
            None
        }
    };
    if !user.confirmed {
        report.unconfirmed += 1;
    }
    if user.second_step {
        report.with_second_step += 1;
    }
    // An address nobody proved comes bare: whoever typed it at the source
    // may not own it, so neither their password nor their identity comes.
    // Nor do those of an account with a second step: it stays behind, and
    // what it guarded there would open the account here on its own.
    let (hash, google) = if user.confirmed && !user.second_step {
        let google = user
            .identities
            .iter()
            .find(|i| i.provider == "google")
            .and_then(|i| i.sub.clone())
            .filter(|s| !s.is_empty() && s.len() <= 255);
        (hash, google)
    } else {
        (None, None)
    };
    if hash.is_some() {
        report.with_password += 1;
    }
    report.importable += 1;
    Some(NewUser {
        id: user.id,
        email,
        email_verified: user.confirmed,
        name: user.name.map(|n| n.trim().chars().take(200).collect::<String>()).filter(|n| !n.is_empty()),
        picture_url: user.avatar.filter(|a| a.starts_with("https://") && a.len() <= 2_000),
        created_at: user.created_at,
        status: if user.banned { "banned" } else { "active" },
        hash,
        google,
    })
}

/// The Workspace DB's own rule (`auth.users.email`): lower case, 3–254
/// characters, one `@` with something on both sides, no spaces.
fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else { return false };
    (3..=254).contains(&email.len())
        && !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Inserts one batch into the Workspace DB in one statement; existing ids
/// or emails are left alone. Returns (inserted, with password).
pub async fn insert(conn: &mut wsdb::Conn, batch: &[NewUser]) -> Result<(u64, u64), wsdb::DbError> {
    #[derive(Deserialize)]
    struct Counts {
        inserted: u64,
        passwords: u64,
    }
    let data = serde_json::to_string(batch).unwrap_or_else(|_| "[]".to_owned());
    let counts: Counts = conn
        .query_one(
            "WITH input AS ( \
               SELECT * FROM jsonb_to_recordset($1::jsonb) AS t(id uuid, email text, email_verified boolean, \
                 name text, picture_url text, created_at timestamptz, status text, hash text, google text)), \
             ins AS ( \
               INSERT INTO auth.users (id, email, email_verified, name, picture_url, status, banned_reason, created_at) \
               SELECT id, email, email_verified, name, picture_url, status, \
                      CASE WHEN status = 'banned' THEN 'banned in Supabase before the import' END, \
                      coalesce(created_at, now()) FROM input \
               ON CONFLICT DO NOTHING RETURNING id), \
             pw AS ( \
               INSERT INTO auth_private.passwords (user_id, hash) \
               SELECT i.id, i.hash FROM input i JOIN ins USING (id) WHERE i.hash IS NOT NULL RETURNING user_id), \
             idp AS ( \
               INSERT INTO auth.identities (user_id, provider, subject) \
               SELECT i.id, 'password', i.email FROM input i JOIN ins USING (id) WHERE i.hash IS NOT NULL \
               ON CONFLICT DO NOTHING RETURNING 1), \
             idg AS ( \
               INSERT INTO auth.identities (user_id, provider, subject) \
               SELECT i.id, 'google', i.google FROM input i JOIN ins USING (id) WHERE i.google IS NOT NULL \
               ON CONFLICT DO NOTHING RETURNING 1) \
             SELECT jsonb_build_object('inserted', (SELECT count(*) FROM ins), 'passwords', (SELECT count(*) FROM pw), \
                                       'links', (SELECT count(*) FROM idp) + (SELECT count(*) FROM idg))",
            vec![Some(data)],
        )
        .await?;
    Ok((counts.inserted, counts.passwords))
}

/// The report entry of the cutover's users step.
pub fn cutover_summary(read: &AuthReport, inserted: u64, passwords: u64) -> Value {
    json!({
        "users": read.importable,
        "inserted": inserted,
        "existing": read.importable.saturating_sub(inserted),
        "with_password": passwords,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(email: Option<&str>, hash: Option<&str>, providers: &[&str]) -> SourceUser {
        SourceUser {
            id: Uuid::now_v7(),
            email: email.map(str::to_owned),
            hash: hash.map(str::to_owned),
            confirmed: true,
            created_at: None,
            name: Some("  Ann  ".to_owned()),
            avatar: Some("http://insecure.example/a.png".to_owned()),
            banned: false,
            deleted: false,
            anonymous: false,
            second_step: false,
            identities: providers
                .iter()
                .map(|p| Identity { provider: (*p).to_owned(), sub: Some("1".to_owned()) })
                .collect(),
        }
    }

    #[test]
    fn users_are_checked_and_counted() {
        let bcrypt = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";
        let mut report = AuthReport::default();
        let mut seen = HashSet::new();
        let kept = check(user(Some("Ann@Example.com"), Some(bcrypt), &["email", "github"]), &mut report, &mut seen);
        let kept = kept.map(|u| (u.email, u.hash.is_some(), u.name, u.picture_url));
        assert_eq!(kept, Some(("ann@example.com".to_owned(), true, Some("Ann".to_owned()), None)));
        assert!(check(user(Some("ann@example.com"), None, &["email"]), &mut report, &mut seen).is_none());
        assert!(check(user(None, None, &["phone"]), &mut report, &mut seen).is_none());
        assert!(check(user(Some("no-at-sign"), None, &[]), &mut report, &mut seen).is_none());
        let md5 = check(user(Some("bob@example.com"), Some("md5abc"), &["google"]), &mut report, &mut seen);
        assert!(md5.is_some_and(|u| u.hash.is_none() && u.google.as_deref() == Some("1")));
        let mut guarded = user(Some("eve@example.com"), Some(bcrypt), &["google"]);
        guarded.second_step = true;
        let guarded = check(guarded, &mut report, &mut seen);
        assert!(guarded.is_some_and(|u| u.email_verified && u.hash.is_none() && u.google.is_none()));
        assert_eq!((report.with_second_step, report.unconfirmed), (1, 0));
        assert_eq!((report.users, report.importable, report.with_password, report.unsupported_hash), (6, 3, 1, 1));
        assert_eq!(report.skipped.get("duplicate_email"), Some(&1));
        assert_eq!(report.skipped.get("no_email"), Some(&1));
        assert_eq!(report.skipped.get("invalid_email"), Some(&1));
        assert_eq!(report.unsupported_providers.get("github"), Some(&1));
        assert_eq!(report.unsupported_providers.get("phone"), Some(&1));
        assert_eq!(report.providers.get("google"), Some(&2));

        // A source may name as many providers as it likes: the counts stay a short list.
        let names: Vec<String> = (0..PROVIDERS_MAX * 2).map(|n| format!("p{n:03}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut report = AuthReport::default();
        for n in 0..2 {
            assert!(check(user(Some(&format!("{n}@example.com")), None, &names), &mut report, &mut seen).is_some());
        }
        assert_eq!(
            (report.providers.len(), report.unsupported_providers.len()),
            (PROVIDERS_MAX + 1, PROVIDERS_MAX + 1)
        );
        assert_eq!((report.providers.get("p000"), report.providers.get("other")), (Some(&2), Some(&200)));
    }
}
