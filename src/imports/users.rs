//! The users of a Supabase source (migration.md "Auth users"): read from its `auth.users` and `auth.identities` in
//! batches, checked one by one and counted for the report. [`super::accounts`] writes what comes. A batch is at most
//! [`BATCH`] users and [`BATCH_BYTES`], and nothing holds more than one. The source is a server that the caller names:
//! whatever grows with what it sends is bounded.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use uuid::Uuid;

use super::JobError;
use super::accounts::Found;
use super::catalog;
use super::report::AuthReport;
use super::source::SourceConn;
use crate::enduser::{providers, token, web};
use crate::password::is_importable;

/// Users of a batch, and its bytes: as the source sends them and as they are written.
const BATCH: usize = 500;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
/// What a user gets before they are written (a holder, the key of a kept ban), at most.
const ADDED_BYTES: usize = 256;
/// `user_metadata` comes whole up to this many bytes of text. That is more than a user may write here
/// ([`token::USER_METADATA_MAX_BYTES`]): in some projects pictures stand in it.
const USER_METADATA_MAX: usize = 256 * 1024;
/// `app_metadata` is read up to this many bytes of text. One that an account may have is shorter: the spaces in the
/// source's text make it at most half as long again.
const APP_METADATA_READ: usize = 2 * 1024;
/// Logins read of one user: far more than anybody has.
const LOGINS_MAX: usize = 100;
/// Names of providers that the report counts apart; further ones count as `other`.
const NAMES_MAX: usize = 50;
/// Users that the report names of one kind.
const NAMED_MAX: usize = 20;

/// The columns that the source has of the tables read here. Older sources lack some.
struct Columns(HashSet<(String, String)>);

impl Columns {
    async fn read(conn: &mut SourceConn) -> Result<Self, JobError> {
        let found: Vec<(String, String)> = catalog::rows(
            conn,
            "SELECT jsonb_build_array(c.relname, a.attname) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
              WHERE a.attrelid IN (to_regclass('auth.users'), to_regclass('auth.identities'), \
                                   to_regclass('auth.mfa_factors'), to_regclass('auth.webauthn_credentials')) \
                AND a.attnum > 0 AND NOT a.attisdropped",
        )
        .await?;
        Ok(Self(found.into_iter().collect()))
    }

    fn has(&self, table: &str, column: &str) -> bool {
        self.0.contains(&(table.to_owned(), column.to_owned()))
    }

    /// SQL of a column of `auth.users u`, or a null of its type.
    fn user(&self, column: &str, kind: &str) -> String {
        if self.has("users", column) { format!("u.{column}") } else { format!("NULL::{kind}") }
    }

    /// SQL of a column of `auth.identities i`, or a null of its type.
    fn identity(&self, column: &str, kind: &str) -> String {
        if self.has("identities", column) { format!("i.{column}") } else { format!("NULL::{kind}") }
    }

    /// SQL: the user came from a SAML provider of the source.
    fn sso(&self) -> String {
        format!("coalesce({}, false)", self.user("is_sso_user", "boolean"))
    }
}

/// SQL: the metadata in `column` is longer than `most` bytes of text beyond doubt. A value takes at most four times its
/// text in its table, so one of some MB need not be unpacked to be measured.
fn far_longer(column: &str, most: usize) -> String {
    format!("pg_column_size({column}) > {}", most * 8)
}

/// SQL of the metadata object in `column`, null where it is none or [`far_longer`] than `most`.
fn object(column: &str, most: usize) -> String {
    let far_longer = far_longer(column, most);
    format!("CASE WHEN {far_longer} THEN NULL WHEN jsonb_typeof({column}) = 'object' THEN {column} END")
}

/// Two keys of a user's object: `name` with `value` (of [`object`]) where its text has at most `most` bytes, and
/// `<name>_left`, whether it is longer.
fn bounded(name: &str, value: &str, column: &str, most: usize) -> String {
    let far_longer = far_longer(column, most);
    format!(
        "'{name}', CASE WHEN octet_length({value}::text) <= {most} THEN {value} END, \
         '{name}_left', coalesce({far_longer} OR octet_length({value}::text) > {most}, false)"
    )
}

/// Who stays behind because another user of the source has their address, in lists of 1,000 ids: every user of a SAML
/// provider (their addresses are not unique there, and that provider says what they are), and of others all but one.
fn shared_sql(columns: &Columns) -> String {
    format!(
        "SELECT jsonb_agg(id) FROM ( \
           SELECT id, row_number() OVER (ORDER BY id) AS place FROM ( \
             SELECT u.id, {sso} AS sso, count(*) OVER same AS users, \
                    row_number() OVER (same ORDER BY {sso}, u.id) AS nth \
               FROM auth.users u WHERE btrim({email}) <> '' AND {deleted_at} IS NULL \
             WINDOW same AS (PARTITION BY lower(btrim({email})))) x \
            WHERE users > 1 AND (sso OR nth > 1)) y GROUP BY place / 1000",
        sso = columns.sso(),
        email = columns.user("email", "text"),
        deleted_at = columns.user("deleted_at", "timestamptz"),
    )
}

/// The next users after the id `$1`, at most `$2` and [`BATCH_BYTES`], one object in each row ([`SourceUser`]).
///
/// `proven` (docs/auth-parity.md section 7): a date of confirmation alone proves nothing (a source with confirmations
/// off dates every address typed in); a mail sent before it does, or a provider that we know and that says the same
/// address is verified. Not one that the source's owner or a customer of theirs runs: such a provider says anything.
fn users_sql(columns: &Columns) -> String {
    let u = |column: &str, kind: &str| columns.user(column, kind);
    let date = |column: &str| columns.user(column, "timestamptz");
    let known: Vec<String> = providers::gotrue_presets().map(catalog::literal).collect();
    let (own, app) = (u("raw_user_meta_data", "jsonb"), u("raw_app_meta_data", "jsonb"));
    // A factor that was only begun (`unverified`) guards nothing. A source from before second steps, or from before
    // passkeys, has no table of them.
    let second_step = if columns.has("mfa_factors", "user_id") {
        "EXISTS (SELECT 1 FROM auth.mfa_factors f WHERE f.user_id = u.id AND f.status::text = 'verified')"
    } else {
        "false"
    };
    let passkey = if columns.has("webauthn_credentials", "user_id") {
        "EXISTS (SELECT 1 FROM auth.webauthn_credentials w WHERE w.user_id = u.id)"
    } else {
        "false"
    };
    format!(
        "WITH page AS MATERIALIZED ( \
           SELECT u.id, jsonb_build_object( \
                    'id', u.id, 'email', left({email}, 320), 'phone', left({phone}, 40), 'hash', left({hash}, 400), \
                    'confirmed_at', {confirmed_at}, 'phone_confirmed_at', {phone_confirmed_at}, \
                    'proven', coalesce({confirmed_at} IS NOT NULL AND NOT {sso} \
                        AND ({sent_at} <= {confirmed_at} OR {invited_at} <= {confirmed_at} \
                             OR EXISTS (SELECT 1 FROM auth.identities v \
                                         WHERE v.user_id = u.id AND v.provider = ANY (ARRAY[{known}]) \
                                           AND lower(v.identity_data->>'email') = lower({email}) \
                                           AND v.identity_data->>'email_verified' IN ('true', 't'))), false), \
                    'invited_at', {invited_at}, 'created_at', {created_at}, 'updated_at', {updated_at}, \
                    'last_sign_in_at', {last_sign_in_at}, \
                    'banned_until', CASE WHEN {banned_until} > now() THEN {banned_until} END, \
                    'deleted', {deleted_at} IS NOT NULL, 'anonymous', coalesce({anonymous}, false), 'sso', {sso}, \
                    'second_step', {second_step}, 'passkey', {passkey}, {user_metadata}, {app_metadata}, \
                    'logins', (SELECT coalesce(jsonb_agg(jsonb_build_object( \
                                   'provider', left(l.provider, 60), 'subject', left(l.subject, 256), \
                                   'email', left(l.email, 255), 'created_at', l.created_at, \
                                   'last_sign_in_at', l.last_sign_in_at)), '[]'::jsonb) \
                                 FROM (SELECT i.provider, i.identity_data->>'email' AS email, \
                                              coalesce(nullif({provider_id}, ''), i.identity_data->>'sub') AS subject, \
                                              {login_created_at} AS created_at, {login_used_at} AS last_sign_in_at \
                                         FROM auth.identities i WHERE i.user_id = u.id \
                                        ORDER BY created_at, provider LIMIT {LOGINS_MAX}) l)) AS j \
             FROM auth.users u \
             CROSS JOIN LATERAL (SELECT {own_object} AS own, \
                                        {app_object} - '{{provider,providers}}'::text[] AS app OFFSET 0) m \
            WHERE u.id > $1::uuid ORDER BY u.id LIMIT $2::bigint), \
         lines AS (SELECT id, j::text AS line FROM page) \
         SELECT line FROM (SELECT id, line, sum(octet_length(line) + {ADDED_BYTES}) OVER (ORDER BY id) AS bytes \
                             FROM lines) x \
          WHERE bytes <= {BATCH_BYTES} ORDER BY id",
        email = u("email", "text"),
        phone = u("phone", "text"),
        hash = u("encrypted_password", "text"),
        confirmed_at = date("email_confirmed_at"),
        phone_confirmed_at = date("phone_confirmed_at"),
        sent_at = date("confirmation_sent_at"),
        invited_at = date("invited_at"),
        created_at = date("created_at"),
        updated_at = date("updated_at"),
        last_sign_in_at = date("last_sign_in_at"),
        banned_until = date("banned_until"),
        deleted_at = date("deleted_at"),
        anonymous = u("is_anonymous", "boolean"),
        sso = columns.sso(),
        known = known.join(", "),
        user_metadata = bounded("user_metadata", "m.own", &own, USER_METADATA_MAX),
        app_metadata = bounded("app_metadata", "m.app", &app, APP_METADATA_READ),
        own_object = object(&own, USER_METADATA_MAX),
        app_object = object(&app, APP_METADATA_READ),
        provider_id = columns.identity("provider_id", "text"),
        login_created_at = columns.identity("created_at", "timestamptz"),
        login_used_at = columns.identity("last_sign_in_at", "timestamptz"),
    )
}

/// A login of a provider as the source has it.
#[derive(Deserialize)]
struct SourceLogin {
    provider: String,
    subject: Option<String>,
    email: Option<String>,
    created_at: Option<String>,
    last_sign_in_at: Option<String>,
}

/// A user as the source has them. No `Debug`, here and in [`NewUser`]: a hash may stand in no log.
#[derive(Deserialize)]
struct SourceUser {
    id: Uuid,
    email: Option<String>,
    phone: Option<String>,
    hash: Option<String>,
    confirmed_at: Option<String>,
    phone_confirmed_at: Option<String>,
    proven: bool,
    invited_at: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    last_sign_in_at: Option<String>,
    banned_until: Option<String>,
    deleted: bool,
    anonymous: bool,
    sso: bool,
    /// A verified factor guards the account at the source.
    second_step: bool,
    passkey: bool,
    user_metadata: Option<Box<RawValue>>,
    /// It is longer than [`USER_METADATA_MAX`].
    user_metadata_left: bool,
    /// Without `provider` and `providers`, which are ours to say.
    app_metadata: Option<Value>,
    app_metadata_left: bool,
    logins: Vec<SourceLogin>,
}

/// A login that comes along.
#[derive(Serialize)]
pub struct NewLogin {
    /// Our key of its provider.
    pub provider: String,
    subject: String,
    email: Option<String>,
    created_at: Option<String>,
    last_sign_in_at: Option<String>,
}

/// What of a user stays behind, or what else is told of them before the cutover.
#[derive(Default)]
struct Less {
    unconfirmed: bool,
    no_proof: bool,
    second_step: bool,
    passkey: bool,
    sso: bool,
    invited: bool,
    hash: bool,
    phone: bool,
    user_metadata: bool,
    long_metadata: bool,
    /// The source's names of providers whose logins do not come.
    logins: BTreeSet<String>,
}

/// A user of the source as the account that they become.
#[derive(Serialize)]
pub struct NewUser {
    /// The row that is made to hold the account.
    holder: Uuid,
    pub id: Uuid,
    pub email: Option<String>,
    email_confirmed_at: Option<String>,
    /// The source proved the address: it vouches for the account (docs/auth-parity.md rule 3).
    proven: bool,
    phone: Option<String>,
    phone_confirmed_at: Option<String>,
    anonymous: bool,
    invited_at: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    last_sign_in_at: Option<String>,
    banned_until: Option<String>,
    /// Its `app_metadata` stays behind, and with it what a policy may ask to be missing there (`banned`): nobody
    /// signs in until the project has set it.
    closed: bool,
    user_metadata: Option<Box<RawValue>>,
    app_metadata: Option<Value>,
    hash: Option<String>,
    pub logins: Vec<NewLogin>,
    /// The key of a ban that the project may have kept for the address, in hex.
    pub kept: Option<String>,
    #[serde(skip)]
    less: Less,
}

impl NewUser {
    /// What tells whether the project has something of them already ([`Found`]).
    pub fn asked(&self) -> Value {
        let logins: Vec<Value> =
            self.logins.iter().map(|login| json!({ "provider": login.provider, "subject": login.subject })).collect();
        json!({ "id": self.id, "email": self.email, "phone": self.phone, "logins": logins })
    }
}

/// Reads users batch by batch (by their id, inside the caller's snapshot) and counts what the source says of them.
pub struct Reader {
    pub report: AuthReport,
    sql: String,
    /// [`shared_sql`].
    shared: HashSet<Uuid>,
    after: Uuid,
    /// How many users to ask for next: fewer after a batch that its bytes had filled.
    ask: usize,
    done: bool,
}

impl Reader {
    /// Without `auth.users` (not a Supabase project) there is nothing to read and the counts stay zero.
    pub async fn new(conn: &mut SourceConn) -> Result<Self, JobError> {
        let columns = Columns::read(conn).await?;
        let mut reader = Self {
            report: AuthReport::default(),
            sql: String::new(),
            shared: HashSet::new(),
            after: Uuid::nil(),
            ask: BATCH,
            done: true,
        };
        if columns.has("users", "id") && columns.has("identities", "user_id") {
            let lists: Vec<Vec<Uuid>> = catalog::rows(conn, &shared_sql(&columns)).await?;
            reader.shared = lists.into_iter().flatten().collect();
            reader.sql = users_sql(&columns);
            reader.done = false;
        }
        Ok(reader)
    }

    /// Those of the next batch who can come (possibly none), or `None` at the end.
    pub async fn next(&mut self, conn: &mut SourceConn) -> Result<Option<Vec<NewUser>>, JobError> {
        if self.done {
            return Ok(None);
        }
        let place = vec![Some(self.after.to_string()), Some(self.ask.to_string())];
        let batch: Vec<SourceUser> = catalog::rows_with(conn, &self.sql, place).await?;
        // The end is an empty batch: a short one may have been full by its bytes.
        let Some(last) = batch.last().map(|user| user.id) else {
            self.done = true;
            return Ok(None);
        };
        if last <= self.after || batch.len() > self.ask {
            return Err(JobError::new("source_invalid", "The source's users came in an unexpected order."));
        }
        self.after = last;
        self.ask = (batch.len() * 2).min(BATCH);
        let mut seen = HashSet::new();
        Ok(Some(
            batch
                .into_iter()
                .filter_map(|user| {
                    let shared = self.shared.contains(&user.id);
                    check(user, shared, &mut seen, &mut self.report)
                })
                .collect(),
        ))
    }
}

/// Counts under `key`, of which a source may send any number.
fn bump(map: &mut BTreeMap<String, u64>, key: &str) {
    let key = if map.len() < NAMES_MAX || map.contains_key(key) { key } else { "other" };
    *map.entry(key.to_owned()).or_default() += 1;
}

/// Our key of a provider whose logins come along: a preset, where an id means the same person for the same client. A
/// provider of the source's own making (`custom:…`) may be another one here under that name, and the first LinkedIn
/// provider gave other ids than today's.
fn provider_key(name: &str) -> Option<String> {
    if name == "linkedin" || name.starts_with("custom:") { None } else { providers::from_gotrue(name) }
}

/// Counts `user` and returns the account that they become, if they can come. `shared`: another user of the source has
/// their address. `seen`: the addresses and numbers of this batch.
fn check(user: SourceUser, shared: bool, seen: &mut HashSet<String>, report: &mut AuthReport) -> Option<NewUser> {
    report.users += 1;
    for provider in user.logins.iter().map(|login| login.provider.as_str()).collect::<BTreeSet<_>>() {
        bump(&mut report.providers, provider);
    }
    let given = |text: &Option<String>| text.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned);
    let number = given(&user.phone).map(|n| n.trim_start_matches('+').to_owned());
    let phone = number.clone().filter(|n| (6..=15).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
    let email = given(&user.email);
    let address = email.as_deref().and_then(web::email);
    let left = if user.deleted {
        Some("deleted")
    } else if shared {
        Some("duplicate_email")
    } else if email.is_some() && address.is_none() {
        Some("invalid_email")
    } else if address.as_ref().is_some_and(|address| !seen.insert(address.clone())) {
        Some("duplicate_email")
    } else if phone.as_ref().is_some_and(|phone| !seen.insert(phone.clone())) {
        Some("duplicate_phone")
    } else {
        None
    };
    if let Some(why) = left {
        bump(&mut report.skipped, why);
        report.not_imported += u64::from(!user.deleted);
        return None;
    }
    // Who never confirmed anything there got in with nothing there. What a second step guarded would open the account
    // here on its own. And a SAML provider is the source's, not ours. These come bare: a mailed code opens them.
    let confirmed = match (&address, &number) {
        (Some(_), _) => user.confirmed_at.is_some(),
        (None, Some(_)) => user.phone_confirmed_at.is_some(),
        (None, None) => true,
    };
    let whole = confirmed && !user.second_step && !user.sso;
    let long = |metadata: &RawValue| {
        metadata.get().len() > token::USER_METADATA_MAX_BYTES
            && !serde_json::from_str::<Value>(metadata.get()).is_ok_and(|value| token::user_metadata_fits(&value))
    };
    let mut less = Less {
        unconfirmed: !confirmed,
        no_proof: whole && address.is_some() && !user.proven,
        second_step: user.second_step,
        passkey: user.passkey,
        sso: user.sso,
        invited: !confirmed && user.invited_at.is_some(),
        phone: number.is_some() && phone.is_none(),
        user_metadata: user.user_metadata_left,
        long_metadata: user.user_metadata.as_deref().is_some_and(long),
        ..Less::default()
    };
    let hash = user.hash.filter(|hash| whole && !hash.is_empty());
    less.hash = hash.as_deref().is_some_and(|hash| !is_importable(hash));
    let mut logins: Vec<NewLogin> = Vec::new();
    for login in user.logins {
        if !whole || matches!(login.provider.as_str(), "email" | "phone") {
            continue;
        }
        let subject = login.subject.filter(|subject| (1..=255).contains(&subject.chars().count()));
        let (Some(provider), Some(subject)) = (provider_key(&login.provider), subject) else {
            less.logins.insert(login.provider);
            continue;
        };
        // Two names of one provider (`twitter`, `x`) are one login.
        if !logins.iter().any(|known| known.provider == provider && known.subject == subject) {
            logins.push(NewLogin {
                provider,
                subject,
                email: login.email.filter(|email| email.chars().count() <= 254),
                created_at: login.created_at,
                last_sign_in_at: login.last_sign_in_at,
            });
        }
    }
    let closed = user.app_metadata_left || user.app_metadata.as_ref().is_some_and(|m| !token::app_metadata_fits(m));
    Some(NewUser {
        holder: Uuid::now_v7(),
        id: user.id,
        email_confirmed_at: user.confirmed_at.filter(|_| address.is_some()),
        email: address,
        proven: user.proven,
        phone_confirmed_at: user.phone_confirmed_at.filter(|_| phone.is_some()),
        phone,
        anonymous: user.anonymous,
        // An invitation that is still open is the source's: the link in its mail opens nothing here.
        invited_at: user.invited_at.filter(|_| confirmed),
        created_at: user.created_at,
        updated_at: user.updated_at,
        last_sign_in_at: user.last_sign_in_at,
        banned_until: user.banned_until,
        closed,
        user_metadata: user.user_metadata.filter(|metadata| metadata.get().starts_with('{')),
        app_metadata: user.app_metadata.filter(|metadata| !closed && metadata.is_object()),
        hash: hash.filter(|_| !less.hash),
        logins,
        kept: None,
        less,
    })
}

impl AuthReport {
    /// Counts `users`: who comes, and who does not for what the project has of them already (`found`).
    pub fn count(&mut self, users: &[NewUser], found: &HashMap<Uuid, Found>) {
        let nothing = Found::default();
        for user in users {
            let found = found.get(&user.id).unwrap_or(&nothing);
            if found.there {
                self.existing += 1;
            } else if found.taken {
                self.not_imported += 1;
                self.address_taken += 1;
                if self.taken_addresses.len() < NAMED_MAX {
                    self.taken_addresses.extend(user.email.clone().or_else(|| user.phone.clone()));
                }
            } else {
                self.comes(user, &found.logins);
            }
        }
    }

    /// Counts `user`, who comes, but for the logins in `taken` (our keys of their providers).
    fn comes(&mut self, user: &NewUser, taken: &[String]) {
        let less = &user.less;
        if user.closed && self.closed_users.len() < NAMED_MAX {
            self.closed_users.push(user.id);
        }
        self.importable += 1;
        for (counter, counts) in [
            (&mut self.with_password, user.hash.is_some()),
            (&mut self.unsupported_hash, less.hash),
            (&mut self.unconfirmed, less.unconfirmed),
            (&mut self.confirmed_without_proof, less.no_proof),
            (&mut self.with_second_step, less.second_step),
            (&mut self.with_passkey, less.passkey),
            (&mut self.sso, less.sso),
            (&mut self.anonymous, user.anonymous),
            (&mut self.open_invitations, less.invited),
            (&mut self.phones, user.phone.is_some()),
            (&mut self.only_phone, user.phone.is_some() && user.email.is_none()),
            (&mut self.phone_left, less.phone),
            (&mut self.user_metadata_left, less.user_metadata),
            (&mut self.user_metadata_long, less.long_metadata),
            (&mut self.app_metadata_left, user.closed),
        ] {
            *counter += u64::from(counts);
        }
        for name in &less.logins {
            bump(&mut self.unsupported_providers, name);
        }
        for login in &user.logins {
            if taken.contains(&login.provider) {
                self.login_taken += 1;
            } else {
                bump(&mut self.logins, &providers::gotrue_name(&login.provider));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BCRYPT: &str = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

    /// Ann, who confirmed her address by a mail, has a password and signs in with GitHub too; and what `differs`.
    fn ann(differs: Value) -> SourceUser {
        let mut user = json!({
            "id": Uuid::now_v7(), "email": "Ann@Example.com", "phone": null, "hash": BCRYPT,
            "confirmed_at": "2025-01-02T03:04:05+00:00", "phone_confirmed_at": null, "proven": true, "invited_at": null,
            "created_at": "2025-01-01T00:00:00+00:00", "updated_at": null, "last_sign_in_at": null,
            "banned_until": null, "deleted": false, "anonymous": false, "sso": false, "second_step": false,
            "passkey": false, "user_metadata": { "full_name": "Ann" }, "user_metadata_left": false,
            "app_metadata": { "role": "admin" }, "app_metadata_left": false,
            "logins": [login("email", "1"), login("github", "77")],
        });
        for (key, value) in differs.as_object().unwrap() {
            user[key] = value.clone();
        }
        serde_json::from_str(&user.to_string()).unwrap()
    }

    fn login(provider: &str, subject: &str) -> Value {
        json!({ "provider": provider, "subject": subject, "email": "ann@example.com", "created_at": null,
                "last_sign_in_at": null })
    }

    /// What becomes of her, and the report of her alone.
    fn checked(differs: Value) -> (Option<NewUser>, AuthReport) {
        let mut report = AuthReport::default();
        let user = check(ann(differs), false, &mut HashSet::new(), &mut report);
        report.count(user.as_slice(), &HashMap::new());
        (user, report)
    }

    /// Whether her password came, and the providers of the logins that did.
    fn ways(user: &NewUser) -> (bool, Vec<&str>) {
        (user.hash.is_some(), user.logins.iter().map(|l| l.provider.as_str()).collect())
    }

    #[test]
    fn a_user_comes_whole() {
        let (user, report) = checked(json!({ "phone": "+4930123456" }));
        let user = user.unwrap();
        assert_eq!((user.email.as_deref(), user.phone.as_deref()), (Some("ann@example.com"), Some("4930123456")));
        assert_eq!(ways(&user), (true, vec!["github"]), "an address is no login of a provider");
        assert!(user.proven && !user.closed);
        assert_eq!(user.user_metadata.as_ref().unwrap().get(), r#"{"full_name":"Ann"}"#);
        assert_eq!(user.app_metadata, Some(json!({ "role": "admin" })));
        assert_eq!((report.users, report.importable, report.with_password, report.phones), (1, 1, 1, 1));
        assert_eq!(report.logins.get("github"), Some(&1));
        assert_eq!(report.providers.get("email"), Some(&1));
        assert_eq!(report.only_phone + report.confirmed_without_proof + report.unconfirmed, 0);
        assert!(report.skipped.is_empty() && report.unsupported_providers.is_empty());
    }

    #[test]
    fn what_opened_nothing_there_or_not_alone_stays_behind() {
        // A date without a proof: with everything, but nobody vouches for the address.
        let (user, report) = checked(json!({ "proven": false }));
        assert!(
            user.is_some_and(|u| !u.proven && u.email_confirmed_at.is_some() && ways(&u) == (true, vec!["github"]))
        );
        assert_eq!((report.confirmed_without_proof, report.unconfirmed), (1, 0));
        // No date, a second step, a SAML provider: bare.
        let bare = |user: Option<NewUser>| user.is_some_and(|u| ways(&u) == (false, vec![]));
        let (user, report) =
            checked(json!({ "confirmed_at": null, "proven": false, "invited_at": "2025-01-01T00:00:00Z" }));
        assert!(user.as_ref().is_some_and(|u| u.invited_at.is_none()), "its link opens nothing here");
        assert!(bare(user));
        let counts =
            (report.unconfirmed, report.confirmed_without_proof, report.open_invitations, report.with_password);
        assert_eq!(counts, (1, 0, 1, 0));
        let (user, report) = checked(json!({ "second_step": true }));
        assert!(bare(user) && report.with_second_step == 1 && report.unsupported_hash == 0);
        let (user, report) = checked(json!({ "sso": true, "proven": false }));
        assert!(bare(user) && report.sso == 1);
        // Somebody with a number only has confirmed it or not.
        let only_phone = |at: Value| json!({ "email": null, "phone": "4930123456", "phone_confirmed_at": at });
        let (user, report) = checked(only_phone(Value::Null));
        assert!(bare(user) && (report.only_phone, report.unconfirmed) == (1, 1));
        let (user, report) = checked(only_phone(json!("2025-01-01T00:00:00Z")));
        assert!(user.is_some_and(|u| u.hash.is_some()) && (report.only_phone, report.unconfirmed) == (1, 0));
        // Neither: an anonymous user, or a login whose provider told no address.
        let (user, report) = checked(json!({ "email": "", "hash": null, "logins": [], "anonymous": true }));
        assert!(user.is_some_and(|u| u.anonymous && u.email.is_none()) && report.anonymous == 1);
        let (user, _) = checked(json!({ "email": null, "confirmed_at": null, "logins": [login("x", "9")] }));
        assert!(user.is_some_and(|u| ways(&u).1 == ["x"]));
    }

    #[test]
    fn logins_come_from_providers_that_mean_the_same_person_here() {
        let logins =
            [("twitter", "9"), ("x", "9"), ("azure", "a"), ("linkedin", "l"), ("custom:acme", "c"), ("slack", "s")];
        let logins: Vec<Value> = logins.iter().map(|(provider, subject)| login(provider, subject)).collect();
        let (user, report) = checked(json!({ "logins": logins }));
        assert_eq!(ways(&user.unwrap()).1, ["x", "microsoft"]);
        assert_eq!(report.logins.keys().collect::<Vec<_>>(), ["azure", "x"], "the names that the source has");
        assert_eq!(report.unsupported_providers.keys().collect::<Vec<_>>(), ["custom:acme", "linkedin", "slack"]);
        let (user, report) = checked(json!({ "logins": [login("google", ""), login("google", &"1".repeat(256))] }));
        assert!(user.is_some_and(|u| u.logins.is_empty()) && report.unsupported_providers.get("google") == Some(&1));
        // A source may send any number of names.
        let mut names = BTreeMap::new();
        for n in 0..1000 {
            bump(&mut names, &n.to_string());
        }
        assert_eq!((names.len(), names.get("other")), (NAMES_MAX + 1, Some(&950)));
    }

    #[test]
    fn what_does_not_fit_is_left_and_counted() {
        let (user, report) = checked(json!({ "hash": "md5abc" }));
        assert!(user.is_some_and(|u| u.hash.is_none()) && report.unsupported_hash == 1 && report.with_password == 0);
        let (user, report) = checked(json!({ "phone": "+123" }));
        assert!(user.is_some_and(|u| u.phone.is_none()) && (report.phones, report.phone_left) == (0, 1));
        // More than a user may write here comes whole; what the source did not send stays behind.
        let (user, report) = checked(json!({ "user_metadata": { "a": "x".repeat(20_000) } }));
        assert!(user.is_some_and(|u| u.user_metadata.is_some_and(|m| m.get().len() > 20_000)));
        assert_eq!((report.user_metadata_long, report.user_metadata_left), (1, 0));
        let (_, report) = checked(json!({ "user_metadata": null, "user_metadata_left": true }));
        assert_eq!((report.user_metadata_long, report.user_metadata_left), (0, 1));
        // An account without its `app_metadata` could do more than with it.
        for differs in [
            json!({ "app_metadata": { "a": "x".repeat(1_100) } }),
            json!({ "app_metadata": null, "app_metadata_left": true }),
        ] {
            let (user, report) = checked(differs);
            let user = user.unwrap();
            assert!(user.closed && user.app_metadata.is_none());
            assert_eq!((report.app_metadata_left, &report.closed_users), (1, &vec![user.id]));
        }
        let (user, _) = checked(json!({ "app_metadata": null, "user_metadata": null }));
        assert!(user.is_some_and(|u| !u.closed));
    }

    #[test]
    fn who_does_not_come_is_counted_by_reason() {
        let why = |differs: Value| {
            let (user, report) = checked(differs);
            assert!(user.is_none() && report.users == 1 && report.importable == 0 && report.with_password == 0);
            (report.skipped.into_keys().next().unwrap(), report.not_imported)
        };
        assert_eq!(why(json!({ "deleted": true })), ("deleted".to_owned(), 0), "nobody misses them");
        assert_eq!(why(json!({ "email": "no-at-sign" })), ("invalid_email".to_owned(), 1));
        assert_eq!(why(json!({ "email": "<a>@example.com" })), ("invalid_email".to_owned(), 1));
        let (mut report, mut seen) = (AuthReport::default(), HashSet::new());
        assert!(check(ann(json!({})), true, &mut seen, &mut report).is_none(), "a shared address");
        assert!(check(ann(json!({ "phone": "4930123456" })), false, &mut seen, &mut report).is_some());
        assert!(check(ann(json!({ "email": " ANN@example.com" })), false, &mut seen, &mut report).is_none());
        let same = json!({ "email": "bob@example.com", "phone": "+4930123456" });
        assert!(check(ann(same), false, &mut seen, &mut report).is_none());
        let skipped: Vec<(&str, u64)> = report.skipped.iter().map(|(why, n)| (why.as_str(), *n)).collect();
        assert_eq!((skipped, report.not_imported), (vec![("duplicate_email", 2), ("duplicate_phone", 1)], 3));
    }

    #[test]
    fn what_the_project_has_already_stays_there() {
        let count = |found: Value| {
            let mut report = AuthReport::default();
            let user = check(ann(json!({})), false, &mut HashSet::new(), &mut report).unwrap();
            let mut found = found;
            found["id"] = json!(user.id);
            let found = HashMap::from([(user.id, serde_json::from_value(found).unwrap())]);
            report.count(&[user], &found);
            report
        };
        let report = count(json!({ "there": true, "taken": true, "logins": ["github"] }));
        assert_eq!((report.existing, report.address_taken, report.not_imported, report.importable), (1, 0, 0, 0));
        let report = count(json!({ "there": false, "taken": true, "logins": ["github"] }));
        assert_eq!((report.existing, report.address_taken, report.not_imported, report.importable), (0, 1, 1, 0));
        assert_eq!(report.taken_addresses, ["ann@example.com"]);
        let report = count(json!({ "there": false, "taken": false, "logins": ["github"] }));
        assert_eq!((report.importable, report.with_password, report.login_taken, report.logins.len()), (1, 1, 1, 0));
    }
}
