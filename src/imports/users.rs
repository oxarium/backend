//! The users of a Supabase source (migration.md "Auth users"): read from its `auth.users`, `auth.identities` and the
//! tables of second steps in batches, checked one by one and counted for the report. [`super::accounts`] writes what
//! comes. A batch is at most [`BATCH`] users and [`BATCH_BYTES`], and nothing holds more than one. The source is a
//! server that the caller names: whatever grows with what it sends is bounded.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use uuid::Uuid;

use super::JobError;
use super::accounts::Found;
use super::catalog;
use super::passkeys::{self, NewPasskey, SourcePasskey};
use super::report::AuthReport;
use super::source::SourceConn;
use crate::crypto::{Aad, Keyring};
use crate::enduser::factors::{MAX_FACTORS, MAX_NAME};
use crate::enduser::{providers, token, web};
use crate::error::AppResult;
use crate::password::{is_importable, is_importable_code};
use crate::totp;

/// Users of a batch, and its bytes: as the source sends them and as they are written.
const BATCH: usize = 500;
const BATCH_BYTES: usize = 4 * 1024 * 1024;
/// What a user gets before they are written (a holder, the key of a kept ban), at most, and what each of their second
/// steps and passkeys does (another id, the sealed secret).
const ADDED_BYTES: usize = 256;
const ADDED_TO_FACTOR: usize = 512;
/// `user_metadata` comes whole up to this many bytes of text. That is more than a user may write here
/// ([`token::USER_METADATA_MAX_BYTES`]): in some projects pictures stand in it.
const USER_METADATA_MAX: usize = 256 * 1024;
/// `app_metadata` is read up to this many bytes of text. One that an account may have is shorter: the spaces in the
/// source's text make it at most half as long again.
const APP_METADATA_READ: usize = 2 * 1024;
/// Logins read of one user, second steps, and passkeys: far more than anybody has.
pub(super) const EACH_MAX: usize = 100;
/// Recovery codes of one user, as many as the source makes at most.
const CODES_MAX: usize = 16;
/// Names of providers that the report counts apart; further ones count as `other`.
const NAMES_MAX: usize = 50;
/// Users that the report names of one kind.
const NAMED_MAX: usize = 20;

/// The columns that the source has of the tables read here and in [`super::sessions`]. Older sources lack some.
#[derive(Default)]
pub(super) struct Columns {
    found: HashSet<(String, String)>,
    /// Tables of newer sources that the import's role may not read, or not every row of. Without one of
    /// [`Self::NEEDED`] the import ends: who has a second step would come as if they had none.
    unread: HashSet<String>,
}

impl Columns {
    const NEEDED: [&str; 3] = ["users", "identities", "mfa_factors"];

    pub(super) async fn read(conn: &mut SourceConn) -> Result<Self, JobError> {
        let found: Vec<(String, String, bool)> = catalog::rows(
            conn,
            "SELECT jsonb_build_array(c.relname, a.attname, \
                                      has_table_privilege(c.oid, 'SELECT') AND NOT row_security_active(c.oid)) \
               FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
              WHERE a.attrelid IN (to_regclass('auth.users'), to_regclass('auth.identities'), \
                                   to_regclass('auth.mfa_factors'), to_regclass('auth.mfa_recovery_code_sets'), \
                                   to_regclass('auth.mfa_recovery_codes'), to_regclass('auth.webauthn_credentials'), \
                                   to_regclass('auth.sessions'), to_regclass('auth.refresh_tokens')) \
                AND a.attnum > 0 AND NOT a.attisdropped",
        )
        .await?;
        let mut columns = Self::default();
        for (table, column, readable) in found {
            if readable || Self::NEEDED.contains(&table.as_str()) {
                columns.found.insert((table, column));
            } else {
                columns.unread.insert(table);
            }
        }
        Ok(columns)
    }

    pub(super) fn has(&self, table: &str, column: &str) -> bool {
        self.found.contains(&(table.to_owned(), column.to_owned()))
    }

    /// SQL of a column of `auth.users u`, or a null of its type.
    pub(super) fn user(&self, column: &str, kind: &str) -> String {
        if self.has("users", column) { format!("u.{column}") } else { format!("NULL::{kind}") }
    }

    /// SQL of a column of `auth.identities i`, or a null of its type.
    fn identity(&self, column: &str, kind: &str) -> String {
        if self.has("identities", column) { format!("i.{column}") } else { format!("NULL::{kind}") }
    }

    /// SQL of a column of `auth.mfa_factors f`, or a null of its type.
    fn factor(&self, column: &str, kind: &str) -> String {
        if self.has("mfa_factors", column) { format!("f.{column}") } else { format!("NULL::{kind}") }
    }

    /// SQL: the user came from a SAML provider of the source.
    fn sso(&self) -> String {
        format!("coalesce({}, false)", self.user("is_sso_user", "boolean"))
    }

    /// SQL: the verified second steps of the user `u`, the oldest first ([`SourceFactor`]). One that was only begun
    /// (`unverified`) guards nothing. A source from before second steps has no table of them.
    fn factors(&self) -> String {
        if !self.has("mfa_factors", "user_id") {
            return "'[]'::jsonb".to_owned();
        }
        let codes =
            if self.has("mfa_recovery_code_sets", "mfa_factor_id") && self.has("mfa_recovery_codes", "code_hash") {
                format!(
                    "(SELECT coalesce(jsonb_agg(left(c.code_hash, 300)), '[]'::jsonb) \
                    FROM (SELECT rc.code_hash FROM auth.mfa_recovery_code_sets s \
                            JOIN auth.mfa_recovery_codes rc ON rc.mfa_recovery_code_set_id = s.id \
                           WHERE s.mfa_factor_id = f.id AND rc.consumed_at IS NULL LIMIT {}) c)",
                    CODES_MAX + 1
                )
            } else {
                "NULL::jsonb".to_owned()
            };
        format!(
            "(SELECT coalesce(jsonb_agg(jsonb_build_object( \
                         'id', f.id, 'kind', left(f.kind, 20), 'name', left(f.name, 200), \
                         'secret', left(f.secret, 64), 'created_at', f.created_at, 'updated_at', f.updated_at, \
                         'challenged_at', f.challenged_at, \
                         'codes', CASE WHEN f.kind = 'recovery_code' THEN {codes} END) \
                       ORDER BY f.created_at, f.id), '[]'::jsonb) \
                FROM (SELECT f.id, f.factor_type::text AS kind, {name} AS name, {secret} AS secret, \
                             {created_at} AS created_at, {updated_at} AS updated_at, {challenged_at} AS challenged_at \
                        FROM auth.mfa_factors f WHERE f.user_id = u.id AND f.status::text = 'verified' \
                       ORDER BY created_at, f.id LIMIT {EACH_MAX}) f)",
            name = self.factor("friendly_name", "text"),
            secret = self.factor("secret", "text"),
            created_at = self.factor("created_at", "timestamptz"),
            updated_at = self.factor("updated_at", "timestamptz"),
            challenged_at = self.factor("last_challenged_at", "timestamptz"),
        )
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
                    'factors', {factors}, 'passkeys', {passkeys}, {user_metadata}, {app_metadata}, \
                    'logins', (SELECT coalesce(jsonb_agg(jsonb_build_object( \
                                   'provider', left(l.provider, 60), 'subject', left(l.subject, 256), \
                                   'email', left(l.email, 255), 'created_at', l.created_at, \
                                   'last_sign_in_at', l.last_sign_in_at)), '[]'::jsonb) \
                                 FROM (SELECT i.provider, i.identity_data->>'email' AS email, \
                                              coalesce(nullif({provider_id}, ''), i.identity_data->>'sub') AS subject, \
                                              {login_created_at} AS created_at, {login_used_at} AS last_sign_in_at \
                                         FROM auth.identities i WHERE i.user_id = u.id \
                                        ORDER BY created_at, provider LIMIT {EACH_MAX}) l)) AS j \
             FROM auth.users u \
             CROSS JOIN LATERAL (SELECT {own_object} AS own, \
                                        {app_object} - '{{provider,providers}}'::text[] AS app OFFSET 0) m \
            WHERE u.id > $1::uuid ORDER BY u.id LIMIT $2::bigint), \
         lines AS (SELECT id, j::text AS line, \
                          jsonb_array_length(j->'factors') + jsonb_array_length(j->'passkeys') AS factors FROM page) \
         SELECT line FROM (SELECT id, line, sum(octet_length(line) + {ADDED_BYTES} + {ADDED_TO_FACTOR} * factors) \
                                              OVER (ORDER BY id) AS bytes FROM lines) x \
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
        factors = columns.factors(),
        passkeys = passkeys::of_user_sql(columns),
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

/// A verified second step as the source has it. No `Debug` here and below: a secret or a hash may stand in no log.
#[derive(Deserialize)]
struct SourceFactor {
    id: Uuid,
    kind: String,
    name: Option<String>,
    secret: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
    challenged_at: Option<String>,
    /// The hashes of the recovery codes that nobody has used, where they can be read.
    codes: Option<Vec<String>>,
}

/// A user as the source has them.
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
    /// They guard the account at the source.
    factors: Vec<SourceFactor>,
    passkeys: Vec<SourcePasskey>,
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

/// A second step that comes along.
#[derive(Serialize)]
struct NewFactor {
    id: Uuid,
    /// Its id where the workspace has one with the source's already: a source may be imported into two projects.
    other_id: Uuid,
    kind: &'static str,
    name: String,
    created_at: Option<String>,
    updated_at: Option<String>,
    challenged_at: Option<String>,
    /// Of an authenticator, until it is [`Self::seal`]ed.
    #[serde(skip)]
    secret: Option<[u8; totp::SECRET_LEN]>,
    key_id: Option<String>,
    /// The secret as it is kept under `id`, and as under `other_id`: it opens only as that factor's.
    sealed: Option<String>,
    other_sealed: Option<String>,
    /// The hashes of recovery codes.
    codes: Vec<String>,
}

/// The name of a second step or a passkey, as one may be here.
pub(super) fn name_of(there: Option<String>) -> String {
    there.unwrap_or_default().chars().filter(|c| !c.is_control()).take(MAX_NAME).collect()
}

impl NewFactor {
    /// `factor` with what of it comes along: a secret, or codes. `names`: those of the user's other factors.
    fn new(factor: SourceFactor, secret: Option<[u8; totp::SECRET_LEN]>, names: &mut HashSet<String>) -> Self {
        let name = name_of(factor.name);
        Self {
            id: factor.id,
            other_id: Uuid::now_v7(),
            kind: if secret.is_some() { "totp" } else { "recovery_code" },
            name: if names.insert(name.clone()) { name } else { String::new() },
            created_at: factor.created_at,
            updated_at: factor.updated_at,
            challenged_at: factor.challenged_at,
            secret,
            key_id: None,
            sealed: None,
            other_sealed: None,
            // Of an authenticator nobody has looked at any.
            codes: factor.codes.filter(|_| secret.is_none()).unwrap_or_default(),
        }
    }

    fn seal(&mut self, keyring: &Keyring, workspace_id: Uuid) -> AppResult<()> {
        let Some(secret) = self.secret.take() else { return Ok(()) };
        let seal = |factor_id| keyring.seal(&secret, Aad::EndUserFactor { workspace_id, factor_id });
        let (sealed, other) = (seal(self.id)?, seal(self.other_id)?);
        self.sealed = Some(HEXLOWER.encode(&sealed.blob));
        self.other_sealed = Some(HEXLOWER.encode(&other.blob));
        self.key_id = Some(sealed.key_id);
        Ok(())
    }
}

/// What comes along of a user's second steps, and how many stay behind. An authenticator comes when its secret can be
/// read: one that the source encrypted is bound to its key. Recovery codes come beside one, and a set without one that
/// is left is no loss. A security key is bound to the source's domain, and nothing here sends a code to a phone.
fn second_steps(factors: Vec<SourceFactor>) -> (Vec<NewFactor>, u64) {
    let (mut new, mut left, mut names) = (Vec::new(), 0, HashSet::new());
    let (sets, others): (Vec<_>, Vec<_>) = factors.into_iter().partition(|factor| factor.kind == "recovery_code");
    for factor in others {
        let secret = factor.secret.as_deref().filter(|_| factor.kind == "totp").and_then(totp::decode_secret);
        if secret.is_some() && new.len() < MAX_FACTORS {
            new.push(NewFactor::new(factor, secret, &mut names));
        } else {
            left += 1;
        }
    }
    let mut beside_one = !new.is_empty();
    for set in sets {
        let codes = set.codes.as_deref();
        if codes.is_some_and(<[String]>::is_empty) {
            continue;
        }
        let whole = codes.is_some_and(|codes| codes.len() <= CODES_MAX && codes.iter().all(|c| is_importable_code(c)));
        if whole && beside_one {
            new.push(NewFactor::new(set, None, &mut names));
            beside_one = false;
        } else {
            left += 1;
        }
    }
    (new, left)
}

/// What of a user stays behind, or what else is told of them before the cutover.
#[derive(Default)]
struct Less {
    unconfirmed: bool,
    no_proof: bool,
    second_step: bool,
    /// None of their second steps comes along, or so many beside one that does.
    second_step_left: bool,
    factors_left: u64,
    passkeys_left: u64,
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
    factors: Vec<NewFactor>,
    passkeys: Vec<NewPasskey>,
    /// The key of a ban that the project may have kept for the address, in hex.
    pub kept: Option<String>,
    #[serde(skip)]
    less: Less,
}

impl NewUser {
    /// Seals the secrets of their authenticators for the workspace, as they are written. Before that they are in no
    /// output of this.
    pub fn seal(&mut self, keyring: &Keyring, workspace_id: Uuid) -> AppResult<()> {
        self.factors.iter_mut().try_for_each(|factor| factor.seal(keyring, workspace_id))
    }

    /// Whether they may sign in: no ban of the source lasts, and they do not come closed.
    pub fn gets_in(&self) -> bool {
        self.banned_until.is_none() && !self.closed
    }

    /// Whether a second step comes along with them.
    pub fn has_second_step(&self) -> bool {
        !self.factors.is_empty()
    }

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
    pub(super) columns: Columns,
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
            columns: Columns::default(),
            sql: String::new(),
            shared: HashSet::new(),
            after: Uuid::nil(),
            ask: BATCH,
            done: true,
        };
        reader.report.passkeys_unread = columns.unread.contains("webauthn_credentials");
        if columns.has("users", "id") && columns.has("identities", "user_id") {
            let lists: Vec<Vec<Uuid>> = catalog::rows_of_a_table(conn, &shared_sql(&columns)).await?;
            reader.shared = lists.into_iter().flatten().collect();
            reader.sql = users_sql(&columns);
            reader.done = false;
        }
        reader.columns = columns;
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
    // here on its own, unless one comes along. And a SAML provider is the source's, not ours. These come bare: a mailed
    // code opens them, with the second step that they have here.
    let guarded = !user.factors.is_empty();
    let (factors, factors_left) = second_steps(user.factors);
    let confirmed = match (&address, &number) {
        (Some(_), _) => user.confirmed_at.is_some(),
        (None, Some(_)) => user.phone_confirmed_at.is_some(),
        (None, None) => true,
    };
    let whole = confirmed && !user.sso && (!guarded || !factors.is_empty());
    let there = user.passkeys.len();
    let passkeys = if whole { passkeys::along(user.passkeys) } else { Vec::new() };
    let long = |metadata: &RawValue| {
        metadata.get().len() > token::USER_METADATA_MAX_BYTES
            && !serde_json::from_str::<Value>(metadata.get()).is_ok_and(|value| token::user_metadata_fits(&value))
    };
    let mut less = Less {
        unconfirmed: !confirmed,
        no_proof: whole && address.is_some() && !user.proven,
        second_step: guarded,
        second_step_left: guarded && factors.is_empty(),
        factors_left: if factors.is_empty() { 0 } else { factors_left },
        passkeys_left: (there - passkeys.len()) as u64,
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
        factors,
        passkeys,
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
            (&mut self.second_step_left, less.second_step_left),
            (&mut self.with_passkey, !user.passkeys.is_empty()),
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
        self.factors_left += less.factors_left;
        self.passkeys_left += less.passkeys_left;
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
    const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    /// Ann, who confirmed her address by a mail, has a password and signs in with GitHub too; and what `differs`.
    fn ann(differs: Value) -> SourceUser {
        let mut user = json!({
            "id": Uuid::now_v7(), "email": "Ann@Example.com", "phone": null, "hash": BCRYPT,
            "confirmed_at": "2025-01-02T03:04:05+00:00", "phone_confirmed_at": null, "proven": true, "invited_at": null,
            "created_at": "2025-01-01T00:00:00+00:00", "updated_at": null, "last_sign_in_at": null,
            "banned_until": null, "deleted": false, "anonymous": false, "sso": false, "factors": [], "passkeys": [],
            "user_metadata": { "full_name": "Ann" }, "user_metadata_left": false,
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

    /// A second step named after its kind, with a secret or with codes.
    fn factor(kind: &str, secret: Option<&str>, codes: Option<&[String]>) -> Value {
        json!({ "id": Uuid::now_v7(), "kind": kind, "name": kind, "secret": secret, "created_at": null,
                "updated_at": null, "challenged_at": null, "codes": codes })
    }

    /// So many hashes of recovery codes, as the source makes them.
    fn codes(number: usize) -> Vec<String> {
        let hash = "RdescudvJCsgt3ub+b+dWRWJTmaaJObG9XS9wMjOF1Q";
        (0..number).map(|n| format!("$argon2id$v=19$m=19456,t=2,p=1${n:02}9tZXNhbHRzb21lc2FsdA${hash}")).collect()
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
        let (user, report) = checked(json!({ "factors": [factor("phone", None, None)] }));
        assert!(bare(user) && report.second_step_left == 1 && report.unsupported_hash == 0);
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

    /// Whoever has a second step comes with one or with nothing to pass before it.
    #[test]
    fn an_authenticator_comes_along_or_its_user_comes_bare() {
        let totp = || factor("totp", Some(SECRET), None);
        let come = |user: &NewUser| user.factors.iter().map(|f| (f.kind, f.name.clone())).collect::<Vec<_>>();
        let counts = |r: &AuthReport| (r.with_second_step, r.second_step_left, r.factors_left, r.with_password);
        let (user, report) = checked(json!({ "factors": [totp()] }));
        let user = user.unwrap();
        assert_eq!((come(&user), ways(&user)), (vec![("totp", "totp".to_owned())], (true, vec!["github"])));
        assert_eq!(counts(&report), (1, 0, 0, 1));
        let (user, _) = checked(json!({ "factors": [factor("totp", Some(SECRET), Some(&codes(1)))] }));
        assert!(user.is_some_and(|u| u.factors[0].codes.is_empty()), "no set of codes");
        // With the codes that are left, and without what only the source can ask for.
        let set = |codes: &[String]| factor("recovery_code", None, Some(codes));
        let all = json!([factor("phone", None, None), set(&codes(16)), totp(), factor("webauthn", None, None)]);
        let (user, report) = checked(json!({ "factors": all }));
        let user = user.unwrap();
        assert_eq!(
            user.factors.iter().map(|f| (f.kind, f.codes.len())).collect::<Vec<_>>(),
            [("totp", 0), ("recovery_code", 16)]
        );
        assert_eq!(counts(&report), (1, 0, 2, 1));
        // Not these codes: more than the source makes, another hash, a second set, a table that cannot be read. A set
        // that is used up is no loss.
        let bcrypt = [BCRYPT.to_owned()];
        for (sets, comes, left) in [
            (vec![set(&codes(17))], 1, 1),
            (vec![set(&bcrypt)], 1, 1),
            (vec![set(&codes(2)), set(&codes(3))], 2, 1),
            (vec![factor("recovery_code", None, None)], 1, 1),
            (vec![set(&[])], 1, 0),
        ] {
            let factors = [vec![totp()], sets].concat();
            let (user, report) = checked(json!({ "factors": factors }));
            assert_eq!((user.unwrap().factors.len(), counts(&report)), (comes, (1, 0, left, 1)));
        }
        // None of these can come: codes alone never stand for a second step here either.
        let encrypted = r#"{"key_id":"1","alg":"aes-gcm-hkdf","data":"AAAA","nonce":"AAAA"}"#;
        for alone in [
            factor("totp", Some(encrypted), None),
            factor("totp", Some("JBSWY3DPEHPK3PXP"), None),
            factor("totp", None, None),
            factor("webauthn", Some(SECRET), None),
            set(&codes(3)),
        ] {
            let (user, report) = checked(json!({ "factors": [alone] }));
            let user = user.unwrap();
            assert_eq!((ways(&user), user.factors.len(), counts(&report)), ((false, vec![]), 0, (1, 1, 0, 0)));
        }
        // An account that comes bare anyway is not opened without it either.
        let (user, report) = checked(json!({ "factors": [totp()], "confirmed_at": null, "proven": false }));
        let user = user.unwrap();
        assert_eq!((ways(&user), user.factors.len(), counts(&report)), ((false, vec![]), 1, (1, 0, 0, 0)));
        // Names are as ours: without control characters, of 120 at most, and each once.
        let named = |name: &str| {
            let mut factor = totp();
            factor["name"] = json!(name);
            factor
        };
        let long = "n".repeat(130);
        let names = [named("one\u{7}"), named("one"), named(""), named(""), named(&long)];
        let (user, _) = checked(json!({ "factors": names }));
        let names: Vec<String> = user.unwrap().factors.into_iter().map(|f| f.name).collect();
        assert_eq!(names, ["one", "", "", "", &long[..120]]);
        let (user, report) = checked(json!({ "factors": vec![totp(); 12] }));
        assert_eq!((user.unwrap().factors.len(), report.factors_left), (MAX_FACTORS, 2));
    }

    #[test]
    fn a_secret_is_sealed_before_it_is_written_and_opens_as_one_factor() {
        let keyring = Keyring::new(&crate::config::KeyMaterial { id: "k1".into(), key: [7; 32] }, &[]);
        let workspace_id = Uuid::from_u128(9);
        let (user, _) = checked(json!({ "factors": [factor("totp", Some(SECRET), None)] }));
        let mut user = user.unwrap();
        assert!(!serde_json::to_string(&user).unwrap().contains(SECRET));
        user.seal(&keyring, workspace_id).unwrap();
        let written = serde_json::to_string(&user).unwrap();
        let secret = totp::decode_secret(SECRET).unwrap();
        assert!(!written.contains(SECRET) && !written.contains(&HEXLOWER.encode(&secret)));
        let written: Value = serde_json::from_str(&written).unwrap();
        let factor = &written["factors"][0];
        assert_eq!(factor.get("secret"), None);
        let open = |sealed: &str, id: &str| {
            let blob = HEXLOWER.decode(factor[sealed].as_str().unwrap().as_bytes()).unwrap();
            let factor_id = factor[id].as_str().unwrap().parse().unwrap();
            keyring.open(factor["key_id"].as_str().unwrap(), &blob, Aad::EndUserFactor { workspace_id, factor_id }).ok()
        };
        assert_eq!(open("sealed", "id").as_deref(), Some(&secret[..]));
        assert_eq!(open("other_sealed", "other_id").as_deref(), Some(&secret[..]));
        assert_eq!((open("sealed", "other_id"), open("other_sealed", "id")), (None, None));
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
