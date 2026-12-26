//! What an account shows to its app: GoTrue's user object (auth.md "The user") and the claims of an access token.
//! The database sends the columns ([`Profile`], [`WayIn`]) and the object is put together here: building it there cost
//! several times what finding the account does, at every sign-in, refresh and `getUser`.
//!
//! It tells of the account alone: its id (`sub`), its address, its metadata, its own ways in, and when it came to this
//! project and last signed in here. Never of the person, which would tell one project about another
//! (docs/auth-parity.md rule 6).

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::serde::rfc3339;
use uuid::Uuid;

use super::passkeys::PASSKEY;
use super::providers::gotrue_name;
use super::store::PERSON_STATUS;
use super::users::{ACCOUNT_ID, consented};
use crate::error::{AppError, AppResult};
use crate::wsdb::{FromColumn, Json, epoch};

/// The join that a [`Profile`] of `u` reads its account `c` from, in `project` (SQL of a uuid). Whoever has withdrawn
/// the consent has none.
pub fn account_of(project: &str) -> String {
    format!("JOIN auth.consents c ON c.user_id = u.id AND c.project_id = {project} AND {}", consented("c"))
}

crate::columns! {
    /// The account `c` of `u` in `project` ([`account_of`]). Where `preview` (SQL) holds, a preview's own metadata
    /// shows over the account's (auth.md "At a preview's address").
    pub struct Profile(project: &str, preview: &str) {
        /// The person, or the row that holds an account without one.
        pub holder: Uuid = "u.id",
        /// The person's own status: a ban by the project is not in it.
        pub status: String = PERSON_STATUS,
        /// The account's id: one person has a different one in each project.
        pub id: Uuid = ACCOUNT_ID,
        email: Option<String> = "coalesce(c.email, u.email)",
        /// The account has an address of its own, and with it an `email` identity: its id is made from the
        /// account's, so that it stays the same without a row.
        email_identity: Option<Uuid> =
            format!("CASE WHEN c.email IS NOT NULL THEN md5('email:' || {ACCOUNT_ID}::text)::uuid END"),
        email_confirmed_at: Option<OffsetDateTime> = epoch("c.email_confirmed_at"),
        phone: Option<String> = "c.phone",
        pub is_anonymous: bool = "c.is_anonymous",
        pub name: Option<String> = "u.name",
        pub picture: Option<String> = "u.picture_url",
        user_metadata: Json<Metadata> = "c.user_metadata",
        preview_metadata: Option<Json<Metadata>> = format!("CASE WHEN {preview} THEN c.preview_user_metadata END"),
        app_metadata: Json<Metadata> = "c.app_metadata",
        identities: Option<Json<Vec<Identity>>> = identities_of(project),
        address_change: Option<Json<(String, Moment)>> = address_change_of(project),
        /// The factors of its second step, as its row keeps them for this object.
        factors: Option<Json<Stored>> = "c.factors",
        made_by: Option<String> = "c.made_by",
        pub invited_at: Option<OffsetDateTime> = epoch("c.invited_at"),
        created_at: OffsetDateTime = epoch("c.granted_at"),
        last_seen_at: OffsetDateTime = epoch("c.last_seen_at"),
        updated_at: OffsetDateTime = epoch("c.updated_at"),
    }
}

crate::columns! {
    /// How the session `s` was opened.
    pub struct WayIn() {
        amr: String = "array_to_string(s.amr, ',')",
        pub auth_time: OffsetDateTime = epoch("s.auth_time"),
        methods: Json<Vec<Kept>> = "s.methods",
    }
}

/// The rows of `auth.identities` of the account in `project`, oldest first ([`Identity`]).
fn identities_of(project: &str) -> String {
    let at = |column: &str| format!("{}::text", epoch(&format!("i.{column}")));
    format!(
        "(SELECT json_agg(json_build_array(i.id, i.provider, i.subject, i.email, i.data, {}, {}, {}) \
                          ORDER BY i.created_at) \
            FROM auth.identities i WHERE i.user_id = u.id AND i.project_id = {project})",
        at("last_sign_in_at"),
        at("created_at"),
        at("updated_at"),
    )
}

/// The address that waits for its confirmation in `project`, and since when.
fn address_change_of(project: &str) -> String {
    format!(
        "(SELECT json_build_array(ch.email, {}::text) FROM auth_private.challenges ch \
           WHERE ch.user_id = u.id AND ch.project_id = {project} AND ch.kind = 'email_change_new' \
             AND ch.consumed_at IS NULL AND ch.expires_at > now() \
           ORDER BY ch.created_at DESC LIMIT 1)",
        epoch("ch.created_at"),
    )
}

/// A way in that the account has besides its address and password.
#[derive(Deserialize)]
struct Identity {
    id: Uuid,
    provider: String,
    subject: String,
    email: Option<String>,
    data: Metadata,
    last_sign_in_at: Option<Moment>,
    created_at: Moment,
    updated_at: Moment,
}

/// A time inside a JSON column: the text of [`epoch`].
#[derive(Clone, Copy)]
struct Moment(OffsetDateTime);

impl<'de> Deserialize<'de> for Moment {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let text = String::deserialize(from)?;
        OffsetDateTime::from_column(Some(text)).map(Self).ok_or_else(|| D::Error::custom("not a time"))
    }
}

/// A JSON object as it is stored: its keys, and each value as it stands.
pub type Metadata = BTreeMap<String, Stored>;

/// A stored JSON value, without the spaces that Postgres writes into it: they would count in the length of a token.
#[derive(Serialize)]
#[serde(transparent)]
pub struct Stored(Box<RawValue>);

impl Stored {
    pub fn is_null(&self) -> bool {
        self.0.get() == "null"
    }
}

impl<'de> Deserialize<'de> for Stored {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        let value = Box::<RawValue>::deserialize(from)?;
        if !value.get().starts_with(['{', '[']) {
            return Ok(Self(value));
        }
        RawValue::from_string(compact(value.get())).map(Self).map_err(D::Error::custom)
    }
}

/// `json` without the whitespace outside its strings.
fn compact(json: &str) -> String {
    let (mut text, mut escaped) = (false, false);
    json.chars()
        .filter(|c| {
            if !text {
                text = *c == '"';
                return !c.is_ascii_whitespace();
            }
            text = escaped || *c != '"';
            escaped = !escaped && *c == '\\';
            true
        })
        .collect()
}

/// A metadata object as an app reads it. A key that is given again takes the new value.
pub type Fields<'a> = BTreeMap<&'a str, Field<'a>>;

#[derive(Serialize)]
#[serde(untagged)]
pub enum Field<'a> {
    Stored(&'a Stored),
    Text(Cow<'a, str>),
    Id(Uuid),
    Flag(bool),
    Names(Vec<Cow<'a, str>>),
}

fn text(value: &str) -> Field<'_> {
    Field::Text(Cow::Borrowed(value))
}

/// The fields of stored `metadata`.
fn stored(metadata: &Metadata) -> impl Iterator<Item = (&str, Field<'_>)> {
    metadata.iter().map(|(key, value)| (key.as_str(), Field::Stored(value)))
}

/// The fields of stored `metadata` with `ours` over them.
fn stored_under<'a>(metadata: &'a Metadata, ours: impl IntoIterator<Item = (&'a str, Field<'a>)>) -> Fields<'a> {
    let mut fields: Fields = stored(metadata).collect();
    fields.extend(ours);
    fields
}

/// A verified factor of an account, as its access token names it.
#[derive(Serialize, Deserialize)]
pub struct Factor<'a> {
    id: Uuid,
    factor_type: &'a str,
    #[serde(skip_serializing)]
    status: &'a str,
}

/// GoTrue's user object. What an account does not have is `""` (`email`, `phone`) or left out, as there.
#[derive(Serialize)]
pub struct User<'a> {
    pub id: Uuid,
    aud: &'static str,
    role: &'static str,
    email: &'a str,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    email_confirmed_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub invited_at: Option<OffsetDateTime>,
    phone: &'a str,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<OffsetDateTime>,
    /// An address that waits for its confirmation: apps show "waiting for …" from it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_email: Option<&'a str>,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub email_change_sent_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    last_sign_in_at: Option<OffsetDateTime>,
    app_metadata: Fields<'a>,
    user_metadata: Fields<'a>,
    identities: Option<Vec<UserIdentity<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    factors: Option<&'a Stored>,
    #[serde(with = "rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rfc3339")]
    updated_at: OffsetDateTime,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub banned_until: Option<OffsetDateTime>,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<OffsetDateTime>,
    is_anonymous: bool,
}

impl User<'_> {
    /// The object, for an answer that adds to it.
    pub fn value(&self) -> AppResult<Value> {
        serde_json::to_value(self).map_err(AppError::internal)
    }
}

/// A way in, as GoTrue's user object lists it.
#[derive(Serialize)]
pub struct UserIdentity<'a> {
    pub identity_id: Uuid,
    /// The account at the provider.
    id: Field<'a>,
    user_id: Uuid,
    identity_data: Fields<'a>,
    pub provider: Cow<'a, str>,
    #[serde(with = "rfc3339::option", skip_serializing_if = "Option::is_none")]
    last_sign_in_at: Option<OffsetDateTime>,
    #[serde(with = "rfc3339")]
    created_at: OffsetDateTime,
    #[serde(with = "rfc3339")]
    updated_at: OffsetDateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
}

/// The way in by an address, with a password or a mailed code.
const EMAIL: &str = "email";

/// The name of an identity's provider that apps know (auth.md "Names").
fn provider_name(provider: &str) -> Cow<'_, str> {
    if provider == "password" { Cow::Borrowed(EMAIL) } else { gotrue_name(provider) }
}

impl Profile {
    /// Whether the person may sign in (a project's ban aside).
    pub fn active(&self) -> bool {
        self.status == "active"
    }

    /// The address, `""` without one.
    pub fn email(&self) -> &str {
        self.email.as_deref().unwrap_or("")
    }

    pub fn confirmed(&self) -> bool {
        self.email_confirmed_at.is_some()
    }

    pub fn phone(&self) -> &str {
        self.phone.as_deref().unwrap_or("")
    }

    /// An account that the project's key made, nobody by signing up.
    fn by_key(&self) -> bool {
        matches!(self.made_by.as_deref(), Some("key" | "admin"))
    }

    /// The account's second step: the factors that are verified, `None` without one. A policy asks by it for `aal2`
    /// from whoever has one, so factors that cannot be read are an error and not none.
    pub fn second_step(&self) -> AppResult<Option<Vec<Factor<'_>>>> {
        let Some(Json(factors)) = &self.factors else { return Ok(None) };
        let mut factors: Vec<Factor> = serde_json::from_str(factors.0.get()).map_err(AppError::internal)?;
        factors.retain(|factor| factor.status == "verified");
        Ok(Some(factors).filter(|factors| !factors.is_empty()))
    }

    /// GoTrue's user object, as the session that `way` opened sees it.
    pub fn user<'a>(&'a self, way: Option<&'a WayIn>) -> User<'a> {
        let factors = self.factors.as_ref().map(|Json(factors)| factors);
        User { identities: Some(self.identities()), factors, ..self.listed(way) }
    }

    /// The object in a list of users: `identities` is `null` and `factors` missing, as GoTrue leaves them out there.
    pub fn listed<'a>(&'a self, way: Option<&'a WayIn>) -> User<'a> {
        let (new_email, email_change_sent_at) =
            self.address_change.as_ref().map(|Json((email, at))| (email.as_str(), at.0)).unzip();
        // An account that a key or an import made has not signed in while it was last seen when it was made: no
        // `last_sign_in_at`, so that apps can list who never came.
        let made = self.by_key() || self.made_by.as_deref() == Some("import");
        let came = !made || self.last_seen_at != self.created_at;
        User {
            id: self.id,
            aud: "authenticated",
            role: "authenticated",
            email: self.email(),
            email_confirmed_at: self.email_confirmed_at,
            invited_at: None,
            phone: self.phone(),
            confirmed_at: self.email_confirmed_at,
            new_email,
            email_change_sent_at,
            last_sign_in_at: came.then_some(self.last_seen_at),
            app_metadata: self.app_metadata(way),
            user_metadata: self.user_metadata(),
            identities: None,
            factors: None,
            created_at: self.created_at,
            updated_at: self.updated_at,
            banned_until: None,
            deleted_at: None,
            is_anonymous: self.is_anonymous,
        }
    }

    /// `user_metadata`: what the account stored, over the name and the picture, over what GoTrue copies there from
    /// the address's identity. The copies are made here and never saved: `updateUser({ data })` does not keep them,
    /// and they follow the address.
    pub fn user_metadata(&self) -> Fields<'_> {
        let mut fields = Fields::new();
        if self.by_key() {
            // Only this for an account that a key made, and nothing for an invitation that nobody has accepted:
            // people copy the metadata into their own tables.
            if self.confirmed() || self.invited_at.is_none() {
                fields.insert("email_verified", Field::Flag(self.confirmed()));
            }
        } else if self.email_identity.is_some() {
            fields.extend(self.address());
        }
        for (key, value) in [("name", &self.name), ("picture", &self.picture)] {
            if let Some(value) = value {
                fields.insert(key, text(value));
            }
        }
        fields.extend(stored(&self.user_metadata.0));
        fields.extend(self.preview_metadata.iter().flat_map(|own| stored(&own.0)));
        fields
    }

    /// What GoTrue says of the account's address in its metadata and in its identity.
    fn address(&self) -> [(&str, Field<'_>); 4] {
        [
            ("sub", Field::Id(self.id)),
            ("email", text(self.email())),
            ("email_verified", Field::Flag(self.confirmed())),
            ("phone_verified", Field::Flag(false)),
        ]
    }

    /// `app_metadata`: what the project's key stored, and the ways in, which are ours to say: the account's own and
    /// that of the session, oldest first. The person's others would tell about other projects.
    pub fn app_metadata<'a>(&'a self, way: Option<&'a WayIn>) -> Fields<'a> {
        let own = self.rows().map(|row| (row.created_at.0, row.provider.as_str()));
        let opened = way.and_then(|way| Some((way.auth_time, way.provider()?)));
        let mut ways: Vec<(OffsetDateTime, &str)> = own.chain(opened).collect();
        ways.sort_by_key(|(since, _)| *since);
        let mut names: Vec<Cow<'_, str>> = Vec::with_capacity(ways.len().max(1));
        for name in ways.into_iter().map(|(_, provider)| provider_name(provider)) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        if names.is_empty() && !self.is_anonymous {
            names.push(Cow::Borrowed(EMAIL));
        }
        let mut fields: Fields = stored(&self.app_metadata.0).collect();
        if let Some(first) = names.first() {
            fields.insert("provider", Field::Text(first.clone()));
            fields.insert("providers", Field::Names(names));
        } else {
            // A guest has none, as GoTrue's.
            fields.remove("provider");
            fields.remove("providers");
        }
        fields
    }

    fn rows(&self) -> impl Iterator<Item = &Identity> {
        self.identities.iter().flat_map(|rows| &rows.0)
    }

    /// The ways in: the address first, then the account's own providers, oldest first.
    pub fn identities(&self) -> Vec<UserIdentity<'_>> {
        let address = self.email_identity.map(|identity_id| UserIdentity {
            identity_id,
            id: Field::Id(self.id),
            user_id: self.id,
            identity_data: stored_under(&self.user_metadata.0, self.address()),
            provider: Cow::Borrowed(EMAIL),
            last_sign_in_at: Some(self.last_seen_at),
            created_at: self.created_at,
            updated_at: self.updated_at,
            email: self.email.as_deref(),
        });
        let provided = self.rows().filter(|row| provider_name(&row.provider) != EMAIL).map(|row| {
            let mut identity_data = stored_under(&row.data, [("sub", text(&row.subject))]);
            match &row.email {
                Some(email) => identity_data.insert("email", text(email)),
                None => identity_data.remove("email"),
            };
            UserIdentity {
                identity_id: row.id,
                id: text(&row.subject),
                user_id: self.id,
                identity_data,
                provider: provider_name(&row.provider),
                last_sign_in_at: row.last_sign_in_at.map(|at| at.0),
                created_at: row.created_at.0,
                updated_at: row.updated_at.0,
                email: row.email.as_deref(),
            }
        });
        address.into_iter().chain(provided).collect()
    }
}

/// What a session keeps of a method besides its name in `amr`: when, and at which provider (our key).
#[derive(Deserialize)]
struct Kept {
    method: String,
    timestamp: i64,
    provider: Option<String>,
}

/// A method of a session, as GoTrue's `amr` claim lists it.
#[derive(Serialize)]
pub struct Method<'a> {
    method: &'a str,
    timestamp: i64,
}

impl<'a> Method<'a> {
    pub fn new(method: &'a str, at: OffsetDateTime) -> Self {
        Self { method, timestamp: at.unix_timestamp() }
    }
}

impl WayIn {
    /// The methods as an ID token names them (RFC 8176): `pwd`, `otp`, `fed`.
    pub fn amr(&self) -> impl Iterator<Item = &str> {
        self.amr.split(',').filter(|method| !method.is_empty())
    }

    /// The methods with their times, the newest first, as GoTrue's `amr` claim lists them. One that the session keeps
    /// no time of has the session's own.
    pub fn methods(&self) -> Vec<Method<'_>> {
        let kept = self.methods.0.iter();
        let mut methods: Vec<_> = kept.map(|kept| Method { method: &kept.method, timestamp: kept.timestamp }).collect();
        let timestamp = self.auth_time.unix_timestamp();
        for method in self.amr() {
            let method = match method {
                "pwd" => "password",
                "fed" => "oauth",
                other => other,
            };
            if methods.iter().all(|listed| listed.method != method) {
                methods.push(Method { method, timestamp });
            }
        }
        methods.sort_by_key(|method| std::cmp::Reverse(method.timestamp));
        methods
    }

    /// The provider that opened the session, [`EMAIL`] for an address. None for a guest, for a passkey, for a session
    /// that came along from another server, and for an app's login that was not kept: it is one of the account's own,
    /// most likely.
    fn provider(&self) -> Option<&str> {
        let came_by = |way: &str| self.amr().any(|method| method == way);
        match self.methods.0.iter().find_map(|kept| kept.provider.as_deref()) {
            Some(provider) => Some(provider),
            // From before sessions kept it, when most were Google's.
            None if came_by("fed") => Some("google"),
            None if ["oauth", "anonymous", "import", PASSKEY].into_iter().any(came_by) => None,
            None => Some(EMAIL),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::json;

    use super::*;

    fn at(minute: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_797_120_000 + minute * 60).unwrap()
    }

    fn stored_as<T: DeserializeOwned>(json: &str) -> Json<T> {
        Json::from_column(Some(json.to_owned())).unwrap()
    }

    /// Somebody who signed up with an address and confirmed it.
    fn ana() -> Profile {
        Profile {
            holder: Uuid::from_u128(1),
            status: "active".to_owned(),
            id: Uuid::from_u128(2),
            email: Some("ana@example.test".to_owned()),
            email_identity: Some(Uuid::from_u128(3)),
            email_confirmed_at: Some(at(1)),
            phone: None,
            is_anonymous: false,
            name: None,
            picture: None,
            user_metadata: stored_as(r#"{"plan": "pro", "tags": ["a b", {"c": 1.50}]}"#),
            preview_metadata: None,
            app_metadata: stored_as("{}"),
            identities: None,
            address_change: None,
            factors: None,
            made_by: None,
            invited_at: None,
            created_at: at(0),
            last_seen_at: at(5),
            updated_at: at(2),
        }
    }

    fn way(amr: &str, minute: i64) -> WayIn {
        WayIn { amr: amr.to_owned(), auth_time: at(minute), methods: stored_as("[]") }
    }

    fn identities(rows: &[(&str, i64)]) -> Option<Json<Vec<Identity>>> {
        let rows: Vec<Value> = rows
            .iter()
            .map(|(provider, minute)| {
                let seconds = at(*minute).unix_timestamp().to_string();
                let subject = format!("{provider}-1");
                let data = json!({ "sub": "old", "full_name": "Ana", "email": "not proven" });
                json!([Uuid::from_u128(9), provider, subject, null, data, null, seconds, seconds])
            })
            .collect();
        Some(stored_as(&Value::Array(rows).to_string()))
    }

    #[test]
    fn a_user_reads_as_gotrue_writes_it() {
        let (id, ana) = (Uuid::from_u128(2).to_string(), ana());
        let expected = json!({
            "id": id, "aud": "authenticated", "role": "authenticated", "email": "ana@example.test", "phone": "",
            "email_confirmed_at": "2026-12-13T00:01:00Z", "confirmed_at": "2026-12-13T00:01:00Z",
            "last_sign_in_at": "2026-12-13T00:05:00Z",
            "app_metadata": { "provider": "email", "providers": ["email"] },
            "user_metadata": {
                "sub": id, "email": "ana@example.test", "email_verified": true, "phone_verified": false,
                "plan": "pro", "tags": ["a b", { "c": 1.5 }],
            },
            "identities": [{
                "identity_id": Uuid::from_u128(3), "id": id, "user_id": id, "provider": "email",
                "email": "ana@example.test",
                "identity_data": {
                    "sub": id, "email": "ana@example.test", "email_verified": true, "phone_verified": false,
                    "plan": "pro", "tags": ["a b", { "c": 1.5 }],
                },
                "last_sign_in_at": "2026-12-13T00:05:00Z", "created_at": "2026-12-13T00:00:00Z",
                "updated_at": "2026-12-13T00:02:00Z",
            }],
            "created_at": "2026-12-13T00:00:00Z", "updated_at": "2026-12-13T00:02:00Z", "is_anonymous": false,
        });
        assert_eq!(ana.user(Some(&way("pwd", 5))).value().unwrap(), expected);
        assert_eq!(ana.user(None).value().unwrap(), expected);
    }

    #[test]
    fn a_stored_value_loses_only_the_space_between_its_parts() {
        let Json(values): Json<Metadata> =
            stored_as(r#"{"a": {"b c": [1, 2.50, " , : \" [ "], "d\\": "x\\\\\" y"}, "e": " f ", "g": 1e2}"#);
        let text = serde_json::to_string(&values).unwrap();
        assert_eq!(text, r#"{"a":{"b c":[1,2.50," , : \" [ "],"d\\":"x\\\\\" y"},"e":" f ","g":1e2}"#);
    }

    #[test]
    fn metadata_is_laid_over_in_order() {
        let text = |profile: &Profile| serde_json::to_value(profile.user_metadata()).unwrap();
        let ana = Profile {
            name: Some("Ana".to_owned()),
            picture: Some("https://example.test/ana.png".to_owned()),
            user_metadata: stored_as(r#"{"name": "Ana B", "email_verified": "mine", "x": 1}"#),
            ..ana()
        };
        let mut expected = json!({
            "sub": ana.id, "email": "ana@example.test", "email_verified": "mine", "phone_verified": false,
            "name": "Ana B", "picture": "https://example.test/ana.png", "x": 1,
        });
        assert_eq!(text(&ana), expected);
        let ana = Profile { preview_metadata: Some(stored_as(r#"{"x": 2, "y": null}"#)), ..ana };
        expected["x"] = json!(2);
        expected["y"] = Value::Null;
        assert_eq!(text(&ana), expected);

        // A key's account says only whether the address is confirmed, an open invitation not even that.
        let by_key = |made_by: &str, invited_at, email_confirmed_at| Profile {
            made_by: Some(made_by.to_owned()),
            invited_at,
            email_confirmed_at,
            user_metadata: stored_as("{}"),
            ..self::ana()
        };
        assert_eq!(text(&by_key("key", None, Some(at(1)))), json!({ "email_verified": true }));
        assert_eq!(text(&by_key("admin", None, None)), json!({ "email_verified": false }));
        assert_eq!(text(&by_key("key", Some(at(1)), None)), json!({}));
        assert_eq!(text(&by_key("key", Some(at(1)), Some(at(2)))), json!({ "email_verified": true }));
    }

    #[test]
    fn who_never_came_has_no_last_sign_in() {
        let last = |profile: Profile| profile.user(None).last_sign_in_at;
        let made = |made_by: Option<&str>, last_seen_at| Profile {
            made_by: made_by.map(str::to_owned),
            last_seen_at,
            ..ana()
        };
        assert_eq!(last(made(Some("key"), at(0))), None);
        assert_eq!(last(made(Some("admin"), at(0))), None);
        assert_eq!(last(made(Some("key"), at(3))), Some(at(3)));
        assert_eq!(last(made(Some("import"), at(0))), None, "neither here nor at the source");
        assert_eq!(last(made(Some("import"), at(3))), Some(at(3)));
        assert_eq!(last(made(None, at(0))), Some(at(0)));
    }

    #[test]
    fn the_providers_are_the_accounts_own_and_the_sessions_oldest_first() {
        let providers = |rows: &[(&str, i64)], way: Option<&WayIn>| {
            let ana = Profile {
                app_metadata: stored_as(r#"{"provider": "mine", "providers": [], "role": "editor"}"#),
                identities: identities(rows),
                ..ana()
            };
            let app = serde_json::to_value(ana.app_metadata(way)).unwrap();
            assert_eq!((&app["provider"], &app["role"]), (&app["providers"][0], &json!("editor")));
            app["providers"].clone()
        };
        let kept = |amr: &str, provider: &str| {
            let method = json!([{ "method": "oauth", "provider": provider, "timestamp": at(5).unix_timestamp() }]);
            WayIn { methods: stored_as(&method.to_string()), ..way(amr, 5) }
        };
        assert_eq!(providers(&[], None), json!(["email"]));
        assert_eq!(providers(&[], Some(&kept("fed", "microsoft"))), json!(["azure"]));
        assert_eq!(providers(&[("google", 3)], Some(&kept("oauth", "github"))), json!(["google", "github"]));
        assert_eq!(providers(&[("github", 3)], Some(&kept("oauth", "github"))), json!(["github"]));
        // From before the provider was kept.
        assert_eq!(providers(&[], Some(&way("fed", 5))), json!(["google"]));
        assert_eq!(providers(&[("github", 3)], Some(&way("oauth", 5))), json!(["github"]));
        assert_eq!(providers(&[("google", 3), ("password", 1)], None), json!(["email", "google"]));
        assert_eq!(providers(&[("google", 3)], Some(&way("pwd", 5))), json!(["google", "email"]));
        assert_eq!(
            providers(&[("github", 3), ("google", 4)], Some(&way("otp", 1))),
            json!(["email", "github", "google"])
        );
        // As GoTrue names them, not by our keys.
        assert_eq!(
            providers(&[("custom-acme", 1), ("microsoft", 2), ("linkedin", 3), ("x", 4)], None),
            json!(["custom:acme", "azure", "linkedin_oidc", "x"])
        );
    }

    #[test]
    fn an_identity_shows_what_its_provider_said() {
        let ana = Profile { identities: identities(&[("google", 3), ("password", 1), ("microsoft", 4)]), ..ana() };
        let user = ana.user(None).value().unwrap();
        let listed: Vec<_> = user["identities"].as_array().unwrap().iter().map(|i| &i["provider"]).collect();
        assert_eq!(listed, ["email", "google", "azure"]);
        assert_eq!(
            user["identities"][1],
            json!({
                "identity_id": Uuid::from_u128(9), "id": "google-1", "user_id": ana.id, "provider": "google",
                "identity_data": { "sub": "google-1", "full_name": "Ana" },
                "created_at": "2026-12-13T00:03:00Z", "updated_at": "2026-12-13T00:03:00Z",
            })
        );
        let guest = Profile {
            email: None,
            email_identity: None,
            email_confirmed_at: None,
            is_anonymous: true,
            user_metadata: stored_as("{}"),
            ..self::ana()
        };
        let user = guest.user(None).value().unwrap();
        assert_eq!((&user["identities"], &user["user_metadata"]), (&json!([]), &json!({})));
        assert_eq!((&user["email"], &user["phone"], &user["is_anonymous"]), (&json!(""), &json!(""), &json!(true)));
        assert_eq!((&user["app_metadata"], way("anonymous", 5).provider()), (&json!({}), None));
        assert_eq!(way("import", 5).provider(), None);
        assert_eq!(way("pwd,passkey", 5).provider(), None, "it says nothing of the address");
        assert!(user.get("email_confirmed_at").is_none() && user.get("confirmed_at").is_none(), "{user}");
    }

    #[test]
    fn an_address_change_shows_while_it_waits() {
        let seconds = at(7).unix_timestamp();
        let change = stored_as(&format!(r#"["new@example.test", "{seconds}.250000"]"#));
        let user = Profile { address_change: Some(change), ..ana() }.user(None).value().unwrap();
        assert_eq!(user["new_email"], "new@example.test");
        assert_eq!(user["email_change_sent_at"], "2026-12-13T00:07:00.25Z");
    }

    #[test]
    fn the_factors_show_at_the_user_and_not_in_a_list() {
        let stored = r#"[{"id": "f", "status": "verified", "phone": ""}]"#;
        let ana = Profile { factors: Some(stored_as(stored)), ..ana() };
        let user = ana.user(None).value().unwrap();
        assert_eq!(user["factors"], json!([{ "id": "f", "status": "verified", "phone": "" }]));
        assert_eq!(ana.listed(None).value().unwrap().get("factors"), None);
        assert_eq!(self::ana().user(None).value().unwrap().get("factors"), None, "no key without any");
    }

    #[test]
    fn the_second_step_is_what_is_verified() {
        let [phone, tablet] = [Uuid::from_u128(1), Uuid::from_u128(2)];
        let of = |stored: String| Profile { factors: Some(stored_as(&stored)), ..ana() };
        let factor = |id: Uuid, kind: &str, status: &str| {
            let name = "a \"name\"";
            json!({ "id": id, "factor_type": kind, "status": status, "friendly_name": name, "phone": "" })
        };
        let both = of(json!([factor(phone, "totp", "verified"), factor(tablet, "totp", "unverified")]).to_string());
        let named = serde_json::to_value(both.second_step().unwrap()).unwrap();
        assert_eq!(named, json!([{ "id": phone, "factor_type": "totp" }]));
        assert!(of(json!([factor(tablet, "totp", "unverified")]).to_string()).second_step().unwrap().is_none());
        assert!(ana().second_step().unwrap().is_none());
        assert!(of("[{}]".to_owned()).second_step().is_err(), "one that cannot be read is not none");
    }

    #[test]
    fn the_methods_have_gotrues_names_and_their_times() {
        let methods = |way: &WayIn| serde_json::to_value(way.methods()).unwrap();
        let time = at(5).unix_timestamp();
        assert_eq!(methods(&way("pwd", 5)), json!([{ "method": "password", "timestamp": time }]));
        assert_eq!(methods(&way("fed", 5)), json!([{ "method": "oauth", "timestamp": time }]));
        assert_eq!(
            methods(&way("otp,anonymous", 5)),
            json!([{ "method": "otp", "timestamp": time }, { "method": "anonymous", "timestamp": time }])
        );
        assert_eq!(methods(&way("", 5)), json!([]));
        // One that the session keeps has its own time; its provider stays out of the claim.
        let kept = json!([{ "method": "oauth", "provider": "github", "timestamp": time - 9 }]);
        assert_eq!(
            methods(&WayIn { methods: stored_as(&kept.to_string()), ..way("fed,pwd", 5) }),
            json!([{ "method": "password", "timestamp": time }, { "method": "oauth", "timestamp": time - 9 }])
        );
        assert!(way("", 5).amr().next().is_none());
        // Of a passkey also which one it was: that is nobody else's to know.
        let kept = json!([{ "method": "passkey", "factor": Uuid::nil(), "timestamp": time }]);
        assert_eq!(
            methods(&WayIn { methods: stored_as(&kept.to_string()), ..way("passkey", 5) }),
            json!([{ "method": "passkey", "timestamp": time }])
        );
    }
}
