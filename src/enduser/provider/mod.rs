//! The sign-in provider engine (auth.md "Sign-in providers", docs/auth-parity.md
//! section 5): one code path for every provider record, OpenID Connect
//! ([`oidc`]) or plain OAuth 2 ([`oauth2`]), with PKCE (S256) and `state`
//! always, and `nonce` for OpenID Connect.
//!
//! A provider's client secret (and Apple's signing key) is opened only to
//! call its token endpoint, and never logged. An `oauth2` provider's access
//! token is used for the user answer and then dropped. Every call goes
//! through [`crate::outbound`]: https, public addresses only, no redirect
//! followed, 5 s, 1 MiB answers.

pub mod apple;
pub mod oauth2;
pub mod oidc;

use std::borrow::Cow;
use std::time::Duration;

use data_encoding::{BASE64, BASE64URL_NOPAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{Aad, sha256};
use crate::enduser::Tenant;
use crate::enduser::providers::{self, Claims, ClientAuth, Custom, EmailTrust, Kind, Quirk, Record};
use crate::enduser::store::Login;
use crate::outbound::{self, Request};
use crate::repo::enduser::ProviderRow;
use crate::service::enduser_providers::{Field, secret_name};
use crate::state::AppState;

/// What an app's flow adds to the authorization request: scopes the
/// workspace allows, and parameters of the provider's.
#[derive(Default)]
pub struct More<'a> {
    pub scopes: &'a [String],
    pub extra: &'a [(String, String)],
}

/// Every call to a provider ends after this long.
const TIMEOUT: Duration = Duration::from_secs(5);
/// A provider's answer may be this large.
const ANSWER_MAX: usize = 256 * 1024;
/// The state cookie lives this long (the user is at the provider meanwhile).
pub const STATE_TTL_S: i64 = 600;
/// Google's issuer, which its ID tokens also write without `https://`.
const GOOGLE_ISSUER: &str = "https://accounts.google.com";
/// Apple's other issuer: its ID tokens write either this or the
/// discovery document's (`https://appleid.apple.com`). Identities are
/// stored under the preset's key whichever it was.
const APPLE_ISSUER_ALSO: &str = "https://account.apple.com";
/// Microsoft's tenant when the settings name none.
const MICROSOFT_DEFAULT_TENANT: &str = "common";

#[derive(Debug)]
pub enum Error {
    /// The provider could not be reached or answered something unusable.
    Unavailable(String),
    /// The code, a token or the user answer was not accepted.
    Rejected(&'static str),
}

impl Error {
    fn unavailable(e: impl std::fmt::Display) -> Self {
        Self::Unavailable(e.to_string())
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "provider unavailable: {why}"),
            Self::Rejected(why) => write!(f, "provider sign-in rejected: {why}"),
        }
    }
}

fn request(url: &str) -> Request<'_> {
    let mut request = Request::get(url).header("accept", "application/json");
    request.timeout = TIMEOUT;
    request.max_bytes = ANSWER_MAX;
    request
}

/// A JSON document a provider publishes (discovery, keys).
async fn fetch_json(state: &AppState, url: &str) -> Result<Value, Error> {
    let response = outbound::fetch(state, request(url)).await.map_err(Error::unavailable)?;
    if !response.status.is_success() {
        return Err(Error::unavailable(format_args!("{url} answered {}", response.status)));
    }
    response.json().ok_or_else(|| Error::unavailable(format_args!("{url}: not JSON")))
}

/// A JSON answer for an access token (the user answer, GitHub's addresses).
async fn get_json(state: &AppState, url: &str, access_token: &str) -> Result<Value, Error> {
    let call = request(url).header("authorization", format!("Bearer {access_token}"));
    let response = outbound::fetch(state, call).await.map_err(Error::unavailable)?;
    if response.status.is_client_error() {
        return Err(Error::Rejected("user answer"));
    }
    if !response.status.is_success() {
        return Err(Error::unavailable(format_args!("the user answer was {}", response.status)));
    }
    response.json().ok_or(Error::Rejected("user answer not JSON"))
}

/// The S256 challenge of a PKCE verifier.
pub fn challenge(verifier: &str) -> String {
    BASE64URL_NOPAD.encode(&sha256(verifier.as_bytes()))
}

/// What the browser carries to the provider and back (the state cookie).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    /// The provider's key: the callback must be this provider's.
    #[serde(rename = "k")]
    pub key: String,
    #[serde(rename = "s")]
    pub state: String,
    #[serde(rename = "n")]
    pub nonce: String,
    #[serde(rename = "v")]
    pub verifier: String,
    /// The sealed authorization flow, empty on the bare sign-in page.
    #[serde(rename = "f", default)]
    pub flow: String,
    #[serde(rename = "t")]
    pub issued_at: i64,
    /// An app's flow (`signInWithOAuth`): the callback ends at the app.
    #[serde(rename = "a", default, skip_serializing_if = "Option::is_none")]
    pub app: Option<crate::enduser::gotrue::oauth::AppFlow>,
}

/// The person a provider vouches for: the identity and what its word about
/// the address is worth.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Person {
    /// The provider record's key.
    #[serde(rename = "k")]
    pub key: String,
    /// The identity's issuer: a custom record's; `None` for a preset, whose
    /// key names it.
    #[serde(rename = "i", default)]
    pub issuer: Option<String>,
    #[serde(rename = "sub")]
    pub subject: String,
    /// The address, normalised; `None` when the provider gave none.
    #[serde(rename = "m", default)]
    pub email: Option<String>,
    /// The provider says it verified the address, and its word counts for
    /// that (`email_trust` not `never`).
    #[serde(rename = "v")]
    pub email_verified: bool,
    /// The provider owns the address: its word joins an account to a person.
    #[serde(rename = "a", default)]
    pub authoritative: bool,
    #[serde(rename = "nm", default)]
    pub name: Option<String>,
    #[serde(rename = "p", default)]
    pub picture: Option<String>,
    /// The sealed authorization flow.
    #[serde(rename = "f", default)]
    pub flow: String,
    #[serde(rename = "t")]
    pub issued_at: i64,
    /// The app's flow it came in, whose end is at the app.
    #[serde(rename = "ap", default, skip_serializing_if = "Option::is_none")]
    pub app: Option<crate::enduser::gotrue::oauth::AppFlow>,
}

impl Person {
    pub fn login(&self) -> Login<'_> {
        Login { provider: &self.key, issuer: self.issuer.as_deref(), subject: &self.subject }
    }
}

/// The provider's own tokens from the code's exchange: given to an app only
/// where the workspace allows it (`app_tokens`), once. No `Debug`: they
/// are never written to a log.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct ProviderTokens {
    #[serde(rename = "a", default, skip_serializing_if = "Option::is_none")]
    pub access: Option<String>,
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub refresh: Option<String>,
}

impl ProviderTokens {
    fn of(tokens: &Value) -> Self {
        let text = |name: &str| {
            tokens.get(name).and_then(Value::as_str).filter(|t| !t.is_empty() && t.len() <= 4096).map(str::to_owned)
        };
        Self { access: text("access_token"), refresh: text("refresh_token") }
    }
}

/// What the provider's callback brought, with the flow it belongs to.
pub struct Callback<'a> {
    /// This provider's callback URL, as sent to the authorization endpoint.
    pub redirect_uri: &'a str,
    pub code: &'a str,
    pub pending: &'a Pending,
    /// The name Apple posts at the first sign-in only ([`apple_name`]).
    pub apple_name: Option<String>,
}

/// Where a provider's client secret is sealed.
#[derive(Clone, Debug)]
enum Source {
    /// Google's, in the workspace's sign-in settings.
    Google { key_id: Option<String>, sealed: Option<Vec<u8>> },
    /// Any other, in `auth_providers`.
    Row(Box<ProviderRow>),
}

/// A provider of a workspace, ready to sign in with.
#[derive(Clone, Debug)]
pub struct Configured {
    pub record: Record<'static>,
    pub client_id: String,
    /// Microsoft's tenant.
    tenant: Option<String>,
    source: Source,
}

fn own(c: Cow<'_, str>) -> Cow<'static, str> {
    Cow::Owned(c.into_owned())
}

/// A record that no longer borrows the settings it came from.
fn owned(r: Record<'_>) -> Record<'static> {
    Record {
        key: own(r.key),
        name: own(r.name),
        kind: r.kind,
        issuer: r.issuer.map(own),
        authorization_endpoint: r.authorization_endpoint.map(own),
        token_endpoint: r.token_endpoint.map(own),
        userinfo_endpoint: r.userinfo_endpoint.map(own),
        scopes: r.scopes.into_iter().map(own).collect(),
        client_auth: r.client_auth,
        claims: Claims {
            sub: own(r.claims.sub),
            email: r.claims.email.map(own),
            email_verified: r.claims.email_verified.map(own),
            name: r.claims.name.into_iter().map(own).collect(),
            picture: r.claims.picture.map(own),
        },
        trust: r.trust,
        quirk: r.quirk,
    }
}

/// A custom record as the settings stored it (`auth_providers.custom`).
fn custom_of(row: &ProviderRow) -> Option<Custom> {
    let c = row.custom.as_ref()?;
    let text = |v: &Value| v.as_str().map(str::to_owned);
    Some(Custom {
        key: row.key.clone(),
        name: text(&c["name"])?,
        kind: text(&c["kind"])?,
        issuer: text(&c["issuer"]),
        authorization_endpoint: text(&c["authorization_endpoint"]),
        token_endpoint: text(&c["token_endpoint"]),
        userinfo_endpoint: text(&c["userinfo_endpoint"]),
        scopes: c["scopes"].as_array().map(|s| s.iter().filter_map(text).collect()).unwrap_or_default(),
        sub: text(&c["claims"]["sub"])?,
        email: text(&c["claims"]["email"]),
        email_verified: text(&c["claims"]["email_verified"]),
        name_claim: text(&c["claims"]["name"]),
        picture: text(&c["claims"]["picture"]),
        email_trust: text(&c["email_trust"])?,
    })
}

/// `"true"` or `true`.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true",
        _ => false,
    }
}

/// Microsoft's `xms_edov` (the tenant owns the address's domain): `true`,
/// `"true"`, `"1"` or `1`. Absent or anything else: unverified (stricter
/// than [`truthy`], on purpose).
fn edov(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "true" || s == "1",
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}

/// Whether Google is authoritative for `email`: Google's own domains, or
/// the account's Workspace domain (`hd`).
pub fn google_owns(email: &str, hd: Option<&str>) -> bool {
    let Some((_, domain)) = email.rsplit_once('@') else { return false };
    let domain = domain.to_ascii_lowercase();
    domain == "gmail.com" || domain == "googlemail.com" || hd.is_some_and(|hd| hd.eq_ignore_ascii_case(&domain))
}

/// A short text claim: trimmed, not empty, at most `max` bytes, no control
/// characters.
fn short(value: Option<&Value>, max: usize) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= max && !v.chars().any(char::is_control))
}

impl Configured {
    /// The provider `key` of the workspace, when it is on and has a client.
    pub fn of(tenant: &Tenant, key: &str) -> Option<Self> {
        if key == "google" {
            let s = &tenant.settings;
            if !s.method_google {
                return None;
            }
            return Some(Self {
                record: providers::preset("google")?,
                client_id: s.google_client_id.clone()?,
                tenant: None,
                source: Source::Google {
                    key_id: s.google_secret_key_id.clone(),
                    sealed: s.google_secret_sealed.clone(),
                },
            });
        }
        let row = tenant.providers.iter().find(|r| r.key == key && r.enabled)?;
        let client_id = row.client_id.clone()?;
        let record = match providers::preset(key) {
            Some(record) => record,
            None => {
                let custom = custom_of(row)?;
                owned(custom.record().ok()?)
            }
        };
        Some(Self {
            record,
            client_id,
            tenant: row.microsoft_tenant.clone(),
            source: Source::Row(Box::new(row.clone())),
        })
    }

    /// The workspace's providers that are on, in the order the pages show
    /// them: the presets', then the custom records by key.
    pub fn all(tenant: &Tenant) -> Vec<Self> {
        let mut keys: Vec<&str> = providers::PRESETS.to_vec();
        let mut custom: Vec<&str> =
            tenant.providers.iter().map(|r| r.key.as_str()).filter(|k| k.starts_with("custom-")).collect();
        custom.sort_unstable();
        keys.extend(custom);
        keys.into_iter().filter_map(|key| Self::of(tenant, key)).collect()
    }

    fn custom(&self) -> bool {
        self.record.key.starts_with("custom-")
    }

    /// A preset's URL, moved under `AUTH_PROVIDER_ORIGIN` when that is set
    /// (dev and tests: `https://host/path` becomes `<origin>/host/path`). A
    /// custom record's URLs are used as they are.
    fn moved(&self, state: &AppState, url: &str) -> String {
        match (&state.config.auth.provider_origin, self.custom()) {
            (Some(origin), false) => {
                url.strip_prefix("https://").map_or_else(|| url.to_owned(), |rest| format!("{origin}/{rest}"))
            }
            _ => url.to_owned(),
        }
    }

    /// `url` lies under the stub of every preset (`AUTH_PROVIDER_ORIGIN`) or
    /// Google's (`AUTH_GOOGLE_ISSUER`).
    fn stub(&self, state: &AppState, url: &url::Url) -> bool {
        let origin = url.origin().ascii_serialization();
        let auth = &state.config.auth;
        [auth.provider_origin.as_deref(), auth.google_issuer.as_deref()]
            .into_iter()
            .flatten()
            .filter_map(|stub| url::Url::parse(stub).ok())
            .any(|stub| stub.origin().ascii_serialization() == origin)
    }

    /// The issuer of an `oidc` provider (Microsoft's with its tenant).
    pub fn issuer(&self, state: &AppState) -> Option<String> {
        if self.record.key == "google"
            && let Some(stub) = &state.config.auth.google_issuer
        {
            return Some(stub.clone());
        }
        let issuer = self.record.issuer.as_deref()?;
        if self.custom() {
            return Some(issuer.to_owned());
        }
        let tenant = self.tenant.as_deref().unwrap_or(MICROSOFT_DEFAULT_TENANT);
        Some(self.moved(state, &issuer.replace("{tenant}", tenant)))
    }

    /// One of an `oauth2` record's endpoints.
    fn endpoint(&self, state: &AppState, url: Option<&str>) -> Result<String, Error> {
        url.map(|url| self.moved(state, url)).ok_or_else(|| Error::unavailable("the record has no such endpoint"))
    }

    /// The issuer an identity of this provider is stored with: a custom
    /// record's issuer (or token endpoint); `None` for a preset.
    pub fn identity_issuer(&self) -> Option<&str> {
        if !self.custom() {
            return None;
        }
        self.record.issuer.as_deref().or(self.record.token_endpoint.as_deref())
    }

    /// Apple answers with a form post to the callback.
    pub fn form_post(&self) -> bool {
        self.record.quirk == Some(Quirk::AppleFormPost)
    }

    /// Where the browser goes to sign in at the provider.
    pub async fn authorization(
        &self,
        state: &AppState,
        redirect_uri: &str,
        pending: &Pending,
        login_hint: Option<&str>,
        more: &More<'_>,
    ) -> Result<String, Error> {
        let endpoint = match self.record.kind {
            Kind::Oidc => {
                let issuer = self.issuer(state).ok_or_else(|| Error::unavailable("no issuer"))?;
                oidc::entry(state, &issuer).await?.discovery.authorization_endpoint.clone()
            }
            Kind::OAuth2 => self.endpoint(state, self.record.authorization_endpoint.as_deref())?,
        };
        // The one URL the browser is sent to without `outbound`: https, or a
        // stub's own origin in dev and tests.
        let mut target = url::Url::parse(&endpoint).map_err(Error::unavailable)?;
        if target.scheme() != "https" && !self.stub(state, &target) {
            return Err(Error::unavailable("the authorization endpoint is not https"));
        }
        let mut scopes: Vec<&str> = self.record.scopes.iter().map(Cow::as_ref).collect();
        for scope in more.scopes {
            if !scopes.contains(&scope.as_str()) {
                scopes.push(scope);
            }
        }
        let scope = scopes.join(" ");
        {
            let mut query = target.query_pairs_mut();
            query
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("scope", &scope)
                .append_pair("state", &pending.state)
                .append_pair("code_challenge", &challenge(&pending.verifier))
                .append_pair("code_challenge_method", "S256");
            if self.record.kind == Kind::Oidc {
                query.append_pair("nonce", &pending.nonce);
                if let Some(hint) = login_hint {
                    query.append_pair("login_hint", hint);
                }
            }
            if self.form_post() {
                query.append_pair("response_mode", "form_post");
            }
            // An app's own parameters (`prompt`, `hd`, …), never one of ours:
            // `/authorize` refused those.
            for (name, value) in more.extra {
                query.append_pair(name, value);
            }
        }
        Ok(target.into())
    }

    /// A secret sealed for this workspace, opened; `None` when it is not
    /// there or does not open (logged without the secret).
    fn open(
        state: &AppState,
        workspace_id: Uuid,
        key_id: Option<&String>,
        sealed: Option<&Vec<u8>>,
        name: &str,
    ) -> Option<String> {
        let (key_id, sealed) = (key_id?, sealed?);
        match state.keyring.open(key_id, sealed, Aad::AuthSecret { workspace_id, name }) {
            Ok(bytes) => String::from_utf8(bytes).ok(),
            Err(err) => {
                let what = "a provider's secret cannot be opened";
                tracing::error!(workspace = %workspace_id, secret = name, error = %err, "{what}");
                None
            }
        }
    }

    fn client_secret(&self, state: &AppState, workspace_id: Uuid) -> Option<String> {
        match &self.source {
            Source::Google { key_id, sealed } => {
                Self::open(state, workspace_id, key_id.as_ref(), sealed.as_ref(), "google_client_secret")
            }
            Source::Row(row) => Self::open(
                state,
                workspace_id,
                row.secret_key_id.as_ref(),
                row.secret_sealed.as_ref(),
                &secret_name(&row.key, Field::ClientSecret),
            ),
        }
    }

    /// Apple's client secret, signed now with the workspace's key.
    fn apple_secret(&self, state: &AppState, workspace_id: Uuid, now: i64) -> Option<String> {
        let Source::Row(row) = &self.source else { return None };
        let pem = Self::open(
            state,
            workspace_id,
            row.apple_private_key_key_id.as_ref(),
            row.apple_private_key_sealed.as_ref(),
            &secret_name(&row.key, Field::ApplePrivateKey),
        )?;
        let audience = self.issuer(state)?;
        let (team, key_id) = (row.apple_team_id.as_deref()?, row.apple_key_id.as_deref()?);
        apple::client_secret(team, key_id, &self.client_id, &audience, &pem, now)
    }

    /// Redeems `code` at the token endpoint with the PKCE verifier and the
    /// client's authentication: the ID token, and the provider's own. Nothing
    /// else of the answer is kept while the next one is on its way.
    async fn exchange(
        &self,
        state: &AppState,
        workspace_id: Uuid,
        endpoint: &str,
        back: &Callback<'_>,
        now: i64,
    ) -> Result<(Option<String>, ProviderTokens), Error> {
        // The serializer is not `Send`: it ends before the call is awaited.
        let (body, basic) = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", back.code)
                .append_pair("redirect_uri", back.redirect_uri)
                .append_pair("code_verifier", &back.pending.verifier)
                .append_pair("client_id", &self.client_id);
            let missing = || Error::unavailable("the client's secret is not there");
            let mut basic = None;
            match self.record.client_auth {
                ClientAuth::Post => {
                    form.append_pair("client_secret", &self.client_secret(state, workspace_id).ok_or_else(missing)?);
                }
                ClientAuth::Basic => {
                    // RFC 6749 section 2.3.1: both form-encoded first.
                    let secret = self.client_secret(state, workspace_id).ok_or_else(missing)?;
                    let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
                    let pair = format!("{}:{}", encode(&self.client_id), encode(&secret));
                    basic = Some(format!("Basic {}", BASE64.encode(pair.as_bytes())));
                }
                ClientAuth::AppleJwt => {
                    let secret = self.apple_secret(state, workspace_id, now).ok_or_else(missing)?;
                    form.append_pair("client_secret", &secret);
                }
            }
            (form.finish(), basic)
        };
        let mut call =
            Request::post(endpoint, "application/x-www-form-urlencoded", body).header("accept", "application/json");
        call.timeout = TIMEOUT;
        call.max_bytes = ANSWER_MAX;
        if let Some(basic) = basic {
            call = call.header("authorization", basic);
        }
        let response = outbound::fetch(state, call).await.map_err(Error::unavailable)?;
        if response.status.is_client_error() {
            return Err(Error::Rejected("code"));
        }
        if !response.status.is_success() {
            return Err(Error::unavailable(format_args!("the token endpoint answered {}", response.status)));
        }
        let tokens = response.json().ok_or(Error::Rejected("token answer not JSON"))?;
        // GitHub answers an unusable code with 200 and an `error`.
        if tokens.get("error").is_some() {
            return Err(Error::Rejected("code"));
        }
        let id_token = tokens.get("id_token").and_then(Value::as_str).map(str::to_owned);
        Ok((id_token, ProviderTokens::of(&tokens)))
    }

    /// Redeems the callback's code and reads the person: from the ID token
    /// (`oidc`) or the user answer (`oauth2`); with the provider's tokens.
    pub async fn redeem(
        &self,
        state: &AppState,
        workspace_id: Uuid,
        back: Callback<'_>,
    ) -> Result<(Person, ProviderTokens), Error> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        match self.record.kind {
            Kind::Oidc => {
                let issuer = self.issuer(state).ok_or_else(|| Error::unavailable("no issuer"))?;
                let entry = oidc::entry(state, &issuer).await?;
                let endpoint = entry.discovery.token_endpoint.clone();
                let (id_token, tokens) = self.exchange(state, workspace_id, &endpoint, &back, now).await?;
                let id_token = id_token.ok_or(Error::Rejected("no id_token"))?;
                let claims = oidc::verified_claims(state, &issuer, entry.clone(), &id_token).await?;
                let expected = oidc::Expected {
                    issuer: &entry.discovery.issuer,
                    also: self.issuer_also(&issuer),
                    client_id: &self.client_id,
                    extra: &[],
                    nonce: Some(&back.pending.nonce),
                };
                oidc::check(&claims, &expected, now)?;
                Ok((self.person(&claims, None, back.apple_name, now)?, tokens))
            }
            Kind::OAuth2 => {
                let endpoint = self.endpoint(state, self.record.token_endpoint.as_deref())?;
                let (_, tokens) = self.exchange(state, workspace_id, &endpoint, &back, now).await?;
                let access = tokens.access.as_deref().ok_or(Error::Rejected("no access_token"))?;
                let userinfo = self.endpoint(state, self.record.userinfo_endpoint.as_deref())?;
                let user = oauth2::user(state, &userinfo, access).await?;
                let github = match self.record.quirk {
                    Some(Quirk::GitHubEmails) => oauth2::github_primary(state, &userinfo, access).await?,
                    _ => None,
                };
                Ok((self.person(&user, github, None, now)?, tokens))
            }
        }
    }

    /// Another form of the issuer, never another issuer's keys: the token
    /// is verified with the JWKS of the one configured.
    fn issuer_also(&self, issuer: &str) -> Option<&'static str> {
        match self.record.quirk {
            Some(Quirk::AppleFormPost) => Some(APPLE_ISSUER_ALSO),
            _ => (issuer == GOOGLE_ISSUER).then(|| GOOGLE_ISSUER.trim_start_matches("https://")),
        }
    }

    /// An ID token that an app got from the provider itself
    /// (`signInWithIdToken`): signed with the provider's keys (fetched as
    /// for the callback, an unknown `kid` at most once a minute), `aud` our
    /// client or one of `extra`, the app's own ids, which count for this
    /// call only. The nonce is the caller's to check. Its claims `nonce`,
    /// `at_hash` and `exp`, and the person.
    pub async fn app_id_token(
        &self,
        state: &AppState,
        token: &str,
        extra: &[String],
        now: i64,
    ) -> Result<(Value, Person), Error> {
        if !matches!(self.record.kind, Kind::Oidc) {
            return Err(Error::Rejected("not an oidc provider"));
        }
        let issuer = self.issuer(state).ok_or_else(|| Error::unavailable("no issuer"))?;
        let entry = oidc::entry(state, &issuer).await?;
        let claims = oidc::verified_claims(state, &issuer, entry.clone(), token).await?;
        let expected = oidc::Expected {
            issuer: &entry.discovery.issuer,
            also: self.issuer_also(&issuer),
            client_id: &self.client_id,
            extra,
            nonce: None,
        };
        oidc::check(&claims, &expected, now)?;
        let person = self.person(&claims, None, None, now)?;
        // Nothing else of them is kept while databases are asked: whoever runs the provider writes them.
        let asked = ["nonce", "at_hash", "exp"].into_iter().filter_map(|name| {
            let claim = claims.get(name)?;
            Some((name, if claim.is_array() || claim.is_object() { Value::Null } else { claim.clone() }))
        });
        Ok((asked.collect(), person))
    }

    /// The person of an ID token's claims or a user answer, through the
    /// record's claim map and email trust.
    fn person(
        &self,
        claims: &Value,
        github: Option<(String, bool)>,
        apple_name: Option<String>,
        now: i64,
    ) -> Result<Person, Error> {
        let map = &self.record.claims;
        let at = |pointer: &str| claims.pointer(pointer);
        let subject = match at(&map.sub) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        if !(1..=255).contains(&subject.len()) || subject.chars().any(char::is_control) {
            return Err(Error::Rejected("sub"));
        }
        let (raw, flag) = match self.record.quirk {
            Some(Quirk::GitHubEmails) => github.map_or((None, false), |(email, verified)| (Some(email), verified)),
            quirk => {
                let email = map.email.as_deref().and_then(at).and_then(Value::as_str).map(str::to_owned);
                let flag = match (quirk, map.email_verified.as_deref()) {
                    // The address counts only when the tenant owns its domain.
                    (Some(Quirk::MicrosoftTenant), _) => edov(at("/xms_edov")),
                    (_, Some(pointer)) => truthy(at(pointer)),
                    // Facebook gives an address only when it is verified.
                    (_, None) => self.record.key == "facebook",
                };
                (email, flag)
            }
        };
        let email = raw.as_deref().and_then(crate::enduser::web::email);
        let verified = email.is_some() && flag && self.record.trust != EmailTrust::Never;
        let authoritative = verified
            && self.record.trust == EmailTrust::Authoritative
            && match self.record.quirk {
                Some(Quirk::GoogleDomain) => email.as_deref().is_some_and(|e| google_owns(e, short(at("/hd"), 253))),
                _ => true,
            };
        let name = map.name.iter().find_map(|pointer| short(at(pointer), 200)).map(str::to_owned).or(apple_name);
        let picture = map
            .picture
            .as_deref()
            .and_then(|pointer| short(at(pointer), 2048))
            .filter(|p| p.starts_with("https://"))
            .map(str::to_owned);
        Ok(Person {
            key: self.record.key.to_string(),
            issuer: self.identity_issuer().map(str::to_owned),
            subject,
            email,
            email_verified: verified,
            authoritative,
            name,
            picture,
            flow: String::new(),
            issued_at: now,
            app: None,
        })
    }
}

/// The name Apple posts with the first sign-in (`user`:
/// `{"name":{"firstName":…,"lastName":…}}`), or `None`.
pub fn apple_name(user: &str) -> Option<String> {
    let user: Value = serde_json::from_str(user).ok()?;
    let part = |name: &str| short(user.get("name").and_then(|n| n.get(name)), 100);
    let name = [part("firstName"), part("lastName")].into_iter().flatten().collect::<Vec<_>>().join(" ");
    (!name.is_empty()).then_some(name)
}

#[cfg(test)]
mod tests;
