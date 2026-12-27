//! supabase-js `signInWithOAuth` (auth.md "Phase A provider calls (A6)"):
//! the API host is the door in, the sign-in host does the rest.
//!
//! 1. `GET /auth/v1/authorize` checks what the app asks for and answers
//!    `302` to `<sign-in host>/signin/<key>/start?flow=…`, with no round
//!    trip. The flow is MAC'd with the workspace's key, good for ten
//!    minutes, and names the API host's project and environment, the
//!    redirect, the app's challenge and what goes on to the provider.
//! 2. The start ([`crate::enduser::signin::provider::app_start`]) sets
//!    A3's cookie, bound to the browser, and sends it to the provider.
//! 3. The provider answers at A3's callback; only the browser that left
//!    has the cookie, so nobody finishes a flow somebody else began, also
//!    without PKCE.

use axum::extract::{RawQuery, State};
use axum::response::{IntoResponse, Response};
use http::header::{CACHE_CONTROL, LOCATION};
use http::{HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{Error, redirect_of};
use crate::enduser::clients::Client;
use crate::enduser::flow::Macs;
use crate::enduser::provider::Configured;
use crate::enduser::web::{self, Ctx};
use crate::enduser::{ApiHost, Tenant, store};
use crate::state::AppState;

const APP_FLOW: &[u8] = b"app-flow/v1/";
/// How long a flow may take from `/authorize` to the start.
const APP_FLOW_TTL_S: i64 = 600;
/// The most parameters that go on to the provider, and their bytes.
const EXTRA_MAX: usize = 10;
const EXTRA_BYTES_MAX: usize = 1024;
/// Parameters that are ours: an app that sends one is refused.
const RESERVED: [&str; 16] = [
    "client_id",
    "client_secret",
    "redirect_uri",
    "response_type",
    "response_mode",
    "state",
    "nonce",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "code_verifier",
    "request",
    "request_uri",
    "claims",
    "invite_token",
    "flow",
];
/// Parameters of `/authorize` itself.
const OWN: [&str; 6] =
    ["provider", "redirect_to", "scopes", "code_challenge", "code_challenge_method", "skip_http_redirect"];

/// An app's flow through a provider, from `/authorize` to the end at the
/// app.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppFlow {
    /// The provider's key.
    #[serde(rename = "k")]
    pub key: String,
    #[serde(rename = "j")]
    pub project: Uuid,
    /// The API host's label, and the preview below whose path it began.
    #[serde(rename = "l")]
    pub label: String,
    #[serde(rename = "p", default)]
    pub preview: Option<(Uuid, String)>,
    /// The redirect URI, without `sb_flow_id`.
    #[serde(rename = "r")]
    pub redirect: String,
    /// auth-js's `sb_flow_id`, given back at the end.
    #[serde(rename = "f", default)]
    pub sb_flow_id: Option<String>,
    /// The app's S256 challenge; none: the tokens go in the fragment.
    #[serde(rename = "c", default)]
    pub challenge: Option<String>,
    /// Scopes on top of the record's (the workspace's `app_scopes`).
    #[serde(rename = "s", default)]
    pub scopes: Vec<String>,
    /// Parameters for the provider; only in the start's address, never in
    /// the cookie.
    #[serde(rename = "x", default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<(String, String)>,
    #[serde(rename = "t")]
    pub issued_at: i64,
    /// `linkIdentity`: the account and the session that asked.
    #[serde(rename = "n", default, skip_serializing_if = "Option::is_none")]
    pub link: Option<LinkOf>,
}

/// The account a `linkIdentity` flow adds a way in to, and the session
/// that asked: ids only. The flow is signed, not encrypted, and travels in
/// URLs; the account's address and kind are read at the callback.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinkOf {
    #[serde(rename = "u")]
    pub user: Uuid,
    #[serde(rename = "s")]
    pub session: Uuid,
    /// The token that asked says `aal2`.
    #[serde(rename = "l", default)]
    pub aal2: bool,
}

impl AppFlow {
    pub fn seal(&self, macs: &Macs) -> String {
        macs.seal_json(APP_FLOW, &self.key, self)
    }

    /// The flow `value` of provider `key`, while it is fresh.
    pub fn open(macs: &Macs, key: &str, value: &str) -> Option<Self> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        macs.open_json::<Self>(APP_FLOW, key, value)
            .filter(|f| f.key == key && (0..APP_FLOW_TTL_S).contains(&(now - f.issued_at)))
    }

    /// The redirect URI with `sb_flow_id` back in it.
    pub fn redirect(&self) -> String {
        match &self.sb_flow_id {
            None => self.redirect.clone(),
            Some(id) => {
                let (base, fragment) = match self.redirect.split_once('#') {
                    Some((base, fragment)) => (base, Some(fragment)),
                    None => (self.redirect.as_str(), None),
                };
                let glue = if base.contains('?') { '&' } else { '?' };
                let mut out = format!("{base}{glue}sb_flow_id={id}");
                if let Some(fragment) = fragment {
                    out.push('#');
                    out.push_str(fragment);
                }
                out
            }
        }
    }
}

/// The provider `key` as an app of `client` may use it: on for the
/// workspace, not turned off by the project.
pub fn provider_on(tenant: &Tenant, client: &Client, key: &str) -> Option<Configured> {
    if client.row.disabled_methods.iter().any(|d| d == key) {
        return None;
    }
    Configured::of(tenant, key)
}

fn unsupported() -> Error {
    Error::validation("Unsupported provider: provider is not enabled")
}

/// `redirect_to` without auth-js's `sb_flow_id` (`[A-Za-z0-9_-]{8,64}`, at
/// most once), which the comparison leaves out and the end gives back.
fn without_flow_id(redirect: &str) -> Result<(String, Option<String>), Error> {
    let (base, fragment) = match redirect.split_once('#') {
        Some((base, fragment)) => (base, Some(fragment)),
        None => (redirect, None),
    };
    let Some((path, query)) = base.split_once('?') else { return Ok((redirect.to_owned(), None)) };
    let (mut kept, mut found) = (Vec::new(), Vec::new());
    for pair in query.split('&') {
        match pair.strip_prefix("sb_flow_id=") {
            Some(id) => found.push(id),
            None => kept.push(pair),
        }
    }
    let id = match found.as_slice() {
        [] => return Ok((redirect.to_owned(), None)),
        [id] if (8..=64).contains(&id.len())
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            (*id).to_owned()
        }
        _ => return Err(Error::validation("sb_flow_id is not valid")),
    };
    let mut out = path.to_owned();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(fragment);
    }
    Ok((out, Some(id)))
}

/// The parameters that go on to the provider: all but `/authorize`'s own;
/// one of ours is refused, and so are more than [`EXTRA_MAX`] or
/// [`EXTRA_BYTES_MAX`].
fn extra_of(q: &[(String, String)]) -> Result<Vec<(String, String)>, Error> {
    let mut extra = Vec::new();
    let mut bytes = 0;
    for (name, value) in q {
        if OWN.contains(&name.as_str()) {
            continue;
        }
        if RESERVED.contains(&name.to_ascii_lowercase().as_str()) {
            return Err(Error::validation("A parameter of the provider's that is ours was sent"));
        }
        let name_ok = (1..=64).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !name_ok || value.chars().any(char::is_control) {
            return Err(Error::validation("A parameter for the provider is not valid"));
        }
        bytes += name.len() + value.len();
        extra.push((name.clone(), value.clone()));
    }
    if extra.len() > EXTRA_MAX || bytes > EXTRA_BYTES_MAX {
        return Err(Error::validation("Too many parameters for the provider"));
    }
    Ok(extra)
}

/// `scopes` beyond the record's: each one must be in the workspace's
/// `app_scopes` of the provider.
fn scopes_of(tenant: &Tenant, configured: &Configured, asked: Option<&str>) -> Result<Vec<String>, Error> {
    let allowed = tenant.provider_apps.iter().find(|a| a.key == configured.record.key);
    let mut more = Vec::new();
    for scope in asked.unwrap_or("").split([' ', ',']).filter(|s| !s.is_empty()) {
        if configured.record.scopes.iter().any(|s| s == scope) || more.iter().any(|s: &String| s == scope) {
            continue;
        }
        if !allowed.is_some_and(|a| a.app_scopes.iter().any(|s| s == scope)) {
            return Err(Error::validation_owned(format!(
                "Scope {scope} is not allowed for this provider: a workspace admin adds it to the provider's app_scopes"
            )));
        }
        more.push(scope.to_owned());
    }
    Ok(more)
}

/// `GET /auth/v1/authorize?provider=&redirect_to=&scopes=&code_challenge=&code_challenge_method=`
/// (`signInWithOAuth`): `302` to the start on the sign-in host; else `400`
/// as JSON and no redirect. No `apikey` comes with it (a navigation): the
/// host names the project.
pub async fn authorize(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery) -> Response {
    if ctx.page_limit(&state).is_err() {
        return Error::rate_limited().into_response();
    }
    let result = async {
        let api = ctx.api.as_ref().ok_or_else(unsupported)?;
        let client = web::client_of(&state, &ctx, &api.project.project_ref)
            .await?
            .filter(|c| c.row.project_id == api.project.project_id)
            .ok_or_else(unsupported)?;
        flow_of(&ctx, &client, &pairs_of(raw.as_deref()), None)
    };
    match result.await {
        Ok(location) => found(&location),
        Err(err) => err.into_response(),
    }
}

/// `GET /auth/v1/user/identities/authorize?provider=&…&skip_http_redirect=`
/// (`linkIdentity`), with the user's token: the address of the start for a
/// flow that adds a way in to this account, for this session. `200 { url }`
/// with `skip_http_redirect=true`, else `302`. `404
/// manual_linking_disabled` unless the project allows it; never at a
/// preview.
pub async fn link_authorize(State(state): State<AppState>, ctx: Ctx, RawQuery(raw): RawQuery) -> Response {
    if ctx.page_limit(&state).is_err() {
        return Error::rate_limited().into_response();
    }
    let pairs = pairs_of(raw.as_deref());
    let skip = pairs.iter().any(|(k, v)| k == "skip_http_redirect" && v == "true");
    let result = async {
        let (client, token) = super::bearer(&state, &ctx).await?;
        if ctx.preview().is_some() {
            return Err(Error::not_in_preview());
        }
        if !client.row.manual_linking {
            return Err(Error::new(StatusCode::NOT_FOUND, "manual_linking_disabled", "Manual linking is disabled"));
        }
        let project = client.row.project_id;
        let mut conn = crate::enduser::connect(&state, ctx.tenant.workspace_id).await?;
        let session = (token.session_id, token.aal2);
        match store::password_change_look(&mut conn, project, token.user_id, session, None).await? {
            Some(found) if found.banned => return Err(Error::banned_bearer()),
            Some(found) if !found.may_change => return Err(Error::linking_needs_step()),
            Some(_) => {}
            None => return Err(Error::session_not_found()),
        }
        drop(conn);
        let link = LinkOf { user: token.user_id, session: token.session_id, aal2: token.aal2 };
        flow_of(&ctx, &client, &pairs, Some(link))
    };
    match result.await {
        Ok(url) if skip => super::answer(StatusCode::OK, &serde_json::json!({ "url": url })),
        Ok(url) => found(&url),
        Err(err) => err.into_response(),
    }
}

/// The first pairs of a query: an app sends about ten.
fn pairs_of(raw: Option<&str>) -> Vec<(String, String)> {
    url::form_urlencoded::parse(raw.unwrap_or("").as_bytes()).into_owned().take(100).collect()
}

/// `302` to `location`, not kept by any cache.
fn found(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    match HeaderValue::from_str(location) {
        Ok(value) => {
            headers.insert(LOCATION, value);
            response
        }
        Err(_) => Error::validation("redirect_to is not valid").into_response(),
    }
}

/// What the app asks for, checked, as the sealed flow's start address.
fn flow_of(ctx: &Ctx, client: &Client, pairs: &[(String, String)], link: Option<LinkOf>) -> Result<String, Error> {
    let api = ctx.api.as_ref().ok_or_else(unsupported)?;
    let one = |name: &str| pairs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let key = one("provider").and_then(crate::enduser::providers::from_gotrue).ok_or_else(unsupported)?;
    let configured = provider_on(&ctx.tenant, client, &key).ok_or_else(unsupported)?;
    let (asked, sb_flow_id) = match one("redirect_to").filter(|r| !r.is_empty()) {
        Some(r) => {
            let (clean, id) = without_flow_id(r)?;
            (Some(clean), id)
        }
        None => (None, None),
    };
    let redirect = redirect_of(ctx, client, asked.as_deref())?;
    // `plain` is refused: whoever sees the address would have the verifier.
    let challenge = super::pkce_of(one("code_challenge"), one("code_challenge_method"))?;
    let flow = AppFlow {
        key: key.clone(),
        project: api.project.project_id,
        label: api.project.label.clone(),
        preview: api.preview.clone(),
        redirect,
        sb_flow_id,
        challenge,
        scopes: scopes_of(&ctx.tenant, &configured, one("scopes"))?,
        extra: extra_of(pairs)?,
        issued_at: OffsetDateTime::now_utc().unix_timestamp(),
        link,
    };
    Ok(start_url(&ctx.tenant, &key, &flow.seal(&ctx.macs)))
}

/// Where the browser starts at the sign-in host.
fn start_url(tenant: &Tenant, key: &str, sealed: &str) -> String {
    let flow: String = url::form_urlencoded::byte_serialize(sealed.as_bytes()).collect();
    format!("{}/signin/{key}/start?flow={flow}", tenant.sign_in_url)
}

/// The API host of the flow, as `/authorize` saw it: the same project of
/// this workspace and the same environment, or `None` (it went away).
pub async fn app_host(state: &AppState, ctx: &Ctx, flow: &AppFlow) -> crate::error::AppResult<Option<ApiHost>> {
    let path = match &flow.preview {
        Some((_, name)) => format!("/preview/{name}/auth/v1/authorize"),
        None => "/auth/v1/authorize".to_owned(),
    };
    let found = crate::enduser::runtime::api_lookup(state, &flow.label, &path, None).await?;
    Ok(found.map(|(api, _)| api).filter(|api| {
        api.project.project_id == flow.project
            && api.project.tenant.workspace_id == ctx.tenant.workspace_id
            && api.preview.as_ref().map(|(id, _)| *id) == flow.preview.as_ref().map(|(id, _)| *id)
    }))
}

/// The request's context as the flow's API host would see it: sessions,
/// codes and tokens are the project's, with its issuer and keys.
pub fn app_ctx(ctx: &Ctx, api: ApiHost) -> Ctx {
    Ctx {
        tenant: ctx.tenant.clone(),
        macs: ctx.macs.clone(),
        ip: ctx.ip,
        raw_ip: ctx.raw_ip,
        headers: ctx.headers.clone(),
        api: Some(api),
        server_key: None,
    }
}

/// The app of a flow that came back from its provider: its API host's
/// context and client, while the project, the environment and the
/// redirect URI are all still there; `None` when one went away.
pub async fn app_of(
    state: &AppState,
    ctx: &Ctx,
    flow: &AppFlow,
) -> crate::error::AppResult<Option<(Ctx, std::sync::Arc<Client>)>> {
    let Some(api) = app_host(state, ctx, flow).await? else { return Ok(None) };
    let found = web::client_of(state, ctx, &api.project.project_ref).await?;
    let preview = api.preview.as_ref().map(|(id, _)| *id);
    let Some(client) = found.filter(|c| c.row.project_id == flow.project && c.redirect_in(&flow.redirect, preview))
    else {
        return Ok(None);
    };
    Ok(Some((app_ctx(ctx, api), client)))
}

/// The end of an app's flow that went wrong, at the app.
pub enum Failed {
    /// The person said no at the provider: `access_denied` alone.
    Declined,
    /// The provider could not be reached, or its answer was wrong.
    Provider,
    /// `access_denied` with this `error_code`.
    Denied(&'static str),
    /// Ours could not finish it (the database).
    Unavailable,
}

/// Where the browser goes for `failed`: the app's redirect URI with the
/// error, in our words; the provider is named by its record.
pub fn failed_location(flow: &AppFlow, provider: &str, failed: &Failed) -> Option<String> {
    let (error, code, description) = match failed {
        Failed::Declined => ("access_denied", None, format!("The sign-in with {provider} was not allowed")),
        Failed::Provider => (
            "server_error",
            Some("unexpected_failure"),
            format!("{provider} could not be reached or gave a wrong answer"),
        ),
        Failed::Denied(code) => ("access_denied", Some(*code), denied_text(code).to_owned()),
        Failed::Unavailable => {
            ("server_error", Some("unexpected_failure"), "The sign-in could not be finished, try again".to_owned())
        }
    };
    super::error_location(&flow.redirect(), error, code, &description)
}

fn denied_text(code: &str) -> &'static str {
    match code {
        "signup_disabled" => "Signups not allowed for this instance",
        "user_banned" => "User is banned",
        "provider_email_needs_verification" => "The provider gave no verified email address",
        "identity_already_exists" => "Identity is already linked to another user",
        "email_exists" => "Email address already exists in the system",
        "session_not_found" => "The session that asked for the link has ended",
        "insufficient_aal" => "The account has a second step, which the session has not passed",
        _ => "The sign-in was not allowed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sb_flow_id_is_left_out_once_and_given_back() {
        let (clean, id) = without_flow_id("https://app.example/cb?sb_flow_id=abcd1234").unwrap();
        assert_eq!((clean.as_str(), id.as_deref()), ("https://app.example/cb", Some("abcd1234")));
        let (clean, id) = without_flow_id("https://app.example/cb?a=1&sb_flow_id=abcd-1234_x&b=2").unwrap();
        assert_eq!((clean.as_str(), id.as_deref()), ("https://app.example/cb?a=1&b=2", Some("abcd-1234_x")));
        assert_eq!(without_flow_id("https://app.example/cb").unwrap(), ("https://app.example/cb".to_owned(), None));
        for bad in [
            "https://app.example/cb?sb_flow_id=abcd1234&sb_flow_id=abcd1234",
            "https://app.example/cb?sb_flow_id=short",
            "https://app.example/cb?sb_flow_id=abcd%261234",
        ] {
            assert!(without_flow_id(bad).is_err(), "{bad}");
        }
        let flow = AppFlow {
            key: "github".into(),
            project: Uuid::nil(),
            label: "abc".into(),
            preview: None,
            redirect: "https://app.example/cb?a=1".into(),
            sb_flow_id: Some("abcd1234".into()),
            challenge: None,
            scopes: vec![],
            extra: vec![],
            issued_at: 0,
            link: None,
        };
        assert_eq!(flow.redirect(), "https://app.example/cb?a=1&sb_flow_id=abcd1234");
        let to = failed_location(&flow, "GitHub", &Failed::Denied("user_banned")).unwrap();
        assert_eq!(
            to,
            "https://app.example/cb?a=1&sb_flow_id=abcd1234&error=access_denied&error_code=user_banned\
             &error_description=User+is+banned#error=access_denied&error_code=user_banned\
             &error_description=User+is+banned"
        );
        let to = failed_location(&flow, "GitHub", &Failed::Declined).unwrap();
        assert!(!to.contains("error_code") && to.contains("error=access_denied"), "{to}");
    }

    #[test]
    fn our_parameters_are_refused_and_the_rest_goes_on() {
        let q =
            |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect::<Vec<_>>();
        let extra =
            extra_of(&q(&[("provider", "github"), ("prompt", "select_account"), ("hd", "shop.example")])).unwrap();
        assert_eq!(extra, q(&[("prompt", "select_account"), ("hd", "shop.example")]));
        for name in RESERVED.into_iter().filter(|name| !OWN.contains(name)) {
            assert!(extra_of(&q(&[(name, "x")])).is_err(), "{name}");
        }
        assert!(extra_of(&q(&[("State", "x")])).is_err(), "case does not matter");
        let many: Vec<(String, String)> = (0..11).map(|i| (format!("p{i}"), "v".to_owned())).collect();
        assert!(extra_of(&many).is_err());
        assert!(extra_of(&q(&[("login_hint", "a".repeat(1100).as_str())])).is_err());
        assert!(extra_of(&q(&[("bad name", "x")])).is_err());
        assert!(extra_of(&q(&[("hint", "a\\nb")])).is_ok());
        assert!(extra_of(&q(&[("hint", "a\nb")])).is_err());
    }
}
