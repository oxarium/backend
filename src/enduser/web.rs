//! What every handler of the sign-in host shares: the request context
//! (workspace, MACs, address, limits), form bodies, redirects and the
//! error pages.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode};
use uuid::Uuid;

use crate::crypto::looks_like_secret_key;
use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::flow::{self, Flow, Macs};
use crate::enduser::keys::KeySet;
use crate::enduser::limits::address_key;
use crate::enduser::pages::{Brand, Lang, Page, T, html, origin_of};
use crate::enduser::{ApiHost, Tenant, clients};
use crate::error::{AppError, AppResult};
use crate::repo::enduser::SecretKeyOwner;
use crate::state::AppState;

/// Largest form body of the pages and of `/token`.
pub const FORM_MAX: usize = 16 * 1024;
/// Longest single form or query value.
const VALUE_MAX: usize = 4096;

/// The context of a request on a sign-in host.
pub struct Ctx {
    pub tenant: Arc<Tenant>,
    pub macs: Macs,
    /// The address the limits count (IPv6 per /64).
    pub ip: IpAddr,
    /// The client's address as seen (stored with a session).
    pub raw_ip: Option<IpAddr>,
    pub headers: HeaderMap,
    /// The project's API host the request came to (GoTrue's calls), with the
    /// environment its path named; `None` on a sign-in host.
    pub api: Option<ApiHost>,
    /// `apikey` is this environment's own secret key, not sent by a browser:
    /// the call is the app's server.
    pub server_key: Option<Arc<SecretKeyOwner>>,
}

impl FromRequestParts<AppState> for Ctx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let tenant =
            parts.extensions.get::<Arc<Tenant>>().cloned().ok_or_else(|| AppError::not_found().into_response())?;
        // One project's API host first: when it is over its half, the
        // workspace's budget is not spent on it.
        if let Some(api) = parts.extensions.get::<ApiHost>()
            && let Some(limiter) = &state.enduser.limits.api_host
            && let Err(err) = limiter.check(&api.project.project_id)
        {
            crate::enduser::limit_tripped_at(state, tenant.workspace_id, Some(api.project.project_id), "api_host");
            return Err(err.into_response());
        }
        // Every auth request of a workspace (auth.md: protects its database);
        // no rate on a self-hosted server unless its operator sets one.
        if let Some(limiter) = &state.enduser.limits.workspace
            && let Err(err) = limiter.check(&tenant.workspace_id)
        {
            crate::enduser::limit_tripped(state, tenant.workspace_id, "workspace");
            return Err(err.into_response());
        }
        let key = flow::runtime_key(state).await.map_err(IntoResponse::into_response)?;
        let mut raw_ip = crate::http::extract::client_ip(parts, state);
        let api = parts.extensions.get::<ApiHost>().cloned();
        let server_key = match &api {
            Some(api) => server_key(state, api, &parts.headers, address_key(raw_ip)).await?,
            None => None,
        };
        // An app's server names the person's address (auth.md "Limits"):
        // only with its secret key, otherwise anybody could send it, and
        // then ignored. One address; anything else is refused.
        if server_key.is_some()
            && let Some(named) = parts.headers.get("sb-forwarded-for")
        {
            match named.to_str().ok().map(str::trim).and_then(|v| v.parse::<IpAddr>().ok()) {
                Some(ip) => raw_ip = Some(ip),
                None => return Err(crate::enduser::gotrue::invalid_forwarded_for()),
            }
        }
        Ok(Self {
            macs: Macs::new(key, tenant.workspace_id),
            tenant,
            ip: address_key(raw_ip),
            raw_ip,
            headers: parts.headers.clone(),
            api,
            server_key,
        })
    }
}

/// The owner of `apikey` when it is the secret key of the API host's project
/// and of the environment its path named. One that a page sent never gets
/// here ([`browser_key::sent`](crate::enduser::browser_key::sent)). At a
/// blocked address only a key found valid in the last hour is looked up; an
/// unknown secret key is a failure of the address.
async fn server_key(
    state: &AppState,
    api: &ApiHost,
    headers: &HeaderMap,
    ip: IpAddr,
) -> Result<Option<Arc<SecretKeyOwner>>, Response> {
    let Some(key) = headers.get("apikey").and_then(|v| v.to_str().ok()).filter(|k| looks_like_secret_key(k)) else {
        return Ok(None);
    };
    let owner = if state.enduser.limits.token_blocked(ip) {
        crate::enduser::api::owner_at_blocked(state, key).await.map_err(IntoResponse::into_response)?
    } else {
        let found = crate::enduser::api::key_owner(state, key).await.map_err(IntoResponse::into_response)?;
        if found.is_none() {
            state.enduser.limits.token_failed(ip);
        }
        found
    };
    Ok(owner.filter(|owner| api.owns(owner)))
}

impl Ctx {
    /// The context of a console call on one project's accounts: as if it
    /// came to the project's API host (production), from the console
    /// user's address, without a key. Its mails link there and its limits
    /// count that address and the project. `None` when the project serves
    /// no API host (sign-in off, suspended).
    pub async fn console(state: &AppState, project_ref: &str, raw_ip: Option<IpAddr>) -> AppResult<Option<Self>> {
        let Some(project) = crate::enduser::api_project(state, project_ref).await? else { return Ok(None) };
        let tenant = project.tenant.clone();
        let Some(api) = ApiHost::new(&state.config, project, None) else { return Ok(None) };
        let key = flow::runtime_key(state).await?;
        Ok(Some(Self {
            macs: Macs::new(key, tenant.workspace_id),
            tenant,
            ip: address_key(raw_ip),
            raw_ip,
            headers: HeaderMap::new(),
            api: Some(api),
            server_key: None,
        }))
    }

    /// `iss` of the tokens made and read here: the API host's (of its
    /// environment), else the workspace's sign-in host.
    pub fn issuer(&self) -> &str {
        self.api.as_ref().map_or(self.tenant.issuer.as_str(), |api| api.issuer.as_str())
    }

    /// Where this host's paths start: an API host's environment (with its
    /// `/preview/<name>`), else the sign-in host.
    pub fn base(&self) -> &str {
        self.api.as_ref().map_or(self.tenant.issuer.as_str(), |api| api.base.as_str())
    }

    /// The keys that sign and check the tokens here: on an API host the
    /// project's of its environment's kind, else the workspace's.
    pub async fn keys(&self, state: &AppState) -> AppResult<Arc<KeySet>> {
        match &self.api {
            Some(api) => crate::enduser::project_key_set(state, api.project.project_id, api.kind()).await,
            None => crate::enduser::key_set(state, self.tenant.workspace_id).await,
        }
    }

    /// The preview environment below whose path the request came.
    pub fn preview(&self) -> Option<Uuid> {
        self.api.as_ref().and_then(|api| api.preview.as_ref()).map(|(id, _)| *id)
    }

    /// The environment kind the request's path decides on an API host.
    pub fn api_env(&self) -> Option<EnvironmentKind> {
        self.api.as_ref().map(|api| match api.preview {
            Some(_) => EnvironmentKind::Preview,
            None => EnvironmentKind::Production,
        })
    }

    /// The environment a code or a refresh token must have to be known
    /// here: the path's on an API host, whatever it is on the sign-in host.
    /// A hosted sign-in at a preview's redirect URI stores plain hashes
    /// with `env = 'preview'`, so the hash alone would let production's
    /// address redeem it.
    pub fn grant_env(&self) -> Option<&'static str> {
        self.api_env().map(EnvironmentKind::as_str)
    }

    /// The stored hash of a refresh token or an authorization code made
    /// here: a preview's are bound to that preview, so they are unknown at
    /// production and at every other preview, and production's to no
    /// preview.
    pub fn bound_hash(&self, token: &str) -> String {
        flow::bound_hash(self.preview(), token)
    }

    /// A page of this host: on an API host its stylesheets are below the
    /// environment's `/auth/v1/assets`.
    pub fn page(&self, lang: Lang) -> Page {
        let mut page = Page::new(lang);
        if let Some(api) = &self.api {
            page.assets_at(&format!("{}/auth/v1/assets", api.prefix));
        }
        page
    }

    pub fn user_agent(&self) -> Option<&str> {
        self.headers.get(USER_AGENT).and_then(|v| v.to_str().ok())
    }

    pub fn lang(&self, flow: Option<&Flow>) -> Lang {
        Lang::pick(flow.and_then(|f| f.locale.as_deref()), &self.headers)
    }

    /// The pre-session of this browser, and the cookie that creates it when
    /// it had none.
    pub fn pre_session(&self) -> AppResult<(String, Option<HeaderValue>)> {
        match flow::token_cookie(&self.headers, flow::PRE_COOKIE) {
            Some(pre) => Ok((pre, None)),
            None => {
                let pre = flow::new_token()?;
                let cookie = flow::pre_cookie(&pre);
                Ok((pre, cookie))
            }
        }
    }

    pub fn sso_token(&self) -> Option<String> {
        flow::token_cookie(&self.headers, flow::SSO_COOKIE)
    }

    /// Page loads and form posts of the address: 60 a minute.
    pub fn page_limit(&self, state: &AppState) -> Result<(), Response> {
        state.enduser.limits.pages.check(&(self.tenant.workspace_id, self.ip)).map_err(|_| {
            crate::enduser::limit_tripped(state, self.tenant.workspace_id, "pages");
            let lang = self.lang(None);
            message_page(self, None, lang, StatusCode::TOO_MANY_REQUESTS, T::TooMany)
        })
    }

    /// Brand of the pages: the flow's project, else the workspace alone.
    pub fn brand<'a>(&'a self, client: Option<&'a Client>) -> Brand<'a> {
        match client {
            Some(c) => Brand {
                workspace: &self.tenant.workspace_name,
                app: Some(&c.branding.app_name),
                accent: &c.branding.accent,
                logo_url: c.branding.logo_url.as_deref(),
                terms_url: c.branding.terms_url.as_deref(),
                privacy_url: c.branding.privacy_url.as_deref(),
            },
            None => Brand {
                workspace: &self.tenant.workspace_name,
                app: None,
                accent: crate::service::enduser_auth::DEFAULT_ACCENT,
                logo_url: None,
                terms_url: None,
                privacy_url: None,
            },
        }
    }
}

/// The client a flow names (it existed when the flow was made).
pub async fn client_of(state: &AppState, ctx: &Ctx, client_id: &str) -> AppResult<Option<Arc<Client>>> {
    clients::find(state, ctx.tenant.workspace_id, client_id).await
}

/// A page with a title and one message.
pub fn message_page(ctx: &Ctx, client: Option<&Client>, lang: Lang, status: StatusCode, message: T) -> Response {
    message_text_page(ctx, client, lang, status, crate::enduser::pages::t(lang, message))
}

/// [`message_page`] of a text made for it (one that names a provider).
pub fn message_text_page(
    ctx: &Ctx,
    client: Option<&Client>,
    lang: Lang,
    status: StatusCode,
    message: &str,
) -> Response {
    let mut page = ctx.page(lang);
    let title = match status {
        s if s.is_success() => page.t(T::SignedInTitle),
        _ => page.t(T::SignIn),
    };
    page.h1(title);
    if status.is_success() {
        page.p(message);
    } else {
        page.error(Some(message));
    }
    html(status, page.render(title, &ctx.brand(client)))
}

/// `503` page for an unreachable Workspace DB, `429` for a limit, else a
/// generic error; the details go to the log only.
pub fn failure_page(ctx: &Ctx, lang: Lang, err: AppError) -> Response {
    let (status, message) = match err.status() {
        StatusCode::TOO_MANY_REQUESTS => (StatusCode::TOO_MANY_REQUESTS, T::TooMany),
        StatusCode::SERVICE_UNAVAILABLE => (StatusCode::SERVICE_UNAVAILABLE, T::TryLater),
        StatusCode::INTERNAL_SERVER_ERROR => {
            tracing::error!(error = %err, "sign-in page failed");
            (StatusCode::SERVICE_UNAVAILABLE, T::TryLater)
        }
        _ => (StatusCode::BAD_REQUEST, T::BadRequest),
    };
    let mut response = message_page(ctx, None, lang, status, message);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        response.headers_mut().insert(http::header::RETRY_AFTER, HeaderValue::from_static("2"));
    }
    response
}

/// `303 See Other` to `location`, with cookies.
pub fn see_other(location: &str, cookies: &[Option<HeaderValue>]) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, value);
    }
    for cookie in cookies.iter().flatten() {
        response.headers_mut().append(SET_COOKIE, cookie.clone());
    }
    response
}

/// The answer of a form that ends at the app (auth.md "Pages"). For an
/// `https` (or loopback `http`) redirect URI a page of ours that refreshes
/// to it: Chrome holds every redirect after a form post to `form-action`,
/// also those the app makes itself, and a refresh is no form submission.
/// For an app's own scheme a `303`: Android opens another app only from a
/// redirect that a tap began, never from a refresh; the page with the
/// form names that scheme in `form-action` ([`crate::enduser::pages::form_target`]).
pub fn to_app(ctx: &Ctx, lang: Lang, location: &str, cookies: &[Option<HeaderValue>]) -> Response {
    if !crate::enduser::pages::refreshable(location) {
        return see_other(location, cookies);
    }
    let mut page = ctx.page(lang);
    let label = page.t(T::Continue);
    page.refresh(location);
    page.h1(label);
    page.link(location, label);
    let document = page.render(label, &ctx.brand(None));
    with_cookies(crate::enduser::pages::html_to(StatusCode::OK, document, &[]), cookies)
}

pub fn with_cookies(mut response: Response, cookies: &[Option<HeaderValue>]) -> Response {
    for cookie in cookies.iter().flatten() {
        response.headers_mut().append(SET_COOKIE, cookie.clone());
    }
    response
}

/// `uri` with `pairs` appended to its query (an OAuth redirect).
pub fn redirect_with(uri: &str, pairs: &[(&str, &str)]) -> Option<String> {
    let mut url = url::Url::parse(uri).ok()?;
    {
        let mut query = url.query_pairs_mut();
        for (k, v) in pairs {
            query.append_pair(k, v);
        }
    }
    Some(url.into())
}

/// Query or form pairs; `None` when a name repeats (RFC 6749 3.1) or a
/// value is too long.
pub fn pairs(raw: &[u8]) -> Option<HashMap<String, String>> {
    let mut out = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw) {
        if v.len() > VALUE_MAX || k.len() > 64 || out.len() > 32 {
            return None;
        }
        if out.insert(k.into_owned(), v.into_owned()).is_some() {
            return None;
        }
    }
    Some(out)
}

/// A form body (`application/x-www-form-urlencoded`).
pub fn form(headers: &HeaderMap, body: &[u8]) -> Option<HashMap<String, String>> {
    let form = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| {
        v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
    });
    if !form || body.len() > FORM_MAX {
        return None;
    }
    pairs(body)
}

/// A form POST of this host's own page, where no cookie tells: an API host
/// has none, and a mailed link opens in any browser. So another site cannot
/// use a link of its own in the user's browser. `Sec-Fetch-Site` decides when
/// the browser sends it (with `no-referrer` a browser sends `Origin: null`
/// even to its own origin); only without it is `Origin` compared, which the
/// page's `same-origin` referrer policy makes real in older browsers. Neither
/// header: refused.
pub fn same_origin(ctx: &Ctx) -> bool {
    let header = |name: &str| ctx.headers.get(name).and_then(|v| v.to_str().ok());
    if let Some(site) = header("sec-fetch-site") {
        return site == "same-origin";
    }
    header("origin").is_some_and(|origin| origin_of(ctx.base()).as_deref() == Some(origin))
}

/// A normalised email: trimmed, lower case, of a plausible shape.
pub fn email(raw: &str) -> Option<String> {
    let email = raw.trim().to_lowercase();
    let (local, domain) = email.rsplit_once('@')?;
    let ok = (3..=254).contains(&email.len())
        && !local.is_empty()
        && local.len() <= 64
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !email.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | ',' | ';'));
    ok.then_some(email)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_parameters_are_refused() {
        assert!(pairs(b"a=1&b=2").is_some());
        assert!(pairs(b"a=1&a=2").is_none());
        assert!(pairs(format!("a={}", "x".repeat(VALUE_MAX + 1)).as_bytes()).is_none());
    }

    #[test]
    fn redirects_keep_the_registered_query() {
        assert_eq!(
            redirect_with("https://app.test/cb?x=1", &[("code", "a b"), ("state", "s&t")]).as_deref(),
            Some("https://app.test/cb?x=1&code=a+b&state=s%26t")
        );
        assert_eq!(
            redirect_with("com.example.app:/cb", &[("code", "c")]).as_deref(),
            Some("com.example.app:/cb?code=c")
        );
    }

    #[test]
    fn emails() {
        assert_eq!(email(" Ana@Example.TEST ").as_deref(), Some("ana@example.test"));
        for bad in ["", "ana", "ana@", "@x.test", "ana@test", "a na@x.test", "a<b>@x.test", "ana@x.test."] {
            assert_eq!(email(bad), None, "{bad}");
        }
    }
}
