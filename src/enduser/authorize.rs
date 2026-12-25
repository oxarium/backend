//! `GET /oauth/authorize` (OIDC authorization code flow with PKCE; until
//! 0.1.0 also `/authorize` with the workspace's issuer), the consent page
//! (AU-04) and RP-initiated logout (auth.md "Endpoints").
//!
//! Until the client and its `redirect_uri` are known to be registered
//! (exact match, no prefixes, no wildcards), every error is a page on the
//! sign-in host and never a redirect: nothing here can be used as an open
//! redirector. After that, errors go back to the app as `error=` on the
//! registered URI (RFC 6749 4.1.2.1).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::response::Response;
use http::StatusCode;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::EnvironmentKind;
use crate::enduser::clients::Client;
use crate::enduser::factors::Proof;
use crate::enduser::flow::{self, Flow, token_hash};
use crate::enduser::keys::{self, KeyKind};
use crate::enduser::member::Waiting;
use crate::enduser::pages::{Page, T, form_target, html, html_to};
use crate::enduser::store::{self, NewGrant, Session};
use crate::enduser::web::{self, Ctx, failure_page, message_page, pairs, redirect_with, see_other};
use crate::enduser::{api_preview, connect, environment_issuer, key_set, project_key_set};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use crate::wsdb::Conn;

/// Scopes of auth.md "Scopes"; others are ignored.
pub const SCOPES: [&str; 5] = ["openid", "email", "profile", "offline_access", "attributes"];
const STATE_MAX: usize = 1024;
const NONCE_MAX: usize = 255;

/// A PKCE `S256` challenge: 43 base64url characters (RFC 7636).
fn is_challenge(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `GET /oauth/authorize`: the hosted sign-in with the project's issuer. The
/// redirect URI decides the environment, and with it the issuer that the app
/// hears of and the address where its code is known. A loopback URI is on
/// nobody's hostname: `preview=<name>`, which a preview's discovery document
/// has in this address, says that it is that preview's.
pub async fn project_authorize(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    start(&state, &ctx, query.as_deref(), true).await
}

/// `GET /authorize`: with the workspace's issuer.
pub async fn authorize(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    start(&state, &ctx, query.as_deref(), false).await
}

async fn start(state: &AppState, ctx: &Ctx, query: Option<&str>, for_project: bool) -> Response {
    if let Err(limited) = ctx.page_limit(state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let bad = |message| message_page(ctx, None, lang, StatusCode::BAD_REQUEST, message);
    let Some(q) = pairs(query.unwrap_or("").as_bytes()) else { return bad(T::BadRequest) };
    let get = |name: &str| q.get(name).map(String::as_str).filter(|v| !v.is_empty());
    let Some(client_id) = get("client_id") else { return bad(T::BadClient) };
    let client = match web::client_of(state, ctx, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return bad(T::BadClient),
        Err(err) => return failure_page(ctx, lang, err),
    };
    // Exactly one of the client's URIs, or nothing happens. A preview that
    // is not there is answered like a client that is not.
    let Some(redirect_uri) = get("redirect_uri") else { return bad(T::BadClient) };
    let preview = match get("preview").filter(|_| for_project) {
        Some(name) => match api_preview(state, client.row.project_id, name).await {
            Ok(Some(id)) if client.redirect_in(redirect_uri, Some(id)) => Some((id, name)),
            Ok(_) => return bad(T::BadClient),
            Err(err) => return failure_page(ctx, lang, err),
        },
        None => match client.redirect_preview(redirect_uri) {
            Some(place) => place.map(|place| (place.environment_id, place.name.as_str())),
            None => return bad(T::BadClient),
        },
    };
    let env = if preview.is_some() { EnvironmentKind::Preview } else { EnvironmentKind::Production };
    let issuer = if for_project {
        let name = preview.map(|(_, name)| name);
        let Some(issuer) = environment_issuer(&state.config, &client.row.api_label, name) else {
            return bad(T::BadClient);
        };
        Some(issuer)
    } else {
        None
    };
    let state_param = get("state");
    let fail = |error: &str, description: &str| {
        let iss = issuer.as_deref().unwrap_or(&ctx.tenant.issuer);
        let mut pairs = vec![("error", error), ("error_description", description), ("iss", iss)];
        if let Some(s) = state_param {
            pairs.push(("state", s));
        }
        match redirect_with(redirect_uri, &pairs) {
            Some(location) => see_other(&location, &[]),
            None => bad(T::BadClient),
        }
    };
    if state_param.is_some_and(|s| s.len() > STATE_MAX) {
        return bad(T::BadRequest);
    }
    if get("response_type") != Some("code") {
        return fail("unsupported_response_type", "only response_type=code is supported");
    }
    if get("request").is_some() || get("request_uri").is_some() {
        return fail("request_not_supported", "request objects are not supported");
    }
    if get("code_challenge_method") != Some("S256") {
        return fail("invalid_request", "PKCE with code_challenge_method=S256 is required");
    }
    let Some(challenge) = get("code_challenge").filter(|c| is_challenge(c)) else {
        return fail("invalid_request", "code_challenge must be a S256 challenge");
    };
    let scopes: Vec<&str> = get("scope").unwrap_or("").split(' ').filter(|s| SCOPES.contains(s)).collect();
    if !scopes.contains(&"openid") {
        return fail("invalid_scope", "the openid scope is required");
    }
    let scope = SCOPES.iter().filter(|s| scopes.contains(s)).copied().collect::<Vec<_>>().join(" ");
    let nonce = get("nonce");
    if nonce.is_some_and(|n| n.len() > NONCE_MAX) {
        return fail("invalid_request", "nonce is too long");
    }
    let prompt: Vec<&str> = get("prompt").unwrap_or("").split(' ').filter(|p| !p.is_empty()).collect();
    if prompt.iter().any(|p| !matches!(*p, "none" | "login" | "consent" | "select_account"))
        || (prompt.contains(&"none") && prompt.len() > 1)
    {
        return fail("invalid_request", "unsupported prompt");
    }
    let max_age = match get("max_age").map(str::parse::<i64>) {
        None => None,
        Some(Ok(age)) if age >= 0 => Some(age),
        Some(_) => return fail("invalid_request", "max_age must be a number of seconds"),
    };
    let login_hint = get("login_hint").and_then(web::email);
    let now = OffsetDateTime::now_utc();
    let mut flow = Flow {
        client_id: client.id().to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        state: state_param.map(str::to_owned),
        nonce: nonce.map(str::to_owned),
        code_challenge: challenge.to_owned(),
        scope,
        env: env.as_str().to_owned(),
        issuer: issuer.clone(),
        preview: preview.filter(|_| for_project).map(|(id, _)| id),
        fresh: prompt.contains(&"login"),
        login_hint,
        locale: get("ui_locales").filter(|l| l.len() <= 64).map(str::to_owned),
        issued_at: now.unix_timestamp(),
    };
    let none = prompt.contains(&"none");
    // A browser without an SSO cookie signs in: no database is woken.
    let session = match (flow.fresh, ctx.sso_token()) {
        (false, Some(token)) => {
            let found = async {
                let mut conn = connect(state, ctx.tenant.workspace_id).await?;
                let session = store::session(&mut conn, &token_hash(&token), Some(client.row.project_id)).await?;
                Ok::<_, AppError>((conn, session))
            };
            match found.await {
                Ok((conn, Some(session))) if session.user.active() => Some((conn, session)),
                Ok(_) => None,
                Err(err) => return failure_page(ctx, lang, err),
            }
        }
        _ => None,
    };
    let session = session.filter(|(_, s)| match max_age {
        Some(age) => (now - s.auth_time).whole_seconds() <= age,
        None => true,
    });
    if max_age.is_some() && session.is_none() {
        flow.fresh = true;
    }
    match session {
        Some((_, session)) if session.project_banned => {
            if none {
                return fail("access_denied", "the account may not sign in to this app");
            }
            banned(ctx, &client, lang, &flow)
        }
        Some((mut conn, session)) => {
            if session.account.is_some() && !prompt.contains(&"consent") {
                return match issue(&mut conn, &flow, &client, &session).await {
                    Ok(None) if none => fail("interaction_required", "the user has to pass a second step"),
                    issued => issued_page(ctx, &flow, &client, issued, &[], false),
                };
            }
            if none {
                return fail("consent_required", "the user has not consented to this app");
            }
            see_other(&format!("/consent?flow={}", ctx.macs.flow(&flow)), &[])
        }
        None if none => fail("login_required", "the user is not signed in"),
        None => see_other(&format!("/signin?flow={}", ctx.macs.flow(&flow)), &[]),
    }
}

/// The person proved who they are, but this project bans the account: they
/// are told so in the project's look, and no code is issued (an app would
/// only see `invalid_grant`). One link leads to the sign-in form, so that
/// someone else at the same computer can still sign in.
pub(super) fn banned(ctx: &Ctx, client: &Client, lang: crate::enduser::pages::Lang, flow: &Flow) -> Response {
    let mut page = Page::new(lang);
    let title = page.t(T::SignIn);
    page.h1(title);
    page.error(Some(page.t(T::CannotSignIn)));
    let fresh = Flow { fresh: true, ..flow.clone() };
    page.link(&format!("/signin?flow={}", ctx.macs.flow(&fresh)), page.t(T::UseAnotherAccount));
    html(StatusCode::FORBIDDEN, page.render(title, &ctx.brand(Some(client))))
}

/// A closed project and a person without an account there (auth.md
/// `signup`): "this app takes no new users".
fn closed(ctx: &Ctx, client: &Client, lang: crate::enduser::pages::Lang, flow: &Flow) -> Response {
    let mut page = Page::new(lang);
    let title = page.t(T::SignIn);
    page.h1(title);
    page.error(Some(page.t(T::NoNewUsers)));
    let fresh = Flow { fresh: true, ..flow.clone() };
    page.link(&format!("/signin?flow={}", ctx.macs.flow(&fresh)), page.t(T::UseAnotherAccount));
    html(StatusCode::FORBIDDEN, page.render(title, &ctx.brand(Some(client))))
}

/// Issues the authorization code of a signed-in, consented flow and sends
/// the browser back to the app (with `cookies`, e.g. a new SSO session), or
/// first to the second step of the account.
pub async fn finish(
    ctx: &Ctx,
    conn: &mut Conn,
    flow: &Flow,
    client: &Client,
    session: &Session,
    cookies: &[Option<http::HeaderValue>],
    after_form: bool,
) -> Response {
    let issued = issue(conn, flow, client, session).await;
    issued_page(ctx, flow, client, issued, cookies, after_form)
}

/// The code of a signed-in, consented flow; `None` for an account that has a
/// second step of its own here, and when the sign-in has ended meanwhile.
async fn issue(conn: &mut Conn, flow: &Flow, client: &Client, session: &Session) -> AppResult<Option<String>> {
    let code = flow::new_token()?;
    let hash = flow::bound_hash(flow.preview, &code);
    let made = store::create_grant(conn, &new_grant(flow, client, session, &hash, None)).await?;
    Ok(made.then_some(code))
}

/// The code with this hash, for the app of `flow`; `step`: the account's own
/// second step, passed for it.
pub(super) fn new_grant<'a>(
    flow: &'a Flow,
    client: &Client,
    session: &Session,
    hash: &'a str,
    step: Option<&'a Proof>,
) -> NewGrant<'a> {
    NewGrant {
        code_hash: hash,
        family_id: Uuid::now_v7(),
        client_id: &flow.client_id,
        project_id: client.row.project_id,
        redirect_uri: &flow.redirect_uri,
        code_challenge: &flow.code_challenge,
        user_id: session.user.id,
        session_id: session.id,
        scope: &flow.scope,
        nonce: flow.nonce.as_deref(),
        env: &flow.env,
        step,
    }
}

/// Where the browser goes with what [`issue`] said: the second step's page
/// finds out what is missing.
fn issued_page(
    ctx: &Ctx,
    flow: &Flow,
    client: &Client,
    issued: AppResult<Option<String>>,
    cookies: &[Option<http::HeaderValue>],
    after_form: bool,
) -> Response {
    match issued {
        Ok(Some(code)) => to_client(ctx, flow, client, &code, cookies, after_form),
        Ok(None) => see_other(&format!("/signin/step?flow={}", ctx.macs.flow(flow)), cookies),
        Err(err) => web::with_cookies(failure_page(ctx, ctx.lang(Some(flow)), err), cookies),
    }
}

/// Sends the browser back to the app with its `code`.
pub(super) fn to_client(
    ctx: &Ctx,
    flow: &Flow,
    client: &Client,
    code: &str,
    cookies: &[Option<http::HeaderValue>],
    after_form: bool,
) -> Response {
    let lang = ctx.lang(Some(flow));
    let mut pairs = vec![("code", code), ("iss", issuer_of(ctx, flow))];
    if let Some(s) = flow.state.as_deref() {
        pairs.push(("state", s));
    }
    match redirect_with(&flow.redirect_uri, &pairs) {
        // The start of a flow of a person signed in already: no form, a `303`.
        Some(location) if !after_form => see_other(&location, cookies),
        Some(location) => web::to_app(ctx, lang, &location, cookies),
        None => message_page(ctx, Some(client), lang, StatusCode::BAD_REQUEST, T::BadClient),
    }
}

/// `iss` of the redirects back to the app (RFC 9207): what the discovery
/// document says that the app was set up with.
fn issuer_of<'a>(ctx: &'a Ctx, flow: &'a Flow) -> &'a str {
    flow.issuer.as_deref().unwrap_or(&ctx.tenant.issuer)
}

/// Sends the browser back to the app with `error=access_denied` or another
/// OAuth error.
pub fn deny(ctx: &Ctx, flow: &Flow, error: &str) -> Response {
    let mut pairs = vec![("error", error), ("iss", issuer_of(ctx, flow))];
    if let Some(s) = flow.state.as_deref() {
        pairs.push(("state", s));
    }
    match redirect_with(&flow.redirect_uri, &pairs) {
        Some(location) => web::to_app(ctx, ctx.lang(Some(flow)), &location, &[]),
        None => message_page(ctx, None, ctx.lang(Some(flow)), StatusCode::BAD_REQUEST, T::BadClient),
    }
}

/// After a sign-in: the code when the user consented to the project, else
/// the consent page; without a flow, the "signed in" page.
pub async fn continue_flow(
    state: &AppState,
    ctx: &Ctx,
    conn: &mut Conn,
    flow: Option<&Flow>,
    sso_token: &str,
    cookies: &[Option<http::HeaderValue>],
) -> Response {
    let lang = ctx.lang(flow);
    let Some(flow) = flow else {
        return web::with_cookies(message_page(ctx, None, lang, StatusCode::OK, T::SignedIn), cookies);
    };
    let client = match web::client_of(state, ctx, &flow.client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::BadClient),
        Err(err) => return failure_page(ctx, lang, err),
    };
    match store::session(conn, &token_hash(sso_token), Some(client.row.project_id)).await {
        // The SSO cookie stays: the person is signed in to other projects.
        Ok(Some(session)) if session.project_banned => web::with_cookies(banned(ctx, &client, lang, flow), cookies),
        Ok(Some(session)) if session.account.is_some() => {
            finish(ctx, conn, flow, &client, &session, cookies, true).await
        }
        Ok(Some(_)) => see_other(&format!("/consent?flow={}", ctx.macs.flow(flow)), cookies),
        Ok(None) => message_page(ctx, Some(&client), lang, StatusCode::BAD_REQUEST, T::Expired),
        Err(err) => failure_page(ctx, lang, err.into()),
    }
}

/// The flow and client of a page, or the page that says why not.
async fn flow_and_client(state: &AppState, ctx: &Ctx, raw: Option<&String>) -> Result<(Flow, Arc<Client>), Response> {
    let lang = ctx.lang(None);
    let Some(flow) = raw.and_then(|f| ctx.macs.open_flow(f, OffsetDateTime::now_utc())) else {
        return Err(message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::Expired));
    };
    match web::client_of(state, ctx, &flow.client_id).await {
        Ok(Some(client)) if client.redirect_env(&flow.redirect_uri).is_some() => Ok((flow, client)),
        Ok(_) => Err(message_page(ctx, None, lang, StatusCode::BAD_REQUEST, T::BadClient)),
        Err(err) => Err(failure_page(ctx, lang, err)),
    }
}

/// Who is signed in on the pages (and their account in `project`), with a
/// connection and the cookie's token.
pub(super) async fn current_session(
    state: &AppState,
    ctx: &Ctx,
    project: Option<Uuid>,
) -> AppResult<Option<(Conn, Session, String)>> {
    let Some(token) = ctx.sso_token() else { return Ok(None) };
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let session = store::session(&mut conn, &token_hash(&token), project).await?;
    Ok(session.filter(|s| s.user.active()).map(|s| (conn, s, token)))
}

/// `GET /consent?flow=…` (AU-04): what the project will receive.
pub async fn consent_page(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let q = pairs(query.as_deref().unwrap_or("").as_bytes()).unwrap_or_default();
    let (flow, client) = match flow_and_client(&state, &ctx, q.get("flow")).await {
        Ok(found) => found,
        Err(page) => return page,
    };
    let lang = ctx.lang(Some(&flow));
    match current_session(&state, &ctx, Some(client.row.project_id)).await {
        Ok(Some((_, session, _))) if session.project_banned => return banned(&ctx, &client, lang, &flow),
        Ok(Some(_)) => {}
        Ok(None) => return see_other(&format!("/signin?flow={}", ctx.macs.flow(&flow)), &[]),
        Err(err) => return failure_page(&ctx, lang, err),
    }
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let mut page = Page::new(lang);
    let title = page.t(T::ConsentTitle);
    page.h1(title);
    page.p(&format!("{} {}", client.branding.app_name, page.t(T::ConsentIntro)));
    let mut items = String::from("<ul>");
    for (scope, text) in [
        ("openid", T::ScopeIdentity),
        ("email", T::ScopeEmail),
        ("profile", T::ScopeProfile),
        ("attributes", T::ScopeAttributes),
        ("offline_access", T::ScopeOffline),
    ] {
        if flow.has_scope(scope) {
            items.push_str(&format!("<li>{}</li>", crate::enduser::pages::esc(page.t(text))));
        }
    }
    items.push_str("</ul>");
    page.raw(&items);
    let sealed = ctx.macs.flow(&flow);
    page.form("/consent", &ctx.macs.csrf(&pre), &[("flow", &sealed)]);
    page.button(page.t(T::Allow), Some(("decision", "allow")), false);
    page.button(page.t(T::Deny), Some(("decision", "deny")), true);
    page.end_form();
    // Allow and Deny both end in a redirect to the app.
    let targets: Vec<String> = form_target(&flow.redirect_uri).into_iter().collect();
    web::with_cookies(html_to(StatusCode::OK, page.render(title, &ctx.brand(Some(&client))), &targets), &[cookie])
}

/// `POST /consent`.
pub async fn consent_post(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, &body) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    if !csrf_ok(&ctx, &form) {
        return message_page(&ctx, None, lang, StatusCode::FORBIDDEN, T::Expired);
    }
    let (flow, client) = match flow_and_client(&state, &ctx, form.get("flow")).await {
        Ok(found) => found,
        Err(page) => return page,
    };
    let lang = ctx.lang(Some(&flow));
    let (mut conn, session, _) = match current_session(&state, &ctx, Some(client.row.project_id)).await {
        Ok(Some((_, session, _))) if session.project_banned => return banned(&ctx, &client, lang, &flow),
        Ok(Some(found)) => found,
        Ok(None) => return see_other(&format!("/signin?flow={}", ctx.macs.flow(&flow)), &[]),
        Err(err) => return failure_page(&ctx, lang, err),
    };
    if form.get("decision").map(String::as_str) != Some("allow") {
        return deny(&ctx, &flow, "access_denied");
    }
    // Entering takes over the account that waits for the address (rule 5);
    // its ban comes along and stops here, as any account's.
    let project = client.row.project_id;
    match crate::enduser::member::join_waiting(&mut conn, project, session.user.id, &session.user.email).await {
        Ok(Waiting::Banned | Waiting::Joined { banned: true }) => return banned(&ctx, &client, lang, &flow),
        Ok(_) => {}
        Err(err) => return failure_page(&ctx, lang, err.into()),
    }
    let open = crate::enduser::takes_new_accounts(&client);
    match store::consent(&mut conn, &ctx.macs, &session.user, project, &flow.scope, open).await {
        Ok(consented) if !consented.here => return closed(&ctx, &client, lang, &flow),
        Ok(consented) => {
            if consented.told {
                crate::enduser::relay::relay_soon(&state, ctx.tenant.workspace_id);
            }
            if consented.banned {
                return banned(&ctx, &client, lang, &flow);
            }
        }
        Err(err) => return failure_page(&ctx, lang, err.into()),
    }
    finish(&ctx, &mut conn, &flow, &client, &session, &[], true).await
}

/// Whether the form's CSRF token belongs to this browser's pre-session.
pub fn csrf_ok(ctx: &Ctx, form: &std::collections::HashMap<String, String>) -> bool {
    match (flow::token_cookie(&ctx.headers, flow::PRE_COOKIE), form.get("csrf")) {
        (Some(pre), Some(token)) => ctx.macs.csrf_valid(&pre, token),
        _ => false,
    }
}

/// Where a logout may send the browser: a registered logout URI of the
/// client, with `state`. `Err` when the URI is not registered.
async fn logout_target(
    state: &AppState,
    ctx: &Ctx,
    q: &std::collections::HashMap<String, String>,
    hint_client: Option<String>,
) -> Result<(Option<String>, Option<Arc<Client>>), ()> {
    let get = |name: &str| q.get(name).map(String::as_str).filter(|v| !v.is_empty());
    let client_id = get("client_id").map(str::to_owned).or(hint_client);
    let client = match client_id {
        Some(id) => web::client_of(state, ctx, &id).await.ok().flatten(),
        None => None,
    };
    let Some(uri) = get("post_logout_redirect_uri") else { return Ok((None, client)) };
    match &client {
        Some(c) if c.logout_allowed(uri) => {
            let location = match get("state") {
                Some(s) => redirect_with(uri, &[("state", s)]),
                None => Some(uri.to_owned()),
            };
            Ok((location, client))
        }
        _ => Err(()),
    }
}

/// What an `id_token_hint` tells.
struct Hint {
    /// The client that the ID token was made for.
    client_id: String,
    /// The sign-in it was made for: nobody has to be asked before that one
    /// ends. `None` for a preview's: it runs unreviewed code and holds its
    /// visitors' ID tokens, so one of those proves no wish to sign out.
    session: Option<Uuid>,
}

/// The hint, when it is an ID token of a project of this workspace, signed
/// with the key that its issuer has (its expiry does not matter:
/// RP-initiated logout 1.0).
async fn hinted(state: &AppState, ctx: &Ctx, token: Option<&String>) -> Option<Hint> {
    let token = token?;
    // What it says unproved chooses the client and the keys, no more.
    let said = keys::unverified(token)?;
    let text = |name: &str| said.get(name).and_then(serde_json::Value::as_str);
    let (client_id, iss) = (text("aud")?, text("iss")?);
    let client = web::client_of(state, ctx, client_id).await.ok()??;
    let (config, project) = (&state.config, client.row.project_id);
    let is = |issuer: &str| crate::names::is_issuer(config, iss, issuer);
    let of_project = |preview: Option<&str>| {
        environment_issuer(config, &client.row.api_label, preview).is_some_and(|issuer| is(&issuer))
    };
    let (keys, production) = if is(&ctx.tenant.issuer) {
        // One issuer, key and audience for all: `scope` is an access token's,
        // and `env` tells production's ID tokens from a preview's.
        if text("scope").is_some() {
            return None;
        }
        (key_set(state, ctx.tenant.workspace_id).await.ok()?, text("env") == Some(EnvironmentKind::Production.as_str()))
    } else if of_project(None) {
        (project_key_set(state, project, KeyKind::Production).await.ok()?, true)
    } else if keys::preview_named(iss).is_some_and(|name| of_project(Some(name))) {
        (project_key_set(state, project, KeyKind::Preview).await.ok()?, false)
    } else {
        return None;
    };
    keys.verify(token)?;
    let session = text("sid").filter(|_| production).and_then(|sid| Uuid::try_parse(sid).ok());
    Some(Hint { client_id: client_id.to_owned(), session })
}

/// Ends the sign-in of this browser, with `only` just when it is that one.
/// Returns whether somebody is still signed in here.
async fn end_session(state: &AppState, ctx: &Ctx, only: Option<Uuid>) -> AppResult<bool> {
    let Some(token) = ctx.sso_token() else { return Ok(false) };
    let mut conn = connect(state, ctx.tenant.workspace_id).await?;
    let (ended, left) = store::end_session(&mut conn, &token_hash(&token), only).await?;
    drop(conn);
    ended.tell(state, ctx.tenant.workspace_id).await;
    Ok(left)
}

fn signed_out(ctx: &Ctx, client: Option<&Client>, location: Option<String>, after_form: bool) -> Response {
    let cookies = [flow::clear_sso_cookie()];
    match location {
        Some(location) if !after_form => see_other(&location, &cookies),
        Some(location) => web::to_app(ctx, ctx.lang(None), &location, &cookies),
        None => {
            let lang = ctx.lang(None);
            let mut page = Page::new(lang);
            let title = page.t(T::LogoutTitle);
            let text = page.t(T::SignedOut);
            page.h1(title).p(text);
            web::with_cookies(html(StatusCode::OK, page.render(title, &ctx.brand(client))), &cookies)
        }
    }
}

/// `GET /logout?client_id=&post_logout_redirect_uri=&state=&id_token_hint=`:
/// the sign-in that production's `id_token_hint` was made for ends at once.
/// With any other hint, or none, the user confirms: anybody can make a link,
/// and put an ID token of their own in it.
pub async fn logout(State(state): State<AppState>, ctx: Ctx, RawQuery(query): RawQuery) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(q) = pairs(query.as_deref().unwrap_or("").as_bytes()) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    let hint = hinted(&state, &ctx, q.get("id_token_hint")).await;
    if let (Some(hint), Some(id)) = (&hint, q.get("client_id"))
        && hint.client_id != *id
    {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    }
    let session = hint.as_ref().and_then(|hint| hint.session);
    let Ok((location, client)) = logout_target(&state, &ctx, &q, hint.map(|hint| hint.client_id)).await else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadClient);
    };
    let still_here = match session {
        Some(_) => end_session(&state, &ctx, session).await,
        None => Ok(ctx.sso_token().is_some()),
    };
    match still_here {
        Ok(true) => {}
        Ok(false) => return signed_out(&ctx, client.as_deref(), location, false),
        Err(err) => return failure_page(&ctx, lang, err),
    }
    let (pre, cookie) = match ctx.pre_session() {
        Ok(found) => found,
        Err(err) => return failure_page(&ctx, lang, err),
    };
    let mut page = Page::new(lang);
    let title = page.t(T::LogoutTitle);
    page.h1(title);
    page.p(&format!("{} {}?", page.t(T::LogoutAsk), ctx.tenant.workspace_name));
    // The client is kept by its name: the form brings no hint.
    let mut keep: Vec<(&str, &str)> = client.iter().map(|client| ("client_id", client.id())).collect();
    keep.extend(["post_logout_redirect_uri", "state"].into_iter().filter_map(|k| Some((k, q.get(k)?.as_str()))));
    page.form("/logout", &ctx.macs.csrf(&pre), &keep);
    page.button(page.t(T::LogOut), None, false);
    page.end_form();
    // Confirming ends in a redirect to the registered logout URI.
    let targets: Vec<String> = location.as_deref().and_then(form_target).into_iter().collect();
    web::with_cookies(html_to(StatusCode::OK, page.render(title, &ctx.brand(client.as_deref())), &targets), &[cookie])
}

/// `POST /logout` (the confirmation).
pub async fn logout_post(State(state): State<AppState>, ctx: Ctx, body: Bytes) -> Response {
    if let Err(limited) = ctx.page_limit(&state) {
        return limited;
    }
    let lang = ctx.lang(None);
    let Some(form) = web::form(&ctx.headers, &body) else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadRequest);
    };
    if !csrf_ok(&ctx, &form) {
        return message_page(&ctx, None, lang, StatusCode::FORBIDDEN, T::Expired);
    }
    let Ok((location, client)) = logout_target(&state, &ctx, &form, None).await else {
        return message_page(&ctx, None, lang, StatusCode::BAD_REQUEST, T::BadClient);
    };
    if let Err(err) = end_session(&state, &ctx, None).await {
        return failure_page(&ctx, lang, err);
    }
    signed_out(&ctx, client.as_deref(), location, true)
}
