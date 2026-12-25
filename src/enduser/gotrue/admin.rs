//! GoTrue's admin calls (auth.md "Phase A admin calls (A5)"), under
//! `/auth/v1` on a project's API host.
//!
//! Who may call is asked once, by [`guard`] around every route of
//! [`ROUTES`], never by a handler: this project's production secret key, in
//! `Authorization: Bearer …`, or in `apikey` when there is no
//! `Authorization`. A browser's call is refused before anything is read,
//! and the routes send no CORS headers.
//!
//! The user is the one of `getUser` ([`store::gotrue_user_json`]): it tells
//! nothing of the account's person, who they are or that the workspace
//! banned them (rule 6).

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::extract::{Path, RawQuery, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, any, get};
use axum::{Extension, Router};
use http::header::{AUTHORIZATION, ORIGIN};
use http::{HeaderValue, Method, StatusCode};
use serde_json::json;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::{BODY_MAX, Error};
use crate::crypto::looks_like_secret_key;
use crate::enduser::users::{ACCOUNT_ID, consented};
use crate::enduser::web::{Ctx, pairs};
use crate::enduser::{connect, store, token};
use crate::params;
use crate::repo::enduser::SecretKeyOwner;
use crate::state::AppState;
use crate::wsdb::statement;

pub mod audit;
pub(crate) mod write;

/// Every admin route and the methods it serves: [`routes`] builds the
/// router from this list, and the tests walk it.
pub const ROUTES: &[(&str, &[Method])] = &[
    ("/auth/v1/admin/users", &[Method::GET, Method::POST]),
    ("/auth/v1/admin/users/{id}", &[Method::GET, Method::PUT, Method::DELETE]),
    ("/auth/v1/invite", &[Method::POST]),
    ("/auth/v1/admin/generate_link", &[Method::POST]),
    // The providers are the workspace's (docs/auth-parity.md section 5).
    ("/auth/v1/admin/custom-providers", &[Method::GET, Method::POST]),
    // Factors, passkeys, OAuth clients, SSO and the audit come later.
    ("/auth/v1/admin/{*rest}", &[Method::GET, Method::POST, Method::PUT, Method::DELETE]),
];

/// `per_page` of `listUsers` when none is given, and the most it takes.
const PER_PAGE: u64 = 50;
const PER_PAGE_MAX: u64 = 1000;
/// How long a second list of the same project waits for the first.
const LIST_WAIT: Duration = Duration::from_secs(5);
/// The largest answer of `listUsers`, in bytes; past it `400`.
const PAGE_MAX: usize = 8 * 1024 * 1024;
/// Lists running at once in the process, whatever their projects.
static ALL_LISTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

/// The key an admin call was made with (a request extension set by
/// [`guard`]).
#[derive(Clone, Debug)]
pub struct AdminKey {
    pub owner: Arc<SecretKeyOwner>,
}

fn handlers(path: &str) -> MethodRouter<AppState> {
    match path {
        "/auth/v1/admin/users" => get(list_users).post(write::create_user),
        "/auth/v1/admin/users/{id}" => get(get_user_by_id).put(write::update_user).delete(write::delete_user),
        "/auth/v1/invite" => axum::routing::post(write::invite_user),
        "/auth/v1/admin/generate_link" => axum::routing::post(write::generate_link),
        "/auth/v1/admin/custom-providers" => any(|| async { not_admin().into_response() }),
        _ => any(|| async { Error::new(StatusCode::NOT_FOUND, "not_found", "Not found").into_response() }),
    }
}

/// The admin routes, each behind [`guard`]; no CORS layer.
pub fn routes(state: &AppState) -> Router<AppState> {
    ROUTES
        .iter()
        .fold(Router::new(), |router, (path, _)| router.route(path, handlers(path)))
        .route_layer(from_fn_with_state(state.clone(), guard))
        .layer(axum::extract::DefaultBodyLimit::max(BODY_MAX))
        .layer(axum::middleware::from_fn(super::error_shape))
}

const fn not_admin() -> Error {
    Error::new(StatusCode::FORBIDDEN, "not_admin", "User not allowed")
}

const fn invalid_api_key() -> Error {
    Error::new(StatusCode::UNAUTHORIZED, "invalid_api_key", "Invalid API key")
}

const fn no_authorization() -> Error {
    Error::new(StatusCode::UNAUTHORIZED, "no_authorization", "This endpoint requires a Bearer token")
}

/// Lets only this project's production secret key through.
async fn guard(State(state): State<AppState>, ctx: Ctx, mut req: Request, next: Next) -> Response {
    match admit(&state, &ctx).await {
        Ok(key) => {
            req.extensions_mut().insert(key);
            next.run(req).await
        }
        Err(err) => err.into_response(),
    }
}

async fn admit(state: &AppState, ctx: &Ctx) -> Result<AdminKey, Error> {
    let header = |name| ctx.headers.get(name).and_then(|v: &HeaderValue| v.to_str().ok());
    let authorization = header(AUTHORIZATION.as_str());
    let (credential, bearer) = match authorization {
        Some(value) => match value.trim().split_once(' ') {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => (rest.trim(), true),
            _ => ("", false),
        },
        None => (header("apikey").unwrap_or("").trim(), false),
    };
    // A browser's call: refused before anything is read. Whether it carried
    // this project's secret key is found out in a task of its own, and only
    // then are the workspace's admins told.
    if ctx.headers.contains_key(ORIGIN) || ctx.headers.contains_key("sec-fetch-site") {
        key_in_browser(state, ctx, credential);
        return Err(Error::new(StatusCode::UNAUTHORIZED, "no_authorization", "Admin calls come from a server"));
    }
    if authorization.is_some() && !bearer {
        return Err(invalid_api_key());
    }
    if credential.is_empty() {
        return Err(no_authorization());
    }
    let Some(api) = &ctx.api else { return Err(invalid_api_key()) };
    if credential == api.project.project_ref {
        return Err(not_admin());
    }
    if looks_like_secret_key(credential) {
        let owner = if state.enduser.limits.token_blocked(ctx.ip) {
            crate::enduser::api::owner_at_blocked(state, credential).await?
        } else {
            let found = crate::enduser::api::key_owner(state, credential).await?;
            if found.is_none() {
                state.enduser.limits.token_failed(ctx.ip);
            }
            found
        };
        return match owner {
            Some(owner) if owner.project_id == api.project.project_id => {
                // A preview runs unreviewed branch code: its key, and any
                // key at a preview's path, is no admin.
                if owner.environment_kind != "production" || api.preview.is_some() {
                    Err(not_admin())
                } else {
                    Ok(AdminKey { owner })
                }
            }
            _ => Err(invalid_api_key()),
        };
    }
    if bearer && token::access_token(state, ctx).await?.is_some() {
        return Err(not_admin());
    }
    Err(invalid_api_key())
}

/// The day a workspace's admins were last told that a key came from a
/// browser.
static TOLD: LazyLock<Mutex<HashMap<Uuid, i64>>> = LazyLock::new(Mutex::default);
/// Checks of keys sent from a browser running at once; more are dropped.
static CHECKING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

/// After a browser's admin call: when what it sent is a secret key of this
/// project (any environment's, looked up like any other key), the
/// workspace's admins are told, at most once a day: an audit event, and a
/// mail from the instance's sender naming the project and the
/// environment. Anything else (no key, a made-up one, another project's)
/// tells nobody, so nobody can raise the alarm without the key. Nothing of
/// the key is written.
fn key_in_browser(state: &AppState, ctx: &Ctx, credential: &str) {
    if !looks_like_secret_key(credential) {
        return;
    }
    let Some(project) = ctx.api.as_ref().map(|api| api.project.project_id) else { return };
    let workspace_id = ctx.tenant.workspace_id;
    let day = time::OffsetDateTime::now_utc().unix_timestamp() / 86_400;
    if TOLD.lock().is_ok_and(|told| told.get(&workspace_id) == Some(&day)) {
        return;
    }
    let Ok(permit) = CHECKING.clone().try_acquire_owned() else { return };
    let (state, credential, ip) = (state.clone(), credential.to_owned(), ctx.ip);
    tokio::spawn(async move {
        let _permit = permit;
        let owner = if state.enduser.limits.token_blocked(ip) {
            crate::enduser::api::owner_at_blocked(&state, &credential).await
        } else {
            let found = crate::enduser::api::key_owner(&state, &credential).await;
            if matches!(found, Ok(None)) {
                state.enduser.limits.token_failed(ip);
            }
            found
        };
        let Ok(Some(owner)) = owner else { return };
        if owner.project_id != project || owner.workspace_id != workspace_id {
            return;
        }
        let first = TOLD.lock().is_ok_and(|mut told| {
            told.retain(|_, d| *d == day);
            told.insert(workspace_id, day) != Some(day)
        });
        if !first {
            return;
        }
        tell_key_in_browser(&state, &owner).await;
    });
}

async fn tell_key_in_browser(state: &AppState, owner: &SecretKeyOwner) {
    let workspace_id = owner.workspace_id;
    let audit = crate::service::AuditCtx::system();
    let event = audit.event(Some(workspace_id), "auth.key_in_browser").project(owner.project_id).meta(json!({
        "environment_id": owner.environment_id,
        "environment_kind": owner.environment_kind,
    }));
    if let Err(err) = crate::repo::audit::insert(&state.db, &event).await {
        tracing::warn!(%workspace_id, error = %err, "auth.key_in_browser not recorded");
    }
    let auth = &state.config.auth;
    let (Some(smtp), Some(from)) = (auth.mail.as_ref(), auth.mail_from.as_ref()) else { return };
    let admins = match crate::repo::webhooks::workspace_admin_emails(&state.db, workspace_id).await {
        Ok(admins) => admins,
        Err(err) => return tracing::warn!(%workspace_id, error = %err, "key notice: no admins read"),
    };
    let name = match crate::repo::projects::get(&state.db, owner.project_id).await {
        Ok(Some(project)) => format!("{} ({})", project.name, owner.project_ref),
        _ => owner.project_ref.clone(),
    };
    let environment = &owner.environment_kind;
    let subject = format!("The {environment} secret key of {name} was sent from a browser");
    let paragraphs = [
        format!(
            "An admin call to the auth API of {name} came from a web browser with the project's {environment} \
             secret key, so the key is probably in a public page or app. The call was refused."
        ),
        "Rotate that secret key in the dashboard (Project settings, Auth) and keep the new one on your server \
         only."
            .to_owned(),
    ];
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        paragraphs.iter().map(|p| format!("<p>{}</p>", crate::enduser::pages::esc(p))).collect::<String>()
    );
    for to in admins {
        let mail = crate::mailer::Mail {
            smtp: smtp.clone(),
            from: from.clone(),
            to,
            subject: subject.clone(),
            text: paragraphs.join("\n\n"),
            html: html.clone(),
        };
        if state.mailer.send(mail, crate::mailer::Priority::Notice).is_err() {
            tracing::warn!(%workspace_id, "key notice not queued");
        }
    }
}

/// A session alias for the user object, which names the way in of a
/// session: an admin call has none.
const NO_SESSION: &str =
    "LEFT JOIN (SELECT NULL::uuid AS id, NULL::text[] AS amr, NULL::timestamptz AS auth_time) s ON true";

/// What an admin answer adds to `getUser`'s user, when set: the project's
/// ban (never the person's), our last invite and a soft delete.
const ADMIN_FIELDS: &str = "jsonb_strip_nulls(jsonb_build_object('banned_until', c.banned_until, \
                                                               'invited_at', c.invited_at, \
                                                               'deleted_at', c.deleted_at))";

/// The user object of an admin answer: `getUser`'s with [`ADMIN_FIELDS`].
fn admin_user_json() -> String {
    format!("({} || {ADMIN_FIELDS})", store::gotrue_user_json("$1::uuid", "false"))
}

/// [`admin_user_json`] of a `listUsers` page: `identities` is `null`, as
/// GoTrue's.
fn listed_user_json() -> String {
    format!("({} || {ADMIN_FIELDS})", store::gotrue_listed_user_json("$1::uuid", "false"))
}

static USER_BY_ID: LazyLock<String> = LazyLock::new(|| {
    format!(
        "SELECT {user} FROM auth.consents c JOIN auth.users u ON u.id = c.user_id {NO_SESSION} \
          WHERE c.project_id = $1 AND {ACCOUNT_ID} = $2 AND {consented}",
        user = admin_user_json(),
        consented = consented("c"),
    )
});

fn project_of(ctx: &Ctx) -> Result<Uuid, Error> {
    ctx.api.as_ref().map(|api| api.project.project_id).ok_or_else(invalid_api_key)
}

/// `GET /admin/users/{id}`: the account `id` of this project. Another
/// project's account, a person's id and an unknown one are the same
/// `404`, from the same one query.
async fn get_user_by_id(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    Path(id): Path<String>,
) -> Response {
    let result = async {
        let project = project_of(&ctx)?;
        let id = Uuid::try_parse(&id)
            .map_err(|_| Error::new(StatusCode::NOT_FOUND, "validation_failed", "user_id must be an UUID"))?;
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let found: Option<Box<serde_json::value::RawValue>> = conn.query_opt(&USER_BY_ID, params![project, id]).await?;
        let found = found.ok_or(Error::new(StatusCode::NOT_FOUND, "user_not_found", "User not found"))?;
        audit::read(&state, &key, 1);
        Ok::<_, Error>(found)
    };
    match result.await {
        Ok(user) => super::answer_raw(StatusCode::OK, user),
        Err(err) => err.into_response(),
    }
}

/// One list at a time per project ([`LIST_WAIT`]).
static LISTS: LazyLock<Mutex<HashMap<Uuid, Arc<Semaphore>>>> = LazyLock::new(Mutex::default);

fn list_slot(project: Uuid) -> Arc<Semaphore> {
    let Ok(mut lists) = LISTS.lock() else { return Arc::new(Semaphore::new(1)) };
    // Slots nobody holds or waits for go, so the map stays small.
    lists.retain(|_, slot| Arc::strong_count(slot) > 1);
    lists.entry(project).or_insert_with(|| Arc::new(Semaphore::new(1))).clone()
}

/// `LIKE` pattern for "contains `text`", `%`, `_` and `\` escaped.
fn contains(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

fn list_sql(descending: bool) -> String {
    let dir = if descending { "DESC" } else { "ASC" };
    let matching = format!(
        "c.project_id = $1 AND {consented} \
         AND ($2::text IS NULL OR coalesce(c.email, u.email) ILIKE $2 ESCAPE '\\' \
              OR c.user_metadata ->> 'full_name' ILIKE $2 ESCAPE '\\')",
        consented = consented("c"),
    );
    // The answer is built here as text, with its size beside it: past
    // PAGE_MAX nothing of it leaves the database.
    format!(
        "WITH page AS (SELECT {user} AS x, c.granted_at AS at, {ACCOUNT_ID} AS id \
                         FROM auth.consents c JOIN auth.users u ON u.id = c.user_id {NO_SESSION} \
                        WHERE {matching} \
                        ORDER BY c.granted_at {dir}, {ACCOUNT_ID} {dir} \
                        LIMIT $3 OFFSET $4), \
              body AS (SELECT jsonb_build_object('users', coalesce(jsonb_agg(x ORDER BY at {dir}, id {dir}), \
                                                                   '[]'::jsonb), \
                                                 'aud', 'authenticated')::text AS t FROM page) \
         SELECT (SELECT count(*) FROM auth.consents c JOIN auth.users u ON u.id = c.user_id WHERE {matching}), \
                octet_length(t), CASE WHEN octet_length(t) <= {PAGE_MAX} THEN t END \
           FROM body",
        user = listed_user_json(),
    )
}

static LIST_DESC: LazyLock<String> = LazyLock::new(|| list_sql(true));
static LIST_ASC: LazyLock<String> = LazyLock::new(|| list_sql(false));

/// How long an answer of `listUsers` may wait to be read.
const PAGE_UNREAD: Duration = Duration::from_secs(30);
/// What an answer of `listUsers` gives at a time.
const PAGE_CHUNK: usize = 64 * 1024;

type Places = (tokio::sync::OwnedSemaphorePermit, tokio::sync::OwnedSemaphorePermit);

/// What is left of a page, and the list's places, until its last byte is
/// taken or [`PAGE_UNREAD`] has passed.
struct Left {
    text: String,
    at: usize,
    places: Option<Places>,
    expired: bool,
}

/// The body of `listUsers`'s answer: the text in copies of
/// [`PAGE_CHUNK`], so the connection holds no view of the whole page, and
/// the places with it. A client that does not read keeps the page no
/// longer than [`PAGE_UNREAD`]: a timer that holds only a weak reference
/// then lets go of the text and the places, and the connection ends.
struct Page(Arc<Mutex<Left>>);

impl Page {
    fn new(text: String, places: Places) -> Self {
        let left = Arc::new(Mutex::new(Left { text, at: 0, places: Some(places), expired: false }));
        let timer = Arc::downgrade(&left);
        tokio::spawn(async move {
            tokio::time::sleep(PAGE_UNREAD).await;
            let Some(left) = timer.upgrade() else { return };
            if let Ok(mut left) = left.lock()
                && left.places.is_some()
            {
                *left = Left { text: String::new(), at: 0, places: None, expired: true };
            }
        });
        Self(left)
    }
}

impl hyper::body::Body for Page {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<bytes::Bytes>, axum::Error>>> {
        let Ok(mut left) = self.0.lock() else {
            return std::task::Poll::Ready(Some(Err(axum::Error::new("page lost"))));
        };
        if left.expired {
            return std::task::Poll::Ready(Some(Err(axum::Error::new("the page was not read in time"))));
        }
        let end = left.text.len().min(left.at + PAGE_CHUNK);
        let chunk = bytes::Bytes::copy_from_slice(&left.text.as_bytes()[left.at..end]);
        left.at = end;
        if left.at >= left.text.len() {
            left.text = String::new();
            left.at = 0;
            left.places = None;
        }
        if chunk.is_empty() {
            return std::task::Poll::Ready(None);
        }
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.lock().is_ok_and(|left| !left.expired && left.places.is_none() && left.text.is_empty())
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self.0.lock() {
            Ok(left) if !left.expired => {
                hyper::body::SizeHint::with_exact(left.text.len().saturating_sub(left.at) as u64)
            }
            _ => hyper::body::SizeHint::default(),
        }
    }
}

/// One page and the count, as the database wrote them.
struct Listed {
    total: u64,
    body: String,
}

/// What `listUsers` asked for.
#[derive(Debug, PartialEq, Eq)]
struct ListQuery {
    page: u64,
    per_page: u64,
    filter: Option<String>,
    descending: bool,
}

fn list_query(raw: Option<&str>) -> Result<ListQuery, Error> {
    let q = pairs(raw.unwrap_or("").as_bytes()).ok_or(Error::validation("Bad Pagination Parameters"))?;
    let number = |name: &str, default: u64| match q.get(name).map(|v| v.trim()).filter(|v| !v.is_empty()) {
        None => Ok(default),
        Some(v) => v.parse::<u64>().map_err(|_| Error::validation("Bad Pagination Parameters")),
    };
    let (page, per_page) = (number("page", 1)?, number("per_page", PER_PAGE)?);
    // More than the most is refused, never a shorter list: a job that
    // believes it saw everyone would skip the rest.
    if page == 0 || page > 1_000_000 || per_page == 0 || per_page > PER_PAGE_MAX {
        return Err(Error::validation("Bad Pagination Parameters"));
    }
    let filter = q.get("filter").map(|f| f.trim()).filter(|f| !f.is_empty()).map(str::to_owned);
    if filter.as_ref().is_some_and(|f| f.len() > 254) {
        return Err(Error::validation("filter is too long"));
    }
    let descending = match q.get("sort").map(|s| s.trim().to_ascii_lowercase()) {
        None => true,
        Some(sort) => match sort.as_str() {
            "" | "created_at" | "created_at desc" => true,
            "created_at asc" => false,
            _ => return Err(Error::validation("sort must be created_at asc or created_at desc")),
        },
    };
    Ok(ListQuery { page, per_page, filter, descending })
}

/// GoTrue's `Link`: `page` first, because auth-js reads the number after
/// the first `=`.
fn link_header(base: &str, q: &ListQuery, total: u64) -> String {
    let last = total.div_ceil(q.per_page).max(1);
    let mut rest = String::new();
    if let Some(filter) = &q.filter {
        rest.push_str("&filter=");
        rest.extend(url::form_urlencoded::byte_serialize(filter.as_bytes()));
    }
    if !q.descending {
        rest.push_str("&sort=created_at%20asc");
    }
    let link = |page: u64, rel: &str| {
        format!("<{base}/auth/v1/admin/users?page={page}&per_page={}{rest}>; rel=\"{rel}\"", q.per_page)
    };
    let mut links = Vec::new();
    if q.page < last {
        links.push(link(q.page + 1, "next"));
    }
    links.push(link(last, "last"));
    links.join(", ")
}

/// `GET /admin/users?page=&per_page=&filter=&sort=`: one page and the
/// count in one round trip, at most 5 s of the database.
async fn list_users(
    State(state): State<AppState>,
    ctx: Ctx,
    Extension(key): Extension<AdminKey>,
    RawQuery(raw): RawQuery,
) -> Response {
    let result = async {
        let project = project_of(&ctx)?;
        let q = list_query(raw.as_deref())?;
        // Both places are the answer's: they end when its last byte has
        // been taken, or when it was not read within PAGE_UNREAD.
        let held = tokio::time::timeout(LIST_WAIT, list_slot(project).acquire_owned())
            .await
            .map_err(|_| Error::rate_limited())?
            .map_err(|_| Error::rate_limited())?;
        let running = tokio::time::timeout(LIST_WAIT, ALL_LISTS.clone().acquire_owned())
            .await
            .map_err(|_| Error::rate_limited())?
            .map_err(|_| Error::rate_limited())?;
        let mut conn = connect(&state, ctx.tenant.workspace_id).await?;
        let sql = if q.descending { &*LIST_DESC } else { &*LIST_ASC };
        let offset = (q.page - 1) * q.per_page;
        let filter = q.filter.as_deref().map(contains);
        let mut results = conn
            .run(&[
                statement("SET LOCAL statement_timeout = '5s'", vec![]),
                statement(sql, params![project, filter, q.per_page.to_string(), offset.to_string()]),
            ])
            .await?;
        drop(conn);
        // Taken out of the results, never copied: a page is held once.
        let mut row = results.pop().and_then(|r| r.rows.into_iter().next()).unwrap_or_default();
        drop(results);
        let mut column = |i: usize| row.get_mut(i).and_then(Option::take);
        let total = column(0).and_then(|t| t.parse::<u64>().ok());
        let Some(total) = total else { return Err(Error::from(crate::error::AppError::internal("no list"))) };
        // Too long: refused, never cut (`per_page` asks for fewer).
        let body = column(2).ok_or(Error::validation("The page is larger than 8 MiB: ask for fewer with per_page"))?;
        Ok::<_, Error>((q, Listed { total, body }, (held, running)))
    };
    let (q, listed, places) = match result.await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let total = listed.total;
    // The accounts of this page: counted in the key's reads of the hour.
    let offset = (q.page - 1).saturating_mul(q.per_page);
    audit::read(&state, &key, total.saturating_sub(offset).min(q.per_page));
    // The text the database wrote (jsonb's own output), passed on as it is.
    let mut response = super::answer_body(StatusCode::OK, axum::body::Body::new(Page::new(listed.body, places)));
    let base = ctx.api.as_ref().map_or("", |api| api.base.as_str());
    let headers = response.headers_mut();
    if let Ok(total) = HeaderValue::from_str(&total.to_string()) {
        headers.insert("x-total-count", total);
    }
    if let Ok(link) = HeaderValue::from_str(&link_header(base, &q, total)) {
        headers.insert(http::header::LINK, link);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_pages_are_refused_beyond_the_most_never_cut() {
        let q = list_query(None).unwrap();
        assert_eq!(q, ListQuery { page: 1, per_page: 50, filter: None, descending: true });
        let q = list_query(Some("page=3&per_page=1000&filter=%20Ana%25&sort=created_at%20asc")).unwrap();
        assert_eq!(q, ListQuery { page: 3, per_page: 1000, filter: Some("Ana%".into()), descending: false });
        for bad in ["per_page=1001", "page=0", "per_page=0", "page=x", "sort=email"] {
            assert!(list_query(Some(bad)).is_err(), "{bad}");
        }
        assert_eq!(contains("a%b_c\\"), "%a\\%b\\_c\\\\%");
    }

    #[test]
    fn the_link_header_has_the_page_first() {
        let q = ListQuery { page: 1, per_page: 2, filter: Some("a b".into()), descending: true };
        assert_eq!(
            link_header("https://x.test", &q, 5),
            "<https://x.test/auth/v1/admin/users?page=2&per_page=2&filter=a+b>; rel=\"next\", \
             <https://x.test/auth/v1/admin/users?page=3&per_page=2&filter=a+b>; rel=\"last\""
        );
        let q = ListQuery { page: 1, per_page: 50, filter: None, descending: false };
        assert_eq!(
            link_header("https://x.test", &q, 0),
            "<https://x.test/auth/v1/admin/users?page=1&per_page=50&sort=created_at%20asc>; rel=\"last\""
        );
    }

    #[test]
    fn every_listed_route_has_its_handler() {
        for (path, methods) in ROUTES {
            assert!(!methods.is_empty(), "{path}");
            let _ = handlers(path);
        }
    }
}
