//! Request extractors. All rejections are `AppError`s, so they render as
//! problem+json like every other error.

use std::net::{IpAddr, SocketAddr};

use axum::RequestExt;
use axum::body::{Body, Bytes, HttpBody};
use axum::extract::{FromRequest, FromRequestParts, Request};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, USER_AGENT};
use http::request::Parts;
use http::{HeaderMap, StatusCode};
use http_body_util::{BodyExt, LengthLimitError};
use hyper::body::Frame;
use serde::de::DeserializeOwned;

use crate::error::{AppError, AppResult, FieldError};
use crate::http::inflight::Slot;
use crate::http::uploads::Upload;
use crate::netutil;
use crate::principal::{AccountPrincipal, Caller, Principal};
use crate::service::{ClientMeta, auth};
use crate::state::AppState;

/// Direct peer address, inserted by the connection loop.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

pub fn client_ip(parts: &Parts, state: &AppState) -> Option<IpAddr> {
    let peer = parts.extensions.get::<PeerAddr>().map(|p| p.0.ip());
    let forwarded = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    netutil::client_ip(peer, forwarded, &state.config.trusted_proxies)
}

/// Client address and user agent for unauthenticated endpoints.
pub struct Client(pub ClientMeta);

impl FromRequestParts<AppState> for Client {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let user_agent = parts.headers.get(USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned);
        Ok(Client(ClientMeta { ip: client_ip(parts, state), user_agent }))
    }
}

/// Raw value of the session cookie, if one was sent.
pub fn session_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim().to_owned())
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<AppResult<&str>> {
    let value = headers.get(AUTHORIZATION)?;
    Some(
        value
            .to_str()
            .ok()
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .ok_or_else(AppError::unauthenticated),
    )
}

/// Whether the request carries an `Authorization: Bearer` header (CSRF exemption).
pub fn has_bearer(headers: &HeaderMap) -> bool {
    matches!(bearer(headers), Some(Ok(_)))
}

/// WS-04: paths that stay writable while an account must still turn on TOTP.
/// WS-04 exemptions: signing in/out, the account's own security settings,
/// and accepting invitations.
fn mfa_exempt(path: &str) -> bool {
    path.starts_with("/v1/auth/")
        || path == "/v1/me"
        || path.starts_with("/v1/me/")
        || path.starts_with("/v1/invitations/")
}

/// `403 mfa_setup_required` for unsafe requests of an account that must turn
/// on TOTP first (reads still work).
pub fn enforce_mfa(parts: &Parts, account: &AccountPrincipal) -> AppResult<()> {
    if account.mfa_required && !parts.method.is_safe() && !mfa_exempt(parts.uri.path()) {
        return Err(AppError::mfa_setup_required());
    }
    Ok(())
}

/// The caller of `parts`, whose slot learns who that is.
fn caller(parts: &Parts, principal: Principal, ip: Option<IpAddr>) -> Caller {
    if let Some(slot) = parts.extensions.get::<Slot>() {
        slot.note_person(principal.person());
    }
    Caller { principal, ip }
}

/// Any authenticated caller: an API token (`Authorization: Bearer oxt_...`,
/// takes precedence) or a session cookie.
pub struct Auth(pub Caller);

impl FromRequestParts<AppState> for Auth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts, state);
        if let Some(token) = bearer(&parts.headers) {
            let principal = auth::authenticate_token(state, token?, ip).await?;
            return Ok(Auth(caller(parts, Principal::Token(principal), ip)));
        }
        let cookie =
            session_cookie(&parts.headers, state.config.cookie_name()).ok_or_else(AppError::unauthenticated)?;
        let account = auth::authenticate_session(state, &cookie).await?;
        enforce_mfa(parts, &account)?;
        Ok(Auth(caller(parts, Principal::Account(account), ip)))
    }
}

/// A human signed in with a session cookie. API tokens get `403 forbidden`
/// (cookie-only endpoints: `/v1/me/*`, token creation, approval decisions...).
pub struct Human {
    pub account: AccountPrincipal,
    pub caller: Caller,
    pub cookie: String,
}

impl FromRequestParts<AppState> for Human {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts, state);
        if let Some(token) = bearer(&parts.headers) {
            // A bad token still reads as 401; a valid one is not allowed here.
            auth::authenticate_token(state, token?, ip).await?;
            return Err(AppError::forbidden());
        }
        let cookie =
            session_cookie(&parts.headers, state.config.cookie_name()).ok_or_else(AppError::unauthenticated)?;
        let account = auth::authenticate_session(state, &cookie).await?;
        enforce_mfa(parts, &account)?;
        Ok(Human { caller: caller(parts, Principal::Account(account.clone()), ip), account, cookie })
    }
}

/// `/v1/admin/*`: a signed-in instance operator (cookie only). A valid API
/// token or a signed-in non-operator gets `404` (the area does not exist for
/// them); the operator role is checked against the database on every call.
/// WS-04 applies: unsafe requests need TOTP turned on.
pub struct OperatorAuth {
    pub account: AccountPrincipal,
    pub caller: Caller,
}

impl FromRequestParts<AppState> for OperatorAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let ip = client_ip(parts, state);
        if let Some(token) = bearer(&parts.headers) {
            auth::authenticate_token(state, token?, ip).await?;
            return Err(AppError::not_found());
        }
        let cookie =
            session_cookie(&parts.headers, state.config.cookie_name()).ok_or_else(AppError::unauthenticated)?;
        let account = auth::authenticate_session(state, &cookie).await?;
        if !crate::repo::operators::is_operator(&state.db, account.account_id).await? {
            return Err(AppError::not_found());
        }
        enforce_mfa(parts, &account)?;
        Ok(OperatorAuth { caller: caller(parts, Principal::Account(account.clone()), ip), account })
    }
}

/// The session cookie as presented, resolved if valid; never rejects.
/// Used by sign-in endpoints (session rotation) and invitation acceptance.
pub struct MaybeSession {
    pub cookie: Option<String>,
    pub account: Option<AccountPrincipal>,
}

impl FromRequestParts<AppState> for MaybeSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let cookie = session_cookie(&parts.headers, state.config.cookie_name());
        let account = match cookie.as_deref() {
            Some(value) => match auth::authenticate_session(state, value).await {
                Ok(account) => Some(account),
                Err(err) if err.status() == StatusCode::UNAUTHORIZED => None,
                Err(err) => return Err(err),
            },
            None => None,
        };
        Ok(MaybeSession { cookie, account })
    }
}

pub fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
}

/// A piece of a body keeps the buffer that its connection was read into, 64 KiB at most ([`crate::server`]). From this
/// length on it fills half of it.
const ALONE: usize = 32 * 1024;

/// A body whole and in one buffer, within the route's limit. `Bytes` as an extractor would keep the pieces it arrives
/// in ([`crate::http::bodies::whole`]). The buffer has room at once for the length the request names, within that
/// limit too: a body that outgrows its buffer is copied into a larger one each time. Room that nothing was written to
/// takes no memory; where there is none, the buffer grows with what comes. One of [`ALONE`] or more that came in one
/// piece is taken as it is. A long one of somebody who is signed in is read once there is room for it ([`Upload`]), and
/// what a short one of theirs is parsed into needs room where that is much ([`Upload::of_values`]).
pub async fn read_body(req: Request) -> AppResult<Bytes> {
    read(req, true).await
}

/// [`read_body`]; `keeps`: whether what it is parsed into keeps whatever values it has ([`Flat`]).
async fn read(req: Request, keeps: bool) -> AppResult<Bytes> {
    let req = req.with_limited_body();
    if let Some(upload) = Upload::of(&req) {
        return Box::pin(upload.read(req.into_body())).await;
    }
    // The rest of the head is not kept while the body arrives.
    let slot = req.extensions().get::<Slot>().filter(|_| keeps).cloned();
    let whole = read_short(req.into_body()).await?;
    if let Some(values) = slot.and_then(|slot| Upload::of_values(slot, &whole)) {
        Box::pin(values.kept()).await?;
    }
    Ok(whole)
}

async fn read_short(mut body: Body) -> AppResult<Bytes> {
    let named = usize::try_from(body.size_hint().lower()).unwrap_or(0);
    let mut whole = Vec::new();
    while let Some(frame) = body.frame().await {
        let Some(piece) = data(frame)? else { continue };
        if whole.is_empty() && piece.len() >= ALONE && body.is_end_stream() {
            return Ok(piece);
        }
        if whole.capacity() == 0 {
            let _ = whole.try_reserve_exact(named);
        }
        whole.extend_from_slice(&piece);
    }
    Ok(Bytes::from(whole))
}

/// What the next frame of a body brings of it.
pub fn data(frame: Result<Frame<Bytes>, axum::Error>) -> AppResult<Option<Bytes>> {
    match frame {
        Ok(frame) => Ok(frame.into_data().ok()),
        Err(err) if too_long(&err) => Err(AppError::payload_too_large()),
        Err(_) => Err(AppError::bad_request("The request body could not be read.")),
    }
}

/// Whether a body ended because it is longer than its route allows.
fn too_long(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |err| err.source()).any(|err| err.is::<LengthLimitError>())
}

/// Parses a JSON body; `T` may borrow from it. `400` for malformed JSON,
/// `422` with the field path for a wrong type.
pub fn parse_json<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) -> AppResult<T> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value: T = serde_path_to_error::deserialize(&mut de).map_err(|err| {
        let path = err.path().to_string();
        match err.inner().classify() {
            serde_json::error::Category::Data => {
                let field = if path == "." { "body".to_owned() } else { path };
                AppError::validation(vec![FieldError::new(field, "invalid_type")])
            }
            _ => AppError::bad_request("The request body is not valid JSON."),
        }
    })?;
    de.end().map_err(|_| AppError::bad_request("Unexpected data after the JSON body."))?;
    Ok(value)
}

/// A required JSON body: `415` without `Content-Type: application/json`,
/// `400` for malformed JSON, `422` with field paths for wrong types,
/// `413` above the body limit.
pub struct ApiJson<T>(pub T);

impl<T: DeserializeOwned, S: Send + Sync> FromRequest<S> for ApiJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        json(req, true).await.map(ApiJson)
    }
}

/// A request of texts, numbers and switches alone: of a body with other values it keeps none, however many they are.
pub trait Flat: DeserializeOwned {}

/// [`ApiJson`] for such a request: nothing in its body has to be counted.
pub struct FlatJson<T>(pub T);

impl<T: Flat, S: Send + Sync> FromRequest<S> for FlatJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        json(req, false).await.map(FlatJson)
    }
}

async fn json<T: DeserializeOwned>(req: Request, keeps: bool) -> AppResult<T> {
    if !is_json_content_type(req.headers()) {
        return Err(AppError::unsupported_media_type());
    }
    let bytes = read(req, keeps).await?;
    if bytes.is_empty() {
        return Err(AppError::bad_request("A JSON body is required."));
    }
    parse_json(&bytes)
}

/// A required JSON body as bytes, for types that borrow from it
/// ([`parse_json`]): `415` without `Content-Type: application/json`.
pub struct JsonBytes(pub Bytes);

impl<S: Send + Sync> FromRequest<S> for JsonBytes {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(AppError::unsupported_media_type());
        }
        let bytes = read_body(req).await?;
        if bytes.is_empty() {
            return Err(AppError::bad_request("A JSON body is required."));
        }
        Ok(JsonBytes(bytes))
    }
}

/// An optional JSON body: empty bodies yield `T::default()`.
pub struct OptionalJson<T>(pub T);

impl<T: DeserializeOwned + Default, S: Send + Sync> FromRequest<S> for OptionalJson<T> {
    type Rejection = AppError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let json = is_json_content_type(req.headers());
        let bytes = read_body(req).await?;
        if bytes.is_empty() {
            return Ok(OptionalJson(T::default()));
        }
        if !json {
            return Err(AppError::unsupported_media_type());
        }
        parse_json(&bytes).map(OptionalJson)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug)]
    struct Body {
        name: Option<String>,
    }

    #[tokio::test]
    async fn a_body_is_read_into_one_buffer() {
        let pieces = crate::http::bodies::tests::Pieces::default();
        let read = read_body(Request::new(pieces.body(3_000))).await;
        assert_eq!((read.ok().map(|bytes| bytes.len()), pieces.most()), (Some(3_000), 1));
    }

    #[tokio::test]
    async fn the_head_goes_before_the_body_comes() {
        let head = std::sync::Arc::new(());
        let nothing_yet = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
        let mut req = Request::new(axum::body::Body::from_stream(nothing_yet));
        req.extensions_mut().insert(std::sync::Arc::clone(&head));
        let mut reads = std::pin::pin!(read_body(req));
        assert!(futures_util::FutureExt::now_or_never(reads.as_mut()).is_none());
        assert_eq!(std::sync::Arc::strong_count(&head), 1);
    }

    #[tokio::test]
    async fn a_body_is_whole_or_refused() {
        // axum's own limit, 2 MiB, where a route names none.
        for length in [0, 10, 300_000, 2 << 20] {
            let read = read_body(Request::new(axum::body::Body::from("x".repeat(length)))).await;
            assert_eq!(read.ok().map(|bytes| bytes.len()), Some(length));
        }
        // One that came in one piece is not copied; where more follows, that is no reason to end.
        let one = Bytes::from(vec![b'x'; ALONE]);
        let read = read_body(Request::new(axum::body::Body::from(one.clone()))).await;
        assert_eq!(read.ok().map(|bytes| (bytes.len(), bytes.as_ptr())), Some((ALONE, one.as_ptr())));
        let pieces = futures_util::stream::iter([ALONE, 1].map(|length| Ok::<_, std::io::Error>("x".repeat(length))));
        let read = read_body(Request::new(axum::body::Body::from_stream(pieces))).await;
        assert_eq!(read.ok().map(|bytes| bytes.len()), Some(ALONE + 1));
        let read = read_body(Request::new(axum::body::Body::from("x".repeat((2 << 20) + 1)))).await;
        assert_eq!(read.err().map(|err| err.status()), Some(StatusCode::PAYLOAD_TOO_LARGE));
        let broken = futures_util::stream::iter([Ok("x"), Err(std::io::Error::other("gone"))]);
        let read = read_body(Request::new(axum::body::Body::from_stream(broken))).await;
        assert_eq!(read.err().map(|err| err.status()), Some(StatusCode::BAD_REQUEST));
    }

    #[test]
    fn json_error_classes() {
        let parsed = parse_json::<Body>(br#"{"name":"x"}"#).ok().and_then(|b| b.name);
        assert_eq!(parsed.as_deref(), Some("x"));
        let syntax = parse_json::<Body>(b"{nope").err().map(|e| e.status().as_u16());
        assert_eq!(syntax, Some(400));
        let data = parse_json::<Body>(br#"{"name":5}"#).err().map(|e| e.status().as_u16());
        assert_eq!(data, Some(422));
        let trailing = parse_json::<Body>(br#"{"name":"x"} x"#).err().map(|e| e.status().as_u16());
        assert_eq!(trailing, Some(400));
    }

    #[test]
    fn mfa_exempt_paths() {
        assert!(mfa_exempt("/v1/auth/logout"));
        assert!(mfa_exempt("/v1/me"));
        assert!(mfa_exempt("/v1/me/mfa/totp/enable"));
        assert!(!mfa_exempt("/v1/meta"));
        assert!(!mfa_exempt("/v1/mean"));
        assert!(!mfa_exempt("/v1/workspaces"));
        assert!(!mfa_exempt("/v1/admin/operators"));
        assert!(mfa_exempt("/v1/invitations/inv_abc/accept"));
        assert!(!mfa_exempt("/v1/workspaces/0193/invitations"));
    }

    #[test]
    fn cookie_parsing() {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, http::HeaderValue::from_static("a=1; sid=abc ; b=2"));
        assert_eq!(session_cookie(&headers, "sid").as_deref(), Some("abc"));
        assert_eq!(session_cookie(&headers, "__Host-sid"), None);
    }
}
