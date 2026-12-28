//! The registry's token service (compute.md "Images and the registry"):
//! Docker token authentication, tokens signed with the instance's ES256 key.
//!
//! - API tokens with `deployments:write`: push and pull in the repositories
//!   of the projects they reach (`oxa` / the `oxt_…` token).
//! - Builds: push and pull in one project's repositories (`oxa-build` / a
//!   password this module signs, valid for an hour).
//! - Nodes: a pull token for the image of an instance spec, minted here.
//!
//! Images on other registries are pulled with the project's stored
//! credential: the control plane does the registry's token exchange and
//! hands the node the resulting bearer token (the agent talks to no token
//! endpoint).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use data_encoding::{BASE64, BASE64URL_NOPAD};
use hmac::{Hmac, KeyInit, Mac};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, SigningKey};
use serde_json::{Value, json};
use sha2::Sha256;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::{Aad, ct_eq_secret, random_array, sha256};
use crate::error::{AppError, AppResult};
use crate::outbound;
use crate::policy::{Action, workspace_access};
use crate::principal::Principal;
use crate::repo;
use crate::state::AppState;

/// Tokens the token service answers with (`expires_in`).
pub const TOKEN_TTL_S: i64 = 300;
/// Pull tokens in instance specs: a node may pull again after a restart
/// without a new desired state.
pub const NODE_TOKEN_TTL_S: i64 = 3600;
pub const USER_API: &str = "oxa";
pub const USER_BUILD: &str = "oxa-build";
const ISSUER: &str = "oxarium";
const SIGNING_KEY: &str = "registry-signing-key";
const BUILD_PREFIX: &str = "oxb_";
/// Repositories every build may pull (the static base image).
const SHARED_PREFIX: &str = "oxarium/";
const MAX_SCOPES: usize = 8;
const SCOPE_MAX: usize = 300;
/// A token from an external registry is handed out again this long.
const EXTERNAL_REUSE: Duration = Duration::from_secs(60);
const EXTERNAL_MAX: usize = 16 * 1024;
/// An answer with such a token may be this large.
const TOKEN_ANSWER_MAX: usize = 64 * 1024;

type HmacSha256 = Hmac<Sha256>;

pub struct Signer {
    key: KeyPair,
    /// RFC 7638 thumbprint of the public key.
    pub kid: String,
    x: String,
    y: String,
    /// Signs build passwords.
    mac: [u8; 32],
}

impl Signer {
    fn from_der(der: &[u8]) -> AppResult<Self> {
        let key = KeyPair::try_from(der).map_err(AppError::internal)?;
        let raw = key.public_key_raw();
        if raw.len() != 65 || raw[0] != 4 {
            return Err(AppError::internal("the registry signing key is not a P-256 key"));
        }
        let (x, y) = (BASE64URL_NOPAD.encode(&raw[1..33]), BASE64URL_NOPAD.encode(&raw[33..65]));
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let kid = BASE64URL_NOPAD.encode(&sha256(canonical.as_bytes()));
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(der).map_err(AppError::internal)?;
        mac.update(b"oxarium/registry/build-password/v1");
        let mac: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(Self { key, kid, x, y, mac })
    }

    /// What the registry is configured with (`auth.token.jwks`).
    pub fn jwks(&self) -> Value {
        json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
            "kid": self.kid, "x": self.x, "y": self.y,
        }] })
    }

    /// A registry token: `access` as the registry reads it.
    pub fn token(&self, service: &str, subject: &str, access: &[Access], ttl_s: i64) -> AppResult<(String, i64)> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let header = json!({ "typ": "JWT", "alg": "ES256", "kid": self.kid });
        let claims = json!({
            "iss": ISSUER, "sub": subject, "aud": service,
            "iat": now, "nbf": now - 5, "exp": now + ttl_s,
            "jti": BASE64URL_NOPAD.encode(&random_array::<16>()?),
            "access": access.iter().map(|a| json!({
                "type": "repository", "name": a.repository, "actions": a.actions,
            })).collect::<Vec<_>>(),
        });
        let input = format!(
            "{}.{}",
            BASE64URL_NOPAD.encode(header.to_string().as_bytes()),
            BASE64URL_NOPAD.encode(claims.to_string().as_bytes())
        );
        let der = self.key.sign(input.as_bytes()).map_err(AppError::internal)?;
        let raw = raw_signature(&der).ok_or_else(|| AppError::internal("unexpected ECDSA signature encoding"))?;
        Ok((format!("{input}.{}", BASE64URL_NOPAD.encode(&raw)), now))
    }

    fn build_mac(&self, payload: &[u8]) -> AppResult<[u8; 32]> {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&self.mac).map_err(AppError::internal)?;
        mac.update(payload);
        Ok(mac.finalize().into_bytes().into())
    }

    /// The registry password of a build of `project_id`, for as long as it can take.
    pub fn build_password(&self, project_id: Uuid, valid: Duration) -> AppResult<String> {
        let expires = OffsetDateTime::now_utc().unix_timestamp().saturating_add_unsigned(valid.as_secs());
        let mut payload = project_id.as_bytes().to_vec();
        payload.extend_from_slice(&expires.to_be_bytes());
        let mac = self.build_mac(&payload)?;
        Ok(format!("{BUILD_PREFIX}{}.{}", BASE64URL_NOPAD.encode(&payload), BASE64URL_NOPAD.encode(&mac)))
    }

    /// The project a build password is for, while it is valid.
    fn open_build_password(&self, password: &str) -> Option<Uuid> {
        let (payload, mac) = password.strip_prefix(BUILD_PREFIX)?.split_once('.')?;
        let payload = BASE64URL_NOPAD.decode(payload.as_bytes()).ok()?;
        let mac = BASE64URL_NOPAD.decode(mac.as_bytes()).ok()?;
        if payload.len() != 24 || !ct_eq_secret(&self.build_mac(&payload).ok()?, &mac) {
            return None;
        }
        let expires = i64::from_be_bytes(payload[16..24].try_into().ok()?);
        (OffsetDateTime::now_utc().unix_timestamp() < expires).then(|| Uuid::from_slice(&payload[..16]).ok())?
    }
}

/// ASN.1 `SEQUENCE { r INTEGER, s INTEGER }` → `r || s` (32 bytes each), the
/// form a JWS carries.
fn raw_signature(der: &[u8]) -> Option<[u8; 64]> {
    fn integer(input: &[u8]) -> Option<(&[u8], &[u8])> {
        let (&tag, rest) = input.split_first()?;
        let (&len, rest) = rest.split_first()?;
        let len = usize::from(len);
        if tag != 0x02 || len > 33 || rest.len() < len {
            return None;
        }
        let (value, rest) = rest.split_at(len);
        let value = if value.len() == 33 { value.strip_prefix(&[0])? } else { value };
        Some((value, rest))
    }
    let (&tag, rest) = der.split_first()?;
    let (&len, rest) = rest.split_first()?;
    if tag != 0x30 || usize::from(len) != rest.len() {
        return None;
    }
    let (r, rest) = integer(rest)?;
    let (s, rest) = integer(rest)?;
    if !rest.is_empty() {
        return None;
    }
    let mut out = [0u8; 64];
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Some(out)
}

/// The instance's signer; its key is created on first use.
pub async fn signer(state: &AppState) -> AppResult<&Signer> {
    state
        .compute
        .signer
        .get_or_try_init(|| async {
            let aad = || Aad::InstanceSecret { name: SIGNING_KEY };
            if repo::registry::secret(&state.db, SIGNING_KEY).await?.is_none() {
                let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(AppError::internal)?;
                let sealed = state.keyring.seal(&key.serialize_der(), aad())?;
                repo::registry::init_secret(&state.db, SIGNING_KEY, &sealed).await?;
            }
            let (key_id, blob) = repo::registry::secret(&state.db, SIGNING_KEY)
                .await?
                .ok_or_else(|| AppError::internal("the registry signing key vanished"))?;
            Signer::from_der(&state.keyring.open(&key_id, &blob, aad())?)
        })
        .await
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub repository: String,
    pub actions: Vec<&'static str>,
}

/// `host[:port]` of a registry: DNS labels (one is enough: `localhost:5000`).
pub fn is_registry_host(host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    host.len() <= 253
        && port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.parse::<u16>().is_ok_and(|p| p != 0))
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// A repository name as the registry accepts it, at most two levels here
/// (`<project ref>/<service>`).
fn is_repository(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 63
            && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
            && p.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
    };
    matches!(name.split_once('/'), Some((a, b)) if part(a) && part(b))
}

/// `repository:<name>:<actions>` scopes (a parameter may hold several,
/// separated by spaces). Other resource types are granted nothing.
pub fn parse_scopes(raw: &[String]) -> Option<Vec<(String, Vec<&'static str>)>> {
    let mut out: Vec<(String, Vec<&'static str>)> = Vec::new();
    for scope in raw.iter().flat_map(|s| s.split(' ')).filter(|s| !s.is_empty()) {
        if scope.len() > SCOPE_MAX || out.len() >= MAX_SCOPES {
            return None;
        }
        let mut parts = scope.splitn(3, ':');
        let (Some(kind), Some(name), Some(actions)) = (parts.next(), parts.next(), parts.next()) else { return None };
        if kind != "repository" || !is_repository(name) {
            continue;
        }
        let mut wanted = Vec::new();
        for action in actions.split(',') {
            match action {
                "pull" if !wanted.contains(&"pull") => wanted.push("pull"),
                "push" if !wanted.contains(&"push") => wanted.push("push"),
                _ => {}
            }
        }
        out.push((name.to_owned(), wanted));
    }
    Some(out)
}

/// Who asks the token service.
enum Client {
    Token(Box<crate::principal::TokenPrincipal>),
    Build(Uuid),
}

fn basic(header: Option<&str>) -> Option<(String, String)> {
    let (scheme, value) = header?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") || value.len() > 16 * 1024 {
        return None;
    }
    let decoded = String::from_utf8(BASE64.decode(value.trim().as_bytes()).ok()?).ok()?;
    let (user, password) = decoded.split_once(':')?;
    Some((user.to_owned(), password.to_owned()))
}

pub struct TokenAnswer {
    pub token: String,
    pub expires_in: i64,
    pub issued_at: OffsetDateTime,
}

/// `GET /v1/registry/token`. `401` without valid credentials; valid
/// credentials get a token limited to what they may do (possibly nothing).
pub async fn token_service(
    state: &AppState,
    authorization: Option<&str>,
    ip: Option<std::net::IpAddr>,
    service: Option<&str>,
    scopes: &[String],
) -> AppResult<TokenAnswer> {
    let host = state.config.compute.registry_host.as_deref().ok_or_else(AppError::not_found)?;
    let (user, password) = basic(authorization).ok_or_else(AppError::unauthenticated)?;
    let signer = signer(state).await?;
    let client = match user.as_str() {
        USER_API => Client::Token(Box::new(crate::service::auth::authenticate_token(state, &password, ip).await?)),
        USER_BUILD => Client::Build(signer.open_build_password(&password).ok_or_else(AppError::unauthenticated)?),
        _ => return Err(AppError::unauthenticated()),
    };
    if service != Some(host) {
        return Err(AppError::field("service", "invalid_value"));
    }
    let wanted = parse_scopes(scopes).ok_or_else(|| AppError::field("scope", "invalid_format"))?;
    // The registry on this server takes no push while its disk is almost full (self-host.md "Disk");
    // pulls go on, and running apps keep going.
    if state.config.compute.registry_internal.is_some()
        && wanted.iter().any(|(_, actions)| actions.contains(&"push"))
        && repo::registry::system_disk_high(&state.db).await?
    {
        return Err(AppError::disk_full(
            "The server's disk is almost full: no image can be pushed until there is room again.",
        ));
    }
    let mut access = Vec::new();
    for (repository, actions) in wanted {
        let allowed = match &client {
            Client::Build(_) if repository.starts_with(SHARED_PREFIX) => vec!["pull"],
            Client::Build(project_id) => {
                let owner = owner_of(state, &repository).await?;
                if owner.map(|(id, _)| id) == Some(*project_id) { vec!["pull", "push"] } else { Vec::new() }
            }
            Client::Token(token) => match owner_of(state, &repository).await? {
                Some((project_id, workspace_id)) if workspace_id == token.workspace_id => {
                    let principal = Principal::Token((**token).clone());
                    let access = workspace_access(&state.db, &principal, workspace_id).await;
                    match access.and_then(|a| a.require_in_project(Action::DeploymentWrite, project_id)) {
                        Ok(()) => vec!["pull", "push"],
                        Err(_) => Vec::new(),
                    }
                }
                _ => Vec::new(),
            },
        };
        let actions: Vec<&'static str> = actions.into_iter().filter(|a| allowed.contains(a)).collect();
        if !actions.is_empty() {
            access.push(Access { repository, actions });
        }
    }
    let subject = match &client {
        Client::Token(token) => format!("token:{}", token.token_id),
        Client::Build(project_id) => format!("build:{project_id}"),
    };
    let (token, issued) = signer.token(host, &subject, &access, TOKEN_TTL_S)?;
    Ok(TokenAnswer {
        token,
        expires_in: TOKEN_TTL_S,
        issued_at: OffsetDateTime::from_unix_timestamp(issued).map_err(AppError::internal)?,
    })
}

async fn owner_of(state: &AppState, repository: &str) -> AppResult<Option<(Uuid, Uuid)>> {
    let Some((project_ref, _)) = repository.split_once('/') else { return Ok(None) };
    Ok(repo::registry::project_by_ref(&state.db, project_ref).await?)
}

/// `host[:port]` and repository of `registry/path[:tag]@sha256:…`.
pub fn split_image(image: &str) -> Option<(&str, &str)> {
    let name = image.split_once('@').map_or(image, |(name, _)| name);
    let (host, path) = name.split_once('/')?;
    let path = match path.rsplit_once(':') {
        Some((before, tag)) if !tag.contains('/') => before,
        _ => path,
    };
    (!host.is_empty() && !path.is_empty()).then_some((host, path))
}

/// Docker Hub's image names carry `docker.io`; its registry is elsewhere.
pub(super) fn endpoint_of(host: &str) -> &str {
    match host {
        "docker.io" | "index.docker.io" => "registry-1.docker.io",
        other => other,
    }
}

/// A credential of the project the instance's deployment belongs to.
pub struct Credential {
    pub project_id: Uuid,
    pub host: String,
    pub username: String,
    pub password: String,
}

/// External tokens handed out recently: (project, host, repository).
#[derive(Default)]
pub struct PullCache(Mutex<HashMap<PullKey, (String, Instant)>>);

/// (project, registry host, repository).
type PullKey = (Uuid, String, String);

impl PullCache {
    fn get(&self, key: &PullKey) -> Option<String> {
        let map = self.0.lock().ok()?;
        map.get(key).filter(|(_, at)| at.elapsed() < EXTERNAL_REUSE).map(|(token, _)| token.clone())
    }

    fn put(&self, key: PullKey, token: String) {
        if let Ok(mut map) = self.0.lock() {
            map.retain(|_, (_, at)| at.elapsed() < EXTERNAL_REUSE);
            map.insert(key, (token, Instant::now()));
        }
    }

    pub fn forget_project(&self, project_id: Uuid) {
        if let Ok(mut map) = self.0.lock() {
            map.retain(|(id, _, _), _| *id != project_id);
        }
    }
}

/// `image_pull` of an instance spec: `{ registry, token }`, or `None` when
/// the image is pulled anonymously.
pub async fn pull_secret(state: &AppState, image: &str, credentials: &[Credential]) -> AppResult<Option<Value>> {
    let Some((host, repository)) = split_image(image) else { return Ok(None) };
    if let Some(own) = state.config.compute.registry_host.as_deref()
        // An instance made before the server's names changed says the former one.
        && (own == host || state.config.former().any(|was| was.registry.as_deref() == Some(host)))
    {
        let access = [Access { repository: repository.to_owned(), actions: vec!["pull"] }];
        let (token, _) = signer(state).await?.token(own, "node", &access, NODE_TOKEN_TTL_S)?;
        return Ok(Some(json!({ "registry": host, "token": token })));
    }
    let Some(credential) = credentials.iter().find(|c| c.host == host) else { return Ok(None) };
    let key = (credential.project_id, host.to_owned(), repository.to_owned());
    if let Some(token) = state.compute.pulls.get(&key) {
        return Ok(Some(json!({ "registry": host, "token": token })));
    }
    match exchange(state, host, repository, credential).await {
        Ok(token) => {
            state.compute.pulls.put(key, token.clone());
            Ok(Some(json!({ "registry": host, "token": token })))
        }
        Err(reason) => {
            // The node reports `image_pull_failed`; why is for the operator.
            tracing::warn!(registry = host, %reason, "no pull token from the external registry");
            Ok(None)
        }
    }
}

/// Who gives out a registry's tokens, and for what one was needed.
pub(super) struct Challenge {
    realm: String,
    service: Option<String>,
    pub scope: Option<String>,
}

/// `Bearer realm="…",service="…",scope="…"` of a `WWW-Authenticate` header. There may be a comma
/// inside of the quotes.
pub(super) fn challenge(header: &str) -> Option<Challenge> {
    let (scheme, mut rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    while let Some((key, after)) = rest.split_once('=') {
        let after = after.trim_start();
        let (value, next) = match after.strip_prefix('"') {
            Some(quoted) => quoted.split_once('"')?,
            None => after.split_at(after.find(',').unwrap_or(after.len())),
        };
        let value = Some(value.trim().to_owned());
        match key.trim() {
            "realm" => realm = value,
            "service" => service = value,
            "scope" => scope = value,
            _ => {}
        }
        rest = next.trim_start_matches([',', ' ']);
    }
    Some(Challenge { realm: realm?, service, scope })
}

/// Where a token for `scope` is to be had.
pub(super) fn token_url(challenge: &Challenge, scope: &str) -> Option<url::Url> {
    let mut url: url::Url = challenge.realm.parse().ok()?;
    {
        let mut query = url.query_pairs_mut();
        if let Some(service) = &challenge.service {
            query.append_pair("service", service);
        }
        query.append_pair("scope", scope);
    }
    Some(url)
}

/// The token in the answer of a token endpoint.
pub(super) fn token_in(answer: &outbound::Response) -> Option<String> {
    let body = answer.json()?;
    let token = body.get("token").or_else(|| body.get("access_token")).and_then(Value::as_str)?;
    let usable = !token.is_empty() && token.len() <= EXTERNAL_MAX && token.bytes().all(|b| b.is_ascii_graphic());
    usable.then(|| token.to_owned())
}

/// The registry's own token exchange: ask `/v2/` who issues tokens, then
/// ask there with the stored credential. Both requests pass the outbound
/// checks (the realm is whatever the registry says).
async fn exchange(state: &AppState, host: &str, repository: &str, credential: &Credential) -> Result<String, String> {
    let scheme = if outbound_plain(state, host) { "http" } else { "https" };
    let probe = format!("{scheme}://{}/v2/", endpoint_of(host));
    let answer = outbound::fetch(state, outbound::Request::get(&probe)).await.map_err(|e| e.to_string())?;
    let header = answer.header("www-authenticate").ok_or("the registry asks for no token")?;
    let challenge = challenge(header).ok_or("the registry does not use token authentication")?;
    let url = token_url(&challenge, &format!("repository:{repository}:pull"))
        .ok_or("the registry names an invalid token realm")?;
    let basic = BASE64.encode(format!("{}:{}", credential.username, credential.password).as_bytes());
    let mut request = outbound::Request::get(url.as_str()).header("authorization", format!("Basic {basic}"));
    request.max_bytes = TOKEN_ANSWER_MAX;
    let answer = outbound::fetch(state, request).await.map_err(|e| e.to_string())?;
    if !answer.status.is_success() {
        return Err(format!("the token endpoint answered {}", answer.status.as_u16()));
    }
    token_in(&answer).ok_or_else(|| "the token endpoint answered no usable token".to_owned())
}

/// Operator-listed hosts are reached as configured, also over plain HTTP.
pub(crate) fn outbound_plain(state: &AppState, host: &str) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, port.parse().unwrap_or(80)),
        None => (host, 80),
    };
    host.contains(':') && outbound::allowed(&state.config.outbound_allow, name, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Signer {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap_or_else(|e| panic!("{e}"));
        Signer::from_der(&key.serialize_der()).unwrap_or_else(|e| panic!("{e:?}"))
    }

    #[test]
    fn tokens_are_es256_jws_with_the_registry_claims() {
        let signer = signer();
        let access = [Access { repository: "p4k9x2m7qa/web".into(), actions: vec!["pull", "push"] }];
        let (token, issued) =
            signer.token("registry.example.com", "token:1", &access, 300).unwrap_or_else(|e| panic!("{e:?}"));
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let decode = |part: &str| -> Value {
            let bytes = BASE64URL_NOPAD.decode(part.as_bytes()).unwrap_or_default();
            serde_json::from_slice(&bytes).unwrap_or_default()
        };
        let header = decode(parts[0]);
        assert_eq!(header, json!({ "typ": "JWT", "alg": "ES256", "kid": signer.kid }));
        let claims = decode(parts[1]);
        assert_eq!(claims["aud"], "registry.example.com");
        assert_eq!(claims["exp"], issued + 300);
        assert_eq!(
            claims["access"],
            json!([{ "type": "repository", "name": "p4k9x2m7qa/web", "actions": ["pull", "push"] }])
        );
        assert_eq!(BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap_or_default().len(), 64);
        let jwks = signer.jwks();
        assert_eq!(jwks["keys"][0]["kid"], signer.kid);
        assert_eq!(signer.kid.len(), 43);
    }

    #[test]
    fn der_signatures_become_fixed_width() {
        // r with a leading zero (high bit set), s shorter than 32 bytes.
        let mut der = vec![0x30, 0, 0x02, 33, 0];
        der.extend([0x80; 32]);
        der.extend([0x02, 31]);
        der.extend([0x11; 31]);
        der[1] = u8::try_from(der.len() - 2).unwrap_or(0);
        let raw = raw_signature(&der).unwrap_or([0; 64]);
        assert_eq!(raw[..32], [0x80; 32]);
        assert_eq!(raw[32], 0);
        assert_eq!(raw[33..], [0x11; 31]);
        assert!(raw_signature(&der[..der.len() - 1]).is_none());
        assert!(raw_signature(&[0x30, 0]).is_none());
    }

    #[test]
    fn build_passwords_name_their_project_and_cannot_be_forged() {
        let signer = signer();
        let project = Uuid::now_v7();
        let password = signer.build_password(project, Duration::from_secs(60)).unwrap_or_default();
        assert_eq!(signer.open_build_password(&password), Some(project));
        let ended = signer.build_password(project, Duration::ZERO).unwrap_or_default();
        assert_eq!(signer.open_build_password(&ended), None);
        let mut forged = password.clone();
        forged.pop();
        forged.push(if password.ends_with('A') { 'B' } else { 'A' });
        assert_eq!(signer.open_build_password(&forged), None);
        assert_eq!(self::signer().open_build_password(&password), None, "another instance's key");
        assert_eq!(signer.open_build_password("oxb_.x"), None);
        assert_eq!(signer.open_build_password("oxt_abc"), None);
    }

    #[test]
    fn scopes_are_repositories_with_pull_and_push() {
        let parse = |raw: &[&str]| parse_scopes(&raw.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            parse(&["repository:p4k9x2m7qa/web:pull,push repository:p4k9x2m7qa/api:pull"]),
            Some(vec![("p4k9x2m7qa/web".into(), vec!["pull", "push"]), ("p4k9x2m7qa/api".into(), vec!["pull"])])
        );
        assert_eq!(
            parse(&["repository:p4k9x2m7qa/web:delete,*,pull,pull"]),
            Some(vec![("p4k9x2m7qa/web".into(), vec!["pull"])])
        );
        // Not a repository of this registry: granted nothing.
        assert_eq!(parse(&["registry:catalog:*", "repository:web:pull", "repository:a/b/c:pull"]), Some(vec![]));
        assert_eq!(parse(&["repository:../x:pull"]), Some(vec![]));
        assert_eq!(parse(&["repository"]), None);
        let many: Vec<String> = (0..9).map(|i| format!("repository:a/b{i}:pull")).collect();
        assert_eq!(parse_scopes(&many), None);
    }

    #[test]
    fn images_split_into_registry_and_repository() {
        let digest = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            split_image(&format!("registry.example.com/p4/web@{digest}")),
            Some(("registry.example.com", "p4/web"))
        );
        assert_eq!(split_image(&format!("localhost:5000/web:d-1@{digest}")), Some(("localhost:5000", "web")));
        assert_eq!(split_image(&format!("ghcr.io/acme/tools/web:1.2@{digest}")), Some(("ghcr.io", "acme/tools/web")));
        assert_eq!(split_image("web"), None);
        assert_eq!(endpoint_of("docker.io"), "registry-1.docker.io");
        assert_eq!(endpoint_of("ghcr.io"), "ghcr.io");
    }

    #[test]
    fn registry_hosts_are_names_with_an_optional_port() {
        for ok in ["ghcr.io", "registry.example.com:5000", "localhost:5000", "127.0.0.1:5490", "docker.io"] {
            assert!(is_registry_host(ok), "{ok}");
        }
        for bad in [
            "",
            "GHCR.io",
            "ghcr.io/acme",
            "https://ghcr.io",
            "ghcr.io:",
            "ghcr.io:0",
            "ghcr.io:99999",
            "a b",
            "-x.io",
            "x..io",
            "user@ghcr.io",
            "[::1]:5000",
        ] {
            assert!(!is_registry_host(bad), "{bad}");
        }
    }

    #[test]
    fn challenges_name_realm_and_service() {
        let named = |header: &str| challenge(header).map(|c| (c.realm, c.service, c.scope));
        let realm = || "https://auth.example/token".to_owned();
        assert_eq!(
            named(r#"Bearer realm="https://auth.example/token",service="registry.example""#),
            Some((realm(), Some("registry.example".into()), None))
        );
        assert_eq!(
            named(r#"bearer scope="repository:acme/web:pull,push", realm="https://auth.example/token", error=x"#),
            Some((realm(), None, Some("repository:acme/web:pull,push".into())))
        );
        assert_eq!(named(r#"Bearer realm="https://auth.example/token"#), None);
        let url = challenge(r#"Bearer realm="https://auth.example/token?a=b",service="a registry""#)
            .and_then(|challenge| token_url(&challenge, "repository:acme/web:pull"));
        assert_eq!(
            url.map(String::from).as_deref(),
            Some("https://auth.example/token?a=b&service=a+registry&scope=repository%3Aacme%2Fweb%3Apull")
        );
        assert!(challenge(r#"Basic realm="x""#).is_none());
        assert!(challenge("Bearer service=\"x\"").is_none());
        assert_eq!(
            basic(Some("Basic b3hhOnNlY3JldDp3aXRoOmNvbG9ucw==")),
            Some(("oxa".into(), "secret:with:colons".into()))
        );
        assert_eq!(basic(Some("Bearer abc")), None);
        assert_eq!(basic(Some("Basic !!!")), None);
    }
}
