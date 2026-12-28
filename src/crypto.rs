//! Randomness, hashing, constant-time comparison and authenticated encryption
//! of secrets at rest (XChaCha20-Poly1305 with key ids for rotation).

use std::collections::HashMap;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::aead::Payload;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};
use uuid::Uuid;

use crate::config::KeyMaterial;
use crate::error::{AppError, AppResult};

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Unambiguous lowercase alphabet for recovery codes (no i, l, o, 0, 1).
const RECOVERY_ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";

pub const API_TOKEN_PREFIX: &str = "oxt_";
/// 43 base62 characters carry 256 bits of entropy.
pub const API_TOKEN_RANDOM_LEN: usize = 43;
pub const API_TOKEN_LEN: usize = API_TOKEN_PREFIX.len() + API_TOKEN_RANDOM_LEN;
/// Characters of the token shown in listings (`oxt_` + 4).
pub const API_TOKEN_DISPLAY_PREFIX_LEN: usize = 8;

pub fn fill_random(buf: &mut [u8]) -> AppResult<()> {
    getrandom::fill(buf).map_err(|e| AppError::internal(format_args!("OS randomness unavailable: {e}")))
}

pub fn random_array<const N: usize>() -> AppResult<[u8; N]> {
    let mut buf = [0u8; N];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Uniform random string over `alphabet` (rejection sampling, no modulo bias).
fn random_string(len: usize, alphabet: &[u8]) -> AppResult<String> {
    debug_assert!(alphabet.len() <= 256);
    let limit = 256 - (256 % alphabet.len());
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        fill_random(&mut buf)?;
        for &b in &buf {
            if usize::from(b) < limit {
                out.push(char::from(alphabet[usize::from(b) % alphabet.len()]));
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// Database password: 32 random bytes' worth of base62 (43 characters).
pub fn new_db_password() -> AppResult<String> {
    random_string(43, BASE62)
}

/// Database `ref`: 14 characters `[a-z0-9]`, starting with a letter.
pub fn new_db_ref() -> AppResult<String> {
    let first = random_string(1, b"abcdefghijklmnopqrstuvwxyz")?;
    Ok(first + &random_string(13, b"abcdefghijklmnopqrstuvwxyz0123456789")?)
}

/// The database of an app, and its role there: `a_` and 8 characters `[a-z0-9]`.
pub fn new_app_database_name() -> AppResult<String> {
    Ok(format!("a_{}", random_string(8, b"abcdefghijklmnopqrstuvwxyz0123456789")?))
}

/// Project `ref`: 10 characters `[a-z0-9]`, starting with a letter.
pub fn new_project_ref() -> AppResult<String> {
    let first = random_string(1, b"abcdefghijklmnopqrstuvwxyz")?;
    Ok(first + &random_string(9, b"abcdefghijklmnopqrstuvwxyz0123456789")?)
}

/// The name of a sandbox's port: `sbx-` and 16 characters, too many to find one by trying or to have one twice.
pub fn new_sandbox_label() -> AppResult<String> {
    Ok(format!("sbx-{}", random_string(16, CROCKFORD)?))
}

/// Temporary login name `s_<8 base32>` (Crockford alphabet, lower case).
pub fn new_db_login() -> AppResult<String> {
    Ok(format!("s_{}", random_string(8, CROCKFORD)?))
}

/// HMAC-SHA256 of `label` under `key`: a subkey that reveals nothing of `key`.
#[allow(clippy::expect_used, reason = "HMAC accepts keys of any length")]
pub fn derive(key: &[u8], label: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(label);
    mac.finalize().into_bytes().into()
}

/// HMAC-SHA256 of several parts under `key`, each with its length: `ab` and `c` are not `a` and `bc`.
#[allow(clippy::expect_used, reason = "HMAC accepts keys of any length")]
fn mac_of<'a>(key: &[u8], parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// `X-Oxarium-Source` for a request of the control plane to `environment_id`
/// on a router's internal listener: `<environment_id>;<unix_seconds>;<signature>`.
pub fn internal_source(key: &[u8; 32], environment_id: Uuid, unix_seconds: i64) -> String {
    let message = format!("{environment_id};{unix_seconds}");
    let signature = derive(key, message.as_bytes());
    format!("{message};{}", BASE64URL_NOPAD.encode(&signature))
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Constant-time equality for secrets of possibly different length.
pub fn ct_eq_secret(a: &[u8], b: &[u8]) -> bool {
    bool::from(sha256(a).ct_eq(&sha256(b)))
}

/// 256-bit opaque token for cookies and MFA tickets (base64url, 43 chars).
pub fn new_opaque_token() -> AppResult<String> {
    Ok(BASE64URL_NOPAD.encode(&random_array::<32>()?))
}

pub fn looks_like_opaque_token(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `oxt_` + 43 base62 characters.
pub fn new_api_token() -> AppResult<String> {
    Ok(format!("{API_TOKEN_PREFIX}{}", random_string(API_TOKEN_RANDOM_LEN, BASE62)?))
}

/// A project environment's secret key for the auth runtime (auth.md
/// "Server API for project backends"): `oxs_` + 43 base62 characters.
pub const SECRET_KEY_PREFIX: &str = "oxs_";

pub fn new_secret_key() -> AppResult<String> {
    Ok(format!("{SECRET_KEY_PREFIX}{}", random_string(API_TOKEN_RANDOM_LEN, BASE62)?))
}

pub fn looks_like_secret_key(value: &str) -> bool {
    value.len() == SECRET_KEY_PREFIX.len() + API_TOKEN_RANDOM_LEN
        && value.strip_prefix(SECRET_KEY_PREFIX).is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub fn looks_like_api_token(value: &str) -> bool {
    value.len() == API_TOKEN_LEN
        && value.starts_with(API_TOKEN_PREFIX)
        && value[API_TOKEN_PREFIX.len()..].bytes().all(|b| b.is_ascii_alphanumeric())
}

/// What proves a push to a repository that is linked by its address: `oxw_` + 43 base62 characters.
pub fn new_git_webhook_secret() -> AppResult<String> {
    Ok(format!("oxw_{}", random_string(API_TOKEN_RANDOM_LEN, BASE62)?))
}

/// Invitation link token: 43 base62 characters (URL safe, 256 bits).
pub fn new_invitation_token() -> AppResult<String> {
    random_string(API_TOKEN_RANDOM_LEN, BASE62)
}

pub fn looks_like_invitation_token(value: &str) -> bool {
    value.len() == API_TOKEN_RANDOM_LEN && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

pub const JOIN_TOKEN_PREFIX: &str = "oxj_";
/// Crockford base32, lowercase (ULID alphabet: no i, l, o, u).
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// 26 Crockford base32 characters for a UUID (the first carries 3 bits).
pub fn base32_uuid(id: Uuid) -> String {
    let v = id.as_u128();
    (0..26).map(|i| char::from(CROCKFORD[((v >> (125 - 5 * i)) & 31) as usize])).collect()
}

pub fn parse_base32_uuid(text: &str) -> Option<Uuid> {
    if text.len() != 26 {
        return None;
    }
    let mut v: u128 = 0;
    for (i, b) in text.bytes().enumerate() {
        let digit = CROCKFORD.iter().position(|&c| c == b.to_ascii_lowercase())? as u128;
        if i == 0 && digit > 7 {
            return None;
        }
        v = (v << 5) | digit;
    }
    Some(Uuid::from_u128(v))
}

/// A new join token `oxj_<26 base32 id>_<43 base62 secret>` for `id`; returns
/// the token and SHA-256 of the secret (the only part stored).
pub fn new_join_token(id: Uuid) -> AppResult<(String, [u8; 32])> {
    let secret = random_string(API_TOKEN_RANDOM_LEN, BASE62)?;
    let hash = sha256(secret.as_bytes());
    Ok((format!("{JOIN_TOKEN_PREFIX}{}_{secret}", base32_uuid(id)), hash))
}

/// Splits a join token into its id and secret (format check only).
pub fn parse_join_token(token: &str) -> Option<(Uuid, &str)> {
    let rest = token.strip_prefix(JOIN_TOKEN_PREFIX)?;
    let (id, secret) = rest.split_once('_')?;
    let id = parse_base32_uuid(id)?;
    (secret.len() == API_TOKEN_RANDOM_LEN && secret.bytes().all(|b| b.is_ascii_alphanumeric())).then_some((id, secret))
}

/// Recovery code `xxxx-xxxx-xxxx-xxxx` (16 symbols of 31 = 79 bits).
pub fn new_recovery_code() -> AppResult<String> {
    let raw = random_string(16, RECOVERY_ALPHABET)?;
    Ok(format!("{}-{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12], &raw[12..16]))
}

/// Canonical form used for hashing: lowercase, separators removed.
pub fn normalize_recovery_code(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !matches!(c, '-' | ' ')).map(|c| c.to_ascii_lowercase()).collect();
    (cleaned.len() == 16 && cleaned.bytes().all(|b| RECOVERY_ALPHABET.contains(&b))).then_some(cleaned)
}

/// A sealed secret: `nonce (24) || ciphertext || tag (16)` plus the key id.
#[derive(Clone, Debug)]
pub struct Sealed {
    pub key_id: String,
    pub blob: Vec<u8>,
}

/// What a ciphertext is bound to (AEAD associated data). Binding prevents a
/// ciphertext from being replayed into another row or column.
pub enum Aad<'a> {
    Variable {
        environment_id: Uuid,
        key: &'a str,
    },
    ApprovalValue {
        approval_id: Uuid,
    },
    TotpSecret {
        account_id: Uuid,
    },
    /// The fleet CA private key (PKCS#8 DER).
    FleetCaKey {
        ca_id: Uuid,
    },
    /// A database role's password.
    DbPassword {
        database_id: Uuid,
        role: &'a str,
    },
    /// A database role's SCRAM ClientKey (for routers).
    DbClientKey {
        database_id: Uuid,
        role: &'a str,
    },
    /// A database's WAL-G encryption key.
    DbBackupKey {
        database_id: Uuid,
    },
    /// The routers' shared SCRAM mock secret (unknown users).
    ScramMock,
    /// The variables a deployment's release took (JSON object).
    DeploymentEnv {
        deployment_id: Uuid,
    },
    /// What an app was made from: its compose file, its settings and its images (JSON).
    AppSource {
        source_id: Uuid,
    },
    /// What somebody has said about the compose file in a project's repository (JSON object).
    ProjectCompose {
        project_id: Uuid,
    },
    /// A compose file as a build has found it, with what lies beside it (JSON object).
    FoundCompose {
        deployment_id: Uuid,
    },
    /// The containers of an app with every value filled in (JSON object).
    DeploymentContainers {
        deployment_id: Uuid,
    },
    /// What is secret of a command in a container: `env` and `stdin` (JSON object).
    ServiceCommand {
        command_id: Uuid,
    },
    /// The variables that whoever made a sandbox has given it (JSON object).
    Sandbox {
        sandbox_id: Uuid,
    },
    /// What the backups of an app's disks are sealed with (32 bytes).
    AppBackupKey {
        set_id: Uuid,
    },
    /// The private key of a certificate the HTTP routers serve (PEM).
    CertificateKey {
        certificate_id: Uuid,
    },
    /// The key of the ACME account at a directory (PKCS#8 DER).
    AcmeAccountKey {
        directory_url: &'a str,
    },
    /// The key of the certificate an ACME order for a hostname is getting (PEM).
    AcmeOrderKey {
        hostname: &'a str,
    },
    /// A secret of the instance itself (`instance_secrets.name`).
    InstanceSecret {
        name: &'a str,
    },
    /// A project's password for an external registry.
    RegistryCredential {
        project_id: Uuid,
        host: &'a str,
    },
    /// The private half of a project's token signing key (PKCS#8 DER): of
    /// production, or of all its previews (`preview`).
    AuthProjectSigningKey {
        project_id: Uuid,
        kid: &'a str,
        preview: bool,
    },
    /// A write-only secret of a workspace's sign-in settings
    /// (`google_client_secret`, `smtp_password`).
    AuthSecret {
        workspace_id: Uuid,
        name: &'a str,
    },
    /// A project's Ed25519 webhook signing key (PKCS#8), production's or the
    /// previews'.
    WebhookSigningKey {
        project_id: Uuid,
        key_id: &'a str,
        preview: bool,
    },
    /// A payment connection's provider credentials (one JSON object).
    BillingCredentials {
        connection_id: Uuid,
    },
    /// The answer a rotated refresh token repeats for 30 s (JSON).
    AuthRefreshReply {
        workspace_id: Uuid,
        token_id: Uuid,
    },
    /// A provider's tokens for an app (`app_tokens`), kept with the code
    /// until its exchange (JSON); bound to the code's hash (hex).
    AuthProviderTokens {
        workspace_id: Uuid,
        code_hash: &'a str,
    },
    /// The secret of an end user's authenticator app. Not bound to the user:
    /// an account that joins or leaves its person keeps the factor.
    EndUserFactor {
        workspace_id: Uuid,
        factor_id: Uuid,
    },
    /// The key with which another server signed the refresh tokens of a session that came along from there; kept with
    /// the first of these tokens that is used here.
    MovedSession {
        workspace_id: Uuid,
        token_id: Uuid,
    },
    /// An import's Supabase connection (JSON), kept until the import ends.
    ImportSource {
        import_id: Uuid,
    },
    /// The same connection, kept for a day at most after the cutover for the looks at the source.
    FollowedSource {
        workspace_id: Uuid,
        import_id: Uuid,
    },
    /// A Vercel production value staged by an import for its cutover.
    ImportVariable {
        import_id: Uuid,
        key: &'a str,
    },
    /// The PKCE verifier and nonce of a console OAuth sign-in, bound to the
    /// SHA-256 of its `state` (auth.md "Console accounts in the cloud edition").
    ConsoleOAuthFlow {
        state_hash: &'a [u8],
    },
    /// The bearer token of an analytics shard (insights.md "Shards").
    AnalyticsShardToken {
        shard_id: Uuid,
    },
    /// A project's analytics delivery secret: `telegram_token`, `export_secret`
    /// (insights.md "Settings route").
    AnalyticsSecret {
        project_id: Uuid,
        name: &'a str,
    },
    /// A secret field of an instance settings group (self-host.md "Settings after install").
    InstanceSetting {
        group: &'a str,
        field: &'a str,
    },
    /// What an alert channel has that nobody may read: its address (`url`), the key of its
    /// signatures (`secret`).
    AlertChannel {
        channel_id: Uuid,
        name: &'a str,
    },
    /// What a repository linked by its address has that nobody may read: what opens it (`key`, `token`) and what
    /// proves a push to it (`webhook`).
    GitLink {
        link_id: Uuid,
        name: &'a str,
    },
}

impl Aad<'_> {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        match self {
            Self::Variable { environment_id, key } => {
                out.extend_from_slice(b"variable/v1/");
                out.extend_from_slice(environment_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(key.as_bytes());
            }
            Self::ApprovalValue { approval_id } => {
                out.extend_from_slice(b"approval-value/v1/");
                out.extend_from_slice(approval_id.as_bytes());
            }
            Self::TotpSecret { account_id } => {
                out.extend_from_slice(b"totp-secret/v1/");
                out.extend_from_slice(account_id.as_bytes());
            }
            Self::FleetCaKey { ca_id } => {
                out.extend_from_slice(b"fleet-ca-key/v1/");
                out.extend_from_slice(ca_id.as_bytes());
            }
            Self::DbPassword { database_id, role } => {
                out.extend_from_slice(b"db-password/v1/");
                out.extend_from_slice(database_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(role.as_bytes());
            }
            Self::DbClientKey { database_id, role } => {
                out.extend_from_slice(b"db-client-key/v1/");
                out.extend_from_slice(database_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(role.as_bytes());
            }
            Self::DbBackupKey { database_id } => {
                out.extend_from_slice(b"db-backup-key/v1/");
                out.extend_from_slice(database_id.as_bytes());
            }
            Self::ScramMock => out.extend_from_slice(b"scram-mock/v1"),
            Self::DeploymentEnv { deployment_id } => {
                out.extend_from_slice(b"deployment-env/v1/");
                out.extend_from_slice(deployment_id.as_bytes());
            }
            Self::AppSource { source_id } => {
                out.extend_from_slice(b"app-source/v1/");
                out.extend_from_slice(source_id.as_bytes());
            }
            Self::ProjectCompose { project_id } => {
                out.extend_from_slice(b"project-compose/v1/");
                out.extend_from_slice(project_id.as_bytes());
            }
            Self::FoundCompose { deployment_id } => {
                out.extend_from_slice(b"found-compose/v1/");
                out.extend_from_slice(deployment_id.as_bytes());
            }
            Self::DeploymentContainers { deployment_id } => {
                out.extend_from_slice(b"deployment-containers/v1/");
                out.extend_from_slice(deployment_id.as_bytes());
            }
            Self::ServiceCommand { command_id } => {
                out.extend_from_slice(b"service-command/v1/");
                out.extend_from_slice(command_id.as_bytes());
            }
            Self::Sandbox { sandbox_id } => {
                out.extend_from_slice(b"sandbox/v1/");
                out.extend_from_slice(sandbox_id.as_bytes());
            }
            Self::AppBackupKey { set_id } => {
                out.extend_from_slice(b"app-backup-key/v1/");
                out.extend_from_slice(set_id.as_bytes());
            }
            Self::CertificateKey { certificate_id } => {
                out.extend_from_slice(b"certificate-key/v1/");
                out.extend_from_slice(certificate_id.as_bytes());
            }
            Self::AcmeAccountKey { directory_url } => {
                out.extend_from_slice(b"acme-account-key/v1/");
                out.extend_from_slice(directory_url.as_bytes());
            }
            Self::AcmeOrderKey { hostname } => {
                out.extend_from_slice(b"acme-order-key/v1/");
                out.extend_from_slice(hostname.as_bytes());
            }
            Self::InstanceSecret { name } => {
                out.extend_from_slice(b"instance-secret/v1/");
                out.extend_from_slice(name.as_bytes());
            }
            Self::RegistryCredential { project_id, host } => {
                out.extend_from_slice(b"registry-credential/v1/");
                out.extend_from_slice(project_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(host.as_bytes());
            }
            Self::AuthProjectSigningKey { project_id, kid, preview } => {
                out.extend_from_slice(b"auth-project-signing-key/v1/");
                out.extend_from_slice(project_id.as_bytes());
                out.extend_from_slice(if *preview { b"/preview/" } else { b"/production/" });
                out.extend_from_slice(kid.as_bytes());
            }
            Self::AuthSecret { workspace_id, name } => {
                out.extend_from_slice(b"auth-secret/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(name.as_bytes());
            }
            Self::WebhookSigningKey { project_id, key_id, preview } => {
                out.extend_from_slice(b"webhook-signing-key/v1/");
                out.extend_from_slice(project_id.as_bytes());
                // Production's keys as before; a key id never starts with "preview/".
                out.extend_from_slice(if *preview { b"/preview/" } else { b"/" });
                out.extend_from_slice(key_id.as_bytes());
            }
            Self::BillingCredentials { connection_id } => {
                out.extend_from_slice(b"billing-credentials/v1/");
                out.extend_from_slice(connection_id.as_bytes());
            }
            Self::AuthRefreshReply { workspace_id, token_id } => {
                out.extend_from_slice(b"auth-refresh-reply/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(token_id.as_bytes());
            }
            Self::AuthProviderTokens { workspace_id, code_hash } => {
                out.extend_from_slice(b"auth-provider-tokens/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(code_hash.as_bytes());
            }
            Self::EndUserFactor { workspace_id, factor_id } => {
                out.extend_from_slice(b"end-user-factor/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(factor_id.as_bytes());
            }
            Self::MovedSession { workspace_id, token_id } => {
                out.extend_from_slice(b"moved-session/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(token_id.as_bytes());
            }
            Self::ImportSource { import_id } => {
                out.extend_from_slice(b"import-source/v1/");
                out.extend_from_slice(import_id.as_bytes());
            }
            Self::FollowedSource { workspace_id, import_id } => {
                out.extend_from_slice(b"import-follow/v1/");
                out.extend_from_slice(workspace_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(import_id.as_bytes());
            }
            Self::ImportVariable { import_id, key } => {
                out.extend_from_slice(b"import-variable/v1/");
                out.extend_from_slice(import_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(key.as_bytes());
            }
            Self::ConsoleOAuthFlow { state_hash } => {
                out.extend_from_slice(b"console-oauth-flow/v1/");
                out.extend_from_slice(state_hash);
            }
            Self::AnalyticsShardToken { shard_id } => {
                out.extend_from_slice(b"analytics-shard-token/v1/");
                out.extend_from_slice(shard_id.as_bytes());
            }
            Self::AnalyticsSecret { project_id, name } => {
                out.extend_from_slice(b"analytics-secret/v1/");
                out.extend_from_slice(project_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(name.as_bytes());
            }
            Self::InstanceSetting { group, field } => {
                out.extend_from_slice(b"instance-setting/v1/");
                out.extend_from_slice(group.as_bytes());
                out.push(b'/');
                out.extend_from_slice(field.as_bytes());
            }
            Self::AlertChannel { channel_id, name } => {
                out.extend_from_slice(b"alert-channel/v1/");
                out.extend_from_slice(channel_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(name.as_bytes());
            }
            Self::GitLink { link_id, name } => {
                out.extend_from_slice(b"git-link/v1/");
                out.extend_from_slice(link_id.as_bytes());
                out.push(b'/');
                out.extend_from_slice(name.as_bytes());
            }
        }
        out
    }
}

pub struct Keyring {
    current_id: String,
    ciphers: HashMap<String, XChaCha20Poly1305>,
    /// HMAC key of `X-Oxarium-Source` (compute.md "The HTTP router").
    internal_source_key: [u8; 32],
    /// MAC key of the links to files (`files.rs`), and those of the previous encryption keys.
    file_link_key: [u8; 32],
    previous_file_link_keys: Vec<[u8; 32]>,
    /// MAC key of commands that wait for a person's yes (`service/commands.rs`).
    command_key: [u8; 32],
    /// What the keys of sandboxes' ports are made from (`service/sandbox_ports.rs`).
    sandbox_port_key: [u8; 32],
}

impl Keyring {
    pub fn new(current: &KeyMaterial, previous: &[KeyMaterial]) -> Self {
        let mut ciphers = HashMap::new();
        for material in previous.iter().chain(std::iter::once(current)) {
            ciphers.insert(material.id.clone(), XChaCha20Poly1305::new(&material.key.into()));
        }
        let file_link = |material: &KeyMaterial| derive(&material.key, b"file-link/v1");
        Self {
            current_id: current.id.clone(),
            ciphers,
            internal_source_key: derive(&current.key, b"http-router-internal-source/v1"),
            file_link_key: file_link(current),
            previous_file_link_keys: previous.iter().map(file_link).collect(),
            command_key: derive(&current.key, b"service-command/v1"),
            sandbox_port_key: derive(&current.key, b"sandbox-port/v1"),
        }
    }

    /// The MAC of what a link to a file says.
    pub fn file_link_mac(&self, said: &[u8]) -> [u8; 32] {
        derive(&self.file_link_key, said)
    }

    /// Whether `mac` is ours for `said`. A link that was mailed outlives a change of the encryption
    /// key.
    pub fn is_file_link_mac(&self, said: &[u8], mac: &[u8]) -> bool {
        let keys = std::iter::once(&self.file_link_key).chain(&self.previous_file_link_keys);
        bool::from(keys.fold(Choice::from(0), |ours, key| ours | derive(key, said).as_slice().ct_eq(mac)))
    }

    /// The MAC of a command that waits for a person's yes, secrets included: with it alone nobody can try values.
    pub fn command_mac<'a>(&self, parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
        mac_of(&self.command_key, parts)
    }

    /// What opens the address of this port of a sandbox. It is noted nowhere: whoever may ask for it gets it again. With
    /// another encryption key it is another one.
    pub fn sandbox_port_key(&self, sandbox_id: Uuid, port: u16) -> String {
        let key = mac_of(&self.sandbox_port_key, [sandbox_id.as_bytes().as_slice(), port.to_be_bytes().as_slice()]);
        BASE64URL_NOPAD.encode(&key)
    }

    /// The key the HTTP routers verify `X-Oxarium-Source` with: derived from
    /// the current encryption key, so every replica has the same one.
    pub fn internal_source_key(&self) -> &[u8; 32] {
        &self.internal_source_key
    }

    pub fn seal(&self, plaintext: &[u8], aad: Aad<'_>) -> AppResult<Sealed> {
        let cipher =
            self.ciphers.get(&self.current_id).ok_or_else(|| AppError::internal("current encryption key missing"))?;
        let nonce_bytes = random_array::<24>()?;
        let nonce = XNonce::from(nonce_bytes);
        let aad = aad.bytes();
        let ciphertext = cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad: &aad })
            .map_err(|_| AppError::internal("encryption failed"))?;
        let mut blob = Vec::with_capacity(24 + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(Sealed { key_id: self.current_id.clone(), blob })
    }

    pub fn open(&self, key_id: &str, blob: &[u8], aad: Aad<'_>) -> AppResult<Vec<u8>> {
        let cipher = self
            .ciphers
            .get(key_id)
            .ok_or_else(|| AppError::internal(format_args!("unknown encryption key id {key_id}")))?;
        if blob.len() < 24 + 16 {
            return Err(AppError::internal("sealed value truncated"));
        }
        let (nonce_bytes, ciphertext) = blob.split_at(24);
        let nonce_arr: [u8; 24] =
            nonce_bytes.try_into().map_err(|_| AppError::internal("sealed value nonce malformed"))?;
        let aad = aad.bytes();
        cipher
            .decrypt(&XNonce::from(nonce_arr), Payload { msg: ciphertext, aad: &aad })
            .map_err(|_| AppError::internal("decryption failed (wrong key or tampered ciphertext)"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn internal_source_is_signed_over_environment_and_time() {
        let key = derive(b"master", b"http-router-internal-source/v1");
        assert_ne!(key, derive(b"master", b"other-label"));
        let env = Uuid::from_u128(7);
        let header = internal_source(&key, env, 1_765_000_000);
        let parts: Vec<&str> = header.split(';').collect();
        assert_eq!((parts[0], parts[1]), (env.to_string().as_str(), "1765000000"));
        let expected = derive(&key, format!("{env};1765000000").as_bytes());
        assert_eq!(BASE64URL_NOPAD.decode(parts[2].as_bytes()).unwrap(), expected);
    }

    use super::*;

    fn keyring() -> Keyring {
        Keyring::new(&KeyMaterial { id: "k2".into(), key: [7; 32] }, &[KeyMaterial { id: "k1".into(), key: [1; 32] }])
    }

    #[test]
    fn seal_open_roundtrip_and_aad_binding() {
        let ring = keyring();
        let env = Uuid::now_v7();
        let sealed = ring.seal(b"s3cret", Aad::Variable { environment_id: env, key: "API_KEY" });
        let Ok(sealed) = sealed else { panic!("seal failed") };
        assert_eq!(sealed.key_id, "k2");
        assert!(!sealed.blob.windows(6).any(|w| w == b"s3cret"));
        let opened = ring.open(&sealed.key_id, &sealed.blob, Aad::Variable { environment_id: env, key: "API_KEY" });
        assert!(ring.open(&sealed.key_id, &sealed.blob, Aad::FleetCaKey { ca_id: env }).is_err());
        assert_eq!(opened.ok().as_deref(), Some(&b"s3cret"[..]));
        // Same ciphertext under another key name or environment must fail.
        assert!(ring.open(&sealed.key_id, &sealed.blob, Aad::Variable { environment_id: env, key: "OTHER" }).is_err());
        assert!(
            ring.open(&sealed.key_id, &sealed.blob, Aad::Variable { environment_id: Uuid::now_v7(), key: "API_KEY" })
                .is_err()
        );
    }

    #[test]
    fn previous_keys_still_decrypt() {
        let old = Keyring::new(&KeyMaterial { id: "k1".into(), key: [1; 32] }, &[]);
        let id = Uuid::now_v7();
        let Ok(sealed) = old.seal(b"x", Aad::TotpSecret { account_id: id }) else { panic!("seal failed") };
        assert!(keyring().open("k1", &sealed.blob, Aad::TotpSecret { account_id: id }).is_ok());
    }

    #[test]
    fn token_formats() {
        let Ok(token) = new_api_token() else { panic!("rng") };
        assert!(looks_like_api_token(&token));
        assert!(!looks_like_api_token("oxt_short"));
        let Ok(code) = new_recovery_code() else { panic!("rng") };
        assert_eq!(code.len(), 19);
        assert_eq!(normalize_recovery_code(&code.to_uppercase()).map(|c| c.len()), Some(16));
        assert!(normalize_recovery_code("0000-0000-0000-0000").is_none());
        let Ok(opaque) = new_opaque_token() else { panic!("rng") };
        assert!(looks_like_opaque_token(&opaque));
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq_secret(b"abc", b"abc"));
        assert!(!ct_eq_secret(b"abc", b"abcd"));
    }

    #[test]
    fn join_tokens() {
        let id = Uuid::now_v7();
        let Ok((token, hash)) = new_join_token(id) else { panic!("token") };
        assert_eq!(token.len(), 4 + 26 + 1 + 43);
        let Some((parsed, secret)) = parse_join_token(&token) else { panic!("parse") };
        assert_eq!(parsed, id);
        assert_eq!(sha256(secret.as_bytes()), hash);
        assert_eq!(parse_base32_uuid(&base32_uuid(Uuid::max())), Some(Uuid::max()));
        assert_eq!(parse_base32_uuid(&base32_uuid(Uuid::nil())), Some(Uuid::nil()));
        assert!(
            parse_join_token("oxj_8zzzzzzzzzzzzzzzzzzzzzzzzz_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").is_none()
        );
        assert!(parse_join_token("oxj_short_x").is_none());
        assert!(parse_join_token(&token.replace("oxj_", "oxt_")).is_none());
    }
}
