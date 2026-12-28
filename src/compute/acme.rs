//! The ACME client (RFC 8555, HTTP-01) behind [`Issuer`] (compute.md "The ACME client").
//!
//! Each [`Issuer::issue`] call is one step for one hostname, or for the names of one certificate
//! ([`Issuer::issue_for_all`]: the order goes by the first of them), under a lease so that
//! replicas do not race. The first step makes an order and publishes its challenges. The next
//! tells the CA to validate, once the routers have had a snapshot with the challenges for
//! [`OUT_FOR`]. Later steps poll the order, finalize it with a CSR, and download the chain.
//! The account (made on first use) and the order's certificate key are sealed in the database.
//! A transport error or a busy CA is logged and tried again at the next step.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use data_encoding::BASE64URL_NOPAD;
use futures_util::stream::{self, StreamExt, TryStreamExt};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio_rustls::TlsConnector;

use super::domains::{Challenge, Issued, Issuer};
use crate::crypto::Aad;
use crate::outbound::{self, Request, Response};
use crate::ratelimit::Limiter;
use crate::repo;
use crate::state::AppState;

type BoxFut<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

const JOSE: &str = "application/jose+json";
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);
const DETAIL_MAX: usize = 500;
/// How often a request is sent again whose nonce the CA refused. The refusal brings a new one, which another of the
/// CA's servers may not know yet either.
const NONCE_RETRIES: usize = 3;
/// So many requests about the names of one certificate are on their way at once.
const AT_ONCE: usize = 8;
/// So many nonces are kept for the requests that come. The CA gives one with every answer.
const NONCES: usize = 2 * AT_ONCE;
/// How long the routers have had the challenges before the CA is told to look, which it does at once. A change
/// reaches them within a second, and the next step comes later than this (`domains::ROUND_GAP`).
const OUT_FOR: Duration = Duration::from_secs(3);
/// How long a step may hold a hostname; a crashed replica's lease ends by itself.
const LEASE: std::time::Duration = std::time::Duration::from_secs(300);
const HOUR: Duration = Duration::from_secs(3600);
/// New orders an hour (compute.md "Budget").
const ORDERS_PER_HOSTNAME: u32 = 3;
const ORDERS_PER_WORKSPACE: u32 = 10;
/// The pause after `rateLimited` without a usable `Retry-After`, and the longest one.
const PAUSE_DEFAULT: Duration = HOUR;
const PAUSE_MAX: Duration = Duration::from_secs(24 * 3600);

pub struct AcmeIssuer {
    directory_url: String,
    contact: Option<String>,
    tls: Option<TlsConnector>,
    directory: Mutex<Option<Directory>>,
    /// The newest last, which is the first to be used.
    nonces: Mutex<Vec<String>>,
    /// New orders per hostname and per workspace (one account serves every tenant).
    per_hostname: Limiter<String>,
    per_workspace: Limiter<uuid::Uuid>,
    /// The CA answered `rateLimited`: no calls until then.
    paused_until: Mutex<Option<Instant>>,
}

#[derive(Clone, Debug)]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    revoke_cert: String,
    /// The CA offers the profile that [`SHORT_LIVED`] names.
    short_lived: bool,
}

/// Let's Encrypt's profile for certificates of six days, the only one that takes an address.
const SHORT_LIVED: &str = "shortlived";

struct Account {
    url: String,
    key: EcdsaKeyPair,
    thumbprint: String,
}

/// Why a step stopped: tried again at the next step, or the order failed, or the CA takes no more
/// orders for this name for now.
enum Stop {
    Retry(String),
    Failed(&'static str, String),
    Limited(String),
}

impl From<String> for Stop {
    fn from(e: String) -> Self {
        Self::Retry(e)
    }
}

impl From<sqlx::Error> for Stop {
    fn from(e: sqlx::Error) -> Self {
        Self::Retry(format!("database: {e}"))
    }
}

impl From<crate::error::AppError> for Stop {
    fn from(e: crate::error::AppError) -> Self {
        Self::Retry(e.to_string())
    }
}

/// Who signs a request: a new account's key (`jwk`) or an account (`kid`).
enum Signer<'a> {
    Jwk(&'a EcdsaKeyPair),
    Kid(&'a Account),
}

impl AcmeIssuer {
    /// The issuer of `ACME_DIRECTORY_URL`, or `None` when it is not set.
    pub fn from_config(compute: &crate::config::ComputeConfig) -> Result<Option<Self>, String> {
        let Some(directory_url) = compute.acme_directory_url.clone() else { return Ok(None) };
        let tls = match &compute.acme_ca_file {
            Some(path) => {
                use rustls::pki_types::CertificateDer;
                use rustls::pki_types::pem::PemObject;
                let pem = std::fs::read(path).map_err(|e| format!("ACME_CA_FILE {path}: {e}"))?;
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem)
                    .collect::<Result<_, _>>()
                    .map_err(|e| format!("ACME_CA_FILE {path}: {e}"))?;
                Some(outbound::tls_with_roots(certs).map_err(|e| format!("ACME_CA_FILE {path}: {e}"))?)
            }
            None => None,
        };
        Ok(Some(Self {
            directory_url,
            contact: compute.acme_contact_email.clone(),
            tls,
            directory: Mutex::new(None),
            nonces: Mutex::default(),
            per_hostname: Limiter::new(ORDERS_PER_HOSTNAME, HOUR / ORDERS_PER_HOSTNAME),
            per_workspace: Limiter::new(ORDERS_PER_WORKSPACE, HOUR / ORDERS_PER_WORKSPACE),
            paused_until: Mutex::new(None),
        }))
    }

    fn request<'a>(&self, request: Request<'a>) -> Request<'a> {
        Request { tls: self.tls.clone(), timeout: TIMEOUT, ..request }
    }

    async fn directory(&self, state: &AppState) -> Result<Directory, String> {
        if let Some(d) = self.directory.lock().map_err(|_| "lock")?.clone() {
            return Ok(d);
        }
        let answer = self.send(state, Request::get(&self.directory_url)).await?;
        let body = ok_json(&answer)?;
        let url = |key: &str| {
            body.get(key).and_then(Value::as_str).map(str::to_owned).ok_or(format!("the directory has no {key}"))
        };
        let d = Directory {
            new_nonce: url("newNonce")?,
            new_account: url("newAccount")?,
            new_order: url("newOrder")?,
            revoke_cert: url("revokeCert")?,
            short_lived: body["meta"]["profiles"].get(SHORT_LIVED).is_some(),
        };
        *self.directory.lock().map_err(|_| "lock")? = Some(d.clone());
        Ok(d)
    }

    async fn send(&self, state: &AppState, request: Request<'_>) -> Result<Response, String> {
        let answer = outbound::fetch(state, self.request(request)).await.map_err(|e| format!("the CA: {e}"))?;
        if let Some(nonce) = answer.header("replay-nonce") {
            let mut nonces = self.nonces.lock().map_err(|_| "lock")?;
            if nonces.len() >= NONCES {
                nonces.remove(0);
            }
            nonces.push(nonce.to_owned());
        }
        Ok(answer)
    }

    async fn fresh_nonce(&self, state: &AppState, dir: &Directory) -> Result<String, String> {
        if let Some(nonce) = self.nonces.lock().map_err(|_| "lock")?.pop() {
            return Ok(nonce);
        }
        self.send(state, Request::head(&dir.new_nonce)).await?;
        self.nonces.lock().map_err(|_| "lock")?.pop().ok_or_else(|| "the CA gave no nonce".to_owned())
    }

    /// A signed POST (`payload: None` is a POST-as-GET), sent again on `badNonce` ([`NONCE_RETRIES`]).
    async fn post(
        &self,
        state: &AppState,
        dir: &Directory,
        url: &str,
        payload: Option<&Value>,
        signer: &Signer<'_>,
    ) -> Result<Response, Stop> {
        for _ in 0..=NONCE_RETRIES {
            let nonce = self.fresh_nonce(state, dir).await?;
            let body = jws(signer, &nonce, url, payload)?;
            let answer = self.send(state, Request::post(url, JOSE, body)).await?;
            if answer.status.is_success() {
                return Ok(answer);
            }
            let (kind, detail) = problem(&answer);
            if kind.ends_with(":badNonce") {
                continue;
            }
            if kind.ends_with(":rateLimited") && limits_one_name(&detail) {
                return Err(Stop::Limited(detail));
            }
            if kind.ends_with(":rateLimited") {
                let wait = retry_after(&answer).unwrap_or(PAUSE_DEFAULT).min(PAUSE_MAX);
                *self.paused_until.lock().map_err(|_| "lock".to_owned())? = Some(Instant::now() + wait);
                return Err(Stop::Retry(format!("the CA's rate limit: paused {} s: {detail}", wait.as_secs())));
            }
            return Err(match kind.rsplit(':').next() {
                Some("caa") => Stop::Failed("caa_forbids", detail),
                Some("rejectedIdentifier" | "unsupportedIdentifier" | "malformed" | "unauthorized") => {
                    Stop::Failed("acme_failed", detail)
                }
                _ => Stop::Retry(format!("the CA answered {}: {detail}", answer.status.as_u16())),
            });
        }
        Err(Stop::Retry("the CA kept refusing the nonce".to_owned()))
    }

    async fn account(&self, state: &AppState, dir: &Directory) -> Result<Account, Stop> {
        let aad = || Aad::AcmeAccountKey { directory_url: &self.directory_url };
        if let Some(row) = repo::acme::account(&state.db, &self.directory_url).await? {
            let pkcs8 = state.keyring.open(&row.key_key_id, &row.key_sealed, aad())?;
            return Ok(account_of(row.account_url, &pkcs8)?);
        }
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| Stop::Retry("key generation".to_owned()))?;
        let key = key_of(pkcs8.as_ref())?;
        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some(email) = &self.contact {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        let answer = self.post(state, dir, &dir.new_account, Some(&payload), &Signer::Jwk(&key)).await?;
        let url = answer.header("location").ok_or_else(|| Stop::Retry("the new account has no URL".to_owned()))?;
        let sealed = state.keyring.seal(pkcs8.as_ref(), aad())?;
        repo::acme::insert_account(&state.db, &self.directory_url, url, &sealed.key_id, &sealed.blob).await?;
        tracing::info!(directory = %self.directory_url, "ACME account made");
        // Another replica may have stored its account first: use the stored one.
        let row = repo::acme::account(&state.db, &self.directory_url)
            .await?
            .ok_or_else(|| Stop::Retry("the account was not stored".to_owned()))?;
        let pkcs8 = state.keyring.open(&row.key_key_id, &row.key_sealed, aad())?;
        Ok(account_of(row.account_url, &pkcs8)?)
    }

    async fn step(&self, state: &AppState, names: &[&str]) -> Result<Issued, Stop> {
        let hostname = first(names);
        let paused = *self.paused_until.lock().map_err(|_| "lock".to_owned())?;
        if paused.is_some_and(|until| Instant::now() < until) {
            return Err(Stop::Retry("paused by the CA's rate limit".to_owned()));
        }
        // A lease, not a transaction: no connection is held across the CA's answers.
        if !repo::acme::claim(&state.db, hostname, LEASE).await? {
            // Another replica is at it: keep the pace of a waiting order.
            let order = repo::acme::order(&state.db, hostname).await?;
            return Ok(order.map_or(Issued::Later, |o| Issued::Pending(published(&o.challenges, hostname))));
        }
        let result = self.leased_step(state, names).await;
        if let Err(e) = repo::acme::release(&state.db, hostname).await {
            tracing::warn!(hostname, error = %e, "releasing the ACME lease failed; it expires by itself");
        }
        result
    }

    async fn leased_step(&self, state: &AppState, names: &[&str]) -> Result<Issued, Stop> {
        let hostname = first(names);
        let dir = self.directory(state).await?;
        let account = self.account(state, &dir).await?;
        let order = match repo::acme::order(&state.db, hostname).await? {
            Some(o) if o.directory_url == self.directory_url => o,
            _ => {
                let issued = self.new_order(state, &dir, &account, names).await?;
                return Ok(issued);
            }
        };
        let challenges = published(&order.challenges, hostname);
        if !order.answered {
            // An order can outlive its challenges (the control plane was replaced between the two): they go out first.
            let tokens: Vec<String> = challenges.iter().map(|c| c.token.clone()).collect();
            if !repo::acme::published_for(&state.db, &tokens, OUT_FOR).await? {
                return Ok(Issued::Pending(challenges));
            }
            let urls = order.challenges.as_array().into_iter().flatten().filter_map(|c| c["url"].as_str());
            let (nothing, signer) = (json!({}), Signer::Kid(&account));
            let told: Vec<_> = urls.map(|url| self.post(state, &dir, url, Some(&nothing), &signer)).collect();
            at_once(told).await?;
            repo::acme::set_answered(&state.db, hostname).await?;
            return Ok(Issued::Pending(challenges));
        }
        let answer = match self.post(state, &dir, &order.order_url, None, &Signer::Kid(&account)).await {
            Err(Stop::Retry(e)) if e.contains("answered 404") => {
                // The CA forgot the order (expired and purged): start again.
                let issued = self.new_order(state, &dir, &account, names).await?;
                return Ok(issued);
            }
            other => other?,
        };
        let current = ok_json(&answer)?;
        let key_pem = || -> Result<String, Stop> {
            let pem = state.keyring.open(&order.key_key_id, &order.key_sealed, Aad::AcmeOrderKey { hostname })?;
            String::from_utf8(pem).map_err(|_| Stop::Retry("the order key is not PEM".to_owned()))
        };
        let issued = match current["status"].as_str().unwrap_or_default() {
            "ready" => {
                let csr = csr(names, &key_pem()?)?;
                let payload = json!({ "csr": BASE64URL_NOPAD.encode(&csr) });
                self.post(state, &dir, &order.finalize_url, Some(&payload), &Signer::Kid(&account)).await?;
                Issued::Pending(challenges)
            }
            "valid" => {
                let url = current["certificate"].as_str().ok_or_else(|| Stop::Retry("no certificate URL".into()))?;
                let chain = self.post(state, &dir, url, None, &Signer::Kid(&account)).await?;
                let chain_pem =
                    String::from_utf8(chain.body.to_vec()).map_err(|_| Stop::Retry("the chain is not PEM".into()))?;
                let not_after = not_after(&chain_pem)?;
                let key_pem = key_pem()?;
                repo::acme::delete_order(&state.db, hostname).await?;
                Issued::Ready { chain_pem, key_pem, not_after }
            }
            "invalid" if expired(&current) => {
                let issued = self.new_order(state, &dir, &account, names).await?;
                return Ok(issued);
            }
            "invalid" => {
                let (reason, detail) = self.failure(state, &dir, &account, &current).await;
                repo::acme::delete_order(&state.db, hostname).await?;
                Issued::Failed(reason, detail)
            }
            // pending (the CA validates) or processing (it signs).
            _ => Issued::Pending(challenges),
        };
        Ok(issued)
    }

    async fn new_order(
        &self,
        state: &AppState,
        dir: &Directory,
        account: &Account,
        names: &[&str],
    ) -> Result<Issued, Stop> {
        let hostname = first(names);
        // The budget: one tenant must not spend the account's orders for everyone.
        let workspace = repo::acme::workspace_of(&state.db, hostname).await?;
        self.per_hostname
            .check(&hostname.to_owned())
            .map_err(|_| Stop::Retry(format!("{ORDERS_PER_HOSTNAME} new orders an hour for this hostname spent")))?;
        if let Some(workspace) = workspace {
            self.per_workspace.check(&workspace).map_err(|_| {
                Stop::Retry(format!("{ORDERS_PER_WORKSPACE} new orders an hour for workspace {workspace} spent"))
            })?;
        }
        let payload = order_of(names, dir.short_lived);
        let answer = self.post(state, dir, &dir.new_order, Some(&payload), &Signer::Kid(account)).await?;
        let order_url = answer.header("location").ok_or_else(|| Stop::Retry("the order has no URL".into()))?.to_owned();
        let order = ok_json(&answer)?;
        let finalize_url = order["finalize"].as_str().ok_or_else(|| Stop::Retry("the order has no finalize".into()))?;
        let authorizations = order["authorizations"].as_array().into_iter().flatten().filter_map(Value::as_str);
        let asked: Vec<_> = authorizations.map(|url| self.challenge(state, dir, account, names, url)).collect();
        let challenges: Vec<Value> = at_once(asked).await?.into_iter().flatten().collect();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| Stop::Retry(format!("certificate key: {e}")))?;
        let sealed = state.keyring.seal(key.serialize_pem().as_bytes(), Aad::AcmeOrderKey { hostname })?;
        let challenges = Value::Array(challenges);
        repo::acme::put_order(
            &state.db,
            &repo::acme::NewOrder {
                hostname,
                directory_url: &self.directory_url,
                order_url: &order_url,
                finalize_url,
                challenges: &challenges,
                key_key_id: &sealed.key_id,
                key_sealed: &sealed.blob,
            },
        )
        .await?;
        if challenges.as_array().is_some_and(Vec::is_empty) {
            // Every authorization is valid already: nothing to answer.
            repo::acme::set_answered(&state.db, hostname).await?;
        }
        tracing::info!(hostname, names = names.len(), "ACME order made");
        Ok(Issued::Pending(published(&challenges, hostname)))
    }

    /// What the CA wants to see under one of the names; nothing when it still knows it from an order before.
    async fn challenge(
        &self,
        state: &AppState,
        dir: &Directory,
        account: &Account,
        names: &[&str],
        authorization: &str,
    ) -> Result<Option<Value>, Stop> {
        let mut answer = self.post(state, dir, authorization, None, &Signer::Kid(account)).await;
        if matches!(answer, Err(Stop::Retry(_))) {
            // One that gets lost would cost an order for all of them, of which there are few an hour.
            answer = self.post(state, dir, authorization, None, &Signer::Kid(account)).await;
        }
        let a = ok_json(&answer?)?;
        if a["status"] == "valid" {
            return Ok(None);
        }
        let http01 = a["challenges"].as_array().into_iter().flatten().find(|c| c["type"] == "http-01");
        let (Some(url), Some(token)) =
            (http01.and_then(|c| c["url"].as_str()), http01.and_then(|c| c["token"].as_str()))
        else {
            return Err(Stop::Failed("acme_failed", "the CA offered no http-01 challenge".to_owned()));
        };
        let of = a["identifier"]["value"].as_str().filter(|name| names.contains(name));
        Ok(Some(json!({
            "hostname": of.unwrap_or_else(|| first(names)),
            "url": url,
            "token": token,
            "key_authorization": format!("{token}.{}", account.thumbprint),
        })))
    }

    /// The reason and the CA's words for an invalid order: the first failed challenge's error.
    async fn failure(
        &self,
        state: &AppState,
        dir: &Directory,
        account: &Account,
        order: &Value,
    ) -> (&'static str, String) {
        let mut found = order.get("error").map(|e| (e["type"].as_str().unwrap_or_default().to_owned(), detail_of(e)));
        for authz in order["authorizations"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            let Ok(answer) = self.post(state, dir, authz, None, &Signer::Kid(account)).await else { continue };
            let Some(a) = answer.json() else { continue };
            if let Some(e) = a["challenges"].as_array().into_iter().flatten().find_map(|c| c.get("error")) {
                found = Some((e["type"].as_str().unwrap_or_default().to_owned(), detail_of(e)));
                break;
            }
        }
        let (kind, detail) = found.unwrap_or_else(|| (String::new(), "the CA marked the order invalid".to_owned()));
        (if kind.ends_with(":caa") { "caa_forbids" } else { "acme_failed" }, detail)
    }

    async fn issued(&self, state: &AppState, names: &[&str]) -> Issued {
        let hostname = first(names);
        match self.step(state, names).await {
            Ok(issued) => issued,
            Err(Stop::Failed(reason, detail)) => {
                // The next check starts a new order.
                let _ = repo::acme::delete_order(&state.db, hostname).await;
                Issued::Failed(reason, detail)
            }
            Err(Stop::Limited(detail)) => Issued::Limited(detail),
            Err(Stop::Retry(why)) => {
                tracing::warn!(hostname, reason = %why, "ACME step failed; tried again at the next check");
                match repo::acme::order(&state.db, hostname).await {
                    Ok(Some(o)) => Issued::Pending(published(&o.challenges, hostname)),
                    _ => Issued::Later,
                }
            }
        }
    }
}

/// What the order goes by.
fn first<'a>(names: &[&'a str]) -> &'a str {
    names.first().copied().unwrap_or_default()
}

/// All of these, some of them at the same time; the answers come in the order of the requests.
async fn at_once<T>(requests: Vec<impl Future<Output = Result<T, Stop>>>) -> Result<Vec<T>, Stop> {
    stream::iter(requests).buffered(AT_ONCE).try_collect().await
}

impl Issuer for AcmeIssuer {
    fn issue<'a>(&'a self, state: &'a AppState, hostname: &'a str) -> BoxFut<'a, Issued> {
        Box::pin(async move { self.issued(state, &[hostname]).await })
    }

    fn issue_for_all<'a>(&'a self, state: &'a AppState, names: &'a [String]) -> BoxFut<'a, Issued> {
        Box::pin(async move {
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            self.issued(state, &names).await
        })
    }

    fn revoke<'a>(&'a self, state: &'a AppState, chain_pem: &'a str) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let done: Result<(), Stop> = async {
                let dir = self.directory(state).await?;
                let account = self.account(state, &dir).await?;
                let leaf = first_certificate(chain_pem)?;
                let payload = json!({ "certificate": BASE64URL_NOPAD.encode(&leaf) });
                self.post(state, &dir, &dir.revoke_cert, Some(&payload), &Signer::Kid(&account)).await?;
                Ok(())
            }
            .await;
            if let Err(Stop::Retry(e) | Stop::Failed(_, e) | Stop::Limited(e)) = done {
                tracing::warn!(reason = %e, "revoking a certificate failed");
            }
        })
    }
}

fn key_of(pkcs8: &[u8]) -> Result<EcdsaKeyPair, String> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &SystemRandom::new())
        .map_err(|_| "the account key does not load".to_owned())
}

fn account_of(url: String, pkcs8: &[u8]) -> Result<Account, String> {
    let key = key_of(pkcs8)?;
    let thumbprint = thumbprint(&key);
    Ok(Account { url, key, thumbprint })
}

/// The public key as a JWK: `x` and `y` of the uncompressed point (`04 || x || y`).
fn jwk(key: &EcdsaKeyPair) -> Value {
    let point = key.public_key().as_ref();
    json!({
        "crv": "P-256",
        "kty": "EC",
        "x": BASE64URL_NOPAD.encode(&point[1..33]),
        "y": BASE64URL_NOPAD.encode(&point[33..65]),
    })
}

/// RFC 7638: SHA-256 of the required members in lexicographic order, no whitespace.
fn thumbprint(key: &EcdsaKeyPair) -> String {
    let j = jwk(key);
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        j["x"].as_str().unwrap_or_default(),
        j["y"].as_str().unwrap_or_default()
    );
    BASE64URL_NOPAD.encode(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref())
}

/// A flattened JWS (RFC 8555 §6.2) with ES256.
fn jws(signer: &Signer<'_>, nonce: &str, url: &str, payload: Option<&Value>) -> Result<String, String> {
    let (key, mut protected) = match signer {
        Signer::Jwk(key) => (*key, json!({ "jwk": jwk(key) })),
        Signer::Kid(account) => (&account.key, json!({ "kid": account.url })),
    };
    protected["alg"] = json!("ES256");
    protected["nonce"] = json!(nonce);
    protected["url"] = json!(url);
    let protected = BASE64URL_NOPAD.encode(protected.to_string().as_bytes());
    let payload = payload.map(|p| BASE64URL_NOPAD.encode(p.to_string().as_bytes())).unwrap_or_default();
    let signature = key
        .sign(&SystemRandom::new(), format!("{protected}.{payload}").as_bytes())
        .map_err(|_| "signing failed".to_owned())?;
    Ok(json!({ "protected": protected, "payload": payload, "signature": BASE64URL_NOPAD.encode(signature.as_ref()) })
        .to_string())
}

fn ok_json(answer: &Response) -> Result<Value, String> {
    if !answer.status.is_success() {
        let (_, detail) = problem(answer);
        return Err(format!("the CA answered {}: {detail}", answer.status.as_u16()));
    }
    answer.json().ok_or_else(|| "the CA did not answer JSON".to_owned())
}

/// The type and detail of an RFC 7807 problem document.
fn problem(answer: &Response) -> (String, String) {
    let body = answer.json().unwrap_or(Value::Null);
    (body["type"].as_str().unwrap_or_default().to_owned(), detail_of(&body))
}

fn detail_of(error: &Value) -> String {
    let text = error["detail"].as_str().unwrap_or("no detail").replace(char::is_control, " ");
    text.chars().take(DETAIL_MAX).collect()
}

/// What the routers serve: token and key authorization, and for which name (an order that an older version has made
/// has one, which it goes by).
fn published(challenges: &Value, hostname: &str) -> Vec<Challenge> {
    challenges
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| {
            Some(Challenge {
                hostname: c["hostname"].as_str().unwrap_or(hostname).to_owned(),
                token: c["token"].as_str()?.to_owned(),
                key_authorization: c["key_authorization"].as_str()?.to_owned(),
            })
        })
        .collect()
}

/// A new order for the names of one certificate, or for the address of a server without a domain (RFC 8738).
fn order_of(names: &[&str], short_lived: bool) -> Value {
    let identifier = |name: &&str| {
        let kind = if super::hostnames::is_address(name) { "ip" } else { "dns" };
        json!({ "type": kind, "value": name })
    };
    let mut order = json!({ "identifiers": names.iter().map(identifier).collect::<Vec<_>>() });
    if short_lived && names.iter().any(|name| super::hostnames::is_address(name)) {
        order["profile"] = json!(SHORT_LIVED);
    }
    order
}

/// Whether a `rateLimited` answer is about one name (the certificates of its registered domain or of
/// the same names again, its failed tries) and not about the account: the other names go on.
fn limits_one_name(detail: &str) -> bool {
    detail.contains("already issued for") || detail.contains("too many failed authorizations")
}

fn csr(names: &[&str], key_pem: &str) -> Result<Vec<u8>, String> {
    let key = rcgen::KeyPair::from_pem(key_pem).map_err(|e| format!("certificate key: {e}"))?;
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let mut params = rcgen::CertificateParams::new(names).map_err(|e| format!("CSR: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let request = params.serialize_request(&key).map_err(|e| format!("CSR: {e}"))?;
    Ok(request.der().to_vec())
}

fn first_certificate(chain_pem: &str) -> Result<Vec<u8>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()
        .ok_or("the chain holds no certificate")?
        .map_err(|e| format!("the chain: {e}"))?;
    Ok(leaf.to_vec())
}

/// `Retry-After` in seconds (an HTTP date is not used by ACME CAs in practice).
fn retry_after(answer: &Response) -> Option<Duration> {
    answer.header("retry-after").and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs)
}

/// The order passed its `expires` (the CA marks it invalid then).
fn expired(order: &Value) -> bool {
    order["expires"]
        .as_str()
        .and_then(|t| OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok())
        .is_some_and(|at| at <= OffsetDateTime::now_utc())
}

fn not_after(chain_pem: &str) -> Result<OffsetDateTime, String> {
    let leaf = first_certificate(chain_pem)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(&leaf).map_err(|e| format!("the certificate: {e}"))?;
    Ok(parsed.validity().not_after.to_datetime())
}

/// The issuer to put in place at start, if `ACME_DIRECTORY_URL` is set.
pub fn install(state: &AppState) -> Result<(), String> {
    if let Some(issuer) = AcmeIssuer::from_config(&state.config.compute)? {
        state.compute.domains.set_issuer(Arc::new(issuer));
        tracing::info!(directory = ?state.config.compute.acme_directory_url, "ACME issuer in place");
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn key() -> EcdsaKeyPair {
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new()).unwrap();
        key_of(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn the_jws_verifies_with_the_jwk_and_carries_nonce_and_url() {
        let key = key();
        let body: Value = serde_json::from_str(
            &jws(&Signer::Jwk(&key), "n0nce", "https://ca.example/new-acct", Some(&json!({ "a": 1 }))).unwrap(),
        )
        .unwrap();
        let protected: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(body["protected"].as_str().unwrap().as_bytes()).unwrap())
                .unwrap();
        assert_eq!(
            (protected["alg"].as_str(), protected["nonce"].as_str(), protected["url"].as_str()),
            (Some("ES256"), Some("n0nce"), Some("https://ca.example/new-acct"))
        );
        assert_eq!(protected["jwk"], jwk(&key));
        let signed = format!("{}.{}", body["protected"].as_str().unwrap(), body["payload"].as_str().unwrap());
        let signature = BASE64URL_NOPAD.decode(body["signature"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(signature.len(), 64, "ES256 is r || s");
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, key.public_key().as_ref())
            .verify(signed.as_bytes(), &signature)
            .expect("the signature verifies");
    }

    #[test]
    fn a_post_as_get_has_an_empty_payload_and_a_kid() {
        let account = Account { url: "https://ca.example/acct/1".into(), key: key(), thumbprint: String::new() };
        let body: Value =
            serde_json::from_str(&jws(&Signer::Kid(&account), "n", "https://ca.example/order/1", None).unwrap())
                .unwrap();
        assert_eq!(body["payload"], "");
        let protected: Value =
            serde_json::from_slice(&BASE64URL_NOPAD.decode(body["protected"].as_str().unwrap().as_bytes()).unwrap())
                .unwrap();
        assert_eq!(protected["kid"], "https://ca.example/acct/1");
        assert!(protected.get("jwk").is_none());
    }

    #[test]
    fn the_thumbprint_is_sha256_of_the_canonical_jwk() {
        let key = key();
        let j = jwk(&key);
        let canonical = format!(
            "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{}\",\"y\":\"{}\"}}",
            j["x"].as_str().unwrap(),
            j["y"].as_str().unwrap()
        );
        let expected =
            BASE64URL_NOPAD.encode(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref());
        assert_eq!(thumbprint(&key), expected);
        assert_eq!(thumbprint(&key).len(), 43);
    }

    #[test]
    fn the_csr_names_the_hostnames_and_the_order_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let der = csr(&["shop.example.com", "www.example.com"], &key.serialize_pem()).unwrap();
        use x509_parser::prelude::FromDer;
        let (_, parsed) = x509_parser::certification_request::X509CertificationRequest::from_der(&der).unwrap();
        parsed.verify_signature().expect("self-signed by the order key");
        let names: Vec<String> = parsed
            .requested_extensions()
            .into_iter()
            .flatten()
            .filter_map(|e| match e {
                x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| san.general_names.iter())
            .filter_map(|n| match n {
                x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(names, ["shop.example.com", "www.example.com"]);
        assert_eq!(
            parsed.certification_request_info.subject_pki.subject_public_key.data.as_ref(),
            key.public_key_raw()
        );
    }

    #[test]
    fn an_order_has_names_or_an_address() {
        let of = |name: &str| json!({ "type": "dns", "value": name });
        assert_eq!(order_of(&["shop.example.com"], true), json!({ "identifiers": [of("shop.example.com")] }));
        assert_eq!(
            order_of(&["shop.example.com", "www.example.com"], true),
            json!({ "identifiers": [of("shop.example.com"), of("www.example.com")] })
        );
        let address = json!([{ "type": "ip", "value": "203.0.113.5" }]);
        assert_eq!(order_of(&["203.0.113.5"], true), json!({ "identifiers": address, "profile": "shortlived" }));
        assert_eq!(order_of(&["203.0.113.5"], false), json!({ "identifiers": address }));
    }

    #[test]
    fn a_challenge_belongs_to_a_name() {
        let of = |hostname: Option<&str>| {
            let mut c = json!({ "url": "https://ca.example/1", "token": "t", "key_authorization": "t.thumb" });
            if let Some(hostname) = hostname {
                c["hostname"] = json!(hostname);
            }
            c
        };
        // The second is one of an older version, whose orders have one name.
        let published = published(&json!([of(Some("www.example.com")), of(None)]), "shop.example.com");
        let names: Vec<&str> = published.iter().map(|c| c.hostname.as_str()).collect();
        assert_eq!(names, ["www.example.com", "shop.example.com"]);
    }

    #[test]
    fn a_limit_of_one_name_is_told_from_the_accounts() {
        for one in [
            "too many certificates (250000) already issued for \"nip.io\" in the last 168h0m0s, retry after 2026-12-24",
            "too many certificates (5) already issued for this exact set of identifiers in the last 168h0m0s",
            "too many failed authorizations (5) for \"shop.example.com\" in the last 1h0m0s",
        ] {
            assert!(limits_one_name(one), "{one}");
        }
        for all in ["too many new orders (300) from this account in the last 3h0m0s", "Service busy; retry later."] {
            assert!(!limits_one_name(all), "{all}");
        }
    }

    #[test]
    fn problem_details_are_bounded_and_single_line() {
        let long = "x".repeat(900);
        assert_eq!(detail_of(&json!({ "detail": format!("a\nb {long}") })).len(), DETAIL_MAX);
        assert!(!detail_of(&json!({ "detail": "a\r\nb" })).contains('\n'));
    }
}
