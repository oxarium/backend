//! `providers` of a workspace's sign-in settings (auth.md "Sign-in providers",
//! "Settings"): a list that the PUT replaces. Google's entry is the old
//! `methods.google` and `google { client_id, client_secret }`; the others are
//! `auth_providers` rows. Secrets are write-only and sealed with the
//! workspace, the provider's key and the field as associated data.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::crypto::Aad;
use crate::enduser::providers::{self, Custom, PRESETS};
use crate::error::{AppResult, FieldError};
use crate::http::first;
use crate::repo::enduser::{ProviderAppRow, ProviderRow, WorkspaceAuthRow};
use crate::state::AppState;

/// The most entries `providers` may have.
pub const MAX_PROVIDERS: usize = 20;

/// Of `providers`, no more than show that there are too many: an entry takes a hundred times what it is long.
pub fn updates<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Vec<ProviderUpdate>>, D::Error> {
    first::list(from, MAX_PROVIDERS)
}

/// Apple's signing key, as the settings send it.
#[derive(Debug, Default, Deserialize)]
pub struct AppleUpdate {
    pub team_id: Option<String>,
    pub key_id: Option<String>,
    /// PEM (PKCS#8, P-256); write-only.
    pub private_key: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct MicrosoftUpdate {
    pub tenant: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ClaimsUpdate {
    pub sub: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<String>,
    pub name: Option<String>,
    pub picture: Option<String>,
}

/// One entry of `providers`.
#[derive(Debug, Default, Deserialize)]
pub struct ProviderUpdate {
    pub key: String,
    #[serde(default)]
    pub enabled: bool,
    pub client_id: Option<String>,
    /// Write-only; left out, the stored one is kept.
    pub client_secret: Option<String>,
    pub apple: Option<AppleUpdate>,
    pub microsoft: Option<MicrosoftUpdate>,
    // A custom record's fields.
    pub name: Option<String>,
    pub kind: Option<String>,
    pub issuer: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub claims: Option<ClaimsUpdate>,
    pub email_trust: Option<String>,
    // What an app may ask (auth.md "Phase A provider calls (A6)").
    pub extra_client_ids: Option<Vec<String>>,
    pub id_token_without_nonce: Option<bool>,
    pub app_scopes: Option<Vec<String>>,
    pub app_tokens: Option<bool>,
}

/// The most client ids of an app's own (`extra_client_ids`).
const MAX_EXTRA_CLIENT_IDS: usize = 10;
/// The most scopes an app may add (`app_scopes`).
const MAX_APP_SCOPES: usize = 20;

/// An entry's [`ProviderAppRow`]; `oidc`: whether the provider is of kind
/// `oidc`, which ID tokens need.
fn app_row(key: &str, entry: &ProviderUpdate, oidc: bool, err: &mut dyn FnMut(&str, &'static str)) -> ProviderAppRow {
    let list = |values: Option<&Vec<String>>, field: &str, max: usize, err: &mut dyn FnMut(&str, &'static str)| {
        let values = values.cloned().unwrap_or_default();
        let mut seen = HashSet::new();
        let bad = values.iter().any(|v| {
            v.is_empty()
                || v.len() > 200
                || v.chars().any(|c| c.is_control() || c.is_whitespace())
                || !seen.insert(v.as_str())
        });
        if values.len() > max {
            err(field, "too_many");
        } else if bad {
            err(field, "invalid_format");
        }
        values
    };
    let row = ProviderAppRow {
        key: key.to_owned(),
        extra_client_ids: list(entry.extra_client_ids.as_ref(), "extra_client_ids", MAX_EXTRA_CLIENT_IDS, &mut *err),
        id_token_without_nonce: entry.id_token_without_nonce.unwrap_or(false),
        app_scopes: list(entry.app_scopes.as_ref(), "app_scopes", MAX_APP_SCOPES, &mut *err),
        app_tokens: entry.app_tokens.unwrap_or(false),
    };
    // ID tokens come only from a provider of kind oidc.
    if !oidc && !row.extra_client_ids.is_empty() {
        err("extra_client_ids", "invalid_format");
    }
    if !oidc && row.id_token_without_nonce {
        err("id_token_without_nonce", "invalid_format");
    }
    row
}

/// Google's entry of the list, for the old fields.
#[derive(Debug, PartialEq, Eq)]
pub struct GoogleEntry {
    pub enabled: bool,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

/// A secret to seal: the row's index, the field and the value.
#[derive(Debug)]
pub struct NewSecret {
    pub row: usize,
    pub field: Field,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    ClientSecret,
    ApplePrivateKey,
}

impl Field {
    fn name(self) -> &'static str {
        match self {
            Self::ClientSecret => "client_secret",
            Self::ApplePrivateKey => "private_key",
        }
    }
}

/// The list, checked: rows to store (secrets still to seal), and Google's entry.
#[derive(Debug, Default)]
pub struct Planned {
    pub rows: Vec<ProviderRow>,
    pub secrets: Vec<NewSecret>,
    pub google: Option<GoogleEntry>,
    /// What an app may ask of each entry's provider.
    pub apps: Vec<ProviderAppRow>,
}

/// The associated data's name of a provider's secret.
pub fn secret_name(key: &str, field: Field) -> String {
    format!("provider/{key}/{}", field.name())
}

fn text(value: Option<&str>, max: usize) -> Option<Result<String, ()>> {
    value.map(str::trim).map(|v| {
        if v.is_empty() || v.len() > max || v.chars().any(char::is_control) { Err(()) } else { Ok(v.to_owned()) }
    })
}

/// Checks the list against what is stored; `errors` gets every wrong field
/// as `providers[i].<field>`.
pub fn plan(
    workspace_id: Uuid,
    current: &[ProviderRow],
    list: &[ProviderUpdate],
    errors: &mut Vec<FieldError>,
) -> Planned {
    let mut planned = Planned::default();
    if list.len() > MAX_PROVIDERS {
        errors.push(FieldError::new("providers", "too_many"));
        return planned;
    }
    let mut seen = HashSet::new();
    for (i, entry) in list.iter().enumerate() {
        let mut err =
            |field: &str, code: &'static str| errors.push(FieldError::new(format!("providers[{i}].{field}"), code));
        let key = entry.key.trim();
        if !seen.insert(key.to_owned()) {
            err("key", "duplicate");
            continue;
        }
        let client_id = match text(entry.client_id.as_deref(), 200) {
            Some(Ok(id)) => Some(id),
            Some(Err(())) => {
                err("client_id", "invalid_format");
                None
            }
            None => None,
        };
        let secret = match entry.client_secret.as_deref() {
            Some(s) if s.is_empty() || s.len() > 200 || s.chars().any(char::is_control) => {
                err("client_secret", "invalid_format");
                None
            }
            other => other.map(str::to_owned),
        };
        let oidc = match key.strip_prefix("custom-") {
            Some(_) => entry.kind.as_deref() == Some("oidc"),
            None => providers::preset(key).is_some_and(|r| r.kind == providers::Kind::Oidc),
        };
        planned.apps.push(app_row(key, entry, oidc, &mut err));
        if key == "google" {
            planned.google = Some(GoogleEntry { enabled: entry.enabled, client_id, client_secret: secret });
            continue;
        }
        let stored = current.iter().find(|r| r.key == key);
        let mut row = ProviderRow {
            workspace_id,
            key: key.to_owned(),
            enabled: entry.enabled,
            client_id,
            // Kept when left out.
            secret_key_id: stored.and_then(|r| r.secret_key_id.clone()),
            secret_sealed: stored.and_then(|r| r.secret_sealed.clone()),
            ..ProviderRow::default()
        };
        let index = planned.rows.len();
        if let Some(value) = secret {
            planned.secrets.push(NewSecret { row: index, field: Field::ClientSecret, value });
        }
        let has_secret = row.secret_sealed.is_some() || planned.secrets.iter().any(|s| s.row == index);
        if key.starts_with("custom-") {
            let claims = entry.claims.as_ref();
            let custom = Custom {
                key: key.to_owned(),
                name: entry.name.clone().unwrap_or_default(),
                kind: entry.kind.clone().unwrap_or_default(),
                issuer: entry.issuer.clone(),
                authorization_endpoint: entry.authorization_endpoint.clone(),
                token_endpoint: entry.token_endpoint.clone(),
                userinfo_endpoint: entry.userinfo_endpoint.clone(),
                scopes: entry.scopes.clone().unwrap_or_default(),
                sub: claims.and_then(|c| c.sub.clone()).unwrap_or_default(),
                email: claims.and_then(|c| c.email.clone()),
                email_verified: claims.and_then(|c| c.email_verified.clone()),
                name_claim: claims.and_then(|c| c.name.clone()),
                picture: claims.and_then(|c| c.picture.clone()),
                email_trust: entry.email_trust.clone().unwrap_or_default(),
            };
            if let Err(providers::Invalid(field)) = custom.record() {
                err(field, "invalid_format");
                continue;
            }
            // The stored secret goes only where it went before: a custom
            // record whose kind, issuer or token endpoint changes needs its
            // secret again, or whoever may change the settings could send it
            // to an address of their own.
            let moved = stored.and_then(|r| r.custom.as_ref()).is_some_and(|old| {
                old["kind"] != json!(custom.kind)
                    || old["issuer"] != json!(custom.issuer)
                    || old["token_endpoint"] != json!(custom.token_endpoint)
            });
            let new_secret = planned.secrets.iter().any(|s| s.row == index && s.field == Field::ClientSecret);
            if moved && !new_secret {
                row.secret_key_id = None;
                row.secret_sealed = None;
                if stored.is_some_and(|r| r.secret_sealed.is_some()) {
                    err("client_secret", "required");
                }
            }
            row.custom = Some(json!({
                "name": custom.name.trim(), "kind": custom.kind, "issuer": custom.issuer,
                "authorization_endpoint": custom.authorization_endpoint, "token_endpoint": custom.token_endpoint,
                "userinfo_endpoint": custom.userinfo_endpoint, "scopes": custom.scopes,
                "claims": { "sub": custom.sub, "email": custom.email, "email_verified": custom.email_verified,
                            "name": custom.name_claim, "picture": custom.picture },
                "email_trust": custom.email_trust,
            }));
        } else if !PRESETS.contains(&key) {
            err("key", "invalid_format");
            continue;
        }
        if key == "apple" {
            let apple = entry.apple.as_ref();
            let id = |v: Option<&String>| v.map(|v| v.trim().to_owned());
            let upper = |v: &String| v.len() == 10 && v.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            row.apple_team_id = id(apple.and_then(|a| a.team_id.as_ref()));
            row.apple_key_id = id(apple.and_then(|a| a.key_id.as_ref()));
            if row.apple_team_id.as_ref().is_some_and(|v| !upper(v)) {
                err("apple.team_id", "invalid_format");
            }
            if row.apple_key_id.as_ref().is_some_and(|v| !upper(v)) {
                err("apple.key_id", "invalid_format");
            }
            row.apple_private_key_key_id = stored.and_then(|r| r.apple_private_key_key_id.clone());
            row.apple_private_key_sealed = stored.and_then(|r| r.apple_private_key_sealed.clone());
            match apple.and_then(|a| a.private_key.as_deref()) {
                Some(pem) if pem.contains("-----BEGIN PRIVATE KEY-----") && pem.len() <= 4096 => {
                    planned.secrets.push(NewSecret {
                        row: index,
                        field: Field::ApplePrivateKey,
                        value: pem.to_owned(),
                    });
                }
                Some(_) => err("apple.private_key", "invalid_format"),
                None => {}
            }
            let has_key = row.apple_private_key_sealed.is_some()
                || planned.secrets.iter().any(|s| s.row == index && s.field == Field::ApplePrivateKey);
            if row.enabled && (row.apple_team_id.is_none() || row.apple_key_id.is_none() || !has_key) {
                err("apple", "required");
            }
        } else if row.enabled && !has_secret {
            err("client_secret", "required");
        }
        if key == "microsoft" {
            let tenant = entry.microsoft.as_ref().and_then(|m| m.tenant.as_deref()).map(str::trim).unwrap_or("common");
            if tenant.is_empty()
                || tenant.len() > 100
                || !tenant.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')
            {
                err("microsoft.tenant", "invalid_format");
            }
            row.microsoft_tenant = Some(tenant.to_owned());
        }
        if row.enabled && row.client_id.is_none() {
            err("client_id", "required");
        }
        planned.rows.push(row);
    }
    planned
}

/// Seals the planned secrets into their rows.
pub fn seal(state: &AppState, workspace_id: Uuid, planned: &mut Planned) -> AppResult<()> {
    for secret in planned.secrets.drain(..) {
        let Some(row) = planned.rows.get_mut(secret.row) else { continue };
        let name = secret_name(&row.key, secret.field);
        let sealed = state.keyring.seal(secret.value.as_bytes(), Aad::AuthSecret { workspace_id, name: &name })?;
        match secret.field {
            Field::ClientSecret => {
                row.secret_key_id = Some(sealed.key_id);
                row.secret_sealed = Some(sealed.blob);
            }
            Field::ApplePrivateKey => {
                row.apple_private_key_key_id = Some(sealed.key_id);
                row.apple_private_key_sealed = Some(sealed.blob);
            }
        }
    }
    Ok(())
}

/// The list as `GET` shows it: Google first, then the others by key; no
/// secret, `has_*` instead; `redirect_uri` is what to register.
pub fn views(
    pages: Option<&str>,
    google: &WorkspaceAuthRow,
    rows: &[ProviderRow],
    apps: &[ProviderAppRow],
) -> Vec<Value> {
    let mut list = entries(pages, google, rows);
    for view in &mut list {
        let key = view["key"].as_str().unwrap_or_default().to_owned();
        let app = apps.iter().find(|a| a.key == key).cloned().unwrap_or_default();
        view["extra_client_ids"] = json!(app.extra_client_ids);
        view["id_token_without_nonce"] = json!(app.id_token_without_nonce);
        view["app_scopes"] = json!(app.app_scopes);
        view["app_tokens"] = json!(app.app_tokens);
        view["protocol"] = json!(protocol(&key, view.get("kind").and_then(Value::as_str)));
    }
    list
}

/// What a provider speaks, presets too: a preset's own kind, a custom
/// record's `kind`.
fn protocol(key: &str, custom_kind: Option<&str>) -> &'static str {
    let kind = providers::preset(key).map(|p| p.kind);
    match (kind, custom_kind) {
        (Some(providers::Kind::OAuth2), _) | (None, Some("oauth2")) => "oauth2",
        _ => "oidc",
    }
}

fn entries(pages: Option<&str>, google: &WorkspaceAuthRow, rows: &[ProviderRow]) -> Vec<Value> {
    let callback = |key: &str| pages.map(|pages| format!("{pages}/signin/{key}/callback"));
    let mut list = vec![json!({
        "key": "google", "enabled": google.method_google, "client_id": google.google_client_id,
        "has_client_secret": google.google_secret_sealed.is_some(), "redirect_uri": callback("google"),
    })];
    let mut sorted: Vec<&ProviderRow> = rows.iter().collect();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    for row in sorted {
        let mut view = json!({
            "key": row.key, "enabled": row.enabled, "client_id": row.client_id,
            "has_client_secret": row.secret_sealed.is_some(), "redirect_uri": callback(&row.key),
        });
        if row.key == "apple" {
            view["apple"] = json!({ "team_id": row.apple_team_id, "key_id": row.apple_key_id,
                                    "has_private_key": row.apple_private_key_sealed.is_some() });
        }
        if row.key == "microsoft" {
            view["microsoft"] = json!({ "tenant": row.microsoft_tenant });
        }
        if let (Some(custom), Some(map)) = (row.custom.as_ref().and_then(Value::as_object), view.as_object_mut()) {
            for (k, v) in custom {
                map.insert(k.clone(), v.clone());
            }
        }
        list.push(view);
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn custom_entry() -> ProviderUpdate {
        ProviderUpdate {
            key: "custom-acme".into(),
            enabled: false,
            name: Some("Acme".into()),
            kind: Some("oidc".into()),
            issuer: Some("https://id.acme.example".into()),
            scopes: Some(vec!["openid".into()]),
            claims: Some(ClaimsUpdate { sub: Some("/sub".into()), ..Default::default() }),
            email_trust: Some("never".into()),
            ..Default::default()
        }
    }

    fn entry(key: &str) -> ProviderUpdate {
        ProviderUpdate { key: key.to_owned(), enabled: true, client_id: Some("id".into()), ..Default::default() }
    }

    #[test]
    fn every_provider_says_what_it_speaks() {
        for (key, custom, protocol_of) in [
            ("google", None, "oidc"),
            ("apple", None, "oidc"),
            ("microsoft", None, "oidc"),
            ("github", None, "oauth2"),
            ("x", None, "oauth2"),
            ("custom-acme", Some("oidc"), "oidc"),
            ("custom-old", Some("oauth2"), "oauth2"),
        ] {
            assert_eq!(protocol(key, custom), protocol_of, "{key}");
        }
    }

    #[test]
    fn a_list_is_checked_and_secrets_are_kept_when_left_out() {
        let ws = Uuid::nil();
        let stored = ProviderRow {
            key: "github".into(),
            secret_key_id: Some("k1".into()),
            secret_sealed: Some(vec![1]),
            ..Default::default()
        };
        let mut errors = Vec::new();
        let planned = plan(ws, &[stored], &[entry("github"), entry("google")], &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(planned.rows[0].secret_sealed, Some(vec![1]));
        assert_eq!(planned.google.map(|g| g.enabled), Some(true));

        let moved = ProviderRow {
            key: "custom-acme".into(),
            secret_sealed: Some(vec![1]),
            custom: Some(json!({ "kind": "oidc", "issuer": "https://id.acme.example", "token_endpoint": null })),
            ..Default::default()
        };
        let mut acme = custom_entry();
        acme.issuer = Some("https://id.elsewhere.example".into());
        let mut errors = Vec::new();
        let planned = plan(ws, std::slice::from_ref(&moved), &[acme], &mut errors);
        assert!(errors.iter().any(|e| e.field == "providers[0].client_secret"), "{errors:?}");
        assert_eq!(planned.rows[0].secret_sealed, None, "the stored secret does not follow a new issuer");
        let mut errors = Vec::new();
        let planned = plan(ws, &[moved], &[custom_entry()], &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(planned.rows[0].secret_sealed, Some(vec![1]), "the same issuer keeps it");
        let mut errors = Vec::new();
        plan(ws, &[], &(0..21).map(|i| entry(&format!("custom-p{i}"))).collect::<Vec<_>>(), &mut errors);
        assert!(errors.iter().any(|e| e.field == "providers" && e.code == "too_many"), "{errors:?}");

        for (list, field) in [
            (vec![entry("discord")], "providers[0].client_secret"),
            (vec![entry("apple")], "providers[0].apple"),
            (vec![entry("github"), entry("github")], "providers[1].key"),
            (vec![entry("myspace")], "providers[0].key"),
            (vec![entry("custom-acme")], "providers[0].name"),
        ] {
            let mut errors = Vec::new();
            plan(ws, &[], &list, &mut errors);
            assert!(errors.iter().any(|e| e.field == field), "{field}: {errors:?}");
        }
    }
}
