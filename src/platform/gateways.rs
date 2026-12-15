//! The platform's own payment gateways (platform-billing.md "Gateways"): Midtrans and Xendit
//! keys from the environment become connections of the IDR platform billing project, through
//! the console's validated and sealed path. Without keys there is no connection, so the
//! provider and its methods are never offered; manual transfer stays as it is.

use std::collections::BTreeMap;

use crate::billing::model::{Mode, ProviderKind};
use crate::error::AppResult;
use crate::service::AuditCtx;
use crate::service::billing::connections::{self, ConnectionInput};
use crate::state::AppState;

/// A key from the environment. `Debug` never shows it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// `MIDTRANS_SERVER_KEY`, `XENDIT_SECRET_KEY` + `XENDIT_CALLBACK_TOKEN` (each also as
/// `*_FILE`, mode 0600) and `PLATFORM_GATEWAY_MODE` (`test`, the default, or `live`).
#[derive(Clone, Debug)]
pub struct Gateways {
    pub mode: Mode,
    pub midtrans_server_key: Option<Secret>,
    pub xendit: Option<(Secret, Secret)>,
}

impl Default for Gateways {
    fn default() -> Self {
        Self { mode: Mode::Test, midtrans_server_key: None, xendit: None }
    }
}

/// `NAME`, or the file `NAME_FILE` names (refused when group or others may read it).
fn secret(get: &impl Fn(&str) -> Option<String>, name: &str, errors: &mut Vec<String>) -> Option<Secret> {
    let inline = get(name).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
    let file = format!("{name}_FILE");
    let Some(path) = get(&file).filter(|p| !p.trim().is_empty()) else { return inline.map(Secret) };
    if inline.is_some() {
        errors.push(format!("set {name} or {file}, not both"));
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(&path) {
            Ok(meta) if meta.permissions().mode() & 0o077 != 0 => {
                errors.push(format!("{file} must not be readable by group or others (chmod 600)"));
                return None;
            }
            Ok(_) => {}
            Err(_) => {
                errors.push(format!("{file} cannot be read"));
                return None;
            }
        }
    }
    match std::fs::read_to_string(&path) {
        Ok(text) if !text.trim().is_empty() => Some(Secret(text.trim().to_owned())),
        _ => {
            errors.push(format!("{file} cannot be read or is empty"));
            None
        }
    }
}

pub fn parse(get: &impl Fn(&str) -> Option<String>, errors: &mut Vec<String>) -> Gateways {
    let mode = match get("PLATFORM_GATEWAY_MODE").map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        None | Some("" | "test") => Mode::Test,
        Some("live") => Mode::Live,
        Some(_) => {
            errors.push("PLATFORM_GATEWAY_MODE must be test or live".into());
            Mode::Test
        }
    };
    let midtrans_server_key = secret(get, "MIDTRANS_SERVER_KEY", errors);
    let xendit = match (secret(get, "XENDIT_SECRET_KEY", errors), secret(get, "XENDIT_CALLBACK_TOKEN", errors)) {
        (Some(key), Some(token)) => Some((key, token)),
        (None, None) => None,
        _ => {
            errors.push("XENDIT_SECRET_KEY and XENDIT_CALLBACK_TOKEN must be set together".into());
            None
        }
    };
    Gateways { mode, midtrans_server_key, xendit }
}

/// Brings the platform billing project's gateway connections in line with the environment:
/// creates or replaces each configured one whose stored keys differ. Run by the platform's
/// minute job; a provider that refuses the keys is logged and tried again next minute.
pub async fn sync(state: &AppState) -> AppResult<()> {
    let platform = &state.config.platform;
    if !platform.enabled || platform.billing_project_for("IDR").is_none() {
        return Ok(());
    }
    let gateways = &platform.gateways;
    let mut wanted: Vec<(ProviderKind, BTreeMap<String, String>)> = Vec::new();
    if let Some(key) = &gateways.midtrans_server_key {
        wanted.push((ProviderKind::Midtrans, BTreeMap::from([("server_key".to_owned(), key.expose().to_owned())])));
    }
    if let Some((key, token)) = &gateways.xendit {
        wanted.push((
            ProviderKind::Xendit,
            BTreeMap::from([
                ("secret_key".to_owned(), key.expose().to_owned()),
                ("callback_token".to_owned(), token.expose().to_owned()),
            ]),
        ));
    }
    if wanted.is_empty() {
        return Ok(());
    }
    let project = super::prepaid::billing_project(state, "IDR").await?;
    for (kind, credentials) in wanted {
        let existing = crate::repo::billing::lock_connection(
            &state.db,
            project.workspace_id,
            Some(project.id),
            kind.as_str(),
            gateways.mode.as_str(),
        )
        .await?;
        let same = match &existing {
            Some(row) => connections::credentials(state, row).is_ok_and(|stored| stored.0 == credentials),
            None => false,
        };
        if same {
            continue;
        }
        let input = ConnectionInput { methods: None, enabled: Some(true), bank: None, credentials: Some(credentials) };
        match connections::put_in(
            state,
            AuditCtx::system(),
            project.workspace_id,
            Some(project.id),
            kind,
            gateways.mode,
            input,
        )
        .await
        {
            Ok(connection) => tracing::info!(
                provider = kind.as_str(),
                mode = gateways.mode.as_str(),
                notification_url = connection.notification_url.as_deref().unwrap_or(""),
                "platform gateway connected from the environment; paste the notification URL into its dashboard"
            ),
            // The provider's message only: never the keys.
            Err(err) => tracing::warn!(provider = kind.as_str(), error = ?err, "platform gateway keys not accepted"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_come_from_the_environment_and_never_show() {
        let env = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> =
                pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
            move |name: &str| map.get(name).cloned()
        };
        let mut errors = Vec::new();
        let g = parse(
            &env(&[("MIDTRANS_SERVER_KEY", "SB-Mid-server-xyz"), ("PLATFORM_GATEWAY_MODE", "live")]),
            &mut errors,
        );
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            (g.mode, g.midtrans_server_key.as_ref().map(Secret::expose)),
            (Mode::Live, Some("SB-Mid-server-xyz"))
        );
        assert!(!format!("{g:?}").contains("SB-Mid"), "{g:?}");
        parse(&env(&[("XENDIT_SECRET_KEY", "xnd_x")]), &mut errors);
        assert!(errors.iter().any(|e| e.contains("set together")), "{errors:?}");
        let mut errors = Vec::new();
        parse(&env(&[("MIDTRANS_SERVER_KEY", "a"), ("MIDTRANS_SERVER_KEY_FILE", "/nope")]), &mut errors);
        assert!(errors.iter().any(|e| e.contains("not both")), "{errors:?}");
        let mut errors = Vec::new();
        parse(&env(&[("PLATFORM_GATEWAY_MODE", "prod")]), &mut errors);
        assert_eq!(errors.len(), 1);
    }
}
