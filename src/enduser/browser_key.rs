//! A secret key that came from a browser (auth.md "The project's API
//! host"): whoever finds it in a page's source holds it, so the call is
//! refused and the workspace's admins are told. One in a header is found
//! before a route is chosen ([`sent`]), one in HTTP Basic or in a form by
//! the token endpoint.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};

use http::HeaderMap;
use http::header::{AUTHORIZATION, ORIGIN};
use http::request::Parts;
use serde_json::json;
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::crypto::looks_like_secret_key;
use crate::enduser::limits::address_key;
use crate::enduser::{ApiHost, api as secret_keys, pages};
use crate::repo::enduser::SecretKeyOwner;
use crate::state::AppState;

/// Whether a page in a browser sent the request: its `fetch` and its forms
/// carry one of these headers, a server's call neither.
pub fn from_browser(headers: &HeaderMap) -> bool {
    headers.contains_key(ORIGIN) || headers.contains_key("sec-fetch-site")
}

/// Whether a page in a browser sent a secret key as `apikey` or in
/// `Authorization`. The caller then refuses the request, whatever it is for,
/// and the admins are told ([`tell`]).
pub fn sent(state: &AppState, api: &ApiHost, parts: &Parts) -> bool {
    if !from_browser(&parts.headers) {
        return false;
    }
    let last_word = |name| parts.headers.get(name)?.to_str().ok()?.split_whitespace().next_back();
    let keys = [last_word("apikey"), last_word(AUTHORIZATION.as_str())];
    let mut found = false;
    for key in keys.into_iter().flatten().filter(|key| looks_like_secret_key(key)) {
        tell(state, api, key, address_key(crate::http::extract::client_ip(parts, state)));
        found = true;
    }
    found
}

/// The day a workspace's admins were last told that a key came from a
/// browser.
static TOLD: LazyLock<Mutex<HashMap<Uuid, i64>>> = LazyLock::new(Mutex::default);
/// Checks of keys sent from a browser running at once; more are dropped.
static CHECKING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(4)));

/// After a browser's call to a project's API host: when what it sent is a
/// secret key of this project (any environment's, looked up like any other
/// key), the workspace's admins are told, at most once a day: an audit
/// event, and a mail from the instance's sender naming the project and the
/// environment. Anything else (no key, a made-up one, another project's)
/// tells nobody, so nobody can raise the alarm without the key. Nothing of
/// the key is written, and the call waits for none of it: its refusal is
/// the caller's.
pub fn tell(state: &AppState, api: &ApiHost, credential: &str, ip: IpAddr) {
    if !looks_like_secret_key(credential) {
        return;
    }
    let (project, workspace_id) = (api.project.project_id, api.project.tenant.workspace_id);
    if TOLD.lock().is_ok_and(|told| told.get(&workspace_id) == Some(&today())) {
        return;
    }
    let Ok(permit) = CHECKING.clone().try_acquire_owned() else { return };
    let (state, credential) = (state.clone(), credential.to_owned());
    tokio::spawn(async move {
        let _permit = permit;
        let owner = if state.enduser.limits.token_blocked(ip) {
            secret_keys::owner_at_blocked(&state, &credential).await
        } else {
            let found = secret_keys::key_owner(&state, &credential).await;
            if matches!(found, Ok(None)) {
                state.enduser.limits.token_failed(ip);
            }
            found
        };
        let Ok(Some(owner)) = owner else { return };
        if owner.project_id != project || owner.workspace_id != workspace_id {
            return;
        }
        if first_today(workspace_id) {
            tell_admins(&state, &owner).await;
        }
    });
}

/// The same where it is known already whose key it is, and that it was sent to its own address.
pub fn tell_of(state: &AppState, owner: Arc<SecretKeyOwner>) {
    if first_today(owner.workspace_id) {
        let state = state.clone();
        tokio::spawn(async move { tell_admins(&state, &owner).await });
    }
}

fn today() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp() / 86_400
}

/// Notes that a workspace's admins are told today, unless they were already.
fn first_today(workspace_id: Uuid) -> bool {
    let day = today();
    TOLD.lock().is_ok_and(|mut told| {
        told.retain(|_, d| *d == day);
        told.insert(workspace_id, day) != Some(day)
    })
}

async fn tell_admins(state: &AppState, owner: &SecretKeyOwner) {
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
            "A call to the API of {name} came from a web browser with the project's {environment} secret key, \
             so the key is probably in a public page or app. The call was refused."
        ),
        "Rotate that secret key in the dashboard (Project settings, Auth) and keep the new one on your server \
         only."
            .to_owned(),
    ];
    let html = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif\">{}</body></html>",
        paragraphs.iter().map(|p| format!("<p>{}</p>", pages::esc(p))).collect::<String>()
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
