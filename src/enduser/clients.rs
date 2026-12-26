//! OIDC clients (auth.md "The auth runtime", Clients): every project is one
//! client, `client_id` = `Project.ref`. Redirect URIs are exact matches of
//! what the project registered, plus `…/auth/callback` on every default
//! hostname and active custom domain of the project's services; the root of
//! the same hostnames is a logout URI. No wildcards. The hostname decides
//! which environment a redirect URI belongs to, also when it is registered
//! by hand: whoever answers there gets the codes.

use std::sync::Arc;

use uuid::Uuid;

use crate::compute::hostnames;
use crate::domain::EnvironmentKind;
use crate::enduser::not_me::App;
use crate::error::AppResult;
use crate::names::Names;
use crate::repo;
use crate::repo::enduser::ProjectAuthRow;
use crate::service::enduser_auth::{Branding, Methods};
use crate::state::AppState;

pub const URI_MAX: usize = 500;
/// Path of the automatic redirect URI on a project's own hostnames.
pub const CALLBACK_PATH: &str = "/auth/callback";

/// An environment of the project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub environment_id: Uuid,
    pub name: String,
    pub kind: EnvironmentKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutoUri {
    pub uri: String,
    /// The environment whose hostname it is on.
    pub place: Place,
}

#[derive(Clone, Debug, Default)]
pub struct Automatic {
    /// The project's hostnames, each with the environment that answers there.
    pub hosts: Vec<(String, Place)>,
    pub redirect: Vec<AutoUri>,
    pub logout: Vec<AutoUri>,
}

impl Automatic {
    /// The hostnames of production.
    pub fn production(&self) -> impl Iterator<Item = &str> {
        let production = |(_, place): &&(String, Place)| place.kind == EnvironmentKind::Production;
        self.hosts.iter().filter(production).map(|(host, _)| host.as_str())
    }
}

/// What a project may register by hand: `https` URLs, `http` on loopback
/// (development), and private-use schemes of native apps (`com.example.app:/cb`,
/// RFC 8252). No fragment, no credentials, no wildcard, no whitespace.
pub fn is_registrable_uri(value: &str) -> bool {
    if value.is_empty()
        || value.len() > URI_MAX
        || value.contains(['*', '#', '\\'])
        || value.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else { return false };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return false;
    }
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => match url.host() {
            Some(url::Host::Domain(name)) => name == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        // Reverse-domain schemes only: never `javascript:`, `data:`, `file:`.
        scheme => scheme.contains('.') && url.host_str().is_none(),
    }
}

/// `http` on a loopback address (a developer's machine).
fn is_loopback(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else { return false };
    url.scheme() == "http"
        && match url.host() {
            Some(url::Host::Domain(name)) => name == "localhost",
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        }
}

/// The automatic URIs of a project, from its services' hostnames: the callback on each, and
/// under the path of every service mounted on it (a Hono API at `/api`: `…/api/auth/callback`).
pub async fn automatic_uris(state: &AppState, row: &ProjectAuthRow) -> AppResult<Automatic> {
    let mut out = Automatic::default();
    let mut add = |host: &str, place: Place, mounts: &[String]| {
        let base = state.config.edge_url(host);
        out.hosts.push((host.to_owned(), place.clone()));
        out.redirect.push(AutoUri { uri: format!("{base}{CALLBACK_PATH}"), place: place.clone() });
        for path in mounts {
            out.redirect.push(AutoUri { uri: format!("{base}{path}{CALLBACK_PATH}"), place: place.clone() });
        }
        out.logout.push(AutoUri { uri: format!("{base}/"), place });
    };
    if let Some(apps_domain) = state.config.compute.apps_domain.as_deref() {
        for service in repo::enduser::service_hosts(&state.db, row.project_id).await? {
            let Some(kind) = EnvironmentKind::parse(&service.environment_kind) else { continue };
            let host = hostnames::hostname(&service.label, apps_domain);
            let place = Place { environment_id: service.environment_id, name: service.environment_name, kind };
            add(&host, place, &service.mount_paths);
        }
    }
    for domain in repo::enduser::custom_hosts(&state.db, row.project_id).await? {
        if let Some(kind) = EnvironmentKind::parse(&domain.environment_kind) {
            let place = Place { environment_id: domain.environment_id, name: domain.environment_name, kind };
            add(&domain.hostname, place, &domain.mount_paths);
        }
    }
    Ok(out)
}

/// A client as the runtime uses it.
#[derive(Debug)]
pub struct Client {
    pub row: ProjectAuthRow,
    pub automatic: Automatic,
    pub branding: Branding,
    /// Of a server whose names changed: each former set with the present one.
    renamed: Vec<(Names, Names)>,
}

impl Client {
    pub fn id(&self) -> &str {
        &self.row.project_ref
    }

    /// As the mails have it.
    pub fn app(&self) -> App<'_> {
        App { project: self.row.project_id, label: &self.row.api_label, name: &self.branding.app_name }
    }

    /// What a URI on a former name of this server is now. An app that has not started again since
    /// the names changed, or that has its address in its code, still says a former one.
    fn now(&self, uri: &str) -> Option<String> {
        self.renamed.iter().find_map(|(was, now)| was.url_among(now, uri))
    }

    /// Whether a URI of the client's is `uri`.
    fn is(&self, uri: &str) -> impl Fn(&str) -> bool {
        let now = self.now(uri);
        move |ours| ours == uri || now.as_deref() == Some(ours)
    }

    /// The environment that answers at the hostname of a URI, whatever its
    /// port and path; `None` when it is not one of the project's.
    fn place_at(&self, uri: &str) -> Option<&Place> {
        let url = url::Url::parse(self.now(uri).as_deref().unwrap_or(uri)).ok()?;
        let host = url.host_str()?.trim_end_matches('.');
        self.automatic.hosts.iter().find(|(ours, _)| ours == host).map(|(_, place)| place)
    }

    /// The preview whose hostname a redirect URI is on, one registered by
    /// hand too; `Some(None)` for any other of the client's, which is
    /// production's. `None` when it is not one of the client's.
    pub fn redirect_preview(&self, uri: &str) -> Option<Option<&Place>> {
        let is = self.is(uri);
        let place = match self.automatic.redirect.iter().find(|a| is(&a.uri)) {
            Some(auto) => Some(&auto.place),
            None if self.row.redirect_uris.iter().any(|r| is(r)) => self.place_at(uri),
            None => return None,
        };
        Some(place.filter(|place| place.kind == EnvironmentKind::Preview))
    }

    /// The environment kind a redirect URI belongs to, when it is one of the
    /// client's.
    pub fn redirect_env(&self, uri: &str) -> Option<EnvironmentKind> {
        self.redirect_preview(uri).map(|preview| match preview {
            Some(_) => EnvironmentKind::Preview,
            None => EnvironmentKind::Production,
        })
    }

    /// Whether a redirect URI belongs to the environment an API host's path
    /// named: a preview takes the URIs on its own hostnames, production every
    /// other. `http` on loopback, registered by hand, is a developer's machine
    /// and works everywhere.
    pub fn redirect_in(&self, uri: &str, preview: Option<Uuid>) -> bool {
        self.redirect_preview(uri).is_some_and(|place| {
            place.map(|place| place.environment_id) == preview || (preview.is_some() && is_loopback(uri))
        })
    }

    pub fn logout_allowed(&self, uri: &str) -> bool {
        let is = self.is(uri);
        self.automatic.logout.iter().any(|a| is(&a.uri)) || self.row.post_logout_redirect_uris.iter().any(|r| is(r))
    }

    /// The methods this project shows.
    pub fn methods(&self, workspace: Methods) -> Methods {
        workspace.without(&self.row.disabled_methods)
    }
}

/// The client `client_id` of a workspace, cached for a few seconds.
pub async fn find(state: &AppState, workspace_id: Uuid, client_id: &str) -> AppResult<Option<Arc<Client>>> {
    // A project ref is 10 characters `[a-z0-9]`; anything else names nothing.
    if client_id.len() > 32 || !client_id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) {
        return Ok(None);
    }
    let key = (workspace_id, client_id.to_owned());
    if let Some(cached) = state.enduser.clients.get(&key) {
        return Ok(cached);
    }
    let epoch = state.enduser.clients.epoch();
    let found = match repo::enduser::client(&state.db, workspace_id, client_id).await? {
        Some(row) => {
            let automatic = automatic_uris(state, &row).await?;
            let branding = Branding::of(&row);
            let renamed = Names::of(&state.config)
                .map(|now| state.config.former().map(|was| (was.clone(), now.clone())).collect())
                .unwrap_or_default();
            Some(Arc::new(Client { row, automatic, branding, renamed }))
        }
        None => None,
    };
    state.enduser.clients.insert_if_epoch(epoch, key, found.clone());
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_uris() {
        for ok in [
            "https://app.example.com/auth/callback",
            "https://app.example.com:8443/cb?x=1",
            "http://localhost:3000/auth/callback",
            "http://127.0.0.1/cb",
            "http://[::1]:5173/cb",
            "com.example.app:/oauth2redirect",
        ] {
            assert!(is_registrable_uri(ok), "{ok}");
        }
        for bad in [
            "",
            "http://app.example.com/cb",
            "https://*.example.com/cb",
            "https://app.example.com/cb#frag",
            "https://user:pw@app.example.com/cb",
            "https://user@app.example.com/cb",
            "javascript:alert(1)",
            "data:text/html,x",
            "file:///etc/passwd",
            "/relative",
            "https://app.example.com/a b",
            "https://app.example.com/cb\n",
            "http://localhost.evil.test/cb",
            "http://10.0.0.1/cb",
            "myapp://callback",
        ] {
            assert!(!is_registrable_uri(bad), "{bad}");
        }
        assert!(!is_registrable_uri(&format!("https://a.example/{}", "x".repeat(URI_MAX))));
    }
}
