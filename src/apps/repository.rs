//! The compose file in a project's repository (apps.md "A compose file in a repository"): what somebody has said about
//! it, and what a build has found.

use std::collections::BTreeMap;

use oxa_compose::Repository;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::{Aad, Keyring, Sealed};
use crate::error::{AppError, AppResult};
use crate::repo::apps::ProjectCompose;

/// The longest path of a file.
pub const PATH_MAX: usize = 200;

/// What counts for every deployment of the file, whoever makes it. People paste passwords into these, so it is stored
/// sealed and cannot be printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chosen {
    /// Settings that lie over the `oxarium.json` of the repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// Which databases Oxarium provides, by the services' names in the file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed: BTreeMap<String, bool>,
    /// What API tokens gave for production.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending: BTreeMap<String, Pending>,
}

/// A value that an API token gave for production. It counts for the deployments of this token only, and becomes a
/// variable once a person has said yes to one of them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub value: String,
    /// The token.
    pub by: Uuid,
    /// The file names it in what it builds, so the builds of this token see it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub build: bool,
}

impl Chosen {
    /// What waits for the yes to a deployment of this token. `None`: somebody else deploys, or a push does.
    pub fn given_by(&self, token: Option<Uuid>) -> impl Iterator<Item = (&String, &Pending)> {
        self.pending.iter().filter(move |(_, pending)| Some(pending.by) == token)
    }

    pub fn seal(&self, keyring: &Keyring, project_id: Uuid) -> AppResult<Sealed> {
        let mut plain = serde_json::to_vec(self).map_err(AppError::internal)?;
        let sealed = keyring.seal(&plain, Aad::ProjectCompose { project_id });
        plain.fill(0);
        sealed
    }

    pub fn open(keyring: &Keyring, project_id: Uuid, row: &ProjectCompose) -> AppResult<Self> {
        let mut plain = keyring.open(&row.key_id, &row.sealed, Aad::ProjectCompose { project_id })?;
        // What serde says can have a value in it.
        let said = serde_json::from_slice(&plain)
            .map_err(|_| AppError::internal("what was said about a compose file cannot be read"));
        plain.fill(0);
        said
    }

    /// Which databases Oxarium provides, as far as that is still open: where one is (`placed`) it stays.
    pub fn managed_beside<T>(&self, placed: &BTreeMap<String, T>) -> BTreeMap<String, bool> {
        let open = self.managed.iter().filter(|(service, _)| !placed.contains_key(*service));
        open.map(|(service, yes)| (service.clone(), *yes)).collect()
    }

    /// The settings that count: the repository's own ones with these over them.
    pub fn over(&self, own: Option<&str>) -> Option<String> {
        match (own, self.settings.as_deref()) {
            (Some(own), Some(given)) => Some(oxa_compose::overlay(own, given)),
            (own, given) => own.or(given).map(str::to_owned),
        }
    }
}

/// What a build has found, as its builder sends it (`compose.json`).
pub fn read(text: &str) -> AppResult<Repository> {
    // What serde says can have a value in it.
    Repository::read(text).map_err(|_| AppError::internal("the compose file of a build cannot be read"))
}

pub fn seal_found(keyring: &Keyring, deployment_id: Uuid, text: &str) -> AppResult<Sealed> {
    keyring.seal(text.as_bytes(), Aad::FoundCompose { deployment_id })
}

pub fn open_found(keyring: &Keyring, deployment_id: Uuid, sealed: &Sealed) -> AppResult<Repository> {
    let mut plain = keyring.open(&sealed.key_id, &sealed.blob, Aad::FoundCompose { deployment_id })?;
    let found = std::str::from_utf8(&plain).map_err(AppError::internal).and_then(read);
    plain.fill(0);
    found
}

/// Whether a text names a file in a repository, counted from its top: `docker/compose.yaml`.
pub fn is_path(file: &str) -> bool {
    let is_name = |part: &str| !matches!(part, "" | "." | "..");
    file.len() <= PATH_MAX && !file.contains(|c: char| c.is_control() || c == '\\') && file.split('/').all(is_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::KeyMaterial;

    fn ring() -> Keyring {
        Keyring::new(&KeyMaterial { id: "k1".into(), key: [7; 32] }, &[])
    }

    #[test]
    fn what_was_said_is_sealed_for_its_project() {
        let said = Chosen {
            settings: Some(r#"{"web":"front"}"#.into()),
            managed: [("db".to_owned(), false)].into(),
            pending: [("SMTP_PASSWORD".to_owned(), pending("hunter2", 7))].into(),
        };
        let project = Uuid::from_u128(1);
        let Sealed { key_id, blob } = said.seal(&ring(), project).unwrap();
        assert!(!blob.windows(7).any(|part| part == b"hunter2"));
        let row = ProjectCompose { file: "compose.yaml".into(), key_id, sealed: blob };
        assert!(Chosen::open(&ring(), project, &row).unwrap() == said);
        assert!(Chosen::open(&ring(), Uuid::from_u128(2), &row).is_err());
    }

    fn pending(value: &str, by: u128) -> Pending {
        Pending { value: value.to_owned(), by: Uuid::from_u128(by), build: false }
    }

    #[test]
    fn what_a_token_gave_counts_for_itself_only() {
        let given = [("A".to_owned(), pending("1", 7)), ("B".to_owned(), pending("2", 8))];
        let said = Chosen { pending: given.into(), ..Chosen::default() };
        let of = |token: Option<u128>| -> Vec<&str> {
            said.given_by(token.map(Uuid::from_u128)).map(|(name, _)| name.as_str()).collect()
        };
        assert_eq!((of(Some(7)), of(Some(8))), (vec!["A"], vec!["B"]));
        assert!(of(Some(9)).is_empty() && of(None).is_empty());
    }

    #[test]
    fn settings_lie_over_those_of_the_repository() {
        let said = |settings: Option<&str>| Chosen { settings: settings.map(str::to_owned), ..Chosen::default() };
        let own = Some(r#"{"name":"Shop","web":"front"}"#);
        assert_eq!(said(None).over(None), None);
        assert_eq!(said(None).over(own).as_deref(), own);
        assert_eq!(said(own).over(None).as_deref(), own);
        assert_eq!(said(Some(r#"{"web":"admin"}"#)).over(own).as_deref(), Some(r#"{"name":"Shop","web":"admin"}"#));
    }

    #[test]
    fn what_a_build_has_found_is_sealed_for_its_deployment() {
        let found = Repository { file: "compose.yaml".into(), compose: "services: {}".into(), ..Repository::default() };
        let (one, other) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let sealed = seal_found(&ring(), one, &found.to_json()).unwrap();
        assert_eq!(open_found(&ring(), one, &sealed).unwrap().to_json(), found.to_json());
        assert!(open_found(&ring(), other, &sealed).is_err());
        assert!(open_found(&ring(), one, &seal_found(&ring(), one, "{}").unwrap()).is_err());
    }

    #[test]
    fn paths_in_a_repository() {
        for good in ["docker-compose.yml", "docker/compose.yaml", ".docker/a b.yml", "a/..b/c...yml"] {
            assert!(is_path(good), "{good}");
        }
        let long = "a".repeat(PATH_MAX + 1);
        for bad in ["", "/a", "a/", "a//b", "./a", "a/../b", "..", "a\\b", "a\nb", &long] {
            assert!(!is_path(bad), "{bad}");
        }
    }
}
