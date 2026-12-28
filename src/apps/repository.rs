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

/// What somebody has said about the file that a project runs. People paste passwords into these, so it is stored sealed
/// and cannot be printed.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chosen {
    /// It counts for every deployment, whoever makes it.
    #[serde(flatten)]
    pub choice: Choice,
    /// What API tokens want, by their ids.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wishes: BTreeMap<Uuid, Wish>,
}

/// How the file is to run.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choice {
    /// Settings that lie over the `oxarium.json` of the repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// Which databases Oxarium provides, by the services' names in the file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed: BTreeMap<String, bool>,
}

/// What an API token has said for production. It counts for the deployments of this token only. With a person's yes to
/// one of them it is what the project does, and with a no it is gone.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wish {
    /// Another file than the one that the project runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(flatten)]
    pub choice: Choice,
    /// What becomes variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub values: BTreeMap<String, Given>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Given {
    pub value: String,
    /// The file names it in what it builds, so the builds of this token see it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub build: bool,
}

/// What counts for one deployment of a file.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// What the project does, with the wish over it.
    pub choice: Choice,
    /// What the token that asks for it wants.
    pub wish: Wish,
}

impl Chosen {
    /// What counts for a deployment of `file` that `token` asks for (`None`: a person does, or a push). `runs` is the
    /// file of the project. The answer is `None` when that is another one, which this token does not want either.
    pub fn counts(&self, token: Option<Uuid>, runs: &str, file: &str) -> Option<Counts> {
        let wish = token.and_then(|token| self.wishes.get(&token));
        let wish = wish.filter(|wish| wish.file.as_deref().unwrap_or(runs) == file).cloned();
        if wish.is_none() && runs != file {
            return None;
        }
        let wish = wish.unwrap_or_default();
        let mut choice = if runs == file { self.choice.clone() } else { Choice::default() };
        choice.take(&wish.choice);
        Some(Counts { choice, wish })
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
}

impl Choice {
    /// Somebody has said more. A key of the new settings counts in place of the same one before.
    pub fn take(&mut self, more: &Self) {
        self.settings = match (self.settings.take(), more.settings.as_deref()) {
            (Some(before), Some(settings)) => Some(oxa_compose::overlay(&before, settings)),
            (before, settings) => settings.map(str::to_owned).or(before),
        };
        self.managed.extend(more.managed.iter().map(|(service, yes)| (service.clone(), *yes)));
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
        let choice = Choice { settings: Some(r#"{"web":"front"}"#.into()), managed: [("db".to_owned(), false)].into() };
        let wish = Wish { file: Some("other.yml".into()), choice: choice.clone(), values: given("hunter2") };
        let said = Chosen { choice, wishes: [(Uuid::from_u128(7), wish)].into() };
        let project = Uuid::from_u128(1);
        let Sealed { key_id, blob } = said.seal(&ring(), project).unwrap();
        assert!(!blob.windows(7).any(|part| part == b"hunter2"));
        let row = ProjectCompose { file: "compose.yaml".into(), key_id, sealed: blob };
        assert!(Chosen::open(&ring(), project, &row).unwrap() == said);
        assert!(Chosen::open(&ring(), Uuid::from_u128(2), &row).is_err());
    }

    fn given(value: &str) -> BTreeMap<String, Given> {
        [("SMTP_PASSWORD".to_owned(), Given { value: value.to_owned(), build: false })].into()
    }

    #[test]
    fn what_a_token_wants_counts_for_itself_only() {
        let settings = |text: &str| Choice { settings: Some(text.to_owned()), ..Choice::default() };
        let with = |file: Option<&str>, text: &str, value: &str| Wish {
            file: file.map(str::to_owned),
            choice: settings(text),
            values: given(value),
        };
        let said = Chosen {
            choice: Choice { managed: [("db".to_owned(), false)].into(), ..settings(r#"{"web":"front"}"#) },
            wishes: [
                (Uuid::from_u128(7), with(None, r#"{"release":{"web":"x"}}"#, "1")),
                (Uuid::from_u128(8), with(Some("b.yml"), r#"{"web":"admin"}"#, "2")),
            ]
            .into(),
        };
        let of = |token: Option<u128>, file: &str| {
            let counts = said.counts(token.map(Uuid::from_u128), "a.yml", file)?;
            let value = counts.wish.values.get("SMTP_PASSWORD").map(|given| given.value.clone());
            Some((counts.choice.settings?, counts.choice.managed.len(), value))
        };
        let project = Some((r#"{"web":"front"}"#.to_owned(), 1, None));
        for token in [None, Some(8), Some(9)] {
            assert_eq!(of(token, "a.yml"), project, "{token:?}");
        }
        let over = r#"{"web":"front","release":{"web":"x"}}"#.to_owned();
        assert_eq!(of(Some(7), "a.yml"), Some((over, 1, Some("1".to_owned()))));
        // What was said about another file is not about this one.
        assert_eq!(of(Some(8), "b.yml"), Some((r#"{"web":"admin"}"#.to_owned(), 0, Some("2".to_owned()))));
        for token in [None, Some(7), Some(9)] {
            assert_eq!(of(token, "b.yml"), None, "{token:?}");
        }
    }

    #[test]
    fn settings_lie_over_those_of_the_repository() {
        let said = |settings: Option<&str>| Choice { settings: settings.map(str::to_owned), ..Choice::default() };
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
