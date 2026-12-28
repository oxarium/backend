//! What lies beside a compose file in its repository: files that its services get, files with variables, and what its
//! Dockerfiles say. The builder gathers it, and the console reads the compose file with the same once more, so both
//! make the same of it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::plan::Image;
use crate::units;

/// Every path in it counts from the top of the repository.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Repository {
    /// The compose file: `docker/compose.yaml`.
    pub file: String,
    pub compose: String,
    /// The `oxarium.json` beside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    /// The example of a `.env`, one of `files`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<String>,
    /// What the Dockerfiles say, by the names of the services that are built.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub builds: BTreeMap<String, FromDockerfile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, RepositoryFile>,
    /// What its documents have people run by hand before a service starts, by the service's name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub release: BTreeMap<String, String>,
    /// Files and folders that are there, and that no service can get.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unfit: BTreeMap<String, Unfit>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct RepositoryFile {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub executable: bool,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unfit {
    /// It is larger than what a service can get, or has more files in it.
    TooLarge,
    /// It has something in it that is no text.
    NoText,
}

/// What its Dockerfile says about a service.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct FromDockerfile {
    /// Its image, by the name that the build reports it with. Several services can have the same one.
    pub image: String,
    /// The ports that the Dockerfile exposes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    /// What the image says about itself, once it is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config: Option<Image>,
    /// What the file names is for developing: the Dockerfile, or the stage, that is built in its place. The last stage
    /// of a Dockerfile may have no name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dockerfile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    /// The file starts it for developing. It runs as its Dockerfile ends instead.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_built: bool,
    /// Where the file mounts what the image has already.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<String>,
    /// It only writes into the code that the file mounts elsewhere.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_started: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault: Option<Fault>,
}

/// Why nothing can be built for a service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    NoDockerfile,
    /// It has no such stage.
    NoStage,
    /// The Dockerfile copies nothing out of the repository: without the mount there is no code.
    NoCode,
}

impl FromDockerfile {
    /// Whether the file has this service set up for developing.
    pub(crate) fn for_developing(&self) -> bool {
        self.as_built || !self.left_out.is_empty() || self.dockerfile.is_some() || self.stage.is_some()
    }

    /// The ports of its image.
    pub(crate) fn ports(&self) -> &[u16] {
        self.config.as_ref().map_or(&self.ports, |image| &image.ports)
    }
}

impl Repository {
    pub fn read(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| e.to_string())
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Where a path of the compose file leads. None: out of the repository.
    pub(crate) fn path(&self, named: &str) -> Option<String> {
        if named.starts_with(['/', '~']) {
            return None;
        }
        let path = match self.file.rsplit_once('/') {
            Some((folder, _)) => units::clean(&format!("{folder}/{named}")),
            None => units::clean(named),
        };
        match path.as_str() {
            "." => Some(String::new()),
            ".." => None,
            path if path.starts_with("../") => None,
            _ => Some(path),
        }
    }

    /// The files in a folder, by their paths inside of it.
    pub(crate) fn below<'r>(&'r self, folder: &str) -> impl Iterator<Item = (&'r str, &'r RepositoryFile)> {
        let folder = if folder.is_empty() { String::new() } else { format!("{folder}/") };
        self.files.iter().filter_map(move |(path, file)| Some((path.strip_prefix(&folder)?, file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_count_from_the_folder_of_the_file() {
        let at = |file: &str| Repository { file: file.into(), ..Repository::default() };
        for (file, named, wanted) in [
            ("compose.yaml", ".", Some("")),
            ("compose.yaml", "./a/../b/", Some("b")),
            ("compose.yaml", "..", None),
            ("compose.yaml", "../a", None),
            ("docker/dev/compose.yaml", "../..", Some("")),
            ("docker/dev/compose.yaml", "./a", Some("docker/dev/a")),
            ("docker/dev/compose.yaml", "../../../a", None),
        ] {
            assert_eq!(at(file).path(named).as_deref(), wanted, "{file} {named}");
        }
    }

    #[test]
    fn what_is_in_a_folder() {
        let files = ["a/b", "a/c/d", "ab", "e"].map(|path| (path.to_owned(), RepositoryFile::default()));
        let repository = Repository { files: files.into(), ..Repository::default() };
        let below = |folder: &str| repository.below(folder).map(|(path, _)| path).collect::<Vec<_>>();
        assert_eq!(below("a"), ["b", "c/d"]);
        assert_eq!(below(""), ["a/b", "a/c/d", "ab", "e"]);
        assert_eq!(below("e"), [""; 0]);
    }

    #[test]
    fn it_comes_back_as_it_was_sent() {
        let sent = Repository {
            file: "compose.yaml".into(),
            compose: "services: {}".into(),
            builds: BTreeMap::from([(
                "a".to_owned(),
                FromDockerfile { image: "a".into(), as_built: true, fault: Some(Fault::NoCode), ..Default::default() },
            )]),
            unfit: BTreeMap::from([("big".to_owned(), Unfit::TooLarge)]),
            ..Repository::default()
        };
        let json = sent.to_json();
        assert_eq!(
            json,
            r#"{"file":"compose.yaml","compose":"services: {}","builds":{"a":{"image":"a","as_built":true,"fault":"no_code"}},"unfit":{"big":"too_large"}}"#
        );
        assert_eq!(Repository::read(&json).map(|read| read.to_json()), Ok(json));
        assert!(Repository::read("{}").is_err());
    }
}
