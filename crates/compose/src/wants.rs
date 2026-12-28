//! What a compose file asks of its repository. The builder looks this up before it reads the file for good.

use crate::file::File;
use crate::finding::Finding;
use crate::plan::{Given, Reading, files};
use crate::service::{Build, Service, Start};
use crate::yaml::Tree;

#[derive(Default)]
pub struct Wants {
    /// Every service of the file.
    pub services: Vec<Listed>,
    /// The services that run an image which is built here, in the order of the file.
    pub built: Vec<Wanted>,
    /// What services get as files and folders.
    pub mounted: Vec<Mounted>,
    /// Files with variables that services take, from the top of the repository.
    pub env_files: Vec<String>,
}

/// A service as somebody sees it in a list.
pub struct Listed {
    pub name: String,
    /// What else it is called: its `container_name`, and its aliases.
    pub names: Vec<String>,
    /// Its image has to be built. Otherwise it is this one.
    pub built: bool,
    pub image: Option<String>,
    /// Whether it starts by itself.
    pub started: bool,
    /// Whether it has a disk to write to.
    pub keeps: bool,
    /// What the file has it start, word by word: its entry point, and its command. Empty: what its image does.
    pub starts: Vec<String>,
}

/// A service whose image is built.
pub struct Wanted {
    pub service: String,
    pub context: String,
    pub dockerfile: String,
    /// The Dockerfile itself, where the compose file has its text.
    pub inline: Option<String>,
    pub target: Option<String>,
    pub entrypoint: Option<Vec<String>>,
    pub command: Option<Vec<String>>,
    /// Where they start in the container, if the file says it.
    pub working_dir: Option<String>,
    /// Whether anybody reaches it, from outside of the app or from inside.
    pub has_ports: bool,
}

/// A file or a folder of the repository that a service has.
pub struct Mounted {
    pub service: String,
    /// From the top of the repository, which is an empty text itself.
    pub path: String,
    /// None: it is a config or a secret.
    pub target: Option<String>,
}

impl Wants {
    /// `given` has the repository with the compose file, its `.env` and the example of one. Err: what Docker Compose
    /// would refuse as well.
    pub fn of(text: &str, given: &Given<'_>) -> Result<Self, Finding> {
        let tree = Tree::read(text)?;
        let files = files(&tree, given);
        let reading = Reading::of(text, &tree, given, files.as_ref())?;
        Ok(Self::from(&reading.file))
    }

    fn from(file: &File) -> Self {
        let started: Vec<&Service> = file.services.iter().filter(|service| service.start == Start::Yes).collect();
        let all: Vec<&Service> = file.services.iter().collect();
        let listed = |service: &&Service| {
            let built = build_of(service, &all).is_some();
            Listed {
                name: service.name.to_string(),
                names: service.names.iter().map(|name| name.to_string()).collect(),
                built,
                image: service.image.as_ref().filter(|_| !built).map(|(text, _)| text.to_string()),
                started: service.start == Start::Yes,
                keeps: service.mounts.iter().any(|mount| !mount.read_only),
                starts: service.entrypoint.iter().chain(&service.command).flatten().map(|w| w.to_string()).collect(),
            }
        };
        let mut wants = Self { services: all.iter().map(listed).collect(), ..Self::default() };
        for service in &started {
            for asked in &service.asked {
                if asked.env {
                    wants.env_files.push(asked.path.clone());
                } else {
                    wants.mounted.push(Mounted {
                        service: service.name.to_string(),
                        path: asked.path.clone(),
                        target: asked.target.clone(),
                    });
                }
            }
            if let Some(build) = build_of(service, &started) {
                wants.built.push(wanted(service, build));
            }
        }
        wants.env_files.sort();
        wants.env_files.dedup();
        wants
    }
}

/// How the image of a service is built. One without a `build` can have the image of another one.
fn build_of<'s>(service: &'s Service, all: &[&'s Service]) -> Option<&'s Build> {
    let image = |service: &'s Service| service.image.as_ref().map(|(text, _)| text).filter(|text| !text.is_empty());
    let same = |other: &&&'s Service| other.build.is_some() && image(other) == image(service);
    let of_another =
        || all.iter().find(same).filter(|_| image(service).is_some()).and_then(|other| other.build.as_ref());
    service.build.as_ref().or_else(of_another)
}

fn wanted(service: &Service, build: &Build) -> Wanted {
    let words = |words: &Option<Vec<std::sync::Arc<str>>>| {
        words.as_ref().map(|words| words.iter().map(|word| word.to_string()).collect())
    };
    Wanted {
        service: service.name.to_string(),
        context: build.context.clone(),
        dockerfile: build.dockerfile.clone(),
        inline: build.inline.as_ref().map(|text| text.to_string()),
        target: build.target.as_ref().map(|name| name.to_string()),
        entrypoint: words(&service.entrypoint),
        command: words(&service.command),
        working_dir: service.working_dir.as_ref().map(|path| path.to_string()),
        has_ports: !(service.ports.is_empty() && service.expose.is_empty()) || service.labelled.is_some(),
    }
}
