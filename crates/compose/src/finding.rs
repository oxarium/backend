//! What is said about a file: notes and errors, with the place they are about.

use std::fmt;

/// A line and a column of the file, both counted from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    pub line: u32,
    pub column: u32,
}

/// What a finding is about. The words of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Code {
    /// Docker Compose would refuse it as well.
    Invalid,
    HostPath,
    DockerSocket,
    Privileged,
    HostNetwork,
    Capability,
    BuildNotHere,
    FileNotHere,
    /// It lies outside of the repository that the file is in.
    OutsideRepository,
    /// The repository has no Dockerfile where the file says that there is one.
    DockerfileMissing,
    /// The Dockerfile has no stage with that name.
    StageMissing,
    /// The Dockerfile takes nothing out of the repository: there is nothing to run.
    CodeMissing,
    /// The repository has no such file.
    FileMissing,
    /// The repository has it, but it is too much for a service, or no text.
    FileUnfit,
    ImageMissing,
    NotAllowed,
    NotManageable,
    NeedsAnswer,
    // Notes only, from here on.
    PortNotOpened,
    NotFollowed,
    /// The file does not start this service by itself.
    NotStarted,
    /// It does what Oxarium does itself, so it is not started.
    Replaced,
    /// It only serves whoever develops the code, so it is not started.
    NotNeeded,
    /// Two services have the same disk.
    SharedDisk,
    /// `./data:/data` is a disk of the app here.
    FolderToDisk,
    /// A volume that the file does not list.
    DiskAdded,
    EnvFile,
    /// The file sets a service up for developing, and here it runs as it was built.
    ForDeveloping,
    /// `http://localhost:8000` is the address of a service here.
    OwnAddress,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::HostPath => "host_path",
            Self::DockerSocket => "docker_socket",
            Self::Privileged => "privileged",
            Self::HostNetwork => "host_network",
            Self::Capability => "capability",
            Self::BuildNotHere => "build_not_here",
            Self::FileNotHere => "file_not_here",
            Self::OutsideRepository => "outside_repository",
            Self::DockerfileMissing => "dockerfile_missing",
            Self::StageMissing => "stage_missing",
            Self::CodeMissing => "code_missing",
            Self::FileMissing => "file_missing",
            Self::FileUnfit => "file_unfit",
            Self::ImageMissing => "image_missing",
            Self::NotAllowed => "not_allowed",
            Self::NotManageable => "not_manageable",
            Self::NeedsAnswer => "needs_answer",
            Self::PortNotOpened => "port_not_opened",
            Self::NotFollowed => "not_followed",
            Self::NotStarted => "not_started",
            Self::Replaced => "replaced",
            Self::NotNeeded => "not_needed",
            Self::SharedDisk => "shared_disk",
            Self::FolderToDisk => "folder_to_disk",
            Self::DiskAdded => "disk_added",
            Self::EnvFile => "env_file",
            Self::ForDeveloping => "for_developing",
            Self::OwnAddress => "own_address",
        }
    }
}

/// A note or an error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The service's name in the file. None for what stands outside of the services.
    pub service: Option<String>,
    /// The key inside the service (`volumes[1]`, `deploy.replicas`), else from the top of the file.
    pub key: Option<String>,
    pub place: Option<Place>,
    pub code: Code,
    /// A sentence for a person. It names keys and services, never a value.
    pub message: String,
}

impl Finding {
    pub(crate) fn invalid(place: Place, message: impl Into<String>) -> Self {
        Self { service: None, key: None, place: Some(place), code: Code::Invalid, message: message.into() }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(Place { line, column }) = self.place {
            write!(f, "line {line}, column {column}: ")?;
        }
        match (&self.service, &self.key) {
            (Some(service), Some(key)) => write!(f, "{service}, {key}: ")?,
            (Some(name), None) | (None, Some(name)) => write!(f, "{name}: ")?,
            (None, None) => {}
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for Finding {}

/// A key or a name of the file as it may stand in a message: short, and on one line.
pub(crate) fn shown(name: &str) -> String {
    const LONGEST: usize = 60;
    let mut out: String = name.chars().take(LONGEST).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if name.chars().nth(LONGEST).is_some() {
        out.push('…');
    }
    out
}
