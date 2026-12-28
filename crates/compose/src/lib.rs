//! Reads `docker-compose.yml` as Docker Compose does, and says what Oxarium makes of it.
//!
//! A library without a network, a database, a clock or chance: the console, the CLI and the checks
//! of the app catalogue read the same file with the same rules.
//!
//! No value of the file and no value that a person gave ever stands in a message, in an error or in
//! what `Debug` prints: people paste passwords into these files.

mod access;
mod built;
#[cfg(test)]
mod compared;
mod coolify;
mod dotenv;
mod env;
mod file;
mod finding;
mod gives;
mod guess;
mod interpolate;
mod json;
mod names;
#[cfg(test)]
mod offered;
mod order;
mod overlay;
mod own;
mod plan;
mod postgres;
mod release;
mod repository;
#[cfg(test)]
mod samples;
mod secret;
mod service;
mod settings;
#[cfg(test)]
mod tests;
mod units;
mod values;
mod wants;
mod web;
mod words;
mod yaml;

pub use dotenv::is_example;
pub use finding::{Code, Finding, Place};
pub use gives::Gift;
pub use names::service_name;
pub use overlay::overlay;
pub use plan::{
    Build, Database, DatabaseAccess, Given, Health, Image, ImageHealth, Inside, Mount, Plan, Question, Ready, Reason,
    Role, Service, ServiceFile, ServiceFolder, Tmpfs, Until, Volume, Wait, Wrong,
};
pub use release::Release;
pub use repository::{Fault, FromDockerfile, Repository, RepositoryFile, Unfit};
pub use secret::Secret;
pub use service::is_for_data;
pub use settings::{Ask, Kind, Login, Settings, Source, Translation, Version, Web};
pub use wants::{Listed, Mounted, Wanted, Wants};
