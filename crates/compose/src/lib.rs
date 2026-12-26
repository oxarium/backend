//! Reads `docker-compose.yml` as Docker Compose does, and says what Oxarium makes of it.
//!
//! A library without a network, a database, a clock or chance: the console, the CLI and the checks
//! of the app catalogue read the same file with the same rules.
//!
//! No value of the file and no value that a person gave ever stands in a message, in an error or in
//! what `Debug` prints: people paste passwords into these files.

mod access;
mod file;
mod finding;
mod interpolate;
mod json;
mod order;
mod secret;
mod service;
mod settings;
mod units;
mod words;
mod yaml;

pub use finding::{Code, Finding, Place};
pub use secret::Secret;
pub use settings::{Ask, Kind, Login, Settings, Source, Translation, Version, Web};
