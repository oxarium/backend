//! Apps from docker-compose files (apps.md).

mod archive;
pub mod backups;
pub mod catalogue;
pub mod checks;
pub mod containers;
pub mod disks;
pub mod images;
pub mod repository;
pub mod restores;
pub mod source;
pub mod views;

use crate::config::Config;

/// Whether this server runs apps: one of somebody's own that has compute.
pub fn on(config: &Config) -> bool {
    config.compute.enabled() && !config.cloud()
}

#[derive(Default)]
pub struct Apps {
    pub catalogue: catalogue::Keeper,
    pub images: images::Known,
}
