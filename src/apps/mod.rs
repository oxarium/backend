//! Apps from docker-compose files (apps.md).

mod archive;
pub mod catalogue;

#[derive(Default)]
pub struct Apps {
    pub catalogue: catalogue::Keeper,
}
