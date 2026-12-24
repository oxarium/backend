//! The platform's own backup (self-host.md "The platform's own backup, and a lost server").
//!
//! [`format`] and [`key`] know nothing of S3 or the database: an object is written to any
//! `Write` and read from any `Read`.

pub mod bundle;
pub mod console;
pub mod epoch;
pub mod format;
pub mod key;
pub mod open;
pub mod recover;
pub mod retention;
pub mod run;
pub mod tables;

pub use format::{Reader, Refused, Writer};
pub use key::{KeyTextError, RecoveryKey};
