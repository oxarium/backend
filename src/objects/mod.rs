//! Object storage on the server itself: the part of S3 our own clients use (WAL-G, the backend's
//! presigned URLs, the agent and the builder through them), on the local file system.
//!
//! This module stands alone: it knows nothing of the control plane's state, so it can be tested
//! and fuzzed by itself. It is made of the request's parts in the order a request meets them:
//! [`request`] (what is asked), [`sigv4`] (who asks, and is it them), [`chunked`] (the body when
//! it comes in signed or trailed chunks), [`checksum`] (what the body must hash to), [`keys`] (what
//! a key id may touch) and [`xml`] (the two request bodies that are XML). [`store`] keeps the
//! objects on disk. [`server`] answers requests (`oxarium-backend storage`) and [`answer`] writes
//! what it answers. [`error`] is S3's error answer.

pub mod answer;
pub mod checksum;
pub mod chunked;
pub mod error;
#[cfg(test)]
mod golden;
pub mod keys;
pub mod request;
pub mod server;
pub mod sigv4;
pub mod store;
pub mod xml;

pub use error::{Code, S3Error};
