//! A project's repository by its address (compute.md "Any other Git"): what may be one, the key that opens a private
//! one, and what the message about a push says. Nothing of the control plane speaks to a Git server: only builds do.

pub mod address;
pub mod key;
pub mod push;
