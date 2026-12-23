//! The Data API: PostgREST's dialect as `postgrest-js` uses it.
//!
//! This crate turns a request into a plan and the plan into SQL text and parameters. It is pure
//! code: no I/O, no async, no database. `parse` reads the query string, `schema` is the cache of
//! what a caller may reach, and `plan` writes the statement. Nothing of the request reaches SQL
//! except through the schema cache (names) and parameters (values).

pub mod parse;
pub mod plan;
pub mod schema;
