//! The Data API (`contract/docs/data-api.md`): PostgREST's dialect as `postgrest-js` uses it.
//!
//! This crate turns a request into a plan and the plan into SQL text and parameters. It is pure
//! code: no I/O, no async, no database. `parse` reads the query string; nothing in it reaches SQL
//! except through the schema cache (names) and parameters (values).

pub mod parse;
