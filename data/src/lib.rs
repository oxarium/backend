//! The Data API: PostgREST's dialect as `postgrest-js` uses it.
//!
//! A request becomes a plan and the plan SQL text and parameters: `parse` reads the query string,
//! `schema` is the cache of what a caller may reach, and `plan` writes the statement. Nothing of
//! the request reaches SQL except through the schema cache (names) and parameters (values). These
//! three are pure code.
//!
//! The statement then goes to the database: `wire` is the protocol's framing, `pipeline` one
//! request's exchange (pure as well), `catalog` and `cache` the schema cache's loader, `statements`
//! what a connection has prepared, `conn` a connection through a DB router, `pool` the connections
//! of a database and login, `run` one request with what may be tried again, `server` the HTTP side
//! and `router` its connections through the DB routers. Who calls: `snapshot` (the addresses served
//! and their keys), `revocations` (tokens refused early), `control` (both read from the control
//! plane), `report` (what goes back to it), `jws` (the token check, shared with the backend by
//! path) and `token` (the role); `tls` the fleet's certificates.

pub mod budget;
pub mod cache;
pub mod catalog;
pub mod conn;
pub mod control;
pub mod jws;
pub mod parse;
pub mod pipeline;
pub mod plan;
pub mod pool;
pub mod report;
pub mod revocations;
pub mod router;
pub mod run;
pub mod schema;
pub mod server;
pub mod snapshot;
pub mod statements;
pub mod tls;
pub mod token;
pub mod wire;
