//! The event row (contract/insights.md "Storage"): staged in DuckDB with plain
//! types, then written to Parquet with the contract's types through
//! `staged_events`. `at` is a keyword in DuckDB 2: always written `"at"`.

/// Staged events: appended by the writer, flushed to Parquet, then deleted.
/// Ids and times are plain values here (`VARCHAR`, microseconds) so the appender
/// never converts; `staged_events` gives them their types.
pub const STAGING: &str = "
CREATE TABLE IF NOT EXISTS staging (
    environment_id VARCHAR NOT NULL,
    project_id VARCHAR,
    workspace_id VARCHAR,
    event_id VARCHAR NOT NULL,
    at_us BIGINT NOT NULL,
    received_at_us BIGINT NOT NULL,
    name VARCHAR NOT NULL,
    source VARCHAR NOT NULL,
    visitor_id VARCHAR,
    session_id UBIGINT,
    user_id VARCHAR,
    host VARCHAR,
    path VARCHAR,
    title VARCHAR,
    referrer_source VARCHAR,
    referrer_host VARCHAR,
    utm_source VARCHAR,
    utm_medium VARCHAR,
    utm_campaign VARCHAR,
    utm_term VARCHAR,
    utm_content VARCHAR,
    device VARCHAR,
    browser VARCHAR,
    browser_version VARCHAR,
    os VARCHAR,
    os_version VARCHAR,
    screen USMALLINT,
    language VARCHAR,
    country VARCHAR,
    region VARCHAR,
    city VARCHAR,
    props VARCHAR,
    revenue_minor BIGINT,
    currency VARCHAR,
    engaged_ms UINTEGER,
    lcp_ms UINTEGER,
    inp_ms UINTEGER,
    cls FLOAT,
    ttfb_ms UINTEGER,
    weight USMALLINT NOT NULL
);
-- One row per flush whose files are complete: files of a flush not listed here
-- were cut off by a crash and are removed at start.
CREATE TABLE IF NOT EXISTS flushes (id VARCHAR PRIMARY KEY, flushed_at TIMESTAMPTZ NOT NULL DEFAULT now(), rows BIGINT NOT NULL);
-- When the flush's files were copied to the bucket (NULL: not yet).
ALTER TABLE flushes ADD COLUMN IF NOT EXISTS uploaded_at TIMESTAMPTZ;
-- Environments this shard does not take ingest for: `sealed` while a move
-- copies the last part, `released` once another shard owns it.
CREATE TABLE IF NOT EXISTS environments (id VARCHAR PRIMARY KEY, state VARCHAR NOT NULL, changed_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE OR REPLACE VIEW staged_events AS SELECT
    environment_id::UUID AS environment_id, project_id::UUID AS project_id, workspace_id::UUID AS workspace_id,
    event_id::UUID AS event_id, make_timestamp(at_us)::TIMESTAMPTZ AS \"at\",
    make_timestamp(received_at_us)::TIMESTAMPTZ AS received_at,
    name, source, visitor_id, session_id, user_id, host, path, title, referrer_source, referrer_host,
    utm_source, utm_medium, utm_campaign, utm_term, utm_content, device, browser, browser_version, os, os_version,
    screen, language, country, region, city, props::JSON AS props, revenue_minor, currency, engaged_ms, lcp_ms,
    inp_ms, cls, ttfb_ms, weight
FROM staging;
";
