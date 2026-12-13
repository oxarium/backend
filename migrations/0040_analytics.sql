-- Web analytics (insights.md "Web analytics", AN-01/AN-03): counters, not
-- trails. No raw event, no address and no cookie is stored; every table is
-- capped per environment and day and has a retention.
-- Expand only: older control planes never read these tables.
-- (Numbered 0040: 0018-0029 are left to iteration 5, 0030+ to billing.)

-- A project without a row has analytics off.
CREATE TABLE analytics_settings (
    project_id     uuid PRIMARY KEY REFERENCES projects (id) ON DELETE CASCADE,
    enabled        boolean NOT NULL DEFAULT false,
    -- Days and hours are bucketed in this zone (a name Postgres knows).
    time_zone      text NOT NULL DEFAULT 'Asia/Jakarta' CHECK (char_length(time_zone) <= 64),
    excluded_paths text[] NOT NULL DEFAULT '{}' CHECK (cardinality(excluded_paths) <= 20),
    -- `receiving`: set by the first counted event.
    first_event_at timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Custom event names a project has used: at most 50, later ones are dropped.
CREATE TABLE analytics_event_names (
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name       text NOT NULL CHECK (char_length(name) <= 40),
    PRIMARY KEY (project_id, name)
);

-- dimension: 0 total, 1 path, 2 referrer, 3 utm_source, 4 utm_campaign,
-- 5 event. `visitors` counts a visitor in the hour of their first sight of
-- the day (so hours add up to the day); `active_visitors` is the number of
-- distinct visitors within the hour and is kept for `total` only.
-- Kept 48 hours.
CREATE TABLE analytics_hourly (
    environment_id  uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    hour            timestamptz NOT NULL,
    dimension       smallint NOT NULL CHECK (dimension BETWEEN 0 AND 5),
    key             text NOT NULL CHECK (char_length(key) <= 200),
    pageviews       bigint NOT NULL DEFAULT 0,
    visits          bigint NOT NULL DEFAULT 0,
    visitors        bigint NOT NULL DEFAULT 0,
    active_visitors bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (environment_id, hour, dimension, key)
);
CREATE INDEX analytics_hourly_hour_idx ON analytics_hourly (hour);

-- The same per day of the project's time zone; at most 300 keys per
-- dimension, environment and day (later keys count as `(other)`).
-- Kept 400 days.
CREATE TABLE analytics_daily (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    day            date NOT NULL,
    dimension      smallint NOT NULL CHECK (dimension BETWEEN 0 AND 5),
    key            text NOT NULL CHECK (char_length(key) <= 200),
    pageviews      bigint NOT NULL DEFAULT 0,
    visits         bigint NOT NULL DEFAULT 0,
    visitors       bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (environment_id, day, dimension, key)
);
CREATE INDEX analytics_daily_day_idx ON analytics_daily (day);

-- One row per environment and day with events: how many `analytics_seen`
-- rows the day holds (its cap), whether its visitors are an estimate, and
-- events dropped by a cap. Kept 400 days.
CREATE TABLE analytics_days (
    environment_id uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    day            date NOT NULL,
    seen_rows      integer NOT NULL DEFAULT 0,
    estimated      boolean NOT NULL DEFAULT false,
    dropped        bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (environment_id, day)
);

-- What makes visitors unique per day: one row per visitor (with the time of
-- their last event, which also tells visits apart) and one per visitor,
-- dimension and key (`hash` covers all three). Unlogged: a crash loses the
-- day's uniqueness, never a count. Deleted two days after the day.
CREATE UNLOGGED TABLE analytics_seen (
    environment_id uuid NOT NULL,
    day            date NOT NULL,
    hash           bigint NOT NULL,
    last_at        timestamptz,
    PRIMARY KEY (environment_id, day, hash)
);

-- The daily salt of visitor hashes (routes snapshot): rotates at 00:00
-- Asia/Jakarta, deleted after 48 hours.
CREATE TABLE analytics_salts (
    day        date PRIMARY KEY,
    salt       bytea NOT NULL CHECK (octet_length(salt) = 32),
    created_at timestamptz NOT NULL DEFAULT now()
);
