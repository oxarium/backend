-- AN-02 (insights.md "Numbers of auth and billing"): what the counting job copies
-- from each Workspace DB, per rolling window in hours (24 h, 7 d, 30 d, 90 d).
CREATE TABLE auth_numbers (
    project_id         uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    window_h           integer NOT NULL CHECK (window_h IN (24, 168, 720, 2160)),
    new_users          bigint NOT NULL,
    new_users_previous bigint NOT NULL,
    active_users       bigint NOT NULL,
    counted_at         timestamptz NOT NULL,
    PRIMARY KEY (project_id, window_h)
);

CREATE TABLE payer_numbers (
    environment_id  uuid NOT NULL REFERENCES environments (id) ON DELETE CASCADE,
    window_h        integer NOT NULL CHECK (window_h IN (24, 168, 720, 2160)),
    payers          bigint NOT NULL,
    payers_previous bigint NOT NULL,
    counted_at      timestamptz NOT NULL,
    PRIMARY KEY (environment_id, window_h)
);
