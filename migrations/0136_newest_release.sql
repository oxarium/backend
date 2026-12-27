-- The newest release of Oxarium, as one of the consoles has heard of it (src/releases.rs).
ALTER TABLE platform_installation
    -- When one of them asks next.
    ADD COLUMN release_ask_at     timestamptz NOT NULL DEFAULT now(),
    -- When the last answer came, and what it was.
    ADD COLUMN release_checked_at timestamptz,
    ADD COLUMN release_newest     text CHECK (release_newest ~ '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$'),
    ADD CONSTRAINT platform_installation_release_check
        CHECK ((release_newest IS NULL) = (release_checked_at IS NULL));
