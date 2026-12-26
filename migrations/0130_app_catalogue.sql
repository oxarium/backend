-- The catalogue of apps (src/apps/catalogue.rs) that one of the consoles has downloaded, as it was
-- packed. The one that a release carries is not in here: whichever is newer is used.
CREATE TABLE app_catalogue (
    singleton    boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    -- When one of the consoles asks for a newer one.
    ask_at       timestamptz NOT NULL,
    -- When the makers of the catalogue made it.
    generated_at timestamptz,
    file         bytea CHECK (octet_length(file) <= 8388608),
    CHECK ((file IS NULL) = (generated_at IS NULL))
);
-- It is packed already.
ALTER TABLE app_catalogue ALTER COLUMN file SET STORAGE EXTERNAL;
