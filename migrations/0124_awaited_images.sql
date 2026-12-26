-- The images that a release of an app starts on its server, and what the server says of them (contract
-- fleet-protocol.md "An image that a release waits for"): an update stops nothing before all of them are there.
-- Written by the controller when a release begins, answered by the server's reports, deleted when the release ends.
CREATE TABLE awaited_images (
    deployment_id uuid        NOT NULL REFERENCES deployments (id) ON DELETE CASCADE,
    image         text        NOT NULL CHECK (char_length(image) <= 512),
    node_id       uuid        NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    -- In the order in which the release needs them.
    place         integer     NOT NULL,
    asked_at      timestamptz NOT NULL DEFAULT now(),
    held_at       timestamptz,
    -- What the registry says, after several tries.
    failed        text        CHECK (char_length(failed) <= 1024),
    PRIMARY KEY (deployment_id, image)
);
CREATE INDEX awaited_images_node_idx ON awaited_images (node_id);
