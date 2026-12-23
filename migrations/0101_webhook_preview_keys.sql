-- A preview's events are signed with a key of its own (auth.md "Keys"): one key signs production's
-- events, another those of all the project's previews, and each rotates alone. A preview's backend
-- receives signed events of test payments; with one key it could pass them on to production's
-- endpoint, where the signature would be right. The keys there are production's. The private half
-- of a preview key is sealed with its kind in the associated data, so a row changed to the other
-- kind does not open.
ALTER TABLE webhook_signing_keys ADD COLUMN preview boolean NOT NULL DEFAULT false;
CREATE INDEX webhook_signing_keys_kind_idx ON webhook_signing_keys (project_id, preview, created_at DESC);
