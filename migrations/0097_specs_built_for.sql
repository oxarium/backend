-- The agent version a node's database specs were last built for. A field that older agents refuse
-- (fleet-protocol.md, "Rollout") goes only to an agent that knows it, so when a node reports another
-- version its databases' specs are built again (maintenance), and this records that it was done.
-- NULL for existing nodes: their specs were built before such fields, so each is built once more.
ALTER TABLE nodes ADD COLUMN specs_built_for text;
