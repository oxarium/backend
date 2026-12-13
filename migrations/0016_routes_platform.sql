-- Iteration 5: whether the DB routers' routes snapshot carries the
-- `platform` role (auth.md "Rollout without downtime"). It turns true only
-- once every DB router reports a version that understands the role, and
-- changes together with the routes generation, so each generation has one
-- answer. Expand only: older control planes ignore the column.
ALTER TABLE fleet_state ADD COLUMN IF NOT EXISTS routes_platform boolean NOT NULL DEFAULT false;
