-- A disk whose server is gone (contract apps.md "Model"). Its app does not start again by itself: with an
-- empty disk it is a new one, and whoever opens it first may set it up as its owner.
ALTER TABLE service_volumes ADD COLUMN lost_at timestamptz;
