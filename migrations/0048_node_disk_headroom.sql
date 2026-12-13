-- Disk headroom (blog #10, fleet-protocol.md "Disk headroom"): a node's
-- disk at 85 % (until under 80 %).
ALTER TABLE nodes ADD COLUMN disk_high boolean NOT NULL DEFAULT false;
