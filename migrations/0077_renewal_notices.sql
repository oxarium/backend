-- Prepaid renewals (contract platform-billing.md "Prepaid plans"): the last renewal step mailed
-- to a workspace's owners in its current period. Steps go d7 → d1 → grace → suspended and are
-- reset when a period is paid.
ALTER TABLE workspaces
    ADD COLUMN renewal_notice text CHECK (renewal_notice IN ('d7', 'd1', 'grace', 'suspended'));
CREATE INDEX workspaces_period_end_idx ON workspaces (period_end) WHERE period_end IS NOT NULL;
