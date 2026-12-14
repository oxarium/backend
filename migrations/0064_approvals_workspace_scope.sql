-- Approvals of a token's money writes (billing.md "Approvals of a token's money
-- writes"): a workspace ledger's adjustment and a workspace payment connection
-- have no project, so their approvals carry neither a project nor an
-- environment. Every other action still names both.
-- DROP NOT NULL is a catalog change; the check is added NOT VALID (no scan
-- under the lock) and validated after, which scans without blocking writes.
-- Binaries before this never write such rows; their lists join projects and
-- skip them.
ALTER TABLE approvals ALTER COLUMN project_id DROP NOT NULL;
ALTER TABLE approvals ALTER COLUMN environment_id DROP NOT NULL;
ALTER TABLE approvals
    ADD CONSTRAINT approvals_scope CHECK (
        (project_id IS NULL) = (environment_id IS NULL)
        AND (project_id IS NOT NULL OR action IN ('ledger.adjust', 'billing.connection'))
    ) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_scope;
-- Workspace approvals are listed without a project filter; the existing
-- (workspace_id, id DESC) index serves them.
