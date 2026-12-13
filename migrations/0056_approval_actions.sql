-- Approval actions the contract lists (openapi `Approval.action`) that the
-- check did not allow yet: end-user bans (auth.md) and billing
-- (billing.md "Permissions": billing.connection, billing.product,
-- billing.entitlement, ledger.adjust). Additive only: the check is widened,
-- nothing writes these yet, and binaries before this never do.
-- Replaced in one statement and added NOT VALID (no scan under the lock),
-- then validated, which scans without blocking writes.
ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;
