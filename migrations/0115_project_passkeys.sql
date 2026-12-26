-- Passkeys (auth.md "Phase B: passkeys"). On a workspace's sign-in pages they are one more method, off until somebody
-- switches it on. A project's API has its own switch, and the name that its passkeys are bound to: it is chosen as they
-- are switched on, and stays when they are switched off. The passkeys themselves are in the Workspace DB.
ALTER TABLE workspace_auth ADD COLUMN method_passkey boolean NOT NULL DEFAULT false;
ALTER TABLE project_auth
    ADD COLUMN passkeys boolean NOT NULL DEFAULT false,
    ADD COLUMN passkeys_rp_id text,
    ADD CONSTRAINT project_auth_passkeys_check CHECK (
        (NOT passkeys OR passkeys_rp_id IS NOT NULL) AND char_length(passkeys_rp_id) <= 253);

-- A project turns the pages' passkeys off for itself like every other method (the check of 0107 and `passkey`).
ALTER TABLE project_auth
    DROP CONSTRAINT project_auth_disabled_methods_check,
    ADD CONSTRAINT project_auth_disabled_methods_check CHECK (
        cardinality(disabled_methods) <= 32
        AND array_position(disabled_methods, NULL) IS NULL
        AND array_to_string(disabled_methods, ' ') ~ (
            '^((google|email_code|password|passkey|apple|github|microsoft|facebook|discord|x|linkedin'
            || '|custom-[a-z0-9-]{1,30})( |$))*$')
    );

-- A token that gives a project's passkeys another name waits for somebody's approval. As in 0056: replaced in one
-- statement and NOT VALID, so nothing is scanned under the lock, then validated beside the writes.
ALTER TABLE approvals
    DROP CONSTRAINT approvals_action_check,
    ADD CONSTRAINT approvals_action_check CHECK (action IN (
        'variable.set', 'variable.delete', 'database.create', 'database.backup', 'database.restore',
        'database.credentials_rotate', 'database.extension_add', 'database.extension_remove',
        'database.session', 'database.query', 'database.migration',
        'deployment.release', 'service.update', 'service.remove', 'service.run',
        'user.ban', 'user.unban',
        'billing.connection', 'billing.product', 'billing.entitlement', 'ledger.adjust',
        'migration.cutover', 'auth.passkeys')) NOT VALID;
ALTER TABLE approvals VALIDATE CONSTRAINT approvals_action_check;
