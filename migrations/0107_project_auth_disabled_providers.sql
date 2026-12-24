-- A project turns off a sign-in method or any of the workspace's providers for itself (auth.md "Sign-in
-- providers"); the check of 0015 knew only the three methods, so turning off a provider failed. Each entry is a
-- method, a preset's key or a custom record's; at most 32, no NULL. The service checks each entry; this is the
-- floor beneath it.
ALTER TABLE project_auth DROP CONSTRAINT project_auth_disabled_methods_check;
ALTER TABLE project_auth ADD CONSTRAINT project_auth_disabled_methods_check CHECK (
    cardinality(disabled_methods) <= 32
    AND array_position(disabled_methods, NULL) IS NULL
    AND array_to_string(disabled_methods, ' ') ~ (
        '^((google|email_code|password|apple|github|microsoft|facebook|discord|x|linkedin|custom-[a-z0-9-]{1,30})'
        || '( |$))*$')
);
