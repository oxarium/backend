-- Who has made a service: somebody by hand ('person': the console, the API, an import, a compose file), the project's
-- oxarium.toml ('file'), or its first build, because nobody has named one ('build'). One that a file has brought is
-- built only where a version's own file names it (contract compute.md "A file speaks for its own version").
ALTER TABLE services
    ADD COLUMN made_by text NOT NULL DEFAULT 'person' CHECK (made_by IN ('person', 'file', 'build'));

-- The audit log knows which of those that are there a file has brought. It has also said where in the repository.
UPDATE services s
SET made_by = 'file',
    config_keys_from_file = CASE WHEN s.root = '.' THEN s.config_keys_from_file
                                 ELSE array_append(s.config_keys_from_file, 'root') END
FROM audit_events a
WHERE a.workspace_id = s.workspace_id AND a.action = 'service.created' AND a.resource_id = s.id::text
  AND a.metadata ->> 'from' = 'oxarium.toml';
