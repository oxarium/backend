-- Several apps where a build looked for one: what a person can choose from (compute.md "Several apps in one repository").
ALTER TABLE deployments ADD COLUMN choice jsonb;
