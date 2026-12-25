-- Whether anything answers yet for a database with the Data API on (openapi.yaml
-- `DataApi.environments`, `on`): the database's agent says that its side is ready, these two tables say
-- whether a `data` instance has the database.
--
-- data_api_served: the databases in the snapshot of GET /agent/v1/data/projects, each with the first
-- generation that holds it. Whoever builds a snapshot keeps it, so it refers to no other table: a
-- snapshot never waits for a lock on a database's row.
CREATE TABLE IF NOT EXISTS data_api_served (
    database_id uuid PRIMARY KEY,
    generation bigint NOT NULL
);

-- data_api_holders: the generation of the snapshot that each `data` instance serves with, which is
-- the one it asks after (`since`); 0 from its start to its first snapshot.
CREATE TABLE IF NOT EXISTS data_api_holders (
    instance_id uuid PRIMARY KEY REFERENCES instances (id) ON DELETE CASCADE,
    generation bigint NOT NULL
);
